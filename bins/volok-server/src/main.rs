#![forbid(unsafe_code)]

//! **Волок Сервер (`volok-server`)** — Multi-tenant Adaptive FEC, Port-Range Wire-Framing (`RFC 9001 QUIC`
//! (`RFC 9001 QUIC`, `WebRTC DTLS`, `UniformEntropy`, `TCP/443 TLS 1.3 Fallback`),
//! Zero-Wait UDP Gaming Fast-Lane, and Dual-Stack Split-TCP PEP tunnel server.
//!
//! Engineered by **[Routuber.org](https://routuber.org)** under the Apache License, Version 2.0.

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};
use vlk_buf::{PacketPool, SessionQuota};
use vlk_crypto::{server_accept_handshake_with_psk, StatelessCookieGuard, StaticKeypair};
use vlk_fec::FecConfig;
use vlk_io_linux::{
    decode_hex_32, encode_hex_32, serve_metrics_http, BatchUdpSocket, HandshakeRateLimiter,
    LinuxTunDevice, TelemetrySnapshot, TenantIsolator,
};
use vlk_pep::parse_stream_preamble;
use vlk_transport::{SessionConfig, TransportSession};
use vlk_wire::{HandshakeEnvelope, ShortHeader, TcpRecordFramer, WireProfile};

#[derive(Parser)]
#[command(
    name = "volok-server",
    version,
    about = "Волок (Volok v0.4) Multi-Tenant Wire-Framing + UDP Gaming + Split-TCP Server — Routuber.org"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Keygen,
    PrintDefaultConfig,
    Run {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(short, long)]
        listen: Option<SocketAddr>,
        #[arg(long, default_value_t = false)]
        ephemeral: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerConfig {
    pub listen_addrs: Vec<SocketAddr>,
    /// Optional contiguous UDP port range `(start_port, end_port)` bound on `listen_ip` for Make-Before-Break port-range hopping!
    pub listen_port_range: Option<(u16, u16)>,
    pub listen_range_ip: IpAddr,
    /// Optional TCP/443 TLS 1.3 ApplicationData fallback listener for clients whose ISPs block 100% of UDP.
    pub tcp_fallback_listen: Option<SocketAddr>,
    pub metrics_listen: Option<SocketAddr>,
    pub tun_name: Option<String>,
    pub tunnel_subnet_base: Ipv4Addr,
    pub tunnel_subnet_prefix: u8,
    pub private_key_hex: String,
    #[serde(default)]
    pub pq_preshared_key_hex: Option<String>,
    pub allowed_clients_hex: Vec<String>,
    pub avoid_mod16_lengths: bool,
    pub enable_gaming_fast_lane: bool,
    pub cookie_flood_threshold_per_sec: u32,
    pub max_sessions: usize,
    pub pool_slots: usize,
    pub session_quota_slots: usize,
    pub max_streams_per_session: usize,
    pub fec_max_k: usize,
    pub fec_flush_deadline_us: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addrs: Vec::new(),
            listen_port_range: Some((4430, 4437)),
            listen_range_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            tcp_fallback_listen: None,
            metrics_listen: Some("127.0.0.1:9108".parse().expect("valid addr")),
            tun_name: None,
            tunnel_subnet_base: Ipv4Addr::new(10, 240, 0, 0),
            tunnel_subnet_prefix: 16,
            private_key_hex: "00".repeat(32),
            pq_preshared_key_hex: None,
            allowed_clients_hex: Vec::new(),
            avoid_mod16_lengths: true,
            enable_gaming_fast_lane: true,
            cookie_flood_threshold_per_sec: 100,
            max_sessions: 1024,
            pool_slots: 65_536,
            session_quota_slots: 512,
            max_streams_per_session: 256,
            fec_max_k: 48,
            fec_flush_deadline_us: 3_000,
        }
    }
}

struct OutboundRelayHandle {
    to_remote_tx: mpsc::Sender<Vec<u8>>,
}

struct TenantSession {
    session: TransportSession,
    registered_cids: Vec<u32>,
    last_epoch_indexed: u32,
    path_remotes: HashMap<u8, (usize, SocketAddr)>,
    default_remote: (usize, SocketAddr),
    tcp_fallback_tx: Option<mpsc::Sender<Vec<u8>>>,
    last_seen_us: u64,
    preamble_bufs: HashMap<u32, Vec<u8>>,
    relays: HashMap<u32, OutboundRelayHandle>,
}

enum RelayEvent {
    DownlinkChunk {
        session_id: u32,
        stream_id: u32,
        data: Vec<u8>,
        fin: bool,
    },
    TcpFallbackInbound {
        peer: SocketAddr,
        datagram: Vec<u8>,
        reply_tx: mpsc::Sender<Vec<u8>>,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen => {
            let kp = StaticKeypair::generate()?;
            println!("# Волок (Volok) X25519 Noise_IK Identity — https://routuber.org");
            println!("private_key_hex = \"{}\"", encode_hex_32(&kp.private));
            println!("public_key_hex  = \"{}\"", encode_hex_32(&kp.public));
        }
        Commands::PrintDefaultConfig => {
            let kp = StaticKeypair::generate()?;
            let cfg = ServerConfig {
                private_key_hex: encode_hex_32(&kp.private),
                ..ServerConfig::default()
            };
            println!(
                "# Волок (Volok v0.4) Multi-Tenant Server Configuration (Apache-2.0 — Routuber.org)\n# Server Public Key: {}\n{}",
                encode_hex_32(&kp.public),
                toml::to_string_pretty(&cfg)?
            );
        }
        Commands::Run {
            config,
            listen,
            ephemeral,
        } => {
            let mut cfg = if let Some(path) = config {
                let raw = fs::read_to_string(path)?;
                toml::from_str::<ServerConfig>(&raw)?
            } else {
                ServerConfig::default()
            };
            if let Some(addr) = listen {
                cfg.listen_addrs = vec![addr];
                cfg.listen_port_range = None;
            }
            Box::pin(run_server(cfg, ephemeral)).await?;
        }
    }
    Ok(())
}

fn sync_session_cids(
    sid: u32,
    ts: &mut TenantSession,
    cid_to_session: &mut HashMap<u32, (u32, u8)>,
) {
    for &old in &ts.registered_cids {
        cid_to_session.remove(&old);
    }
    ts.registered_cids.clear();

    let mut register_set = |cids: &[u32; 8]| {
        for (p_idx, &cid) in cids.iter().enumerate() {
            cid_to_session.insert(cid, (sid, p_idx as u8));
            if !ts.registered_cids.contains(&cid) {
                ts.registered_cids.push(cid);
            }
        }
    };

    register_set(ts.session.crypto.previous_path_cids());
    register_set(ts.session.crypto.active_path_cids());
    if let Some(next_cids) = ts.session.crypto.next_path_cids() {
        register_set(&next_cids);
    }
    ts.last_epoch_indexed = ts.session.crypto.epoch();
}

#[inline]
fn detect_wire_profile(pkt: &[u8]) -> WireProfile {
    let first = pkt.first().copied().unwrap_or(0);
    if (first & 0xF0) == 0xC0 {
        WireProfile::QuicV1Rfc9001
    } else if pkt.len() >= 13 && pkt[0..3] == [0x16, 0xFE, 0xFD] {
        WireProfile::WebRtcStunDtls
    } else {
        WireProfile::UniformEntropy
    }
}

async fn run_server(cfg: ServerConfig, ephemeral: bool) -> Result<(), Box<dyn std::error::Error>> {
    let server_keys = if ephemeral {
        StaticKeypair::generate()?
    } else {
        StaticKeypair::from_private_bytes(decode_hex_32(&cfg.private_key_hex)?)
    };

    let pq_psk = match cfg.pq_preshared_key_hex.as_ref() {
        Some(h) if !h.trim().is_empty() => Some(decode_hex_32(h)?),
        _ => None,
    };
    let allowed_clients: Option<Vec<[u8; 32]>> = if cfg.allowed_clients_hex.is_empty() {
        None
    } else {
        let mut list = Vec::with_capacity(cfg.allowed_clients_hex.len());
        for hex in &cfg.allowed_clients_hex {
            list.push(decode_hex_32(hex)?);
        }
        Some(list)
    };

    let mut bind_targets = cfg.listen_addrs.clone();
    if let Some((p_start, p_end)) = cfg.listen_port_range {
        if p_end >= p_start {
            for port in p_start..=p_end.min(p_start.saturating_add(63)) {
                let cand = SocketAddr::new(cfg.listen_range_ip, port);
                if !bind_targets.contains(&cand) {
                    bind_targets.push(cand);
                }
            }
        }
    }
    if bind_targets.is_empty() {
        bind_targets.push("0.0.0.0:4430".parse()?);
    }

    let mut sockets = Vec::with_capacity(bind_targets.len());
    for &addr in &bind_targets {
        let s = BatchUdpSocket::bind(addr, 4 * 1024 * 1024)?;
        info!(
            listen = %s.local_addr()?,
            server_public_key = %encode_hex_32(&server_keys.public),
            vendor = "Routuber.org",
            "Volok server batch UDP socket online"
        );
        sockets.push(s);
    }

    let tun_dev = if let Some(ref name) = cfg.tun_name {
        let t = LinuxTunDevice::open(name)?;
        info!(tun = %t.if_name(), "Attached Linux TUN device");
        Some(t)
    } else {
        None
    };

    let telemetry = Arc::new(RwLock::new(TelemetrySnapshot::default()));
    if let Some(m_addr) = cfg.metrics_listen {
        let t_clone = Arc::clone(&telemetry);
        tokio::spawn(async move {
            if let Err(e) = serve_metrics_http(m_addr, t_clone).await {
                warn!(error = %e, "OpenMetrics exporter stopped");
            }
        });
        info!(metrics = %m_addr, "OpenMetrics /metrics exporter listening");
    }

    let (relay_tx, mut relay_rx) = mpsc::channel::<RelayEvent>(4096);

    if let Some(tcp_addr) = cfg.tcp_fallback_listen {
        let tcp_listener = TcpListener::bind(tcp_addr).await?;
        let fb_tx = relay_tx.clone();
        info!(tcp_fallback = %tcp_addr, "TLS 1.3 Record TCP/443 fallback listener online");
        tokio::spawn(async move {
            while let Ok((stream, peer)) = tcp_listener.accept().await {
                let _ = stream.set_nodelay(true);
                let ev_tx = fb_tx.clone();
                tokio::spawn(async move {
                    let (mut r_half, mut w_half) = stream.into_split();
                    let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(256);
                    tokio::spawn(async move {
                        let mut rec_buf = Vec::with_capacity(2048);
                        while let Some(dgram) = reply_rx.recv().await {
                            if TcpRecordFramer::wrap_tls_app_record(&dgram, &mut rec_buf).is_ok()
                                && w_half.write_all(&rec_buf).await.is_err()
                            {
                                break;
                            }
                        }
                    });
                    let mut framer = TcpRecordFramer::new();
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = r_half.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let Ok(dgrams) = framer.push_tcp_bytes(&buf[..n]) else {
                            break;
                        };
                        for datagram in dgrams {
                            if ev_tx
                                .send(RelayEvent::TcpFallbackInbound {
                                    peer,
                                    datagram,
                                    reply_tx: reply_tx.clone(),
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                });
            }
        });
    }

    let pool = PacketPool::new(cfg.pool_slots);
    let mut limiter = HandshakeRateLimiter::new(30.0, 60.0);
    let mut cookie_guard = StatelessCookieGuard::new(cfg.cookie_flood_threshold_per_sec);
    let mut isolator = TenantIsolator::new(cfg.tunnel_subnet_base, cfg.tunnel_subnet_prefix);
    let mut sessions: HashMap<u32, TenantSession> = HashMap::new();
    let mut cid_to_session: HashMap<u32, (u32, u8)> = HashMap::new();
    let mut next_session_seq: u32 = 0x1000_0001;

    let boot = Instant::now();
    let mut tun_buf = [0u8; 2048];
    let mut ticker = tokio::time::interval(Duration::from_millis(1));
    let mut last_metrics_us = 0u64;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Shutting down Volok server cleanly (Routuber.org)");
                break;
            }
            _ = ticker.tick() => {
                let now_us = boot.elapsed().as_micros() as u64;

                for (sock_idx, sock) in sockets.iter().enumerate() {
                    let Ok(batch) = sock.recv_batch(64) else {
                        continue;
                    };
                    let mut hs_replies: Vec<(SocketAddr, Vec<u8>)> = Vec::new();

                    for (src_addr, pkt) in batch {
                        if let Ok(path_cid) = ShortHeader::peek_path_cid(&pkt) {
                            if let Some(&(sid, exact_pid)) = cid_to_session.get(&path_cid) {
                                if let Some(ts) = sessions.get_mut(&sid) {
                                    if ts.session.on_datagram(now_us, exact_pid, &pkt).is_ok() {
                                        ts.last_seen_us = now_us;
                                        ts.default_remote = (sock_idx, src_addr);
                                        // Cryptographically authenticated exact per-path relay return pin:
                                        // enables seamless zero-drop fan-in across multiple intermediate `volok-relay` IPs!
                                        ts.path_remotes.insert(exact_pid, (sock_idx, src_addr));
                                        if ts.session.crypto.epoch() != ts.last_epoch_indexed {
                                            sync_session_cids(sid, ts, &mut cid_to_session);
                                        }
                                        continue;
                                    }
                                }
                            }
                        }

                        let profile = detect_wire_profile(&pkt);
                        let Ok(HandshakeEnvelope::ClientInitial {
                            dcid,
                            scid,
                            retry_cookie,
                            noise_payload,
                            ..
                        }) = HandshakeEnvelope::decode_with_key(&pkt, Some(&server_keys.public))
                        else {
                            continue;
                        };

                        if sessions.len() >= cfg.max_sessions || !limiter.allow(src_addr.ip(), now_us) {
                            continue;
                        }

                        if let Err(challenge_cookie) = cookie_guard.check_or_issue_cookie(
                            now_us,
                            src_addr,
                            &dcid,
                            retry_cookie.as_ref(),
                        ) {
                            let retry_msg = HandshakeEnvelope::ServerRetry {
                                dcid: scid,
                                scid: dcid,
                                retry_cookie: challenge_cookie,
                            };
                            if let Ok(w) = retry_msg.encode_with_profile(
                                profile,
                                Some(&server_keys.public),
                                75,
                            ) {
                                if w.len() <= pkt.len() * 3 {
                                    hs_replies.push((src_addr, w));
                                }
                            }
                            continue;
                        }

                        let sid = next_session_seq;
                        next_session_seq = next_session_seq.wrapping_add(1).max(1);

                        let allow_slice = allowed_clients.as_deref();
                        let Ok((mut srv_crypto, _cli_pub, resp_noise)) =
                            server_accept_handshake_with_psk(
                                &server_keys,
                                &noise_payload,
                                allow_slice,
                                pq_psk.as_ref(),
                                sid,
                                now_us,
                            ) else {
                            continue;
                        };
                        srv_crypto.set_avoid_mod16_lengths(cfg.avoid_mod16_lengths);

                        if isolator.assign_session_ip(sid).is_err() {
                            continue;
                        }

                        let initial_cids = *srv_crypto.active_path_cids();
                        let scfg = SessionConfig {
                            active_paths: 3,
                            max_streams: cfg.max_streams_per_session,
                            initial_bw_bps: 25_000_000,
                            enable_sizing_probes: true,
                            enable_gaming_fast_lane: cfg.enable_gaming_fast_lane,
                            gaming_fast_lane_max_bytes_per_sec: 128_000,
                            fec: FecConfig {
                                max_k: cfg.fec_max_k,
                                flush_deadline_us: cfg.fec_flush_deadline_us,
                                ..FecConfig::default()
                            },
                        };
                        let quota = SessionQuota::new(cfg.session_quota_slots);
                        let tsess = TransportSession::new(scfg, pool.clone(), quota, srv_crypto);

                        let reply = HandshakeEnvelope::ServerHandshake {
                            dcid: scid,
                            scid: dcid,
                            assigned_session_id: sid,
                            initial_path_cids: initial_cids,
                            noise_payload: resp_noise,
                        };
                        if let Ok(wire_resp) =
                            reply.encode_with_profile(profile, Some(&server_keys.public), 256)
                        {
                            if wire_resp.len() <= pkt.len() * 3 {
                                hs_replies.push((src_addr, wire_resp));
                                let mut tenant = TenantSession {
                                    session: tsess,
                                    registered_cids: Vec::with_capacity(16),
                                    last_epoch_indexed: 0,
                                    path_remotes: HashMap::from([(0, (sock_idx, src_addr))]),
                                    default_remote: (sock_idx, src_addr),
                                    tcp_fallback_tx: None,
                                    last_seen_us: now_us,
                                    preamble_bufs: HashMap::new(),
                                    relays: HashMap::new(),
                                };
                                sync_session_cids(sid, &mut tenant, &mut cid_to_session);
                                sessions.insert(sid, tenant);
                            }
                        }
                    }

                    if !hs_replies.is_empty() {
                        let refs: Vec<(SocketAddr, &[u8])> = hs_replies
                            .iter()
                            .map(|(a, b)| (*a, b.as_slice()))
                            .collect();
                        let _ = sock.send_batch(&refs);
                    }
                }

                if let Some(ref tun) = tun_dev {
                    while let Ok(Some(n)) = tun.read_packet(&mut tun_buf) {
                        if n >= 20 && (tun_buf[0] >> 4) == 4 {
                            let dst = Ipv4Addr::new(tun_buf[16], tun_buf[17], tun_buf[18], tun_buf[19]);
                            if let Some(sid) = isolator.lookup_session_by_dst_ip(dst) {
                                if let Some(ts) = sessions.get_mut(&sid) {
                                    let _ = ts.session.send_ip_packet(now_us, &tun_buf[..n]);
                                }
                            }
                        }
                    }
                }

                while let Ok(ev) = relay_rx.try_recv() {
                    match ev {
                        RelayEvent::DownlinkChunk {
                            session_id,
                            stream_id,
                            data,
                            fin,
                        } => {
                            if let Some(ts) = sessions.get_mut(&session_id) {
                                let _ = ts.session.send_stream_data(now_us, stream_id, &data, fin);
                                if fin {
                                    ts.relays.remove(&stream_id);
                                }
                            }
                        }
                        RelayEvent::TcpFallbackInbound {
                            peer,
                            datagram,
                            reply_tx,
                        } => {
                            if let Ok(path_cid) = ShortHeader::peek_path_cid(&datagram) {
                                if let Some(&(sid, exact_pid)) = cid_to_session.get(&path_cid) {
                                    if let Some(ts) = sessions.get_mut(&sid) {
                                        if ts.session.on_datagram(now_us, exact_pid, &datagram).is_ok() {
                                            ts.last_seen_us = now_us;
                                            ts.tcp_fallback_tx = Some(reply_tx);
                                            if ts.session.crypto.epoch() != ts.last_epoch_indexed {
                                                sync_session_cids(sid, ts, &mut cid_to_session);
                                            }
                                            continue;
                                        }
                                    }
                                }
                            }
                            if let Ok(HandshakeEnvelope::ClientInitial {
                                dcid,
                                scid,
                                noise_payload,
                                ..
                            }) = HandshakeEnvelope::decode_with_key(&datagram, Some(&server_keys.public))
                            {
                                if sessions.len() < cfg.max_sessions {
                                    let sid = next_session_seq;
                                    next_session_seq = next_session_seq.wrapping_add(1).max(1);
                                    if let Ok((mut srv_crypto, _, resp_noise)) =
                                        server_accept_handshake_with_psk(
                                            &server_keys,
                                            &noise_payload,
                                            allowed_clients.as_deref(),
                                            pq_psk.as_ref(),
                                            sid,
                                            now_us,
                                        )
                                    {
                                        srv_crypto.set_avoid_mod16_lengths(cfg.avoid_mod16_lengths);
                                        if isolator.assign_session_ip(sid).is_ok() {
                                            let initial_cids = *srv_crypto.active_path_cids();
                                            let scfg = SessionConfig {
                                                active_paths: 1,
                                                max_streams: cfg.max_streams_per_session,
                                                enable_sizing_probes: false,
                                                enable_gaming_fast_lane: cfg.enable_gaming_fast_lane,
                                                ..SessionConfig::default()
                                            };
                                            let tsess = TransportSession::new(
                                                scfg,
                                                pool.clone(),
                                                SessionQuota::new(cfg.session_quota_slots),
                                                srv_crypto,
                                            );
                                            let reply = HandshakeEnvelope::ServerHandshake {
                                                dcid: scid,
                                                scid: dcid,
                                                assigned_session_id: sid,
                                                initial_path_cids: initial_cids,
                                                noise_payload: resp_noise,
                                            };
                                            if let Ok(wire_resp) = reply.encode_with_profile(
                                                WireProfile::UniformEntropy,
                                                Some(&server_keys.public),
                                                256,
                                            ) {
                                                let _ = reply_tx.try_send(wire_resp);
                                                let mut tenant = TenantSession {
                                                    session: tsess,
                                                    registered_cids: Vec::with_capacity(16),
                                                    last_epoch_indexed: 0,
                                                    path_remotes: HashMap::new(),
                                                    default_remote: (0, peer),
                                                    tcp_fallback_tx: Some(reply_tx),
                                                    last_seen_us: now_us,
                                                    preamble_bufs: HashMap::new(),
                                                    relays: HashMap::new(),
                                                };
                                                sync_session_cids(sid, &mut tenant, &mut cid_to_session);
                                                sessions.insert(sid, tenant);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                let mut per_sock_tx: Vec<Vec<(SocketAddr, Vec<u8>)>> =
                    vec![Vec::new(); sockets.len()];
                let mut total_goodput = 0u64;
                let mut total_wire = 0u64;
                let mut total_fec_rec = 0u64;
                let mut total_gaming_rec = 0u64;
                let mut total_arq = 0u64;

                sessions.retain(|&sid, ts| {
                    let alive = now_us.saturating_sub(ts.last_seen_us) < 90_000_000;
                    if !alive {
                        for &c in &ts.registered_cids {
                            cid_to_session.remove(&c);
                        }
                        isolator.release_session(sid);
                        ts.session.fec_enc.clear_history();
                    }
                    alive
                });

                for (&sid, ts) in &mut sessions {
                    while let Some(ip_pkt) = ts.session.pop_rx_ip_packet() {
                        let valid = match ip_pkt.first().map(|b| b >> 4) {
                            Some(4) => isolator.validate_uplink_ipv4(sid, &ip_pkt),
                            Some(6) => isolator.validate_uplink_ipv6(sid, &ip_pkt),
                            _ => false,
                        };
                        if valid {
                            if let Some(ref tun) = tun_dev {
                                let _ = tun.write_packet(&ip_pkt);
                            }
                        }
                    }

                    while let Some(new_stream_id) = ts.session.pop_newly_opened_rx_stream() {
                        ts.preamble_bufs.entry(new_stream_id).or_default();
                    }

                    let tracked_streams: Vec<u32> = ts
                        .preamble_bufs
                        .keys()
                        .chain(ts.relays.keys())
                        .copied()
                        .collect();

                    for stream_id in tracked_streams {
                        while let Some((chunk, fin)) = ts.session.recv_stream_data(stream_id, 16_384)
                        {
                            if chunk.is_empty() && !fin {
                                break;
                            }
                            if let Some(relay) = ts.relays.get(&stream_id) {
                                if !chunk.is_empty() {
                                    let _ = relay.to_remote_tx.try_send(chunk);
                                }
                                if fin {
                                    ts.relays.remove(&stream_id);
                                }
                            } else if let Some(pbuf) = ts.preamble_bufs.get_mut(&stream_id) {
                                pbuf.extend_from_slice(&chunk);
                                if let Some((target_addr, pre_len)) = parse_stream_preamble(pbuf) {
                                    let initial_tail = pbuf[pre_len..].to_vec();
                                    ts.preamble_bufs.remove(&stream_id);
                                    let (u_tx, mut u_rx) = mpsc::channel::<Vec<u8>>(256);
                                    if !initial_tail.is_empty() {
                                        let _ = u_tx.try_send(initial_tail);
                                    }
                                    let d_tx = relay_tx.clone();
                                    tokio::spawn(async move {
                                        if let Ok(mut tcp) = TcpStream::connect(target_addr).await {
                                            let _ = tcp.set_nodelay(true);
                                            let (mut r_half, mut w_half) = tcp.split();
                                            let writer = async {
                                                while let Some(buf) = u_rx.recv().await {
                                                    if w_half.write_all(&buf).await.is_err() {
                                                        break;
                                                    }
                                                }
                                                let _ = w_half.shutdown().await;
                                            };
                                            let reader = async {
                                                let mut rbuf = [0u8; 8192];
                                                loop {
                                                    match r_half.read(&mut rbuf).await {
                                                        Ok(0) | Err(_) => {
                                                            let _ = d_tx
                                                                .send(RelayEvent::DownlinkChunk {
                                                                    session_id: sid,
                                                                    stream_id,
                                                                    data: Vec::new(),
                                                                    fin: true,
                                                                })
                                                                .await;
                                                            break;
                                                        }
                                                        Ok(n) => {
                                                            if d_tx
                                                                .send(RelayEvent::DownlinkChunk {
                                                                    session_id: sid,
                                                                    stream_id,
                                                                    data: rbuf[..n].to_vec(),
                                                                    fin: false,
                                                                })
                                                                .await
                                                                .is_err()
                                                            {
                                                                break;
                                                            }
                                                        }
                                                    }
                                                }
                                            };
                                            tokio::join!(writer, reader);
                                        } else {
                                            let _ = d_tx
                                                .send(RelayEvent::DownlinkChunk {
                                                    session_id: sid,
                                                    stream_id,
                                                    data: Vec::new(),
                                                    fin: true,
                                                })
                                                .await;
                                        }
                                    });
                                    if !fin {
                                        ts.relays.insert(
                                            stream_id,
                                            OutboundRelayHandle { to_remote_tx: u_tx },
                                        );
                                    }
                                }
                            }
                            if fin {
                                break;
                            }
                        }
                    }

                    let prev_ep = ts.session.crypto.epoch();
                    if let Ok(outbound) = ts.session.poll_transmit(now_us) {
                        if ts.session.crypto.epoch() != prev_ep {
                            sync_session_cids(sid, ts, &mut cid_to_session);
                        }
                        if let Some(ref fb_tx) = ts.tcp_fallback_tx {
                            for d in outbound {
                                let _ = fb_tx.try_send(d.bytes);
                            }
                        } else {
                            for d in outbound {
                                let (s_idx, dst) = ts
                                    .path_remotes
                                    .get(&d.path_id)
                                    .copied()
                                    .unwrap_or(ts.default_remote);
                                per_sock_tx[s_idx].push((dst, d.bytes));
                            }
                        }
                    }

                    total_goodput += ts.session.tx_goodput_bytes + ts.session.rx_goodput_bytes;
                    total_wire += ts.session.tx_wire_bytes + ts.session.rx_wire_bytes;
                    total_fec_rec += ts.session.fec_dec.total_fec_recovered;
                    total_gaming_rec += ts.session.gaming_rx.total_parity_recovered;
                    total_arq += ts.session.fec_enc.total_arq_repair_sent;
                }

                for (s_idx, batch) in per_sock_tx.iter().enumerate() {
                    if !batch.is_empty() {
                        let refs: Vec<(SocketAddr, &[u8])> =
                            batch.iter().map(|(a, b)| (*a, b.as_slice())).collect();
                        let _ = sockets[s_idx].send_batch(&refs);
                    }
                }

                if now_us.saturating_sub(last_metrics_us) >= 500_000 {
                    last_metrics_us = now_us;
                    let mut guard = telemetry.write().await;
                    guard.goodput_bytes_total = total_goodput;
                    guard.wire_bytes_total = total_wire;
                    guard.fec_current_k = cfg.fec_max_k;
                    guard.fec_recovered_packets_total = total_fec_rec;
                    guard.gaming_fastlane_recovered_total = total_gaming_rec;
                    guard.arq_nack_repairs_total = total_arq;
                    guard.buf_pool_used_slots = pool.in_flight_slots();
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_default_toml_roundtrip() {
        let cfg = ServerConfig::default();
        let s = toml::to_string_pretty(&cfg).unwrap();
        let parsed: ServerConfig = toml::from_str(&s).unwrap();
        assert_eq!(parsed.listen_port_range, Some((4430, 4437)));
        assert!(parsed.avoid_mod16_lengths);
    }
}
