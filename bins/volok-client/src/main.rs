#![forbid(unsafe_code)]

//! **Волок Клиент (`volok-client v0.4`)** — $N+1$ Multipath Adaptive FEC, **Zero-Drop Multi-Relay Cascade Fan-In**,
//! RFC 9001 / STUN / TLV Wire Framing (`RFC 9001 QUIC` + 24-SNI Rotation + `WebRTC STUN/DTLS` + `TLV CPS` + `16 KB / 25-pkt`
//! Port-Range Hopping + TCP/443 TLS 1.3 Fallback), Zero-Wait `0.00 ms` Competitive UDP Gaming Fast-Lane,
//! and Dual-Stack Split-TCP PEP client.
//!
//! Engineered by **[Routuber.org](https://routuber.org)** under the Apache License, Version 2.0.

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::RwLock;
use tracing::{info, warn};
use vlk_buf::{PacketPool, SessionQuota};
use vlk_crypto::{CipherKind, ClientHandshake, StaticKeypair};
use vlk_fec::FecConfig;
use vlk_io_linux::{
    decode_hex_32, encode_hex_32, serve_metrics_http, BatchUdpSocket, LinuxTunDevice,
    TelemetrySnapshot, TunnelVisionGuard,
};
use vlk_multipath::{CascadeEndpointPool, CascadeRelayEndpoint};
use vlk_pep::{PepConfig, SplitTcpProxy};
use vlk_transport::{SessionConfig, TransportSession};
use vlk_wire::{
    compile_cps_signature, generate_calibration_train, generate_stun_binding_request,
    select_rotating_sni, unwrap_relay_envelope, wrap_relay_envelope, HandshakeEnvelope,
    TcpRecordFramer, WireProfile,
};

#[derive(Parser)]
#[command(
    name = "volok-client",
    version,
    about = "Волок (Volok v0.4) Multi-Relay Cascade + Wire-Framing + 0ms UDP Gaming Client — Routuber.org"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Keygen,
    PrintDefaultConfig,
    PrintTunnelVisionRules {
        #[arg(long, default_value = "tun-volok0")]
        tun: String,
        #[arg(long, default_value = "203.0.113.10")]
        server_ip: std::net::IpAddr,
    },
    Run {
        #[arg(short, long)]
        config: PathBuf,
    },
}

/// Configuration of an intermediate `volok-relay` entry node (or direct exit leg)
/// striped in parallel into **one single unified final `volok-server` session**.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CascadeHopEntry {
    pub label: String,
    pub addr: SocketAddr,
    #[serde(default = "default_port_span")]
    pub port_range_span: u16,
    #[serde(default)]
    pub wire_profile: Option<WireProfile>,
    #[serde(default)]
    pub custom_sni: Option<String>,
    #[serde(default)]
    pub relay_token_hex: Option<String>,
    #[serde(default)]
    pub is_direct_exit: bool,
}

fn default_port_span() -> u16 {
    8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientConfig {
    pub server_addr: SocketAddr,
    pub server_port_range_span: u16,
    /// Optional list of intermediate `volok-relay` nodes (Moscow, SPb, KZ, etc.) driven **simultaneously in parallel**
    /// into the single final `volok-server`! Hot-reloadable via `SIGHUP` or file edit with **0 session drops**!
    #[serde(default)]
    pub cascade_relays: Vec<CascadeHopEntry>,
    pub tcp_fallback_addr: Option<SocketAddr>,
    pub server_public_key_hex: String,
    pub client_private_key_hex: String,
    pub client_public_key_hex: String,
    #[serde(default)]
    pub pq_preshared_key_hex: Option<String>,
    pub wire_profile: WireProfile,
    pub quic_sni_pool: Vec<String>,
    pub cps_pre_flight_templates: Vec<String>,
    pub calibration_preamble_packets: usize,
    pub avoid_mod16_lengths: bool,
    pub flow_quota_port_rotation: bool,
    pub proactive_port_hop_mb: u64,
    pub enable_gaming_fast_lane: bool,
    pub active_paths: usize,
    pub tun_name: Option<String>,
    pub metrics_listen: Option<SocketAddr>,
    pub pool_slots: usize,
    pub session_quota_slots: usize,
    pub max_tcp_flows: usize,
    pub fec_max_k: usize,
    pub fec_flush_deadline_us: u64,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_addr: "203.0.113.10:4430".parse().expect("valid addr"),
            server_port_range_span: 8,
            cascade_relays: Vec::new(),
            tcp_fallback_addr: Some("203.0.113.10:443".parse().expect("valid addr")),
            server_public_key_hex: "00".repeat(32),
            client_private_key_hex: "00".repeat(32),
            client_public_key_hex: "00".repeat(32),
            pq_preshared_key_hex: None,
            wire_profile: WireProfile::QuicV1Rfc9001,
            quic_sni_pool: Vec::new(),
            cps_pre_flight_templates: Vec::new(),
            calibration_preamble_packets: 2,
            avoid_mod16_lengths: true,
            flow_quota_port_rotation: false,
            proactive_port_hop_mb: 16,
            enable_gaming_fast_lane: true,
            active_paths: 3,
            tun_name: Some("tun-volok0".to_string()),
            metrics_listen: Some("127.0.0.1:9109".parse().expect("valid addr")),
            pool_slots: 4096,
            session_quota_slots: 2048,
            max_tcp_flows: 256,
            fec_max_k: 32,
            fec_flush_deadline_us: 2_500,
        }
    }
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
            println!(
                "# Волок (Volok v0.4) Client Identity (OpenWrt / Linux) — https://routuber.org"
            );
            println!(
                "client_private_key_hex = \"{}\"",
                encode_hex_32(&kp.private)
            );
            println!("client_public_key_hex  = \"{}\"", encode_hex_32(&kp.public));
        }
        Commands::PrintDefaultConfig => {
            let kp = StaticKeypair::generate()?;
            let cfg = ClientConfig {
                client_private_key_hex: encode_hex_32(&kp.private),
                client_public_key_hex: encode_hex_32(&kp.public),
                ..ClientConfig::default()
            };
            println!(
                "# Волок (Volok v0.4) Multi-Relay Cascade Router Client Configuration (Apache-2.0 — Routuber.org)\n{}",
                toml::to_string_pretty(&cfg)?
            );
        }
        Commands::PrintTunnelVisionRules { tun, server_ip } => {
            let guard = TunnelVisionGuard::new(tun, server_ip);
            println!("# CVE-2024-3661 (TunnelVision) Policy Routing Hardening — Routuber.org");
            for rule in guard.render_linux_policy_rules() {
                println!("{rule}");
            }
        }
        Commands::Run { config } => {
            Box::pin(run_client(&config)).await?;
        }
    }
    Ok(())
}

fn build_cascade_endpoints(
    cfg: &ClientConfig,
) -> Result<Vec<CascadeRelayEndpoint>, Box<dyn std::error::Error>> {
    if cfg.cascade_relays.is_empty() {
        return Ok(vec![CascadeRelayEndpoint {
            relay_id: 0,
            label: "direct-exit".to_string(),
            addr: cfg.server_addr,
            port_range_span: cfg.server_port_range_span.max(1),
            wire_profile: Some(cfg.wire_profile),
            custom_sni: None,
            relay_token: None,
            is_direct_exit: true,
        }]);
    }
    let mut out = Vec::with_capacity(cfg.cascade_relays.len());
    for (idx, h) in cfg.cascade_relays.iter().enumerate() {
        let tok = match h.relay_token_hex.as_ref() {
            Some(hex) if !hex.trim().is_empty() => Some(decode_hex_32(hex)?),
            _ => None,
        };
        out.push(CascadeRelayEndpoint {
            relay_id: idx as u16,
            label: h.label.clone(),
            addr: h.addr,
            port_range_span: h.port_range_span.max(1),
            wire_profile: h.wire_profile,
            custom_sni: h.custom_sni.clone(),
            relay_token: tok,
            is_direct_exit: h.is_direct_exit,
        });
    }
    Ok(out)
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

async fn run_client(config_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(config_path)?;
    let cfg: ClientConfig = toml::from_str(&raw)?;
    let mut last_cfg_mtime = file_mtime(config_path);

    let client_keys =
        StaticKeypair::from_private_bytes(decode_hex_32(&cfg.client_private_key_hex)?);
    let server_pub = decode_hex_32(&cfg.server_public_key_hex)?;

    let total_paths = cfg.active_paths.clamp(1, 8) + 1;
    let mut cascade_pool = CascadeEndpointPool::new(build_cascade_endpoints(&cfg)?, total_paths);

    let first_addr = cascade_pool
        .endpoint_for_path(0)
        .map_or(cfg.server_addr, |e| e.addr);
    let bind_any: SocketAddr = if first_addr.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };

    let mut path_sockets = Vec::with_capacity(total_paths);
    for idx in 0..total_paths {
        let s = BatchUdpSocket::bind(bind_any, 2 * 1024 * 1024)?;
        let assigned_label = cascade_pool
            .endpoint_for_path(idx as u8)
            .map_or("direct", |e| e.label.as_str());
        info!(
            path_id = idx,
            local = %s.local_addr()?,
            via_relay = %assigned_label,
            role = if idx + 1 == total_paths { "scout" } else { "active" },
            "Bound multipath cascade UDP socket"
        );
        path_sockets.push(s);
    }

    let boot = Instant::now();
    let seed_now = boot.elapsed().as_nanos() as u64 ^ 0x766C_6B04;
    let unix_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;

    let mut preflight_pkts = Vec::new();
    for (idx, tmpl) in cfg.cps_pre_flight_templates.iter().enumerate() {
        if let Ok(p) = compile_cps_signature(tmpl, seed_now ^ (idx as u64), unix_now) {
            preflight_pkts.push(p);
        }
    }
    if cfg.wire_profile == WireProfile::WebRtcStunDtls {
        preflight_pkts.push(generate_stun_binding_request(seed_now));
    } else if cfg.wire_profile == WireProfile::UniformEntropy
        && cfg.calibration_preamble_packets > 0
    {
        preflight_pkts.extend(generate_calibration_train(
            seed_now,
            cfg.calibration_preamble_packets,
        ));
    }
    if !preflight_pkts.is_empty() {
        if let Some(dst0) = cascade_pool.target_addr_for_path(0, 0) {
            let refs: Vec<(SocketAddr, &[u8])> = preflight_pkts
                .iter()
                .map(|b| (dst0, b.as_slice()))
                .collect();
            let _ = path_sockets[0].send_batch(&refs);
        }
    }

    let cipher = CipherKind::optimal_for_host();
    let pq_psk = match cfg.pq_preshared_key_hex.as_ref() {
        Some(h) if !h.trim().is_empty() => Some(decode_hex_32(h)?),
        _ => None,
    };
    let (chs, noise_msg1) =
        ClientHandshake::start_with_psk(&client_keys, &server_pub, cipher, pq_psk)?;
    let dcid = [0x52, 0x54, 0x42, 0x52, 0x01, 0x02, 0x03, 0x04];
    let scid = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    let mut current_cookie: Option<[u8; 16]> = None;

    let mut session_crypto = None;
    let mut handshake_opt = Some(chs);
    let mut tcp_fallback_stream: Option<(TcpStream, TcpRecordFramer)> = None;
    let mut relay_nonce: u32 = 0x2027_0001;
    let mut relay_wrap_scratch = Vec::with_capacity(1600);

    // 1. Multipath Cascade Handshake: races across all configured intermediate relays, SNIs & port ranges!
    for attempt in 0..10u32 {
        let sock_idx = (attempt as usize) % path_sockets.len();
        let pid = sock_idx as u8;
        let ep = cascade_pool.endpoint_for_path(pid).cloned();
        let profile = ep
            .as_ref()
            .and_then(|e| e.wire_profile)
            .unwrap_or(cfg.wire_profile);
        let sni = ep
            .as_ref()
            .and_then(|e| e.custom_sni.clone())
            .unwrap_or_else(|| select_rotating_sni(pid, attempt, &cfg.quic_sni_pool).to_string());
        let dst = cascade_pool
            .target_addr_for_path(pid, attempt as u16)
            .unwrap_or(cfg.server_addr);

        let init_envelope = HandshakeEnvelope::ClientInitial {
            dcid,
            scid,
            sni: sni.clone(),
            retry_cookie: current_cookie,
            noise_payload: noise_msg1.clone(),
        };
        let init_wire = init_envelope.encode_with_profile(profile, Some(&server_pub), 0)?;
        let out_slice: &[u8] = if let Some(tok) = ep.as_ref().and_then(|e| e.relay_token) {
            relay_nonce = relay_nonce.wrapping_add(1);
            wrap_relay_envelope(&tok, relay_nonce, &init_wire, &mut relay_wrap_scratch);
            relay_wrap_scratch.as_slice()
        } else {
            init_wire.as_slice()
        };

        let _ = path_sockets[sock_idx].send_batch(&[(dst, out_slice)]);
        tokio::time::sleep(Duration::from_millis(110)).await;

        if let Ok(pkts) = path_sockets[sock_idx].recv_batch(8) {
            for (_, resp_bytes) in pkts {
                let inner_resp: &[u8] = if let Some(tok) = ep.as_ref().and_then(|e| e.relay_token) {
                    let Ok(unwrapped) = unwrap_relay_envelope(&tok, &resp_bytes) else {
                        continue;
                    };
                    unwrapped
                } else {
                    resp_bytes.as_slice()
                };
                match HandshakeEnvelope::decode_with_key(inner_resp, Some(&server_pub)) {
                    Ok(HandshakeEnvelope::ServerRetry { retry_cookie, .. }) => {
                        current_cookie = Some(retry_cookie);
                    }
                    Ok(HandshakeEnvelope::ServerHandshake {
                        assigned_session_id,
                        noise_payload,
                        ..
                    }) => {
                        if let Some(hs) = handshake_opt.take() {
                            let now_us = boot.elapsed().as_micros() as u64;
                            if let Ok(sc) = hs.finish(&noise_payload, assigned_session_id, now_us) {
                                cascade_pool.record_rx_on_path(pid);
                                info!(
                                    session_id = format_args!("0x{assigned_session_id:08x}"),
                                    via_relay = %ep.as_ref().map_or("direct", |e| e.label.as_str()),
                                    wire_profile = ?profile,
                                    sni = %sni,
                                    relay_addr = %dst,
                                    vendor = "Routuber.org",
                                    "Volok Noise_IK end-to-end authentication succeeded via cascade"
                                );
                                session_crypto = Some(sc);
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if session_crypto.is_some() {
            break;
        }
    }

    // 2. Deterministic TCP/443 TLS 1.3 ApplicationData Fallback if UDP is 100% blocked!
    if session_crypto.is_none() {
        if let (Some(tcp_addr), Some(hs)) = (cfg.tcp_fallback_addr, handshake_opt.take()) {
            warn!(tcp_fallback = %tcp_addr, "UDP blocked; engaging TLS 1.3 Record TCP/443 fallback");
            if let Ok(mut stream) = TcpStream::connect(tcp_addr).await {
                let _ = stream.set_nodelay(true);
                let init_envelope = HandshakeEnvelope::ClientInitial {
                    dcid,
                    scid,
                    sni: select_rotating_sni(0, 0, &cfg.quic_sni_pool).to_string(),
                    retry_cookie: None,
                    noise_payload: noise_msg1,
                };
                let init_wire = init_envelope.encode_with_profile(
                    WireProfile::UniformEntropy,
                    Some(&server_pub),
                    320,
                )?;
                let mut rec = Vec::new();
                TcpRecordFramer::wrap_tls_app_record(&init_wire, &mut rec)?;
                stream.write_all(&rec).await?;

                let mut framer = TcpRecordFramer::new();
                let mut rbuf = [0u8; 4096];
                let n = stream.read(&mut rbuf).await?;
                for dgram in framer.push_tcp_bytes(&rbuf[..n])? {
                    if let Ok(HandshakeEnvelope::ServerHandshake {
                        assigned_session_id,
                        noise_payload,
                        ..
                    }) = HandshakeEnvelope::decode_with_key(&dgram, Some(&server_pub))
                    {
                        let now_us = boot.elapsed().as_micros() as u64;
                        session_crypto =
                            Some(hs.finish(&noise_payload, assigned_session_id, now_us)?);
                        tcp_fallback_stream = Some((stream, framer));
                        info!(
                            session_id = format_args!("0x{assigned_session_id:08x}"),
                            tcp_fallback = %tcp_addr,
                            "Volok TCP/443 TLS-Record fallback tunnel online"
                        );
                        break;
                    }
                }
            }
        }
    }

    let mut crypto = session_crypto
        .ok_or("Noise_IK handshake failed across all cascade relays and TCP fallback")?;
    crypto.set_avoid_mod16_lengths(cfg.avoid_mod16_lengths);

    let pool = PacketPool::new(cfg.pool_slots);
    let quota = SessionQuota::new(cfg.session_quota_slots);
    let scfg = SessionConfig {
        active_paths: cfg.active_paths.clamp(1, 8),
        max_streams: cfg.max_tcp_flows,
        initial_bw_bps: 20_000_000,
        enable_sizing_probes: tcp_fallback_stream.is_none(),
        enable_gaming_fast_lane: cfg.enable_gaming_fast_lane,
        gaming_fast_lane_max_bytes_per_sec: 128_000,
        fec: FecConfig {
            max_k: cfg.fec_max_k,
            flush_deadline_us: cfg.fec_flush_deadline_us,
            ..FecConfig::default()
        },
    };
    let mut session = TransportSession::new(scfg, pool, quota, crypto);
    session
        .multipath
        .set_server_port_span(cfg.server_port_range_span);
    session.multipath.sync_relay_groups(&cascade_pool);
    if cfg.flow_quota_port_rotation {
        session.multipath.set_early_cutoff_hop_limits(18, 13_312);
    } else if cfg.proactive_port_hop_mb > 0 {
        session
            .multipath
            .set_proactive_hop_bytes(cfg.proactive_port_hop_mb * 1024 * 1024);
    }

    let mut pep = SplitTcpProxy::new(
        PepConfig {
            mtu: 1500,
            max_tcp_flows: cfg.max_tcp_flows,
            ..PepConfig::default()
        },
        0x2027_5254,
    );

    let tun_dev = if let Some(ref name) = cfg.tun_name {
        let t = LinuxTunDevice::open(name)?;
        info!(tun = %t.if_name(), "Dual-Stack Split-TCP AnyIP PEP attached to Linux TUN");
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
    }

    let mut sighup = signal(SignalKind::hangup())?;
    let mut path_generations: Vec<u32> = session
        .multipath
        .paths()
        .iter()
        .map(|p| p.local_port_generation)
        .collect();
    let mut last_probe_losses: Vec<u64> = vec![0; total_paths];
    let mut tun_buf = [0u8; 2048];
    let mut tcp_rx_buf = [0u8; 8192];
    let mut tls_rec_scratch = Vec::with_capacity(2048);
    let mut ticker = tokio::time::interval(Duration::from_millis(1));
    let mut last_metrics_us = 0u64;
    let mut last_cfg_poll_us = 0u64;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Shutting down Volok client cleanly (Routuber.org)");
                break;
            }
            _ = sighup.recv() => {
                if let Ok(updated_raw) = fs::read_to_string(config_path) {
                    if let Ok(updated_cfg) = toml::from_str::<ClientConfig>(&updated_raw) {
                        if let Ok(new_eps) = build_cascade_endpoints(&updated_cfg) {
                            let moved = cascade_pool.hot_reload_endpoints(new_eps);
                            session.multipath.sync_relay_groups(&cascade_pool);
                            last_cfg_mtime = file_mtime(config_path);
                            info!(
                                reassigned_paths = moved,
                                relay_count = cascade_pool.relay_count(),
                                "SIGHUP zero-drop hot-reloaded cascade_relays without session interruption"
                            );
                        }
                    }
                }
            }
            _ = ticker.tick() => {
                let now_us = boot.elapsed().as_micros() as u64;

                // Automatic 1 Hz config mtime check for zero-drop cascade relay hot-swapping!
                if now_us.saturating_sub(last_cfg_poll_us) >= 1_000_000 {
                    last_cfg_poll_us = now_us;
                    let cur_m = file_mtime(config_path);
                    if cur_m != last_cfg_mtime {
                        last_cfg_mtime = cur_m;
                        if let Ok(updated_raw) = fs::read_to_string(config_path) {
                            if let Ok(updated_cfg) = toml::from_str::<ClientConfig>(&updated_raw) {
                                if let Ok(new_eps) = build_cascade_endpoints(&updated_cfg) {
                                    let moved = cascade_pool.hot_reload_endpoints(new_eps);
                            session.multipath.sync_relay_groups(&cascade_pool);
                                    info!(
                                        reassigned_paths = moved,
                                        relay_count = cascade_pool.relay_count(),
                                        "Zero-drop hot-swapped cascade_relays from updated config"
                                    );
                                }
                            }
                        }
                    }
                }

                if let Some((ref mut tcp_s, ref mut framer)) = tcp_fallback_stream {
                    if let Ok(n) = tcp_s.try_read(&mut tcp_rx_buf) {
                        if n > 0 {
                            if let Ok(dgrams) = framer.push_tcp_bytes(&tcp_rx_buf[..n]) {
                                for bytes in dgrams {
                                    let _ = session.on_datagram(now_us, 0, &bytes);
                                }
                            }
                        }
                    }
                } else {
                    let mut need_group_sync = false;
                    for (idx, p_meta) in session.multipath.paths().iter().enumerate() {
                        if idx < path_generations.len()
                            && p_meta.local_port_generation != path_generations[idx]
                        {
                            if let Ok(new_sock) = BatchUdpSocket::bind(bind_any, 2 * 1024 * 1024) {
                                path_sockets[idx] = new_sock;
                                path_generations[idx] = p_meta.local_port_generation;
                            }
                        }
                        if idx < last_probe_losses.len() && p_meta.lost_probes > last_probe_losses[idx] {
                            last_probe_losses[idx] = p_meta.lost_probes;
                            if cascade_pool.on_path_timeout_rehome(idx as u8, 2) || cascade_pool.check_downlink_silence_rehome(idx as u8, 32) {
                                need_group_sync = true;
                                if let Ok(new_sock) = BatchUdpSocket::bind(bind_any, 2 * 1024 * 1024) {
                                    path_sockets[idx] = new_sock;
                                }
                                info!(
                                    path_id = idx,
                                    new_relay = %cascade_pool.endpoint_for_path(idx as u8).map_or("direct", |e| e.label.as_str()),
                                    "Zero-drop re-homed degraded path onto surviving cascade relay"
                                );
                            }
                        }
                    }
                    if need_group_sync {
                        session.multipath.sync_relay_groups(&cascade_pool);
                    }

                    for (p_idx, sock) in path_sockets.iter().enumerate() {
                        let pid = p_idx as u8;
                        let tok = cascade_pool
                            .endpoint_for_path(pid)
                            .and_then(|e| e.relay_token);
                        if let Ok(pkts) = sock.recv_batch(64) {
                            for (_, bytes) in pkts {
                                let inner: &[u8] = if let Some(ref t) = tok {
                                    let Ok(unwrapped) = unwrap_relay_envelope(t, &bytes) else {
                                        continue;
                                    };
                                    unwrapped
                                } else {
                                    bytes.as_slice()
                                };
                                if session.on_datagram(now_us, pid, inner).is_ok() {
                                    cascade_pool.record_rx_on_path(pid);
                                }
                            }
                        }
                    }
                }

                if let Some(ref tun) = tun_dev {
                    while let Ok(Some(n)) = tun.read_packet(&mut tun_buf) {
                        let _ = pep.ingest_tun_packet(now_us, &tun_buf[..n], &mut session);
                    }
                }
                let _ = pep.step(now_us, &mut session);
                if let Some(ref tun) = tun_dev {
                    for reply in pep.drain_tun_outbound() {
                        let _ = tun.write_packet(&reply);
                    }
                }

                if let Ok(outbound) = session.poll_transmit(now_us) {
                    if let Some((ref mut tcp_s, _)) = tcp_fallback_stream {
                        for d in outbound {
                            if TcpRecordFramer::wrap_tls_app_record(&d.bytes, &mut tls_rec_scratch).is_ok() {
                                let _ = tcp_s.write_all(&tls_rec_scratch).await;
                            }
                        }
                    } else {
                        let mut per_path: Vec<Vec<(SocketAddr, Vec<u8>)>> =
                            vec![Vec::new(); path_sockets.len()];
                        for d in outbound {
                            let idx = (d.path_id as usize) % path_sockets.len();
                            let pid = idx as u8;
                            let port_off = session.multipath.remote_port_offset(pid);
                            let dst = cascade_pool
                                .target_addr_for_path(pid, port_off)
                                .unwrap_or(cfg.server_addr);
                            let wire_payload = if let Some(tok) = cascade_pool
                                .endpoint_for_path(pid)
                                .and_then(|e| e.relay_token)
                            {
                                relay_nonce = relay_nonce.wrapping_add(1);
                                let mut w = Vec::with_capacity(d.bytes.len() + 16);
                                wrap_relay_envelope(&tok, relay_nonce, &d.bytes, &mut w);
                                w
                            } else {
                                d.bytes
                            };
                            cascade_pool.record_tx_on_path(pid);
                            per_path[idx].push((dst, wire_payload));
                        }
                        for (idx, pkts) in per_path.iter().enumerate() {
                            if !pkts.is_empty() {
                                let refs: Vec<(SocketAddr, &[u8])> =
                                    pkts.iter().map(|(dst, b)| (*dst, b.as_slice())).collect();
                                let _ = path_sockets[idx].send_batch(&refs);
                            }
                        }
                    }
                }

                if now_us.saturating_sub(last_metrics_us) >= 500_000 {
                    last_metrics_us = now_us;
                    let snap = TelemetrySnapshot::from_session(&session, cfg.fec_max_k);
                    *telemetry.write().await = snap;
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
    fn client_default_and_cascade_toml_roundtrip() {
        let mut cfg = ClientConfig::default();
        cfg.cascade_relays.push(CascadeHopEntry {
            label: "msk-entry".to_string(),
            addr: "198.51.100.10:4430".parse().unwrap(),
            port_range_span: 8,
            wire_profile: Some(WireProfile::QuicV1Rfc9001),
            custom_sni: None,
            relay_token_hex: Some("11".repeat(32)),
            is_direct_exit: false,
        });
        let encoded = toml::to_string_pretty(&cfg).unwrap();
        let parsed: ClientConfig = toml::from_str(&encoded).unwrap();
        assert_eq!(parsed.cascade_relays.len(), 1);
        assert_eq!(build_cascade_endpoints(&parsed).unwrap().len(), 1);
    }
}
