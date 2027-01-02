#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! **Волок Клиент (`volok-client v0.5.2`)** — Dual-Thread Router Architecture (Core #1 Dedicated UDP
//! `poll` + zero-alloc `recv_batch_in_place` + `RelayEnvelope v2` `AES-128-GMAC-64` Directional Verification,
//! Core #2 In-Place AEAD + Adaptive FEC + `StreamWindow` Bounded Multi-Stream Fairness + `Split-TCP PEP` / `KernelTcpProxy`),
//! $N+1$ Multipath Cascade Fan-In, Zero-Wait `0.00 ms` Competitive UDP Gaming Fast-Lane, and `SIGHUP` Zero-Drop Relay Hot-Reload.
//!
//! Engineered by **[Routuber.org](https://routuber.org)** under the Apache License, Version 2.0.

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};
use vlk_buf::{PacketPool, SessionQuota};
use vlk_crypto::{CipherKind, ClientHandshake, StaticKeypair};
use vlk_fec::FecConfig;
use vlk_io_linux::{
    decode_hex_32, encode_hex_32, serve_metrics_http, BatchUdpSocket, KernelTcpProxy,
    LinuxTunDevice, RxScratchPool, TelemetrySnapshot, TunnelVisionGuard,
};
use vlk_multipath::{CascadeEndpointPool, CascadeRelayEndpoint, MultipathMode};
use vlk_pep::{encode_stream_preamble, PepConfig, SplitTcpProxy};
use vlk_transport::{SessionConfig, TransportSession};
use vlk_wire::{
    compile_cps_signature, generate_calibration_train, generate_random_cid_pair,
    generate_stun_binding_request, random_initial_datagram_target, select_rotating_sni,
    HandshakeEnvelope, RelayAuthenticator, TcpRecordFramer, WireProfile, RELAY_ENVELOPE_OVERHEAD,
};

#[derive(Parser)]
#[command(
    name = "volok-client",
    version,
    about = "Волок (Volok v0.5.2) Dual-Thread Multi-Relay Cascade + 0ms UDP Gaming Client — Routuber.org"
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
    PrintTproxyRules {
        #[arg(long, default_value_t = 12345)]
        port: u16,
        #[arg(long, default_value = "br-lan")]
        lan_if: String,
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
    #[serde(default)]
    pub multipath_mode: MultipathMode,
    pub tun_name: Option<String>,
    #[serde(default)]
    pub transparent_tcp_listen: Option<SocketAddr>,
    #[serde(default)]
    pub transparent_tcp_fallback_dst: Option<SocketAddr>,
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
            multipath_mode: MultipathMode::AdaptiveStriping,
            tun_name: Some("tun-volok0".to_string()),
            transparent_tcp_listen: None,
            transparent_tcp_fallback_dst: None,
            metrics_listen: Some("127.0.0.1:9109".parse().expect("valid addr")),
            pool_slots: 8192,
            session_quota_slots: 4096,
            max_tcp_flows: 256,
            fec_max_k: 32,
            fec_flush_deadline_us: 2_500,
        }
    }
}

struct RxSocketEntry {
    path_id: u8,
    sock: BatchUdpSocket,
    auth: Option<RelayAuthenticator>,
}

#[derive(Default)]
struct ClientIoCounters {
    rx_queue_drops: AtomicU64,
    tx_drop_packets: AtomicU64,
    relay_auth_failures: AtomicU64,
}

type KernelTcpOpenMsg = (
    u32,
    SocketAddr,
    mpsc::Receiver<(Vec<u8>, bool)>,
    mpsc::Sender<(Vec<u8>, bool)>,
);

struct ClientKernelTcpStream {
    up_rx: mpsc::Receiver<(Vec<u8>, bool)>,
    down_tx: mpsc::Sender<(Vec<u8>, bool)>,
    pending_uplink: VecDeque<(Vec<u8>, bool)>,
    uplink_fin_queued: bool,
    uplink_fin_sent: bool,
    downlink_fin_delivered: bool,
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
                "# Волок (Volok v0.5.2) Client Identity (OpenWrt / Linux) — https://routuber.org"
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
                "# Волок (Volok v0.5.2) Multi-Relay Cascade Router Client Configuration (Apache-2.0 — Routuber.org)\n{}",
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
        Commands::PrintTproxyRules { port, lan_if } => {
            println!(
                "{}",
                KernelTcpProxy::render_openwrt_tproxy_nftables(port, &lan_if, 0x564C_4B02, 51821)
            );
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

fn build_path_authenticators(
    total_paths: usize,
    cascade_pool: &CascadeEndpointPool,
) -> Vec<Option<RelayAuthenticator>> {
    (0..total_paths)
        .map(|idx| {
            cascade_pool
                .endpoint_for_path(idx as u8)
                .and_then(|e| e.relay_token)
                .map(|t| RelayAuthenticator::new_client_side(&t))
        })
        .collect()
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn sync_rx_worker_table(
    path_sockets: &[BatchUdpSocket],
    path_auths: &[Option<RelayAuthenticator>],
    retiring: &[(u8, BatchUdpSocket, Option<RelayAuthenticator>, u64)],
    shared_table: &Arc<StdRwLock<Vec<RxSocketEntry>>>,
    gen_counter: &Arc<AtomicU64>,
) {
    let mut next = Vec::with_capacity(path_sockets.len() + retiring.len());
    for (idx, sock) in path_sockets.iter().enumerate() {
        if let Ok(cloned) = sock.try_clone_batch() {
            let auth = path_auths.get(idx).cloned().flatten();
            next.push(RxSocketEntry {
                path_id: idx as u8,
                sock: cloned,
                auth,
            });
        }
    }
    for (pid, rsock, rauth, _) in retiring {
        if let Ok(cloned) = rsock.try_clone_batch() {
            next.push(RxSocketEntry {
                path_id: *pid,
                sock: cloned,
                auth: rauth.clone(),
            });
        }
    }
    if let Ok(mut guard) = shared_table.write() {
        *guard = next;
        gen_counter.fetch_add(1, Ordering::Release);
    }
}

/// Spawns Dedicated Core #1 UDP Ingress + `RelayEnvelope v2` `AES-128-GMAC-64` verifier thread:
/// - Sleeps inside kernel `libc::poll` when idle (`0%` CPU, eliminating `4,000/sec` empty polls),
/// - Drains multi-socket bursts via zero-alloc `recv_batch_in_place` directly on `RX_ARENA`,
/// - Verifies & strips `20-byte` `RelayEnvelope v2` directional tags before allocating inner payload!
fn spawn_dedicated_udp_rx_worker(
    shared_table: Arc<StdRwLock<Vec<RxSocketEntry>>>,
    gen_counter: Arc<AtomicU64>,
    stop_flag: Arc<AtomicBool>,
    tx_to_dataplane: mpsc::Sender<Vec<(u8, u64, Vec<u8>)>>,
    rx_pool: RxScratchPool,
    io_counters: Arc<ClientIoCounters>,
    boot: Instant,
) -> Result<std::thread::JoinHandle<()>, std::io::Error> {
    std::thread::Builder::new()
        .name("volok-udp-rx".to_string())
        .spawn(move || {
            let mut local_gen = 0u64;
            let mut poll_sockets: Vec<BatchUdpSocket> = Vec::new();
            let mut poll_pids: Vec<u8> = Vec::new();
            let mut auths: Vec<Option<RelayAuthenticator>> = Vec::new();
            let mut local_stash: Vec<Vec<u8>> = Vec::with_capacity(128);

            while !stop_flag.load(Ordering::Relaxed) {
                let cur_gen = gen_counter.load(Ordering::Acquire);
                if cur_gen != local_gen {
                    if let Ok(guard) = shared_table.read() {
                        poll_sockets.clear();
                        poll_pids.clear();
                        auths.clear();
                        for entry in guard.iter() {
                            if let Ok(s) = entry.sock.try_clone_batch() {
                                poll_sockets.push(s);
                                poll_pids.push(entry.path_id);
                                auths.push(entry.auth.clone());
                            }
                        }
                        local_gen = cur_gen;
                    }
                }

                let Ok(ready) = BatchUdpSocket::wait_readable_any(&poll_sockets, 15) else {
                    continue;
                };
                if !ready {
                    continue;
                }

                // Drain up to 4 consecutive `recvmmsg` rounds across all ready sockets so kernel
                // `SO_RCVBUF` never overflows during 4-relay BDP arrival bursts.
                for _ in 0..4 {
                    let mut batch_out: Vec<(u8, u64, Vec<u8>)> = Vec::new();
                    let mut drained_any = false;
                    for (idx, sock) in poll_sockets.iter().enumerate() {
                        let pid = poll_pids.get(idx).copied().unwrap_or(idx as u8);
                        let auth = auths.get(idx).and_then(|a| a.as_ref());
                        let sock_ts_us = boot.elapsed().as_micros() as u64;
                        if let Ok(got) = sock.recv_batch_in_place(64, |_, pkt| {
                            if let Some(a) = auth {
                                if let Ok(unwrapped) = a.unwrap(pkt) {
                                    let buf =
                                        rx_pool.copy_with_local_stash(&mut local_stash, unwrapped);
                                    batch_out.push((pid, sock_ts_us, buf));
                                } else {
                                    io_counters
                                        .relay_auth_failures
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                let buf = rx_pool.copy_with_local_stash(&mut local_stash, pkt);
                                batch_out.push((pid, sock_ts_us, buf));
                            }
                        }) {
                            if got > 0 {
                                drained_any = true;
                            }
                        }
                    }
                    if !batch_out.is_empty() {
                        match tx_to_dataplane.try_send(batch_out) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(dropped_batch)) => {
                                io_counters
                                    .rx_queue_drops
                                    .fetch_add(dropped_batch.len() as u64, Ordering::Relaxed);
                                let mut ret: Vec<Vec<u8>> =
                                    dropped_batch.into_iter().map(|(_, _, b)| b).collect();
                                rx_pool.recycle_batch(&mut ret);
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    }
                    if !drained_any {
                        break;
                    }
                }
            }
        })
}

async fn run_client(config_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(config_path)?;
    let cfg: ClientConfig = toml::from_str(&raw)?;
    let mut last_cfg_mtime = file_mtime(config_path);

    let server_pub = decode_hex_32(&cfg.server_public_key_hex)?;
    let cli_priv = decode_hex_32(&cfg.client_private_key_hex)?;
    let cli_pub = decode_hex_32(&cfg.client_public_key_hex)?;
    let cli_keys = StaticKeypair {
        private: cli_priv,
        public: cli_pub,
    };

    let initial_endpoints = build_cascade_endpoints(&cfg)?;
    let total_paths = cfg.active_paths.clamp(1, 8) + 1;
    let mut cascade_pool = CascadeEndpointPool::new(initial_endpoints, total_paths);
    let mut path_auths = build_path_authenticators(total_paths, &cascade_pool);

    let bind_any: SocketAddr = if cfg
        .cascade_relays
        .first()
        .map_or(cfg.server_addr.is_ipv4(), |r| r.addr.is_ipv4())
    {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };

    let mut path_sockets = Vec::with_capacity(total_paths);
    for idx in 0..total_paths {
        let s = BatchUdpSocket::bind(bind_any, 4 * 1024 * 1024)?;
        let hop_label = cascade_pool
            .endpoint_for_path(idx as u8)
            .map_or("direct", |e| e.label.as_str());
        info!(
            path_id = idx,
            local_addr = %s.local_addr()?,
            rcvbuf_bytes = s.effective_rcvbuf_bytes().unwrap_or(0),
            cascade_hop = hop_label,
            role = if idx + 1 == total_paths { "scout" } else { "active" },
            "Bound multipath cascade UDP socket"
        );
        path_sockets.push(s);
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(1))
        .as_secs();
    let (mut dcid, mut scid) = generate_random_cid_pair();
    let launch_entropy = u64::from_be_bytes(dcid) ^ u64::from_be_bytes(scid);

    if !cfg.cps_pre_flight_templates.is_empty() {
        let primary_dst = cascade_pool
            .target_addr_for_path(0, 0)
            .unwrap_or(cfg.server_addr);
        let mut pre_refs = Vec::new();
        let mut compiled = Vec::new();
        for (i, tmpl) in cfg.cps_pre_flight_templates.iter().take(5).enumerate() {
            let pkt = compile_cps_signature(
                tmpl,
                launch_entropy.wrapping_add(i as u64),
                now_unix as u32,
            )?;
            compiled.push(pkt);
        }
        let mut wrapped_cps = Vec::with_capacity(compiled.len());
        for p in &compiled {
            if let Some(ref auth0) = path_auths[0] {
                let mut w = Vec::with_capacity(p.len() + RELAY_ENVELOPE_OVERHEAD);
                auth0.try_wrap(p, &mut w)?;
                wrapped_cps.push(w);
            } else {
                wrapped_cps.push(p.clone());
            }
        }
        for p in &wrapped_cps {
            pre_refs.push((primary_dst, p.as_slice()));
        }
        let _ = path_sockets[0].send_batch(&pre_refs);
    }

    let cipher = CipherKind::optimal_for_host();
    info!(?cipher, "Selected runtime AEAD cipher for host CPU");
    let pq_psk = match cfg.pq_preshared_key_hex.as_ref() {
        Some(h) if !h.trim().is_empty() => Some(decode_hex_32(h)?),
        _ => None,
    };
    let boot = Instant::now();
    let mut retry_cookie: Option<[u8; 16]> = None;
    let mut session_crypto = None;

    let max_udp_attempts = (cascade_pool.relay_count().max(1) * 4).clamp(6, 20);
    for attempt in 0..max_udp_attempts {
        if attempt > 0 && retry_cookie.is_none() {
            (dcid, scid) = generate_random_cid_pair();
        }
        let attempt_entropy =
            u64::from_be_bytes(dcid) ^ u64::from_be_bytes(scid) ^ (attempt as u64);
        let try_path = (attempt % total_paths) as u8;
        let sock = &path_sockets[try_path as usize];
        let hop_ep = cascade_pool.endpoint_for_path(try_path).cloned();
        let profile = hop_ep
            .as_ref()
            .and_then(|e| e.wire_profile)
            .unwrap_or(cfg.wire_profile);
        let port_off = (attempt as u16) % hop_ep.as_ref().map_or(1, |e| e.port_range_span.max(1));
        let dst_addr = cascade_pool
            .target_addr_for_path(try_path, port_off)
            .unwrap_or(cfg.server_addr);

        let sni = hop_ep
            .as_ref()
            .and_then(|e| e.custom_sni.clone())
            .unwrap_or_else(|| {
                select_rotating_sni(try_path, attempt_entropy as u32, &cfg.quic_sni_pool)
                    .to_string()
            });

        let (chs, noise_msg1) =
            ClientHandshake::start_with_psk(&cli_keys, &server_pub, cipher, pq_psk)?;
        let mut chs_opt = Some(chs);
        let env = HandshakeEnvelope::ClientInitial {
            dcid,
            scid,
            sni: sni.clone(),
            retry_cookie,
            noise_payload: noise_msg1,
        };
        let target_init_len = random_initial_datagram_target(cfg.avoid_mod16_lengths);
        let raw_wire_init = env.encode_with_profile(profile, Some(&server_pub), target_init_len)?;

        let mut tx_frames: Vec<Vec<u8>> = Vec::new();
        match profile {
            WireProfile::UniformEntropy if cfg.calibration_preamble_packets > 0 => {
                tx_frames.extend(generate_calibration_train(
                    attempt_entropy,
                    cfg.calibration_preamble_packets,
                ));
            }
            WireProfile::WebRtcStunDtls => {
                tx_frames.push(generate_stun_binding_request(attempt_entropy));
            }
            _ => {}
        }
        tx_frames.push(raw_wire_init);

        let path_auth = path_auths.get(try_path as usize).and_then(|a| a.as_ref());
        let mut final_datagrams = Vec::with_capacity(tx_frames.len());
        for frame_bytes in tx_frames {
            if let Some(auth) = path_auth {
                let mut wrapped = Vec::with_capacity(frame_bytes.len() + RELAY_ENVELOPE_OVERHEAD);
                auth.try_wrap(&frame_bytes, &mut wrapped)?;
                final_datagrams.push(wrapped);
            } else {
                final_datagrams.push(frame_bytes);
            }
        }
        let refs: Vec<(SocketAddr, &[u8])> = final_datagrams
            .iter()
            .map(|b| (dst_addr, b.as_slice()))
            .collect();
        let _ = sock.send_batch(&refs);

        let wait_start = Instant::now();
        let mut got_retry = false;
        while wait_start.elapsed() < Duration::from_millis(260) {
            let _ = BatchUdpSocket::wait_readable_any(std::slice::from_ref(sock), 25);
            let _ = sock.recv_batch_in_place(16, |_, bytes| {
                if session_crypto.is_some() || got_retry {
                    return;
                }
                let inner_slice: &[u8] = if let Some(auth) = path_auth {
                    let Ok(unwrapped) = auth.unwrap(bytes) else {
                        return;
                    };
                    unwrapped
                } else {
                    bytes
                };
                match HandshakeEnvelope::decode_with_key(inner_slice, Some(&server_pub)) {
                    Ok(HandshakeEnvelope::ServerRetry {
                        retry_cookie: c, ..
                    }) => {
                        retry_cookie = Some(c);
                        got_retry = true;
                    }
                    Ok(HandshakeEnvelope::ServerHandshake {
                        assigned_session_id,
                        noise_payload,
                        ..
                    }) => {
                        let now_us = boot.elapsed().as_micros() as u64;
                        let Some(c_take) = chs_opt.take() else {
                            return;
                        };
                        if let Ok(established) =
                            c_take.finish(&noise_payload, assigned_session_id, now_us)
                        {
                            cascade_pool.record_rx_on_path(try_path);
                            info!(
                                session_id = format_args!("0x{assigned_session_id:08x}"),
                                entry_hop = %hop_ep.as_ref().map_or("direct", |e| e.label.as_str()),
                                entry_addr = %dst_addr,
                                ?profile,
                                sni = %sni,
                                "1-RTT Noise_IK cascade session established"
                            );
                            session_crypto = Some(established);
                        }
                    }
                    _ => {}
                }
            });
            if session_crypto.is_some() || got_retry {
                break;
            }
        }
        if session_crypto.is_some() {
            break;
        }
        if !got_retry && cascade_pool.on_path_timeout_rehome(try_path, 1) {
            path_auths[try_path as usize] = cascade_pool
                .endpoint_for_path(try_path)
                .and_then(|e| e.relay_token)
                .map(|t| RelayAuthenticator::new_client_side(&t));
        }
    }

    let mut tcp_fallback_stream: Option<(TcpStream, TcpRecordFramer)> = None;
    if session_crypto.is_none() {
        if let Some(tcp_addr) = cfg.tcp_fallback_addr {
            warn!(%tcp_addr, "All UDP relays unreachable — engaging TCP/443 TLS 1.3 record transport");
            if let Ok(mut stream) = TcpStream::connect(tcp_addr).await {
                let _ = stream.set_nodelay(true);
                (dcid, scid) = generate_random_cid_pair();
                let (chs, noise_msg1) =
                    ClientHandshake::start_with_psk(&cli_keys, &server_pub, cipher, pq_psk)?;
                let mut chs_opt = Some(chs);
                let sni =
                    select_rotating_sni(0, u64::from_be_bytes(dcid) as u32, &cfg.quic_sni_pool)
                        .to_string();
                let env = HandshakeEnvelope::ClientInitial {
                    dcid,
                    scid,
                    sni,
                    retry_cookie: None,
                    noise_payload: noise_msg1,
                };
                let wire_init =
                    env.encode_with_profile(WireProfile::UniformEntropy, Some(&server_pub), 256)?;
                let mut rec = Vec::new();
                TcpRecordFramer::wrap_tls_app_record(&wire_init, &mut rec)?;
                stream.write_all(&rec).await?;

                let mut framer = TcpRecordFramer::new();
                let mut rbuf = [0u8; 4096];
                let n =
                    tokio::time::timeout(Duration::from_secs(3), stream.read(&mut rbuf)).await??;
                for dgram in framer.push_tcp_bytes(&rbuf[..n])? {
                    if let Ok(HandshakeEnvelope::ServerHandshake {
                        assigned_session_id,
                        noise_payload,
                        ..
                    }) = HandshakeEnvelope::decode_with_key(&dgram, Some(&server_pub))
                    {
                        let now_us = boot.elapsed().as_micros() as u64;
                        let Some(c_take) = chs_opt.take() else {
                            break;
                        };
                        if let Ok(established) =
                            c_take.finish(&noise_payload, assigned_session_id, now_us)
                        {
                            info!(
                                session_id = format_args!("0x{assigned_session_id:08x}"),
                                %tcp_addr,
                                "TCP/443 TLS 1.3 session established"
                            );
                            session_crypto = Some(established);
                            tcp_fallback_stream = Some((stream, framer));
                            break;
                        }
                    }
                }
            }
        }
    }

    let mut crypto = session_crypto
        .ok_or("Noise_IK handshake failed across all cascade relays and TCP/443 transport")?;
    crypto.set_avoid_mod16_lengths(cfg.avoid_mod16_lengths);

    let pool = PacketPool::new(cfg.pool_slots);
    let quota = SessionQuota::new(cfg.session_quota_slots);
    let scfg = SessionConfig {
        active_paths: cfg.active_paths.clamp(1, 8),
        max_streams: cfg.max_tcp_flows,
        initial_bw_bps: 25_000_000,
        enable_sizing_probes: tcp_fallback_stream.is_none(),
        enable_gaming_fast_lane: cfg.enable_gaming_fast_lane,
        gaming_fast_lane_max_bytes_per_sec: 128_000,
        fec: FecConfig {
            history_blocks: 256,
            rx_window_blocks: 256,
            nack_grace_us: 15_000,
            max_k: cfg.fec_max_k,
            flush_deadline_us: cfg.fec_flush_deadline_us,
            ..FecConfig::default()
        },
    };
    let mut session = TransportSession::new(scfg, pool, quota, crypto);
    session
        .multipath
        .set_server_port_span(cfg.server_port_range_span);
    session.multipath.set_mode(cfg.multipath_mode);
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

    let (ktcp_open_tx, mut ktcp_open_rx) = mpsc::channel::<KernelTcpOpenMsg>(256);
    let ktcp_up_notify = Arc::new(tokio::sync::Notify::new());
    if let Some(tproxy_addr) = cfg.transparent_tcp_listen {
        let proxy = Arc::new(KernelTcpProxy::bind(tproxy_addr)?);
        info!(
            listen = %proxy.local_addr()?,
            ip_transparent = proxy.is_ip_transparent(),
            "Linux/OpenWrt Kernel TCP Transparent Listener (TPROXY/REDIRECT) active"
        );
        let proxy_bound_addr = proxy.local_addr()?;
        let fallback_dst = cfg.transparent_tcp_fallback_dst;
        let open_tx_acc = ktcp_open_tx.clone();
        let up_notify_acc = Arc::clone(&ktcp_up_notify);
        tokio::spawn(async move {
            let mut next_ktcp_sid: u32 = 0x0040_0001;
            loop {
                let Ok((stream, _peer, raw_orig_dst)) = proxy.accept_transparent().await else {
                    continue;
                };
                let is_self_listener = raw_orig_dst.port() == proxy_bound_addr.port()
                    && (raw_orig_dst.ip() == proxy_bound_addr.ip()
                        || (proxy_bound_addr.ip().is_unspecified()
                            && raw_orig_dst.ip().is_loopback()));
                let orig_dst = if is_self_listener {
                    let Some(fb) = fallback_dst else {
                        warn!(%raw_orig_dst, "Dropped un-intercepted direct connection to TPROXY listener (preventing self-loop)");
                        continue;
                    };
                    fb
                } else {
                    raw_orig_dst
                };
                let sid = next_ktcp_sid;
                next_ktcp_sid = next_ktcp_sid.wrapping_add(2);
                // Dedicated per-socket bounded uplink (`16 * 32 KiB = 512 KiB`) and downlink queues
                // so Linux kernel TCP `SO_RCVBUF` exerts isolated per-connection backpressure!
                let (up_tx, up_rx) = mpsc::channel::<(Vec<u8>, bool)>(64);
                let (down_tx, mut down_rx) = mpsc::channel::<(Vec<u8>, bool)>(64);
                if open_tx_acc
                    .send((sid, orig_dst, up_rx, down_tx))
                    .await
                    .is_err()
                {
                    break;
                }
                let (mut r_half, mut w_half) = stream.into_split();
                let up_wake = Arc::clone(&up_notify_acc);
                tokio::spawn(async move {
                    let mut rbuf = vec![0u8; 32_768];
                    loop {
                        match r_half.read(&mut rbuf).await {
                            Ok(0) | Err(_) => {
                                let _ = up_tx.send((Vec::new(), true)).await;
                                up_wake.notify_one();
                                break;
                            }
                            Ok(n) => {
                                if up_tx.send((rbuf[..n].to_vec(), false)).await.is_err() {
                                    break;
                                }
                                up_wake.notify_one();
                            }
                        }
                    }
                });
                let down_wake = Arc::clone(&up_notify_acc);
                tokio::spawn(async move {
                    while let Some((chunk, fin)) = down_rx.recv().await {
                        if !chunk.is_empty() && w_half.write_all(&chunk).await.is_err() {
                            break;
                        }
                        down_wake.notify_one();
                        if fin {
                            let _ = w_half.shutdown().await;
                            break;
                        }
                    }
                });
            }
        });
    }

    let telemetry = Arc::new(RwLock::new(TelemetrySnapshot::default()));
    if let Some(m_addr) = cfg.metrics_listen {
        let t_clone = Arc::clone(&telemetry);
        tokio::spawn(async move {
            if let Err(e) = serve_metrics_http(m_addr, t_clone).await {
                warn!(error = %e, "OpenMetrics exporter stopped");
            }
        });
    }

    // Launch Dedicated Core #1 UDP Ingress & RelayEnvelope v2 GMAC Verification worker thread!
    let rx_scratch_pool = RxScratchPool::new(256, 1024);
    let io_counters = Arc::new(ClientIoCounters::default());
    let shared_rx_table = Arc::new(StdRwLock::new(Vec::new()));
    let rx_table_gen = Arc::new(AtomicU64::new(0));
    let rx_stop_flag = Arc::new(AtomicBool::new(false));
    let (udp_rx_tx, mut udp_rx_rx) = mpsc::channel::<Vec<(u8, u64, Vec<u8>)>>(512);
    let mut retiring_sockets: Vec<(u8, BatchUdpSocket, Option<RelayAuthenticator>, u64)> =
        Vec::new();
    let mut rx_worker_handle = None;
    if tcp_fallback_stream.is_none() {
        sync_rx_worker_table(
            &path_sockets,
            &path_auths,
            &retiring_sockets,
            &shared_rx_table,
            &rx_table_gen,
        );
        rx_worker_handle = Some(spawn_dedicated_udp_rx_worker(
            Arc::clone(&shared_rx_table),
            Arc::clone(&rx_table_gen),
            Arc::clone(&rx_stop_flag),
            udp_rx_tx,
            rx_scratch_pool.clone(),
            Arc::clone(&io_counters),
            boot,
        )?);
        info!("Spawned dedicated Core #1 volok-udp-rx OS thread (poll + RxScratchPool + AES-128-GMAC-64)");
    } else {
        drop(udp_rx_tx);
    }
    let mut rx_recycle_vec: Vec<Vec<u8>> = Vec::with_capacity(128);

    let mut sighup = signal(SignalKind::hangup())?;
    let mut path_generations: Vec<u32> = session
        .multipath
        .paths()
        .iter()
        .map(|p| p.local_port_generation)
        .collect();
    let mut last_probe_losses: Vec<u64> = vec![0; total_paths];
    let mut tun_buf = [0u8; 2048];
    let mut tcp_rx_buf = [0u8; 16_384];
    let mut tls_rec_scratch = Vec::with_capacity(2048);
    let mut ktcp_streams: BTreeMap<u32, ClientKernelTcpStream> = BTreeMap::new();
    let mut ktcp_rr_cursor: u32 = 0;
    let mut last_metrics_us = 0u64;
    let mut last_cfg_poll_us = 0u64;
    let mut last_activity_us = 0u64;
    let mut last_goodput_sum = 0u64;

    loop {
        let now_pre = boot.elapsed().as_micros() as u64;
        // Adaptive idle vs active timer: 1 ms pacing cadence while application traffic flows, 15 ms sleep when idle!
        let housekeep_dur = if pep.active_flow_count() > 0
            || !ktcp_streams.is_empty()
            || session.pending_bulk_datagrams() > 0
            || now_pre.saturating_sub(last_activity_us) < 100_000
        {
            Duration::from_micros(400)
        } else {
            Duration::from_millis(15)
        };

        session.refill_pacing(now_pre);
        let has_ready_ktcp_uplink = ktcp_streams.iter().any(|(&sid, ks)| {
            (!ks.pending_uplink.is_empty() || !ks.up_rx.is_empty())
                && session.has_ready_uplink_pull_slot(sid)
        });
        let ready_paced_or_ktcp = session.has_ready_paced_work() || has_ready_ktcp_uplink;
        let mut first_udp_batch: Option<Vec<(u8, u64, Vec<u8>)>> = None;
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
                            path_auths = build_path_authenticators(total_paths, &cascade_pool);
                            sync_rx_worker_table(&path_sockets, &path_auths, &retiring_sockets, &shared_rx_table, &rx_table_gen);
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
            maybe_batch = udp_rx_rx.recv(), if tcp_fallback_stream.is_none() => {
                first_udp_batch = maybe_batch;
            }
            () = ktcp_up_notify.notified() => {}
            () = tokio::task::yield_now(), if ready_paced_or_ktcp => {}
            () = tokio::time::sleep(housekeep_dur), if !ready_paced_or_ktcp => {}
        }

        let mut now_us = boot.elapsed().as_micros() as u64;

        // 1 Hz automatic config mtime poll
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
                            path_auths = build_path_authenticators(total_paths, &cascade_pool);
                            sync_rx_worker_table(
                                &path_sockets,
                                &path_auths,
                                &retiring_sockets,
                                &shared_rx_table,
                                &rx_table_gen,
                            );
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

        // Ingest decrypted UDP batches from Core #1 in-place (zero extra buffer copies!)
        if let Some((ref mut tcp_s, ref mut framer)) = tcp_fallback_stream {
            if let Ok(n) = tcp_s.try_read(&mut tcp_rx_buf) {
                if n > 0 {
                    if let Ok(dgrams) = framer.push_tcp_bytes(&tcp_rx_buf[..n]) {
                        for mut bytes in dgrams {
                            let _ = session.on_datagram_in_place(now_us, 0, &mut bytes);
                        }
                    }
                }
            }
        } else {
            let rx_slice_start_us = boot.elapsed().as_micros() as u64;
            if let Some(batch) = first_udp_batch {
                for (pid, rx_ts_us, mut pkt) in batch {
                    let pkt_ts = rx_ts_us.max(now_us.saturating_sub(500_000));
                    if session.on_datagram_in_place(pkt_ts, pid, &mut pkt).is_ok() {
                        cascade_pool.record_rx_on_path(pid);
                    }
                    rx_recycle_vec.push(pkt);
                }
            }
            // Bound single-turn RX drain to <= 48 batches or <= 3.5 ms so TX pacing & ACKs never stall on Cortex-A53!
            for step_i in 0..48 {
                if step_i > 0
                    && (boot.elapsed().as_micros() as u64).saturating_sub(rx_slice_start_us)
                        >= 3_500
                {
                    break;
                }
                let Ok(more_batch) = udp_rx_rx.try_recv() else {
                    break;
                };
                for (pid, rx_ts_us, mut pkt) in more_batch {
                    let pkt_ts = rx_ts_us.max(now_us.saturating_sub(500_000));
                    if session.on_datagram_in_place(pkt_ts, pid, &mut pkt).is_ok() {
                        cascade_pool.record_rx_on_path(pid);
                    }
                    rx_recycle_vec.push(pkt);
                }
            }
            rx_scratch_pool.recycle_batch(&mut rx_recycle_vec);
            now_us = boot.elapsed().as_micros() as u64;
            session.advance_clock(now_us);

            let mut sockets_mutated = false;
            let mut need_group_sync = false;
            let mut newly_rebound_pids: Vec<u8> = Vec::new();
            let prev_ret_len = retiring_sockets.len();
            retiring_sockets.retain(|&(_, _, _, exp_us)| now_us < exp_us);
            if retiring_sockets.len() != prev_ret_len {
                sockets_mutated = true;
            }
            for (idx, p_meta) in session.multipath.paths().iter().enumerate() {
                if idx < path_generations.len()
                    && p_meta.local_port_generation != path_generations[idx]
                {
                    if let Ok(new_sock) = BatchUdpSocket::bind(bind_any, 4 * 1024 * 1024) {
                        let old_sock = std::mem::replace(&mut path_sockets[idx], new_sock);
                        let old_auth = path_auths.get(idx).cloned().flatten();
                        retiring_sockets.push((idx as u8, old_sock, old_auth, now_us + 2_500_000));
                        path_generations[idx] = p_meta.local_port_generation;
                        newly_rebound_pids.push(idx as u8);
                        sockets_mutated = true;
                    }
                }
                if idx < last_probe_losses.len() && p_meta.lost_probes > last_probe_losses[idx] {
                    last_probe_losses[idx] = p_meta.lost_probes;
                    if cascade_pool.on_path_timeout_rehome(idx as u8, 2)
                        || cascade_pool.check_downlink_silence_rehome(idx as u8, 32)
                    {
                        need_group_sync = true;
                        let old_auth = path_auths.get(idx).cloned().flatten();
                        path_auths[idx] = cascade_pool
                            .endpoint_for_path(idx as u8)
                            .and_then(|e| e.relay_token)
                            .map(|t| RelayAuthenticator::new_client_side(&t));
                        if let Ok(new_sock) = BatchUdpSocket::bind(bind_any, 4 * 1024 * 1024) {
                            let old_sock = std::mem::replace(&mut path_sockets[idx], new_sock);
                            retiring_sockets.push((
                                idx as u8,
                                old_sock,
                                old_auth,
                                now_us + 2_500_000,
                            ));
                            newly_rebound_pids.push(idx as u8);
                            sockets_mutated = true;
                        }
                        info!(
                            path_id = idx,
                            new_relay = %cascade_pool.endpoint_for_path(idx as u8).map_or("direct", |e| e.label.as_str()),
                            "Zero-drop re-homed degraded path onto surviving cascade relay"
                        );
                    }
                }
            }
            for rpid in newly_rebound_pids {
                session.emit_immediate_path_probe(now_us, rpid);
            }
            if need_group_sync {
                session.multipath.sync_relay_groups(&cascade_pool);
            }
            if sockets_mutated || need_group_sync {
                sync_rx_worker_table(
                    &path_sockets,
                    &path_auths,
                    &retiring_sockets,
                    &shared_rx_table,
                    &rx_table_gen,
                );
            }
        }

        if let Some(ref tun) = tun_dev {
            while let Ok(Some(n)) = tun.read_packet(&mut tun_buf) {
                last_activity_us = now_us;
                let _ = pep.ingest_tun_packet(now_us, &tun_buf[..n], &mut session);
            }
        }
        let _ = pep.step(now_us, &mut session);
        if let Some(ref tun) = tun_dev {
            for reply in pep.drain_tun_outbound() {
                last_activity_us = now_us;
                let _ = tun.write_packet(&reply);
            }
        }

        // Service Native Kernel TCP Transparent Proxy (`TPROXY` / `REDIRECT`) streams with bounded per-socket backpressure
        // and clean bidirectional TCP half-close!
        while let Ok((sid, orig_dst, up_rx, down_tx)) = ktcp_open_rx.try_recv() {
            last_activity_us = now_us;
            let mut preamble = Vec::with_capacity(20);
            encode_stream_preamble(orig_dst, &mut preamble);
            let mut q = VecDeque::with_capacity(4);
            q.push_back((preamble, false));
            ktcp_streams.insert(
                sid,
                ClientKernelTcpStream {
                    up_rx,
                    down_tx,
                    pending_uplink: q,
                    uplink_fin_queued: false,
                    uplink_fin_sent: false,
                    downlink_fin_delivered: false,
                },
            );
        }
        let ktcp_ids: Vec<u32> = ktcp_streams.keys().copied().collect();
        if !ktcp_ids.is_empty() {
            let start_pos = ktcp_ids
                .iter()
                .position(|&id| id >= ktcp_rr_cursor)
                .unwrap_or(0);
            for offset in 0..ktcp_ids.len() {
                let sid = ktcp_ids[(start_pos + offset) % ktcp_ids.len()];
                ktcp_rr_cursor = sid.wrapping_add(1);
                if let Some(ks) = ktcp_streams.get_mut(&sid) {
                    // Pace kernel TCP uplink strictly by `session.can_accept_stream_data(sid)` (`cwnd` + BDP queue cap)
                    // while allowing immediate `< 16 KiB` stream preambles/headers and 0-byte half-close `FIN`s!
                    for _ in 0..24 {
                        let only_fin_parked = ks
                            .pending_uplink
                            .front()
                            .is_some_and(|(b, f)| b.is_empty() && *f);
                        if !only_fin_parked && !session.can_accept_stream_data(sid) {
                            break;
                        }
                        if ks.pending_uplink.is_empty() && !ks.uplink_fin_queued {
                            match ks.up_rx.try_recv() {
                                Ok((payload, fin)) => {
                                    if fin {
                                        ks.uplink_fin_queued = true;
                                    }
                                    ks.pending_uplink.push_back((payload, fin));
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    ks.uplink_fin_queued = true;
                                    ks.pending_uplink.push_back((Vec::new(), true));
                                }
                            }
                        }
                        let Some((mut chunk, fin)) = ks.pending_uplink.pop_front() else {
                            break;
                        };
                        match session.send_stream_data(now_us, sid, &chunk, fin) {
                            Ok(n) if n == chunk.len() => {
                                last_activity_us = now_us;
                                if fin {
                                    ks.uplink_fin_sent = true;
                                    break;
                                }
                            }
                            Ok(n) => {
                                if n > 0 {
                                    last_activity_us = now_us;
                                    chunk.drain(..n);
                                }
                                ks.pending_uplink.push_front((chunk, fin));
                                break;
                            }
                            Err(_) => {
                                ks.pending_uplink.push_front((chunk, fin));
                                break;
                            }
                        }
                    }

                    while !ks.downlink_fin_delivered && ks.down_tx.capacity() > 0 {
                        let Some((down_chunk, down_fin)) = session.recv_stream_data(sid, 32_768)
                        else {
                            break;
                        };
                        if down_chunk.is_empty() && !down_fin {
                            break;
                        }
                        last_activity_us = now_us;
                        if down_fin {
                            ks.downlink_fin_delivered = true;
                        }
                        if ks.down_tx.try_send((down_chunk, down_fin)).is_err() {
                            ks.downlink_fin_delivered = true;
                            break;
                        }
                    }
                }
            }
            ktcp_streams.retain(|_, ks| {
                !(ks.uplink_fin_sent && ks.pending_uplink.is_empty() && ks.downlink_fin_delivered)
            });
        }

        let cur_goodput_sum = session.tx_goodput_bytes + session.rx_goodput_bytes;
        if cur_goodput_sum != last_goodput_sum {
            last_goodput_sum = cur_goodput_sum;
            last_activity_us = now_us;
        }

        if let Ok(outbound) = session.poll_transmit(now_us) {
            if let Some((ref mut tcp_s, _)) = tcp_fallback_stream {
                for d in outbound {
                    if TcpRecordFramer::wrap_tls_app_record(&d.bytes, &mut tls_rec_scratch).is_ok()
                    {
                        let _ = tcp_s.write_all(&tls_rec_scratch).await;
                    }
                }
            } else if !outbound.is_empty() {
                let mut per_path: Vec<Vec<(SocketAddr, Vec<u8>)>> =
                    vec![Vec::new(); path_sockets.len()];
                for d in outbound {
                    let idx = (d.path_id as usize) % path_sockets.len();
                    let pid = idx as u8;
                    let port_off = session.multipath.remote_port_offset(pid);
                    let dst = cascade_pool
                        .target_addr_for_path(pid, port_off)
                        .unwrap_or(cfg.server_addr);
                    let wire_payload = if let Some(ref auth) = path_auths[idx] {
                        let mut w = Vec::with_capacity(d.bytes.len() + RELAY_ENVELOPE_OVERHEAD);
                        if auth.try_wrap(&d.bytes, &mut w).is_err() {
                            continue;
                        }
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
                        match path_sockets[idx].send_batch(&refs) {
                            Ok(sent) if sent < refs.len() => {
                                io_counters
                                    .tx_drop_packets
                                    .fetch_add((refs.len() - sent) as u64, Ordering::Relaxed);
                            }
                            Ok(_) => {}
                            Err(_) => {
                                io_counters
                                    .tx_drop_packets
                                    .fetch_add(refs.len() as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        }

        if now_us.saturating_sub(last_metrics_us) >= 500_000 {
            last_metrics_us = now_us;
            let mut snap = TelemetrySnapshot::from_session(&session, cfg.fec_max_k);
            snap.rx_queue_drops_total = io_counters.rx_queue_drops.load(Ordering::Relaxed);
            snap.tx_drop_packets_total = io_counters.tx_drop_packets.load(Ordering::Relaxed);
            snap.relay_auth_failures_total =
                io_counters.relay_auth_failures.load(Ordering::Relaxed);
            *telemetry.write().await = snap;
        }
    }

    rx_stop_flag.store(true, Ordering::Release);
    if let Some(h) = rx_worker_handle {
        let _ = h.join();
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
