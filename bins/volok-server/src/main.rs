#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! **Волок Сервер (`volok-server v0.5.2`)** — Multi-Core CID-Sharded Session Data-Plane,
//! Adaptive ACK-Clocked `StreamWindow` + `StreamSync` Flow Control (bounded per-stream headroom, zero evicted-history freezes),
//! Lossless Bidirectional Downlink/Uplink TCP Proxy Backpressure, Zero-Wait `0.00 ms` UDP Gaming Fast-Lane,
//! and Port-Range Multi-Relay Cascade Fan-In Termination.
//!
//! Engineered by **[Routuber.org](https://routuber.org)** under the Apache License, Version 2.0.

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock as StdRwLock};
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
    LinuxTunDevice, RxScratchPool, TelemetrySnapshot, TenantIsolator,
};
use vlk_pep::parse_stream_preamble;
use vlk_transport::{MultipathMode, SessionConfig, TransportSession};
use vlk_wire::{HandshakeEnvelope, ShortHeader, TcpRecordFramer, WireProfile};

#[derive(Parser)]
#[command(
    name = "volok-server",
    version,
    about = "Волок (Volok v0.5.2) Multi-Core Sharded Wire-Framing + UDP Gaming + Split-TCP Server — Routuber.org"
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
    /// Optional contiguous UDP port range `(start_port, end_port)` bound on `listen_range_ip`.
    pub listen_port_range: Option<(u16, u16)>,
    pub listen_range_ip: IpAddr,
    /// Optional TCP/443 TLS 1.3 ApplicationData fallback listener.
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
    /// Number of parallel session-processing worker shards (`0` = auto-detect CPU core count).
    #[serde(default)]
    pub worker_threads: usize,
    #[serde(default)]
    pub multipath_mode: MultipathMode,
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
            session_quota_slots: 8_192,
            max_streams_per_session: 256,
            fec_max_k: 48,
            fec_flush_deadline_us: 3_000,
            worker_threads: 0,
            multipath_mode: MultipathMode::AdaptiveStriping,
        }
    }
}

struct DownlinkChunk {
    data: Vec<u8>,
    fin: bool,
}

struct OutboundRelayHandle {
    to_remote_tx: Option<mpsc::Sender<Vec<u8>>>,
    from_remote_rx: mpsc::Receiver<DownlinkChunk>,
    pending_downlink: VecDeque<DownlinkChunk>,
    pending_uplink: VecDeque<Vec<u8>>,
    uplink_fin_received: bool,
    downlink_fin_sent: bool,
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
    relays: BTreeMap<u32, OutboundRelayHandle>,
    rr_stream_cursor: u32,
}

impl TenantSession {
    fn drain_downlink(&mut self, now_us: u64) {
        if self.relays.is_empty() {
            return;
        }
        let sids: Vec<u32> = self
            .relays
            .range(self.rr_stream_cursor..)
            .map(|(&s, _)| s)
            .chain(self.relays.range(..self.rr_stream_cursor).map(|(&s, _)| s))
            .collect();
        let mut completed_sids = Vec::new();

        for sid in sids {
            self.rr_stream_cursor = sid.wrapping_add(1);
            let mut budget_chunks = 64usize;
            while budget_chunks > 0 && self.session.can_accept_stream_data(sid) {
                budget_chunks -= 1;
                let Some(relay) = self.relays.get_mut(&sid) else {
                    break;
                };
                let next_chunk = relay
                    .pending_downlink
                    .pop_front()
                    .or_else(|| relay.from_remote_rx.try_recv().ok());
                let Some(mut chunk) = next_chunk else {
                    break;
                };

                if chunk.data.is_empty() && chunk.fin {
                    if self
                        .session
                        .send_stream_data(now_us, sid, &[], true)
                        .is_ok()
                    {
                        relay.downlink_fin_sent = true;
                        if relay.uplink_fin_received && relay.pending_uplink.is_empty() {
                            completed_sids.push(sid);
                        }
                    } else {
                        relay.pending_downlink.push_front(chunk);
                    }
                    break;
                }

                match self
                    .session
                    .send_stream_data(now_us, sid, &chunk.data, chunk.fin)
                {
                    Ok(n) if n == chunk.data.len() => {
                        if chunk.fin {
                            relay.downlink_fin_sent = true;
                            if relay.uplink_fin_received && relay.pending_uplink.is_empty() {
                                completed_sids.push(sid);
                            }
                            break;
                        }
                    }
                    Ok(n) => {
                        if n > 0 {
                            chunk.data.drain(..n);
                        }
                        relay.pending_downlink.push_front(chunk);
                        break;
                    }
                    Err(_) => {
                        relay.pending_downlink.push_front(chunk);
                        break;
                    }
                }
            }
        }
        for sid in completed_sids {
            self.relays.remove(&sid);
        }
    }

    /// Flushes queued uplink chunks to remote TCP writers without ever dropping bytes on a full channel.
    fn flush_pending_uplink(&mut self) {
        let mut finished_streams = Vec::new();
        for (&stream_id, relay) in &mut self.relays {
            while let Some(front) = relay.pending_uplink.pop_front() {
                let Some(ref tx) = relay.to_remote_tx else {
                    relay.pending_uplink.clear();
                    break;
                };
                match tx.try_send(front) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(returned)) => {
                        relay.pending_uplink.push_front(returned);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        relay.pending_uplink.clear();
                        relay.to_remote_tx = None;
                        break;
                    }
                }
            }
            if relay.uplink_fin_received && relay.pending_uplink.is_empty() {
                // Drop `to_remote_tx` immediately so the upstream writer task calls `w_half.shutdown()` (TCP Half-Close!)
                // while keeping `from_remote_rx` open for downlink response streaming!
                relay.to_remote_tx = None;
                if relay.downlink_fin_sent {
                    finished_streams.push(stream_id);
                }
            }
        }
        for sid in finished_streams {
            self.relays.remove(&sid);
        }
    }
}

/// Global lock-free-read routing entry: `path_cid -> (session_id, worker_idx, exact_path_id)`.
type CidRouteTable = Arc<StdRwLock<HashMap<u32, (u32, usize, u8)>>>;

enum WorkerCommand {
    RegisterTenant {
        sid: u32,
        tenant: Box<TenantSession>,
    },
    InboundUdp {
        sid: u32,
        exact_pid: u8,
        sock_idx: usize,
        src_addr: SocketAddr,
        rx_ts_us: u64,
        datagram: Vec<u8>,
    },
    InboundTcpFallback {
        sid: u32,
        exact_pid: u8,
        datagram: Vec<u8>,
        reply_tx: mpsc::Sender<Vec<u8>>,
    },
    InboundTunIp {
        sid: u32,
        pkt: Vec<u8>,
    },
}

#[derive(Default)]
struct WorkerMetrics {
    goodput_bytes: AtomicU64,
    wire_bytes: AtomicU64,
    fec_recovered: AtomicU64,
    gaming_recovered: AtomicU64,
    arq_repairs: AtomicU64,
    active_sessions: AtomicU64,
}

#[derive(Default)]
struct ServerIoCounters {
    rx_queue_drops: AtomicU64,
    tx_drop_packets: AtomicU64,
}

enum ControlEvent {
    HandshakeUdpBatch(Vec<(usize, SocketAddr, Vec<u8>)>),
    TcpFallbackRaw {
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
            println!("# Волок (Volok v0.5.2) X25519 Noise_IK Identity — https://routuber.org");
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
                "# Волок (Volok v0.5.2) Multi-Core Sharded Server Configuration (Apache-2.0 — Routuber.org)\n# Server Public Key: {}\n{}",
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
    worker_idx: usize,
    ts: &mut TenantSession,
    cid_table: &CidRouteTable,
) {
    if let Ok(mut map) = cid_table.write() {
        for &old in &ts.registered_cids {
            map.remove(&old);
        }
        ts.registered_cids.clear();

        let mut register_set = |cids: &[u32; 8]| {
            for (p_idx, &cid) in cids.iter().enumerate() {
                map.insert(cid, (sid, worker_idx, p_idx as u8));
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
}

#[inline]
fn detect_wire_profile(pkt: &[u8]) -> WireProfile {
    let first = pkt.first().copied().unwrap_or(0);
    if (first & 0xC0) == 0xC0 && pkt.len() >= 1200 {
        WireProfile::QuicV1Rfc9001
    } else if first == 0x16 && pkt.get(1) == Some(&0xFE) {
        WireProfile::WebRtcStunDtls
    } else {
        WireProfile::UniformEntropy
    }
}

/// Spawns a dedicated OS UDP receiver thread that sleeps in kernel `libc::poll` when idle
/// and inspects `RX_ARENA` in-place via `recv_batch_in_place` to route established `9B ShortHeader`
/// packets by `path_cid` across the `W` CPU worker shards without allocating for dropped scanner noise!
fn spawn_udp_ingress_dispatcher(
    sockets: Vec<BatchUdpSocket>,
    cid_table: CidRouteTable,
    worker_txs: Vec<mpsc::Sender<WorkerCommand>>,
    ctrl_tx: mpsc::Sender<ControlEvent>,
    stop_flag: Arc<AtomicBool>,
    rx_pool: RxScratchPool,
    io_counters: Arc<ServerIoCounters>,
    boot: Instant,
) -> Result<std::thread::JoinHandle<()>, std::io::Error> {
    std::thread::Builder::new()
        .name("volok-srv-rx".to_string())
        .spawn(move || {
            let num_workers = worker_txs.len().max(1);
            let mut local_stash: Vec<Vec<u8>> = Vec::with_capacity(256);
            while !stop_flag.load(Ordering::Relaxed) {
                let Ok(ready) = BatchUdpSocket::wait_readable_any(&sockets, 15) else {
                    continue;
                };
                if !ready {
                    continue;
                }

                for _ in 0..16 {
                    let mut got_any = false;
                    let mut handshakes: Vec<(usize, SocketAddr, Vec<u8>)> = Vec::new();
                    for (sock_idx, sock) in sockets.iter().enumerate() {
                        let sock_ts_us = boot.elapsed().as_micros() as u64;
                        let cid_guard = cid_table.read().ok();
                        let Ok(got) = sock.recv_batch_in_place(64, |src_addr, pkt| {
                            if let Ok(path_cid) = ShortHeader::peek_path_cid(pkt) {
                                let route =
                                    cid_guard.as_ref().and_then(|m| m.get(&path_cid).copied());
                                if let Some((sid, w_idx, exact_pid)) = route {
                                    let buf = rx_pool.copy_with_local_stash(&mut local_stash, pkt);
                                    if let Err(mpsc::error::TrySendError::Full(
                                        WorkerCommand::InboundUdp { datagram, .. },
                                    )) = worker_txs[w_idx % num_workers].try_send(
                                        WorkerCommand::InboundUdp {
                                            sid,
                                            exact_pid,
                                            sock_idx,
                                            src_addr,
                                            rx_ts_us: sock_ts_us,
                                            datagram: buf,
                                        },
                                    ) {
                                        io_counters.rx_queue_drops.fetch_add(1, Ordering::Relaxed);
                                        local_stash.push(datagram);
                                    }
                                    return;
                                }
                            }
                            if pkt.len() >= 48 {
                                handshakes.push((sock_idx, src_addr, pkt.to_vec()));
                            }
                        }) else {
                            continue;
                        };
                        if got > 0 {
                            got_any = true;
                        }
                    }
                    if !handshakes.is_empty() {
                        if let Err(mpsc::error::TrySendError::Full(
                            ControlEvent::HandshakeUdpBatch(dropped),
                        )) = ctrl_tx.try_send(ControlEvent::HandshakeUdpBatch(handshakes))
                        {
                            io_counters
                                .rx_queue_drops
                                .fetch_add(dropped.len() as u64, Ordering::Relaxed);
                        }
                    }
                    if !got_any {
                        break;
                    }
                }
            }
        })
}

async fn run_session_worker_shard(
    worker_idx: usize,
    mut cmd_rx: mpsc::Receiver<WorkerCommand>,
    sockets: Vec<BatchUdpSocket>,
    cid_table: CidRouteTable,
    isolator: Arc<Mutex<TenantIsolator>>,
    tun_dev: Option<Arc<LinuxTunDevice>>,
    boot: Instant,
    metrics: Arc<WorkerMetrics>,
    rx_pool: RxScratchPool,
    io_counters: Arc<ServerIoCounters>,
) {
    let mut sessions: HashMap<u32, TenantSession> = HashMap::new();
    let mut recycled_bufs: Vec<Vec<u8>> = Vec::with_capacity(256);
    let dl_notify = Arc::new(tokio::sync::Notify::new());
    let mut last_stat_us = 0u64;

    loop {
        let has_active_work = sessions.values().any(|ts| {
            ts.relays.values().any(|r| !r.pending_downlink.is_empty())
                || ts.session.pending_bulk_datagrams() > 0
                || !ts.relays.is_empty()
        });
        let sleep_dur = if sessions.is_empty() {
            Duration::from_millis(25)
        } else if has_active_work {
            Duration::from_micros(400)
        } else {
            Duration::from_millis(10)
        };

        let now_pre = boot.elapsed().as_micros() as u64;
        for ts in sessions.values_mut() {
            ts.session.refill_pacing(now_pre);
        }
        let mut first_cmd: Option<WorkerCommand> = None;
        if sessions
            .values()
            .any(|ts| ts.session.has_ready_paced_work())
        {
            tokio::task::yield_now().await;
        } else {
            tokio::select! {
                maybe_cmd = cmd_rx.recv() => {
                    let Some(c) = maybe_cmd else {
                        break;
                    };
                    first_cmd = Some(c);
                }
                () = dl_notify.notified() => {}
                () = tokio::time::sleep(sleep_dur) => {}
            }
        }

        let mut now_us = boot.elapsed().as_micros() as u64;
        let rx_slice_start_us = now_us;

        let mut process_cmd = |cmd: WorkerCommand,
                               sessions: &mut HashMap<u32, TenantSession>,
                               loop_now: u64| match cmd {
            WorkerCommand::RegisterTenant { sid, mut tenant } => {
                sync_session_cids(sid, worker_idx, &mut tenant, &cid_table);
                sessions.insert(sid, *tenant);
            }
            WorkerCommand::InboundUdp {
                sid,
                exact_pid,
                sock_idx,
                src_addr,
                rx_ts_us,
                mut datagram,
            } => {
                let pkt_ts = rx_ts_us.max(loop_now.saturating_sub(500_000));
                if let Some(ts) = sessions.get_mut(&sid) {
                    if ts
                        .session
                        .on_datagram_in_place(pkt_ts, exact_pid, &mut datagram)
                        .is_ok()
                    {
                        ts.last_seen_us = pkt_ts;
                        ts.path_remotes.insert(exact_pid, (sock_idx, src_addr));
                        if ts.path_remotes.len() >= 4 {
                            ts.session.multipath.promote_path_to_active(exact_pid);
                        }
                        ts.default_remote = (sock_idx, src_addr);
                        if ts.session.crypto.epoch() != ts.last_epoch_indexed {
                            sync_session_cids(sid, worker_idx, ts, &cid_table);
                        }
                    }
                }
                recycled_bufs.push(datagram);
            }
            WorkerCommand::InboundTcpFallback {
                sid,
                exact_pid,
                mut datagram,
                reply_tx,
            } => {
                if let Some(ts) = sessions.get_mut(&sid) {
                    if ts
                        .session
                        .on_datagram_in_place(loop_now, exact_pid, &mut datagram)
                        .is_ok()
                    {
                        ts.last_seen_us = loop_now;
                        ts.tcp_fallback_tx = Some(reply_tx);
                        if ts.session.crypto.epoch() != ts.last_epoch_indexed {
                            sync_session_cids(sid, worker_idx, ts, &cid_table);
                        }
                    }
                }
            }
            WorkerCommand::InboundTunIp { sid, pkt } => {
                if let Some(ts) = sessions.get_mut(&sid) {
                    let _ = ts.session.send_ip_packet(loop_now, &pkt);
                }
            }
        };

        if let Some(c) = first_cmd {
            process_cmd(c, &mut sessions, now_us);
        }
        for step_i in 0..256 {
            if step_i > 0
                && (boot.elapsed().as_micros() as u64).saturating_sub(rx_slice_start_us) >= 3_500
            {
                break;
            }
            let Ok(c) = cmd_rx.try_recv() else {
                break;
            };
            process_cmd(c, &mut sessions, now_us);
        }
        rx_pool.recycle_batch(&mut recycled_bufs);
        now_us = boot.elapsed().as_micros() as u64;
        for ts in sessions.values_mut() {
            ts.session.advance_clock(now_us);
        }

        // Reap idle sessions (> 90s)
        sessions.retain(|&sid, ts| {
            let alive = now_us.saturating_sub(ts.last_seen_us) < 90_000_000;
            if !alive {
                if let Ok(mut map) = cid_table.write() {
                    for &c in &ts.registered_cids {
                        map.remove(&c);
                    }
                }
                if let Ok(mut iso) = isolator.lock() {
                    iso.release_session(sid);
                }
                ts.session.fec_enc.clear_history();
            }
            alive
        });

        let mut per_sock_tx: Vec<Vec<(SocketAddr, Vec<u8>)>> = vec![Vec::new(); sockets.len()];

        for (&sid, ts) in &mut sessions {
            // 1. Uplink L3 IP packets -> Server TUN
            while let Some(ip_pkt) = ts.session.pop_rx_ip_packet() {
                let valid = if let Ok(mut iso) = isolator.lock() {
                    match ip_pkt.first().map(|b| b >> 4) {
                        Some(4) => iso.validate_uplink_ipv4(sid, &ip_pkt),
                        Some(6) => iso.validate_uplink_ipv6(sid, &ip_pkt),
                        _ => false,
                    }
                } else {
                    false
                };
                if valid {
                    if let Some(ref tun) = tun_dev {
                        let _ = tun.write_packet(&ip_pkt);
                    }
                }
            }

            // 2. Uplink Split-TCP streams -> Outbound TCP proxy tasks (lossless backpressure!)
            ts.flush_pending_uplink();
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
                loop {
                    // Pause draining `recv_stream_data` if this stream's outbound TCP buffer has >= 8 pending chunks,
                    // naturally holding back `StreamWindow` credit to the client instead of dropping bytes!
                    let uplink_congested = ts
                        .relays
                        .get(&stream_id)
                        .is_some_and(|r| r.pending_uplink.len() >= 8);
                    if uplink_congested {
                        break;
                    }

                    let Some((chunk, fin)) = ts.session.recv_stream_data(stream_id, 32_768) else {
                        break;
                    };
                    if chunk.is_empty() && !fin {
                        break;
                    }

                    if let Some(relay) = ts.relays.get_mut(&stream_id) {
                        if !chunk.is_empty() {
                            if relay.pending_uplink.is_empty() {
                                if let Some(ref tx) = relay.to_remote_tx {
                                    match tx.try_send(chunk) {
                                        Ok(()) => {}
                                        Err(mpsc::error::TrySendError::Full(rem)) => {
                                            relay.pending_uplink.push_back(rem);
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                            relay.to_remote_tx = None;
                                        }
                                    }
                                }
                            } else {
                                relay.pending_uplink.push_back(chunk);
                            }
                        }
                        if fin {
                            if let Some(r) = ts.relays.get_mut(&stream_id) {
                                r.uplink_fin_received = true;
                                if r.pending_uplink.is_empty() {
                                    r.to_remote_tx = None;
                                    if r.downlink_fin_sent {
                                        ts.relays.remove(&stream_id);
                                    }
                                }
                            }
                            break;
                        }
                    } else if let Some(pbuf) = ts.preamble_bufs.get_mut(&stream_id) {
                        pbuf.extend_from_slice(&chunk);
                        if let Some((target_addr, pre_len)) = parse_stream_preamble(pbuf) {
                            let initial_tail = pbuf[pre_len..].to_vec();
                            ts.preamble_bufs.remove(&stream_id);
                            let (u_tx, mut u_rx) = mpsc::channel::<Vec<u8>>(256);
                            let mut pending_uplink = VecDeque::new();
                            if !initial_tail.is_empty() {
                                if let Err(mpsc::error::TrySendError::Full(rem)) =
                                    u_tx.try_send(initial_tail)
                                {
                                    pending_uplink.push_back(rem);
                                }
                            }
                            let (d_tx, d_rx) = mpsc::channel::<DownlinkChunk>(64);
                            let dl_wake = Arc::clone(&dl_notify);
                            let ul_wake = Arc::clone(&dl_notify);
                            tokio::spawn(async move {
                                if let Ok(mut tcp) = TcpStream::connect(target_addr).await {
                                    let _ = tcp.set_nodelay(true);
                                    let (mut r_half, mut w_half) = tcp.split();
                                    let writer = async {
                                        while let Some(buf) = u_rx.recv().await {
                                            if w_half.write_all(&buf).await.is_err() {
                                                break;
                                            }
                                            ul_wake.notify_one();
                                        }
                                        let _ = w_half.shutdown().await;
                                        ul_wake.notify_one();
                                    };
                                    let reader = async {
                                        let mut rbuf = vec![0u8; 32_768];
                                        loop {
                                            match r_half.read(&mut rbuf).await {
                                                Ok(0) | Err(_) => {
                                                    let _ = d_tx
                                                        .send(DownlinkChunk {
                                                            data: Vec::new(),
                                                            fin: true,
                                                        })
                                                        .await;
                                                    dl_wake.notify_one();
                                                    break;
                                                }
                                                Ok(n) => {
                                                    if d_tx
                                                        .send(DownlinkChunk {
                                                            data: rbuf[..n].to_vec(),
                                                            fin: false,
                                                        })
                                                        .await
                                                        .is_err()
                                                    {
                                                        break;
                                                    }
                                                    dl_wake.notify_one();
                                                }
                                            }
                                        }
                                    };
                                    tokio::join!(writer, reader);
                                } else {
                                    let _ = d_tx
                                        .send(DownlinkChunk {
                                            data: Vec::new(),
                                            fin: true,
                                        })
                                        .await;
                                }
                            });
                            let opt_u_tx = if fin && pending_uplink.is_empty() {
                                drop(u_tx);
                                None
                            } else {
                                Some(u_tx)
                            };
                            ts.relays.insert(
                                stream_id,
                                OutboundRelayHandle {
                                    to_remote_tx: opt_u_tx,
                                    from_remote_rx: d_rx,
                                    pending_downlink: VecDeque::new(),
                                    pending_uplink,
                                    uplink_fin_received: fin,
                                    downlink_fin_sent: false,
                                },
                            );
                        }
                    }
                    if fin {
                        break;
                    }
                }
            }

            // 3. Drain remote TCP downlink chunks at the peer's adaptive ACK-clocked window rate
            ts.drain_downlink(now_us);

            // 4. Encrypt & batch outbound UDP / TCP-fallback datagrams
            let prev_ep = ts.session.crypto.epoch();
            if let Ok(outbound) = ts.session.poll_transmit(now_us) {
                if ts.session.crypto.epoch() != prev_ep {
                    sync_session_cids(sid, worker_idx, ts, &cid_table);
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
                        per_sock_tx[s_idx % sockets.len()].push((dst, d.bytes));
                    }
                }
            }
        }

        for (s_idx, batch) in per_sock_tx.iter().enumerate() {
            if !batch.is_empty() {
                let refs: Vec<(SocketAddr, &[u8])> =
                    batch.iter().map(|(a, b)| (*a, b.as_slice())).collect();
                match sockets[s_idx].send_batch(&refs) {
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

        if now_us.saturating_sub(last_stat_us) >= 400_000 {
            last_stat_us = now_us;
            let mut gp = 0u64;
            let mut wb = 0u64;
            let mut fr = 0u64;
            let mut gr = 0u64;
            let mut ar = 0u64;
            for ts in sessions.values() {
                gp += ts.session.tx_goodput_bytes + ts.session.rx_goodput_bytes;
                wb += ts.session.tx_wire_bytes + ts.session.rx_wire_bytes;
                fr += ts.session.fec_dec.total_fec_recovered;
                gr += ts.session.gaming_rx.total_parity_recovered;
                ar += ts.session.fec_enc.total_arq_repair_sent;
            }
            metrics.goodput_bytes.store(gp, Ordering::Relaxed);
            metrics.wire_bytes.store(wb, Ordering::Relaxed);
            metrics.fec_recovered.store(fr, Ordering::Relaxed);
            metrics.gaming_recovered.store(gr, Ordering::Relaxed);
            metrics.arq_repairs.store(ar, Ordering::Relaxed);
            metrics
                .active_sessions
                .store(sessions.len() as u64, Ordering::Relaxed);
        }
    }
}

async fn run_server(cfg: ServerConfig, ephemeral: bool) -> Result<(), Box<dyn std::error::Error>> {
    let server_keys = if ephemeral {
        let kp = StaticKeypair::generate()?;
        info!(
            public_key_hex = %encode_hex_32(&kp.public),
            "Generated ephemeral server X25519 identity"
        );
        kp
    } else {
        let priv_bytes = decode_hex_32(&cfg.private_key_hex)?;
        let kp = StaticKeypair::from_private_bytes(priv_bytes);
        info!(
            public_key_hex = %encode_hex_32(&kp.public),
            "Loaded static server X25519 identity"
        );
        kp
    };

    let allowed_clients: Option<Vec<[u8; 32]>> = if cfg.allowed_clients_hex.is_empty() {
        None
    } else {
        let mut v = Vec::with_capacity(cfg.allowed_clients_hex.len());
        for h in &cfg.allowed_clients_hex {
            v.push(decode_hex_32(h)?);
        }
        Some(v)
    };
    let pq_psk: Option<[u8; 32]> = match cfg.pq_preshared_key_hex.as_ref() {
        Some(h) if !h.trim().is_empty() => {
            info!("256-bit Post-Quantum Pre-Shared Key (PQ-PSK) HNDL shield ACTIVE");
            Some(decode_hex_32(h)?)
        }
        _ => None,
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
        let s = BatchUdpSocket::bind(addr, 8 * 1024 * 1024)?;
        info!(
            listen = %s.local_addr()?,
            rcvbuf_bytes = s.effective_rcvbuf_bytes().unwrap_or(0),
            vendor = "Routuber.org",
            "Volok UDP port-range socket online"
        );
        sockets.push(s);
    }

    let tun_dev = if let Some(ref name) = cfg.tun_name {
        let t = LinuxTunDevice::open(name)?;
        info!(tun = %t.if_name(), "Opened non-blocking Linux TUN interface");
        Some(Arc::new(t))
    } else {
        None
    };

    let telemetry = Arc::new(RwLock::new(TelemetrySnapshot::default()));
    if let Some(m_addr) = cfg.metrics_listen {
        let t_clone = Arc::clone(&telemetry);
        tokio::spawn(async move {
            if let Err(e) = serve_metrics_http(m_addr, t_clone).await {
                warn!(error = %e, "OpenMetrics HTTP exporter exited");
            }
        });
    }

    let num_workers = if cfg.worker_threads == 0 {
        std::thread::available_parallelism()
            .map_or(2, usize::from)
            .clamp(1, 32)
    } else {
        cfg.worker_threads.clamp(1, 32)
    };
    info!(
        num_workers,
        session_quota_slots = cfg.session_quota_slots,
        "Initialized multi-core CID-sharded Volok session workers"
    );

    let pool = PacketPool::new(cfg.pool_slots);
    let isolator = Arc::new(Mutex::new(TenantIsolator::new(
        cfg.tunnel_subnet_base,
        cfg.tunnel_subnet_prefix,
    )));
    let cid_table: CidRouteTable = Arc::new(StdRwLock::new(HashMap::with_capacity(
        cfg.max_sessions * 16,
    )));
    let boot = Instant::now();

    let rx_scratch_pool = RxScratchPool::new(512, 4096);
    let io_counters = Arc::new(ServerIoCounters::default());
    let mut worker_txs = Vec::with_capacity(num_workers);
    let mut worker_metrics = Vec::with_capacity(num_workers);
    for w_idx in 0..num_workers {
        let (w_tx, w_rx) = mpsc::channel::<WorkerCommand>(4096);
        let mut cloned_socks = Vec::with_capacity(sockets.len());
        for s in &sockets {
            cloned_socks.push(s.try_clone_batch()?);
        }
        let wm = Arc::new(WorkerMetrics::default());
        worker_txs.push(w_tx);
        worker_metrics.push(Arc::clone(&wm));
        tokio::spawn(run_session_worker_shard(
            w_idx,
            w_rx,
            cloned_socks,
            Arc::clone(&cid_table),
            Arc::clone(&isolator),
            tun_dev.clone(),
            boot,
            wm,
            rx_scratch_pool.clone(),
            Arc::clone(&io_counters),
        ));
    }

    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlEvent>(2048);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut ingress_socks = Vec::with_capacity(sockets.len());
    for s in &sockets {
        ingress_socks.push(s.try_clone_batch()?);
    }
    let rx_thread = spawn_udp_ingress_dispatcher(
        ingress_socks,
        Arc::clone(&cid_table),
        worker_txs.clone(),
        ctrl_tx.clone(),
        Arc::clone(&stop_flag),
        rx_scratch_pool,
        Arc::clone(&io_counters),
        boot,
    )?;

    if let Some(tcp_listen_addr) = cfg.tcp_fallback_listen {
        let listener = TcpListener::bind(tcp_listen_addr).await?;
        info!(%tcp_listen_addr, "Volok TCP/443 TLS 1.3 ApplicationData fallback listener online");
        let tx_clone = ctrl_tx.clone();
        let cid_clone = Arc::clone(&cid_table);
        let w_txs_clone = worker_txs.clone();
        tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let tx_in = tx_clone.clone();
                let cids = Arc::clone(&cid_clone);
                let w_txs = w_txs_clone.clone();
                tokio::spawn(async move {
                    let (mut r_half, mut w_half) = stream.into_split();
                    let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(256);
                    tokio::spawn(async move {
                        let mut rec = Vec::with_capacity(2048);
                        while let Some(dgram) = reply_rx.recv().await {
                            if TcpRecordFramer::wrap_tls_app_record(&dgram, &mut rec).is_ok()
                                && w_half.write_all(&rec).await.is_err()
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
                        let Ok(datagrams) = framer.push_tcp_bytes(&buf[..n]) else {
                            break;
                        };
                        for datagram in datagrams {
                            if let Ok(path_cid) = ShortHeader::peek_path_cid(&datagram) {
                                let route =
                                    cids.read().ok().and_then(|m| m.get(&path_cid).copied());
                                if let Some((sid, w_idx, exact_pid)) = route {
                                    let _ = w_txs[w_idx % w_txs.len()].try_send(
                                        WorkerCommand::InboundTcpFallback {
                                            sid,
                                            exact_pid,
                                            datagram,
                                            reply_tx: reply_tx.clone(),
                                        },
                                    );
                                    continue;
                                }
                            }
                            if tx_in
                                .send(ControlEvent::TcpFallbackRaw {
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

    let mut cookie_guard = StatelessCookieGuard::new(cfg.cookie_flood_threshold_per_sec);
    let mut rate_limiter = HandshakeRateLimiter::new(25.0, 50.0);
    let mut next_session_seq: u32 = 1;
    let mut tun_buf = [0u8; 2048];
    let mut last_metrics_us = 0u64;

    loop {
        let mut first_ctrl: Option<ControlEvent> = None;
        let ctrl_sleep = if tun_dev.is_some() {
            Duration::from_millis(2)
        } else {
            Duration::from_millis(50)
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Shutting down Volok multi-core server cleanly (Routuber.org)");
                break;
            }
            maybe_ev = ctrl_rx.recv() => {
                first_ctrl = maybe_ev;
            }
            () = tokio::time::sleep(ctrl_sleep) => {}
        }

        let now_us = boot.elapsed().as_micros() as u64;

        let total_sessions: usize = worker_metrics
            .iter()
            .map(|m| m.active_sessions.load(Ordering::Relaxed) as usize)
            .sum();

        let mut handle_ctrl_event = |ev: ControlEvent, next_seq: &mut u32| match ev {
            ControlEvent::HandshakeUdpBatch(pkts) => {
                let mut hs_replies: Vec<Vec<(SocketAddr, Vec<u8>)>> =
                    vec![Vec::new(); sockets.len()];
                for (sock_idx, src_addr, pkt) in pkts {
                    if total_sessions >= cfg.max_sessions
                        || !rate_limiter.allow(src_addr.ip(), now_us)
                    {
                        continue;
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

                    if let Err(cookie) = cookie_guard.check_or_issue_cookie(
                        now_us,
                        src_addr,
                        &dcid,
                        retry_cookie.as_ref(),
                    ) {
                        let retry = HandshakeEnvelope::ServerRetry {
                            dcid: scid,
                            scid: dcid,
                            retry_cookie: cookie,
                        };
                        if let Ok(wire_retry) =
                            retry.encode_with_profile(profile, Some(&server_keys.public), 123)
                        {
                            if wire_retry.len() <= pkt.len() {
                                hs_replies[sock_idx].push((src_addr, wire_retry));
                            }
                        }
                        continue;
                    }

                    let sid = *next_seq;
                    *next_seq = next_seq.wrapping_add(1).max(1);

                    let Ok((mut srv_crypto, _client_pub, resp_noise)) =
                        server_accept_handshake_with_psk(
                            &server_keys,
                            &noise_payload,
                            allowed_clients.as_deref(),
                            pq_psk.as_ref(),
                            sid,
                            now_us,
                        )
                    else {
                        continue;
                    };
                    srv_crypto.set_avoid_mod16_lengths(cfg.avoid_mod16_lengths);

                    let assigned_ok = isolator
                        .lock()
                        .is_ok_and(|mut iso| iso.assign_session_ip(sid).is_ok());
                    if !assigned_ok {
                        continue;
                    }

                    let initial_cids = *srv_crypto.active_path_cids();
                    let scfg = SessionConfig {
                        active_paths: 3,
                        max_streams: cfg.max_streams_per_session,
                        initial_bw_bps: 12_500_000,
                        enable_sizing_probes: true,
                        enable_gaming_fast_lane: cfg.enable_gaming_fast_lane,
                        gaming_fast_lane_max_bytes_per_sec: 128_000,
                        fec: FecConfig {
                            history_blocks: 256,
                            rx_window_blocks: 256,
                            max_k: cfg.fec_max_k,
                            flush_deadline_us: cfg.fec_flush_deadline_us,
                            ..FecConfig::default()
                        },
                    };
                    let quota = SessionQuota::new(cfg.session_quota_slots);
                    let mut tsess = TransportSession::new(scfg, pool.clone(), quota, srv_crypto);
                    tsess.set_multipath_mode(cfg.multipath_mode);
                    tsess.multipath.disable_proactive_port_hops();
                    tsess.set_responder_idle_probe_silence(true);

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
                            hs_replies[sock_idx].push((src_addr, wire_resp));
                            let tenant = TenantSession {
                                session: tsess,
                                registered_cids: Vec::with_capacity(24),
                                last_epoch_indexed: 0,
                                path_remotes: HashMap::from([(0, (sock_idx, src_addr))]),
                                default_remote: (sock_idx, src_addr),
                                tcp_fallback_tx: None,
                                last_seen_us: now_us,
                                preamble_bufs: HashMap::new(),
                                relays: BTreeMap::new(),
                                rr_stream_cursor: 0,
                            };
                            let w_idx = (sid as usize) % num_workers;
                            let _ = worker_txs[w_idx].try_send(WorkerCommand::RegisterTenant {
                                sid,
                                tenant: Box::new(tenant),
                            });
                        }
                    }
                }

                for (s_idx, batch) in hs_replies.iter().enumerate() {
                    if !batch.is_empty() {
                        let refs: Vec<(SocketAddr, &[u8])> =
                            batch.iter().map(|(a, b)| (*a, b.as_slice())).collect();
                        let _ = sockets[s_idx].send_batch(&refs);
                    }
                }
            }
            ControlEvent::TcpFallbackRaw {
                peer,
                datagram,
                reply_tx,
            } => {
                if total_sessions >= cfg.max_sessions {
                    return;
                }
                if let Ok(HandshakeEnvelope::ClientInitial {
                    dcid,
                    scid,
                    noise_payload,
                    ..
                }) = HandshakeEnvelope::decode_with_key(&datagram, Some(&server_keys.public))
                {
                    let sid = *next_seq;
                    *next_seq = next_seq.wrapping_add(1).max(1);
                    if let Ok((mut srv_crypto, _, resp_noise)) = server_accept_handshake_with_psk(
                        &server_keys,
                        &noise_payload,
                        allowed_clients.as_deref(),
                        pq_psk.as_ref(),
                        sid,
                        now_us,
                    ) {
                        srv_crypto.set_avoid_mod16_lengths(cfg.avoid_mod16_lengths);
                        let assigned_ok = isolator
                            .lock()
                            .is_ok_and(|mut iso| iso.assign_session_ip(sid).is_ok());
                        if assigned_ok {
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
                                let tenant = TenantSession {
                                    session: tsess,
                                    registered_cids: Vec::with_capacity(24),
                                    last_epoch_indexed: 0,
                                    path_remotes: HashMap::new(),
                                    default_remote: (0, peer),
                                    tcp_fallback_tx: Some(reply_tx),
                                    last_seen_us: now_us,
                                    preamble_bufs: HashMap::new(),
                                    relays: BTreeMap::new(),
                                    rr_stream_cursor: 0,
                                };
                                let w_idx = (sid as usize) % num_workers;
                                let _ = worker_txs[w_idx].try_send(WorkerCommand::RegisterTenant {
                                    sid,
                                    tenant: Box::new(tenant),
                                });
                            }
                        }
                    }
                }
            }
        };

        if let Some(ev) = first_ctrl {
            handle_ctrl_event(ev, &mut next_session_seq);
        }
        while let Ok(ev) = ctrl_rx.try_recv() {
            handle_ctrl_event(ev, &mut next_session_seq);
        }

        if let Some(ref tun) = tun_dev {
            while let Ok(Some(n)) = tun.read_packet(&mut tun_buf) {
                if n >= 20 && (tun_buf[0] >> 4) == 4 {
                    let dst = Ipv4Addr::new(tun_buf[16], tun_buf[17], tun_buf[18], tun_buf[19]);
                    let target_sid = isolator
                        .lock()
                        .ok()
                        .and_then(|iso| iso.lookup_session_by_dst_ip(dst));
                    if let Some(sid) = target_sid {
                        let w_idx = (sid as usize) % num_workers;
                        if worker_txs[w_idx]
                            .try_send(WorkerCommand::InboundTunIp {
                                sid,
                                pkt: tun_buf[..n].to_vec(),
                            })
                            .is_err()
                        {
                            io_counters.rx_queue_drops.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }

        if now_us.saturating_sub(last_metrics_us) >= 500_000 {
            last_metrics_us = now_us;
            let mut guard = telemetry.write().await;
            guard.goodput_bytes_total = worker_metrics
                .iter()
                .map(|m| m.goodput_bytes.load(Ordering::Relaxed))
                .sum();
            guard.wire_bytes_total = worker_metrics
                .iter()
                .map(|m| m.wire_bytes.load(Ordering::Relaxed))
                .sum();
            guard.fec_current_k = cfg.fec_max_k;
            guard.fec_recovered_packets_total = worker_metrics
                .iter()
                .map(|m| m.fec_recovered.load(Ordering::Relaxed))
                .sum();
            guard.gaming_fastlane_recovered_total = worker_metrics
                .iter()
                .map(|m| m.gaming_recovered.load(Ordering::Relaxed))
                .sum();
            guard.arq_nack_repairs_total = worker_metrics
                .iter()
                .map(|m| m.arq_repairs.load(Ordering::Relaxed))
                .sum();
            guard.buf_pool_used_slots = pool.in_flight_slots();
            guard.rx_queue_drops_total = io_counters.rx_queue_drops.load(Ordering::Relaxed);
            guard.tx_drop_packets_total = io_counters.tx_drop_packets.load(Ordering::Relaxed);
        }
    }

    stop_flag.store(true, Ordering::Release);
    let _ = rx_thread.join();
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
        assert_eq!(parsed.session_quota_slots, 8_192);
        assert!(parsed.avoid_mod16_lengths);
    }
}
