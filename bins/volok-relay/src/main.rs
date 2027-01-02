#![forbid(unsafe_code)]

//! **Волок Каскад-Релей (`volok-relay v0.5.2`)** — Zero-Knowledge Multi-Hop & Fan-In Intermediate Relay.
//!
//! Forwards end-to-end encrypted `Noise_IK` sessions across domestic/transit entry IPs to a single
//! final `volok-server` (or chained next-hop `volok-relay` nodes) **without holding any session/exit keys**:
//! - Optional `20-byte` `RelayEnvelope v2` (`AES-128-GMAC-64` per-context directional subkey shield, `0` replies & `0` upstream packets leaked on scanner probes),
//! - Zero-allocation `recv_batch_in_place` uplink forwarding on `RX_ARENA`,
//! - Autonomous upstream Make-Before-Break port-range hopping (`16 KB / 24-pkt` cross-border stateful middlebox freeze rebalancing),
//! - Zero-drop live `SIGHUP` / file-mtime hot-reload of `next_hops` & automatic dead-hop failover,
//! - Optional `TCP/443 TLS 1.3` ingress -> `UDP` backbone protocol conversion.
//!
//! Engineered by **[Routuber.org](https://routuber.org)** under the Apache License, Version 2.0.

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};
use vlk_crypto::StaticKeypair;
use vlk_io_linux::{
    decode_hex_32, encode_hex_32, serve_metrics_http, BatchUdpSocket, CascadeRelayConfig,
    LiveCascadeRelay, TelemetrySnapshot,
};
use vlk_wire::TcpRecordFramer;

#[derive(Parser)]
#[command(
    name = "volok-relay",
    version,
    about = "Волок (Volok v0.5.2) Zero-Knowledge Multi-Relay Cascade Node — Routuber.org"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    KeygenToken,
    PrintDefaultConfig,
    Run {
        #[arg(short, long)]
        config: PathBuf,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RelayNodeConfig {
    pub listen_addrs: Vec<SocketAddr>,
    pub listen_port_range: Option<(u16, u16)>,
    pub listen_range_ip: IpAddr,
    /// Optional TCP/443 TLS 1.3 ingress bridge (unwraps TCP records locally and forwards pure UDP upstream!).
    pub tcp_ingress_listen: Option<SocketAddr>,
    /// One or more upstream `volok-server` or chained `volok-relay` endpoints (hot-reloadable without dropping clients!).
    pub next_hops: Vec<SocketAddr>,
    pub upstream_port_range_span: u16,
    /// Optional 64-char hex token required from downstream clients/relays (`0` upstream leak to exit IP on scanner probes!).
    pub downstream_relay_token_hex: Option<String>,
    /// Optional 64-char hex token attached when forwarding to another chained `volok-relay`.
    pub upstream_relay_token_hex: Option<String>,
    pub upstream_flow_quota_hop: bool,
    #[serde(default)]
    pub upstream_early_cutoff_hop: bool,
    pub max_flows: usize,
    #[serde(default)]
    pub metrics_listen: Option<SocketAddr>,
}

impl Default for RelayNodeConfig {
    fn default() -> Self {
        Self {
            listen_addrs: Vec::new(),
            listen_port_range: Some((4430, 4437)),
            listen_range_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            tcp_ingress_listen: None,
            next_hops: vec!["203.0.113.10:4430".parse().expect("valid default next hop")],
            upstream_port_range_span: 8,
            downstream_relay_token_hex: None,
            upstream_relay_token_hex: None,
            upstream_flow_quota_hop: true,
            upstream_early_cutoff_hop: false,
            max_flows: 8_192,
            metrics_listen: None,
        }
    }
}

struct TcpIngressPacket {
    peer: SocketAddr,
    datagram: Vec<u8>,
    reply_tx: mpsc::Sender<Vec<u8>>,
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
        Commands::KeygenToken => {
            let kp = StaticKeypair::generate()?;
            println!("# Волок (Volok v0.5.2) Zero-Knowledge Cascade Relay Auth Token — https://routuber.org");
            println!("relay_token_hex = \"{}\"", encode_hex_32(&kp.private));
        }
        Commands::PrintDefaultConfig => {
            let kp = StaticKeypair::generate()?;
            let cfg = RelayNodeConfig {
                downstream_relay_token_hex: Some(encode_hex_32(&kp.private)),
                ..RelayNodeConfig::default()
            };
            println!(
                "# Волок (Volok v0.5.2) Intermediate Cascade Relay Config (Apache-2.0 — Routuber.org)\n{}",
                toml::to_string_pretty(&cfg)?
            );
        }
        Commands::Run { config } => {
            run_relay_daemon(&config).await?;
        }
    }
    Ok(())
}

fn parse_optional_token(
    opt: Option<&String>,
) -> Result<Option<[u8; 32]>, Box<dyn std::error::Error>> {
    match opt {
        Some(s) if !s.trim().is_empty() => Ok(Some(decode_hex_32(s)?)),
        _ => Ok(None),
    }
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

async fn run_relay_daemon(config_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(config_path)?;
    let cfg: RelayNodeConfig = toml::from_str(&raw)?;
    let mut last_mtime = file_mtime(config_path);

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
            next_hops = ?cfg.next_hops,
            token_shield = cfg.downstream_relay_token_hex.is_some(),
            vendor = "Routuber.org",
            "Volok zero-knowledge cascade relay socket online"
        );
        sockets.push(s);
    }

    let (tcp_in_tx, mut tcp_in_rx) = mpsc::channel::<TcpIngressPacket>(2048);
    if let Some(tcp_addr) = cfg.tcp_ingress_listen {
        let listener = TcpListener::bind(tcp_addr).await?;
        info!(tcp_ingress = %tcp_addr, "Cascade TCP/443 TLS-Record -> UDP bridge online");
        tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let tx_clone = tcp_in_tx.clone();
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
                        let Ok(dgrams) = framer.push_tcp_bytes(&buf[..n]) else {
                            break;
                        };
                        for datagram in dgrams {
                            if tx_clone
                                .send(TcpIngressPacket {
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

    let (hop_pkts, hop_bytes) = if cfg.upstream_early_cutoff_hop {
        (16, 12_288)
    } else {
        (16_384, 16 * 1024 * 1024)
    };
    let mut engine = LiveCascadeRelay::new(CascadeRelayConfig {
        next_hops: cfg.next_hops.clone(),
        upstream_port_range_span: cfg.upstream_port_range_span,
        downstream_relay_token: parse_optional_token(cfg.downstream_relay_token_hex.as_ref())?,
        upstream_relay_token: parse_optional_token(cfg.upstream_relay_token_hex.as_ref())?,
        upstream_flow_quota_hop: cfg.upstream_flow_quota_hop,
        upstream_hop_packet_limit: hop_pkts,
        upstream_hop_byte_limit: hop_bytes,
        max_flows: cfg.max_flows,
        ..CascadeRelayConfig::default()
    });

    let tcp_virtual_sock_idx = sockets.len();
    let mut tcp_peers: std::collections::HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> =
        std::collections::HashMap::new();
    let telemetry = Arc::new(RwLock::new(TelemetrySnapshot::default()));
    if let Some(m_addr) = cfg.metrics_listen {
        let t_clone = Arc::clone(&telemetry);
        tokio::spawn(async move {
            if let Err(e) = serve_metrics_http(m_addr, t_clone).await {
                warn!(error = %e, "Relay OpenMetrics exporter exited");
            }
        });
    }

    let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_sig = Arc::clone(&stop_flag);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            info!("Shutting down Volok cascade relay cleanly (Routuber.org)");
            stop_sig.store(true, std::sync::atomic::Ordering::Release);
        }
    });

    let cfg_path_owned = config_path.to_path_buf();
    let telem_ref = Arc::clone(&telemetry);
    let has_metrics = cfg.metrics_listen.is_some();

    tokio::task::spawn_blocking(move || {
        let boot = Instant::now();
        let mut last_reload_check_us = 0u64;
        let mut last_metrics_us = 0u64;
        let mut down_tx_drops = 0u64;

        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
            let poll_ms = if cfg.tcp_ingress_listen.is_some() { 1 } else { 5 };
            let _ = engine.wait_any_readable(&sockets, poll_ms);
            let now_us = boot.elapsed().as_micros() as u64;

            if now_us.saturating_sub(last_reload_check_us) >= 1_000_000 {
                last_reload_check_us = now_us;
                let cur_m = file_mtime(&cfg_path_owned);
                if cur_m != last_mtime {
                    last_mtime = cur_m;
                    if let Ok(updated_raw) = fs::read_to_string(&cfg_path_owned) {
                        if let Ok(updated_cfg) = toml::from_str::<RelayNodeConfig>(&updated_raw) {
                            engine.hot_reload_next_hops(updated_cfg.next_hops.clone());
                            info!(next_hops = ?updated_cfg.next_hops, "Zero-drop hot-reloaded cascade next_hops");
                        }
                    }
                }
            }

            for (s_idx, sock) in sockets.iter().enumerate() {
                for _ in 0..8 {
                    let Ok(got) = sock.recv_batch_in_place(64, |cli_addr, pkt| {
                        let _ = engine.handle_client_datagram(now_us, s_idx, cli_addr, pkt);
                    }) else {
                        break;
                    };
                    if got < 64 {
                        break;
                    }
                }
            }

            while let Ok(tp) = tcp_in_rx.try_recv() {
                tcp_peers.insert(tp.peer, tp.reply_tx);
                let _ = engine.handle_client_datagram(
                    now_us,
                    tcp_virtual_sock_idx,
                    tp.peer,
                    &tp.datagram,
                );
            }

            let mut per_sock_out: Vec<Vec<(SocketAddr, Vec<u8>)>> =
                vec![Vec::new(); sockets.len()];
            for (s_idx, cli_addr, bytes) in engine.poll_downlink_batches(now_us) {
                if s_idx == tcp_virtual_sock_idx {
                    if let Some(tx) = tcp_peers.get(&cli_addr) {
                        let _ = tx.try_send(bytes);
                    }
                } else if let Some(slot) = per_sock_out.get_mut(s_idx) {
                    slot.push((cli_addr, bytes));
                }
            }

            for (s_idx, batch) in per_sock_out.iter().enumerate() {
                if !batch.is_empty() {
                    let refs: Vec<(SocketAddr, &[u8])> =
                        batch.iter().map(|(a, b)| (*a, b.as_slice())).collect();
                    match sockets[s_idx].send_batch(&refs) {
                        Ok(sent) if sent < refs.len() => {
                            down_tx_drops += (refs.len() - sent) as u64;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            down_tx_drops += refs.len() as u64;
                        }
                    }
                }
            }

            if has_metrics && now_us.saturating_sub(last_metrics_us) >= 500_000 {
                last_metrics_us = now_us;
                if let Ok(mut guard) = telem_ref.try_write() {
                    guard.proactive_port_hops_total = engine.upstream_port_hops;
                    guard.tx_drop_packets_total = engine.tx_drop_packets + down_tx_drops;
                    guard.relay_auth_failures_total = engine.blocked_unauthorized_probes;
                }
            }
        }
    })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_default_toml_roundtrip() {
        let cfg = RelayNodeConfig::default();
        let s = toml::to_string_pretty(&cfg).unwrap();
        let parsed: RelayNodeConfig = toml::from_str(&s).unwrap();
        assert_eq!(parsed.next_hops.len(), 1);
        assert!(parsed.upstream_flow_quota_hop);
    }
}
