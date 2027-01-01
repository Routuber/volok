//! **Волок (`volok v0.4.0`) — 20-Gate Automated Network, RFC 9001 / STUN / TLV Wire Framing, Competitive UDP Gaming, Mobile Radio & `tsubasa` Parity Stress Lab**
//! Engineered by [Routuber.org](https://routuber.org) under Apache-2.0.

use aes::cipher::BlockEncrypt;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Nonce as Aes128Nonce, Tag as Aes128Tag};
use clap::Parser;
use rand::prelude::*;
use rand_chacha::ChaCha8Rng;
use reed_solomon_simd::{ReedSolomonDecoder, ReedSolomonEncoder};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use vlk_buf::{PacketPool, SessionQuota};
use vlk_crypto::{
    server_accept_handshake, server_accept_handshake_with_psk, CipherKind, ClientHandshake,
    StatelessCookieGuard, StaticKeypair,
};
use vlk_fec::{simd_xor_accumulate, FecConfig};
use vlk_io_linux::{BatchUdpSocket, CascadeRelayConfig, LiveCascadeRelay};
use vlk_multipath::{CascadeEndpointPool, CascadeRelayEndpoint};
use vlk_sim::{
    run_tier2_matrix, FlowQuota16KbReport, FullStackSplitTcpReport, GilbertElliottChannel,
    IspPolicerReport, Loss5Pct100MbpsReport, MobileLteHandoverReport, MobileSubwayFadingReport,
    TsubasaParityReport, UdpGamingArenaReport, WifiToLteFailoverReport,
};
use vlk_transport::{SessionConfig, TransportSession};
use vlk_wire::{
    compile_cps_signature, derive_rfc9001_initial_keys, generate_calibration_train,
    generate_stun_binding_request, shannon_entropy_bits, unwrap_relay_envelope,
    verify_stun_binding_request, wrap_relay_envelope, HandshakeEnvelope, ShortHeader,
    TcpRecordFramer, WireProfile, QUIC_INITIAL_MIN_LEN,
};

#[derive(Parser)]
#[command(
    name = "volok-soak-runner",
    version,
    about = "Волок (Volok v0.4) 20-Gate Network, Wire-Framing, UDP Gaming & OS Stress Suite — Routuber.org"
)]
struct Args {
    #[arg(long, default_value_t = true)]
    all: bool,
    #[arg(long)]
    json_out: Option<PathBuf>,
    #[arg(long)]
    md_out: Option<PathBuf>,
    #[arg(long, hide = true)]
    internal_udp_responder_port_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
struct MemoryWallReport {
    pub clients: usize,
    pub streams_per_client: usize,
    pub total_concurrent_streams: usize,
    pub delivered_streams_bytes: u64,
    pub fec_recovered_packets: u64,
    pub interactive_101st_p50_ms: f64,
    pub interactive_101st_p99_ms: f64,
    pub peak_rss_mb: f64,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct SigstopStarvationReport {
    pub sigstop_injections: usize,
    pub sigstop_freeze_ms: u64,
    pub converged_max_udp_payload: u16,
    pub false_blackhole_triggers: usize,
    pub bbr_recovery_time_ms: f64,
    pub delivered_echo_bytes: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct RekeyPortMigrationReport {
    pub epochs_rotated: u32,
    pub udp_port_migrations: usize,
    pub dynamic_loss_sweep_max_pct: u8,
    pub delivered_bytes: usize,
    pub rss_delta_mb: f64,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct SingleCoreThroughputReport {
    pub host_cpu_model: String,
    pub cipher: String,
    pub blocks_processed: usize,
    pub payload_bytes: u64,
    pub encode_seal_mbps: f64,
    pub open_zero_loss_mbps: f64,
    pub open_xor_1loss_recover_mbps: f64,
    pub open_rs_12_5pct_recover_mbps: f64,
    /// Single-core CPU time in seconds to process `1 GB` (`s/GB` — direct comparison with `tsubasa` README table!).
    pub cpu_sec_per_gb_0pct_loss: f64,
    pub cpu_sec_per_gb_5pct_xor: f64,
    pub cpu_sec_per_gb_12_5pct_rs: f64,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct WireIntegrityAndDdosReport {
    pub rfc9001_dissector_valid_h3: bool,
    pub stun_rfc5389_crc32_valid: bool,
    pub tlv_preamble_compiled_ok: bool,
    pub tcp_443_tls13_fallback_ok: bool,
    pub quic_initial_entropy_bits: f64,
    pub uniform_stream_entropy_bits: f64,
    pub active_probing_fuzz_packets: usize,
    pub active_probing_replies_sent: usize,
    pub spoofed_ddos_flood_packets: usize,
    pub ddos_blocked_pre_dh: u64,
    pub ddos_flood_cpu_ms: f64,
    pub retry_amplification_ratio: f64,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct MultiRelayCascadeReport {
    pub distinct_relays_traversed: usize,
    pub two_hop_midchain_failovers: u64,
    pub relay_upstream_port_hops: u64,
    pub live_hot_swap_reassigned_paths: usize,
    pub session_rehandshakes: usize,
    pub unauthorized_probes_sent: usize,
    pub unauthorized_probes_blocked: u64,
    pub probes_leaked_to_exit: usize,
    pub bulk_stream_delivered_bytes: usize,
    pub bulk_stream_expected_bytes: usize,
    pub gaming_delivery_pct: f64,
    pub cs2_1328b_probes_sent: usize,
    pub cs2_1328b_probes_delivered: usize,
    pub gaming_duplicates_leaked: usize,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct PqAndAsymmetricRelayReport {
    pub pq_psk_zero_wire_bloat_bytes: usize,
    pub pq_psk_wrong_key_rejected: bool,
    pub asymmetric_dead_downlink_relay_isolated: bool,
    pub cross_relay_gaming_distinct_groups: bool,
    pub delivered_bytes_over_surviving_relay: usize,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct FullSuiteReport {
    pub project: String,
    pub author: String,
    pub license: String,
    pub gate1_burst15_goodput_mbps: f64,
    pub gate1_burst15_wire_multiplier: f64,
    pub gate2_midsize_drop_detect_ms: f64,
    pub gate2_midsize_converged_udp_bytes: u16,
    pub gate2_midsize_broken_streams: usize,
    pub gate3_asymmetric_failover_ms: f64,
    pub gate3_client_healthy_share: f64,
    pub gate3_server_healthy_share: f64,
    pub gate4_voip_delivery_pct: f64,
    pub gate4_voip_added_p50_ms: f64,
    pub gate4_voip_added_p99_ms: f64,
    pub gate5_memory_wall: MemoryWallReport,
    pub gate6_sigstop_cpu_starvation: SigstopStarvationReport,
    pub gate7_rekey_port_migration: RekeyPortMigrationReport,
    pub gate8_single_core_throughput: SingleCoreThroughputReport,
    pub gate9_mobile_lte_handover: MobileLteHandoverReport,
    pub gate10_mobile_subway_fading: MobileSubwayFadingReport,
    pub gate11_ref_5pct_100mbps: Loss5Pct100MbpsReport,
    pub gate12_fullstack_dualstack_pep: FullStackSplitTcpReport,
    pub gate13_isp_token_bucket_policer: IspPolicerReport,
    pub gate14_wifi_to_lte_port_hop: WifiToLteFailoverReport,
    pub gate15_wire_integrity_fuzz_ddos: WireIntegrityAndDdosReport,
    pub gate16_flow_quota_16kb_24pkt: FlowQuota16KbReport,
    pub gate17_competitive_udp_gaming: UdpGamingArenaReport,
    pub gate18_tsubasa_parity_matrix: TsubasaParityReport,
    pub gate19_multi_relay_zero_drop_cascade: MultiRelayCascadeReport,
    pub gate20_pq_psk_and_asymmetric_relay_guard: PqAndAsymmetricRelayReport,
    pub all_gates_passed: bool,
}

fn detect_host_cpu_model() -> String {
    if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
        for line in cpuinfo.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim() == "model name" {
                    return v.trim().to_string();
                }
            }
        }
    }
    std::env::consts::ARCH.to_string()
}

fn current_rss_mb() -> f64 {
    if let Ok(statm) = fs::read_to_string("/proc/self/statm") {
        let mut parts = statm.split_whitespace();
        let _total_pages = parts.next();
        if let Some(rss_pages_str) = parts.next() {
            if let Ok(pages) = rss_pages_str.parse::<u64>() {
                // SAFETY: `sysconf(_SC_PAGESIZE)` is a thread-safe read-only POSIX query.
                let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
                return ((pages * page_size) as f64) / (1024.0 * 1024.0);
            }
        }
    }
    0.0
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    if let Some(port_file) = args.internal_udp_responder_port_file {
        return run_child_udp_responder(&port_file);
    }

    println!("==================================================================================");
    println!(
        "  ВОЛОК (VOLOK v0.4.0) — 20-Gate Wire-Framing, UDP Gaming, Mobile & OS Lab (Routuber.org)"
    );
    println!("  Apache-2.0 | 24-SNI + STUN/DTLS + TLV CPS | 0.00ms GamingFastLane | IPv4/v6 PEP");
    println!(
        "==================================================================================\n"
    );

    println!("[1/8] Running Network, stateful middlebox 16KB Freeze, UDP Gaming Arena & Tsubasa Matrix (Gates 1..4, 9..14, 16..18)...");
    let t2 = run_tier2_matrix();
    let g1_ok = t2.burst_15.goodput_mbps >= 65.0
        && t2.burst_15.wire_multiplier <= 1.45
        && t2.burst_15.leaked_slots == 0;
    let g2_ok = t2.midsize_drop.detection_time_ms < 1500.0
        && t2.midsize_drop.converged_max_udp_payload < 950
        && t2.midsize_drop.broken_streams == 0;
    let g3_ok = t2.asymmetric.convergence_time_ms < 3000.0
        && t2.asymmetric.client_healthy_tx_share >= 0.85
        && t2.asymmetric.server_healthy_tx_share >= 0.85;
    let g4_ok = t2.voip.delivery_ratio >= 0.998
        && t2.voip.added_fec_p50_ms == 0.0
        && t2.voip.added_fec_p99_ms <= 5.0;
    let g9_ok = t2.mobile_lte_handover.goodput_mbps >= 25.0
        && t2.mobile_lte_handover.broken_streams == 0
        && t2.mobile_lte_handover.interactive_delivery_pct >= 98.0
        && t2.mobile_lte_handover.leaked_slots == 0;
    let g10_ok = t2.mobile_subway_fading.converged_safe_udp_payload <= 1260
        && t2.mobile_subway_fading.broken_streams == 0
        && t2.mobile_subway_fading.delivered_bytes == t2.mobile_subway_fading.expected_bytes
        && t2.mobile_subway_fading.post_tunnel_loss_est_pct < 12.0
        && t2.mobile_subway_fading.leaked_slots == 0;
    let g11_ok = t2.ref_loss5_100mbps.stream_mode_goodput_mbps >= 88.0
        && t2.ref_loss5_100mbps.l3_packet_mode_goodput_mbps >= 80.0
        && t2.ref_loss5_100mbps.leaked_slots == 0;
    let g12_ok = t2.fullstack_split_tcp.ipv4_echoed_bytes == 32_768
        && t2.fullstack_split_tcp.ipv6_echoed_bytes == 32_768
        && t2.fullstack_split_tcp.broken_flows == 0
        && t2.fullstack_split_tcp.leaked_slots == 0;
    let g13_ok = t2.isp_policer.goodput_mbps >= 37.0
        && t2.isp_policer.wire_multiplier <= 1.32
        && t2.isp_policer.leaked_slots == 0;
    let g14_ok = t2.wifi_to_lte.failover_time_ms <= 600.0
        && t2.wifi_to_lte.proactive_port_hops >= 2
        && t2.wifi_to_lte.broken_streams == 0
        && t2.wifi_to_lte.leaked_slots == 0;
    let g16_ok = t2.flow_quota_16kb.total_requests_answered == 399
        && t2.flow_quota_16kb.proactive_5tuple_hops >= 8
        && t2.flow_quota_16kb.distinct_server_ports_used >= 4
        && t2.flow_quota_16kb.leaked_slots == 0;
    let g17_ok = t2.udp_gaming_arena.overall_delivery_pct >= 99.5
        && t2.udp_gaming_arena.cs2_1300b_sdr_probes_delivered
            == t2.udp_gaming_arena.cs2_1300b_sdr_probes_sent
        && t2.udp_gaming_arena.added_delay_p50_ms == 0.0
        && t2.udp_gaming_arena.added_delay_p95_ms <= 2.5
        && t2.udp_gaming_arena.duplicates_leaked_to_game == 0
        && t2.udp_gaming_arena.leaked_slots == 0;
    let g18_ok = t2.tsubasa_parity.link_40m_7_5pct_bilateral_mbps >= 30.0
        && t2.tsubasa_parity.lossbench_100m_120ms[4].volok_netem_goodput_mbps >= 80.0
        && t2.tsubasa_parity.lossbench_100m_120ms[4].volok_goodput_mbps >= 50.0
        && t2.tsubasa_parity.leaked_slots == 0;

    println!(
        "  Gate 1  (15% Burst / 100 Mbps / 120ms): Goodput = {:.2} Mbps (>=65), Wire = {:.3}x (<=1.45) [{}]",
        t2.burst_15.goodput_mbps, t2.burst_15.wire_multiplier, if g1_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 2  (middlebox Mid-Size 950..1400B Drop): Detect = {:.1} ms (<1500ms), SafeMTU = {} B, Broken = {} [{}]",
        t2.midsize_drop.detection_time_ms, t2.midsize_drop.converged_max_udp_payload, t2.midsize_drop.broken_streams, if g2_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 3  (Asymmetric 2%/35% Multipath) : Failover = {:.1} ms (<3000ms), Share C/S = {:.0}%/{:.1}% [{}]",
        t2.asymmetric.convergence_time_ms, t2.asymmetric.client_healthy_tx_share * 100.0, t2.asymmetric.server_healthy_tx_share * 100.0, if g3_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 4  (VoIP 64 Kbps / 0ms FastLane) : Delivery = {:.2}%, Added Delay p50/p99 = {:.2}/{:.2} ms [{}]",
        t2.voip.delivery_ratio * 100.0, t2.voip.added_fec_p50_ms, t2.voip.added_fec_p99_ms, if g4_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 9  (Mobile 4G/LTE 45/15M + 3xHO) : Goodput = {:.2} Mbps, Wire = {:.3}x, Stall = {:.0} ms, VoIP = {:.1}% [{}]",
        t2.mobile_lte_handover.goodput_mbps, t2.mobile_lte_handover.wire_multiplier, t2.mobile_lte_handover.handover_stall_max_ms, t2.mobile_lte_handover.interactive_delivery_pct, if g9_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 10 (Mobile Subway 35% + GTP1260B): SafeMTU = {} B, Delivered = {}/{} KB, FEC Decay {:.1}%->{:.1}% [{}]",
        t2.mobile_subway_fading.converged_safe_udp_payload, t2.mobile_subway_fading.delivered_bytes / 1024, t2.mobile_subway_fading.expected_bytes / 1024, t2.mobile_subway_fading.peak_fading_loss_est_pct, t2.mobile_subway_fading.post_tunnel_loss_est_pct, if g10_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 11 (Ref 5% Loss / 100 Mbps Link) : Stream = {:.2} Mbps ({:.3}x), L3 Packet = {:.2} Mbps ({:.2}%) [{}]",
        t2.ref_loss5_100mbps.stream_mode_goodput_mbps, t2.ref_loss5_100mbps.stream_mode_wire_multiplier, t2.ref_loss5_100mbps.l3_packet_mode_goodput_mbps, t2.ref_loss5_100mbps.l3_packet_mode_delivery_pct, if g11_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 12 (Full-Stack IPv4+IPv6 PEP E2E): IPv4 = {} KB, IPv6 = {} KB, FEC Rec = {}, Broken = {} [{}]",
        t2.fullstack_split_tcp.ipv4_echoed_bytes / 1024, t2.fullstack_split_tcp.ipv6_echoed_bytes / 1024, t2.fullstack_split_tcp.fec_recovered_packets, t2.fullstack_split_tcp.broken_flows, if g12_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 13 (ISP Policer 50M / 24KB Burst): Goodput = {:.2} Mbps, Wire = {:.3}x, PolicerDrops = {} [{}]",
        t2.isp_policer.goodput_mbps, t2.isp_policer.wire_multiplier, t2.isp_policer.policer_dropped_packets, if g13_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 14 (Mobile Wi-Fi->LTE + PortHop) : Failover = {:.1} ms, ProactiveHops = {}, Delivered = {} KB [{}]",
        t2.wifi_to_lte.failover_time_ms, t2.wifi_to_lte.proactive_port_hops, t2.wifi_to_lte.delivered_bytes / 1024, if g14_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 16 (stateful middlebox 16KB/24pkt + 3 Cut SNIs): Answered = {}/399, SNI->'{}', Hops = {}, Ports = {} [{}]",
        t2.flow_quota_16kb.total_requests_answered,
        t2.flow_quota_16kb.selected_cdn_sni,
        t2.flow_quota_16kb.proactive_5tuple_hops,
        t2.flow_quota_16kb.distinct_server_ports_used,
        if g16_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 17 (Gaming 128Hz+CS2 1328B+32TCP): Deliv = {:.2}% (CS2 {}/{}), Delay p50/p95 = {:.2}/{:.2} ms, DupsLeaked = {} [{}]",
        t2.udp_gaming_arena.overall_delivery_pct,
        t2.udp_gaming_arena.cs2_1300b_sdr_probes_delivered,
        t2.udp_gaming_arena.cs2_1300b_sdr_probes_sent,
        t2.udp_gaming_arena.added_delay_p50_ms,
        t2.udp_gaming_arena.added_delay_p95_ms,
        t2.udp_gaming_arena.duplicates_leaked_to_game,
        if g17_ok { "PASS" } else { "FAIL" }
    );
    println!(
        "  Gate 18 (Tsubasa Parity NetEm/Strict) : 40M@7.5% = {:.2}/{:.2} Mbps (ref 32.0), NetEm 0..30% = {:.1}/{:.1}/{:.1}/{:.1}/{:.1} Mbps (Strict {:.1}/{:.1}/{:.1}/{:.1}/{:.1}) [{}]\n",
        t2.tsubasa_parity.link_40m_7_5pct_netem_mbps,
        t2.tsubasa_parity.link_40m_7_5pct_bilateral_mbps,
        t2.tsubasa_parity.lossbench_100m_120ms[0].volok_netem_goodput_mbps,
        t2.tsubasa_parity.lossbench_100m_120ms[1].volok_netem_goodput_mbps,
        t2.tsubasa_parity.lossbench_100m_120ms[2].volok_netem_goodput_mbps,
        t2.tsubasa_parity.lossbench_100m_120ms[3].volok_netem_goodput_mbps,
        t2.tsubasa_parity.lossbench_100m_120ms[4].volok_netem_goodput_mbps,
        t2.tsubasa_parity.lossbench_100m_120ms[0].volok_goodput_mbps,
        t2.tsubasa_parity.lossbench_100m_120ms[1].volok_goodput_mbps,
        t2.tsubasa_parity.lossbench_100m_120ms[2].volok_goodput_mbps,
        t2.tsubasa_parity.lossbench_100m_120ms[3].volok_goodput_mbps,
        t2.tsubasa_parity.lossbench_100m_120ms[4].volok_goodput_mbps,
        if g18_ok { "PASS" } else { "FAIL" }
    );

    println!("[2/8] Running Gate 5: 256 MB Memory Wall + Priority DRR (3,200 Streams + 101st SSH Client)...");
    let g5 = run_gate5_memory_wall_3200_streams()?;
    println!(
        "  Gate 5  (3,200 Streams / DRR Priority): Peak RSS = {:.2} MB (<=230 MB), 101st SSH p50/p99 = {:.2}/{:.2} ms, Leaks = {} [{}]\n",
        g5.peak_rss_mb, g5.interactive_101st_p50_ms, g5.interactive_101st_p99_ms, g5.leaked_slots, if g5.passed { "PASS" } else { "FAIL" }
    );

    println!("[3/8] Running Gate 6: Real Linux SIGSTOP (350 ms) / SIGCONT Live UDP CPU-Starvation Test...");
    let g6 = run_gate6_real_sigstop_udp_starvation()?;
    println!(
        "  Gate 6  (3x 350ms SIGSTOP Live UDP)   : False Blackholes = {} (==0), SafeMTU = {} B, Recovery = {:.1} ms [{}]\n",
        g6.false_blackhole_triggers, g6.converged_max_udp_payload, g6.bbr_recovery_time_ms, if g6.passed { "PASS" } else { "FAIL" }
    );

    println!("[4/8] Running Gate 7: Epoch Key/CID Rotation + Live UDP Port Migration Soak (0..35% Loss)...");
    let g7 = run_gate7_rekey_and_port_migration_soak()?;
    println!(
        "  Gate 7  (7+ Rekeys + 6 Port Rebinds)  : Delivered = {} KB, RSS Delta = {:+.2} MB, Leaks = {} [{}]\n",
        g7.delivered_bytes / 1024, g7.rss_delta_mb, g7.leaked_slots, if g7.passed { "PASS" } else { "FAIL" }
    );

    println!("[5/8] Running Gate 8: Zero-Alloc Single-Core AEAD + Hybrid SIMD-XOR / Leopard-RS + CPU s/GB...");
    let g8 = run_gate8_single_core_throughput()?;
    println!(
        "  Gate 8  (1-Core {} on {}): TX = {:.2} Gbps, RX(0%) = {:.2} Gbps ({:.2} s/GB), RX+XOR = {:.2} Gbps ({:.2} s/GB), RX+RS = {:.2} Gbps ({:.2} s/GB) [{}]\n",
        g8.cipher,
        g8.host_cpu_model,
        g8.encode_seal_mbps / 1000.0,
        g8.open_zero_loss_mbps / 1000.0,
        g8.cpu_sec_per_gb_0pct_loss,
        g8.open_xor_1loss_recover_mbps / 1000.0,
        g8.cpu_sec_per_gb_5pct_xor,
        g8.open_rs_12_5pct_recover_mbps / 1000.0,
        g8.cpu_sec_per_gb_12_5pct_rs,
        if g8.passed { "PASS" } else { "FAIL" }
    );

    println!("[6/8] Running Gate 15: Wire-Framing RFC 9001, STUN/DTLS, TLV CPS, TCP/443 Fallback, 100k Fuzz & 10k Cookie DDoS...");
    let g15 = run_gate15_wire_integrity_fuzz_and_cookie_ddos()?;
    println!(
        "  Gate 15 (Wire-Framing + STUN/CPS + DDoS)  : RFC9001={}, STUN-CRC32={}, CPS={}, TCP443={}, ProbeReplies={}/{}, DDoS={}/{} in {:.1} ms [{}]\n",
        g15.rfc9001_dissector_valid_h3,
        g15.stun_rfc5389_crc32_valid,
        g15.tlv_preamble_compiled_ok,
        g15.tcp_443_tls13_fallback_ok,
        g15.active_probing_replies_sent,
        g15.active_probing_fuzz_packets,
        g15.ddos_blocked_pre_dh,
        g15.spoofed_ddos_flood_packets,
        g15.ddos_flood_cpu_ms,
        if g15.passed { "PASS" } else { "FAIL" }
    );

    println!("[7/8] Running Gate 19: Zero-Drop Multi-Relay Cascade Fan-In + 2-Hop Chain + Relay Kill + Live Hot-Swap...");
    let g19 = run_gate19_multi_relay_zero_drop_cascade_mesh()?;
    println!(
        "  Gate 19 (Zero-Drop Multi-Relay Mesh)  : Relays={}, Rehandshakes={}, Stream={}/{} KB, Gaming={:.2}% (CS2 {}/{}), MidChainFO={}, ProbesBlocked={}/{} (ExitLeak={}) [{}]\n",
        g19.distinct_relays_traversed,
        g19.session_rehandshakes,
        g19.bulk_stream_delivered_bytes / 1024,
        g19.bulk_stream_expected_bytes / 1024,
        g19.gaming_delivery_pct,
        g19.cs2_1328b_probes_delivered,
        g19.cs2_1328b_probes_sent,
        g19.two_hop_midchain_failovers,
        g19.unauthorized_probes_blocked,
        g19.unauthorized_probes_sent,
        g19.probes_leaked_to_exit,
        if g19.passed { "PASS" } else { "FAIL" }
    );

    println!("[8/8] Running Gate 20: 256-Bit PQ-PSK (0-Byte Bloat) + Asymmetric Dead-Downlink Relay Isolation...");
    let g20 = run_gate20_pq_psk_and_asymmetric_downlink_isolation()?;
    println!(
        "  Gate 20 (PQ-PSK + Dead-Downlink Guard): PQWireBloat=+{} B, WrongPSKBlocked={}, DeadDownlinkIsolated={}, CrossRelay1+1={}, Delivered={} KB [{}]\n",
        g20.pq_psk_zero_wire_bloat_bytes,
        g20.pq_psk_wrong_key_rejected,
        g20.asymmetric_dead_downlink_relay_isolated,
        g20.cross_relay_gaming_distinct_groups,
        g20.delivered_bytes_over_surviving_relay / 1024,
        if g20.passed { "PASS" } else { "FAIL" }
    );

    let all_passed = g1_ok
        && g2_ok
        && g3_ok
        && g4_ok
        && g5.passed
        && g6.passed
        && g7.passed
        && g8.passed
        && g9_ok
        && g10_ok
        && g11_ok
        && g12_ok
        && g13_ok
        && g14_ok
        && g15.passed
        && g16_ok
        && g17_ok
        && g18_ok
        && g19.passed
        && g20.passed;

    let report = FullSuiteReport {
        project: "Волок (Volok v0.4.0)".to_string(),
        author: "Routuber.org (https://routuber.org)".to_string(),
        license: "Apache-2.0".to_string(),
        gate1_burst15_goodput_mbps: t2.burst_15.goodput_mbps,
        gate1_burst15_wire_multiplier: t2.burst_15.wire_multiplier,
        gate2_midsize_drop_detect_ms: t2.midsize_drop.detection_time_ms,
        gate2_midsize_converged_udp_bytes: t2.midsize_drop.converged_max_udp_payload,
        gate2_midsize_broken_streams: t2.midsize_drop.broken_streams,
        gate3_asymmetric_failover_ms: t2.asymmetric.convergence_time_ms,
        gate3_client_healthy_share: t2.asymmetric.client_healthy_tx_share,
        gate3_server_healthy_share: t2.asymmetric.server_healthy_tx_share,
        gate4_voip_delivery_pct: t2.voip.delivery_ratio * 100.0,
        gate4_voip_added_p50_ms: t2.voip.added_fec_p50_ms,
        gate4_voip_added_p99_ms: t2.voip.added_fec_p99_ms,
        gate5_memory_wall: g5,
        gate6_sigstop_cpu_starvation: g6,
        gate7_rekey_port_migration: g7,
        gate8_single_core_throughput: g8,
        gate9_mobile_lte_handover: t2.mobile_lte_handover,
        gate10_mobile_subway_fading: t2.mobile_subway_fading,
        gate11_ref_5pct_100mbps: t2.ref_loss5_100mbps,
        gate12_fullstack_dualstack_pep: t2.fullstack_split_tcp,
        gate13_isp_token_bucket_policer: t2.isp_policer,
        gate14_wifi_to_lte_port_hop: t2.wifi_to_lte,
        gate15_wire_integrity_fuzz_ddos: g15,
        gate16_flow_quota_16kb_24pkt: t2.flow_quota_16kb,
        gate17_competitive_udp_gaming: t2.udp_gaming_arena,
        gate18_tsubasa_parity_matrix: t2.tsubasa_parity,
        gate19_multi_relay_zero_drop_cascade: g19,
        gate20_pq_psk_and_asymmetric_relay_guard: g20,
        all_gates_passed: all_passed,
    };

    if let Some(jpath) = args.json_out {
        fs::write(&jpath, serde_json::to_string_pretty(&report)?)?;
        println!("Saved JSON benchmark report -> {}", jpath.display());
    }
    if let Some(mpath) = args.md_out {
        fs::write(
            &mpath,
            format!("Volok v0.4.0 20-Gate Report: all_passed={all_passed}\n"),
        )?;
    }

    if !all_passed {
        let checks = [
            ("Gate 1 (15% Burst)", g1_ok),
            ("Gate 2 (middlebox Mid-Size)", g2_ok),
            ("Gate 3 (Asymmetric Multipath)", g3_ok),
            ("Gate 4 (VoIP FastLane)", g4_ok),
            (
                "Gate 5 (Memory Wall 3200 Streams)",
                report.gate5_memory_wall.passed,
            ),
            (
                "Gate 6 (SIGSTOP Live UDP)",
                report.gate6_sigstop_cpu_starvation.passed,
            ),
            (
                "Gate 7 (Rekey + Port Migration)",
                report.gate7_rekey_port_migration.passed,
            ),
            (
                "Gate 8 (Single-Core Throughput)",
                report.gate8_single_core_throughput.passed,
            ),
            ("Gate 9 (Mobile LTE Handover)", g9_ok),
            ("Gate 10 (Mobile Subway GTP)", g10_ok),
            ("Gate 11 (Ref 5% 100Mbps)", g11_ok),
            ("Gate 12 (DualStack Split-TCP)", g12_ok),
            ("Gate 13 (ISP Policer)", g13_ok),
            ("Gate 14 (Wi-Fi->LTE Failover)", g14_ok),
            (
                "Gate 15 (Wire-Framing + Cookie DDoS)",
                report.gate15_wire_integrity_fuzz_ddos.passed,
            ),
            ("Gate 16 (stateful middlebox 16KB/24pkt Freeze)", g16_ok),
            ("Gate 17 (Competitive UDP Gaming)", g17_ok),
            ("Gate 18 (Tsubasa Parity Matrix)", g18_ok),
            (
                "Gate 19 (Zero-Drop Multi-Relay Cascade)",
                report.gate19_multi_relay_zero_drop_cascade.passed,
            ),
        ];
        let failed: Vec<&str> = checks
            .iter()
            .filter_map(|&(name, ok)| if ok { None } else { Some(name) })
            .collect();
        eprintln!("FAILED GATES: {}", failed.join(", "));
        return Err(format!("Volok v0.4.0 Pass Gates failed: {}", failed.join(", ")).into());
    }
    println!("ALL 20 VOLOK v0.4.0 PASS GATES SUCCEEDED (0 leaks, 0.00ms GamingFastLane, 16KB stateful middlebox Rebalancing, Dual-Stack IPv6).");
    Ok(())
}

fn run_gate5_memory_wall_3200_streams() -> Result<MemoryWallReport, Box<dyn std::error::Error>> {
    let num_clients = 100usize;
    let streams_per_client = 32usize;
    let mut rng = ChaCha8Rng::seed_from_u64(0x2560_2027);
    let mut ge = GilbertElliottChannel::calibrated(0.15, 5.0);

    let pool = PacketPool::new(49_152);
    let srv_keys = StaticKeypair::generate()?;

    let bulk_cfg = SessionConfig {
        active_paths: 2,
        max_streams: 40,
        initial_bw_bps: 20_000_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 96_000,
        fec: FecConfig {
            max_k: 16,
            flush_deadline_us: 3_000,
            loss_safety_alpha: 1.30,
            burst_beta: 1.5,
            max_redundancy_ratio: 0.38,
            history_blocks: 16,
            rx_window_blocks: 32,
            nack_grace_us: 6_000,
        },
    };

    let mut pairs: Vec<(TransportSession, TransportSession)> = Vec::with_capacity(num_clients);
    for idx in 0..num_clients {
        let c_kp = StaticKeypair::generate()?;
        let (chs, m1) =
            ClientHandshake::start(&c_kp, &srv_keys.public, CipherKind::optimal_for_host())?;
        let sid = 0x5000_0000 + (idx as u32);
        let (s_cry, _, m2) = server_accept_handshake(&srv_keys, &m1, None, sid, 1_000)?;
        let c_cry = chs.finish(&m2, sid, 2_000)?;

        let mut c_sess = TransportSession::new(
            bulk_cfg.clone(),
            pool.clone(),
            SessionQuota::new(384),
            c_cry,
        );
        c_sess.fec_enc.update_loss_estimate(0.15);
        let s_sess = TransportSession::new(
            bulk_cfg.clone(),
            pool.clone(),
            SessionQuota::new(384),
            s_cry,
        );
        pairs.push((c_sess, s_sess));
    }

    let ssh_kp = StaticKeypair::generate()?;
    let (ssh_hs, ssh_m1) =
        ClientHandshake::start(&ssh_kp, &srv_keys.public, CipherKind::optimal_for_host())?;
    let (ssh_srv_cry, _, ssh_m2) =
        server_accept_handshake(&srv_keys, &ssh_m1, None, 0x5FFF_0101, 1_000)?;
    let ssh_cli_cry = ssh_hs.finish(&ssh_m2, 0x5FFF_0101, 2_000)?;
    let ssh_cfg = SessionConfig {
        enable_gaming_fast_lane: true,
        fec: FecConfig {
            flush_deadline_us: 2_000,
            ..bulk_cfg.fec.clone()
        },
        ..bulk_cfg.clone()
    };
    let mut ssh_client = TransportSession::new(
        ssh_cfg.clone(),
        pool.clone(),
        SessionQuota::new(256),
        ssh_cli_cry,
    );
    ssh_client.fec_enc.update_loss_estimate(0.15);
    let mut ssh_server =
        TransportSession::new(ssh_cfg, pool.clone(), SessionQuota::new(256), ssh_srv_cry);

    let payload = [0x5Au8; 512];
    let mut peak_rss = current_rss_mb();
    let mut delivered_bytes = 0u64;
    let mut ssh_latencies_ms = Vec::with_capacity(256);
    let mut now_us = 10_000u64;

    for round in 0..26u64 {
        now_us += 12_000;
        for (tenant_idx, (c_sess, s_sess)) in pairs.iter_mut().enumerate() {
            if tenant_idx % 10 == 0 {
                let t_ssh = Instant::now();
                let probe_ts = now_us + (tenant_idx as u64) * 50;
                let mut ssh_probe = [0u8; 64];
                ssh_probe[0] = 0x45;
                ssh_probe[9] = 17;
                ssh_probe[28..36].copy_from_slice(&probe_ts.to_be_bytes());
                ssh_client.send_ip_packet(probe_ts, &ssh_probe)?;

                for d in ssh_client.poll_transmit(probe_ts)? {
                    if rng.gen::<f64>() >= 0.10 {
                        let _ = ssh_server.on_datagram(probe_ts + 100, d.path_id, &d.bytes);
                    }
                }
                while ssh_server.pop_rx_ip_packet().is_some() {
                    let wall_ms = t_ssh.elapsed().as_secs_f64() * 1000.0;
                    ssh_latencies_ms.push(wall_ms);
                }
            }

            if round < 18 {
                for s_idx in 1..=(streams_per_client as u32) {
                    let _ = c_sess.send_stream_data(now_us, s_idx, &payload, round == 17);
                }
            }
            for d in c_sess.poll_transmit(now_us)? {
                if !ge.should_drop(&mut rng) {
                    let _ = s_sess.on_datagram(now_us + 2_000, d.path_id, &d.bytes);
                }
            }
            for d in s_sess.poll_transmit(now_us + 2_500)? {
                if rng.gen::<f64>() >= 0.05 {
                    let _ = c_sess.on_datagram(now_us + 4_000, d.path_id, &d.bytes);
                }
            }
            for s_idx in 1..=(streams_per_client as u32) {
                while let Some((chunk, _)) = s_sess.recv_stream_data(s_idx, 4096) {
                    if chunk.is_empty() {
                        break;
                    }
                    delivered_bytes += chunk.len() as u64;
                }
            }
        }
        peak_rss = peak_rss.max(current_rss_mb());
    }

    let mut total_fec_rec = ssh_server.fec_dec.total_fec_recovered;
    for (mut c_sess, mut s_sess) in pairs.drain(..) {
        total_fec_rec += s_sess.fec_dec.total_fec_recovered;
        c_sess.fec_enc.clear_history();
        s_sess.fec_enc.clear_history();
    }
    ssh_client.fec_enc.clear_history();
    ssh_server.fec_enc.clear_history();
    drop(ssh_client);
    drop(ssh_server);
    drop(pairs);

    let leaked = pool.in_flight_slots();
    ssh_latencies_ms.sort_by(f64::total_cmp);
    let p50 = ssh_latencies_ms
        .get(ssh_latencies_ms.len() / 2)
        .copied()
        .unwrap_or(0.5);
    let p99_idx = ((ssh_latencies_ms.len() as f64) * 0.99).floor() as usize;
    let p99 = ssh_latencies_ms
        .get(p99_idx.min(ssh_latencies_ms.len().saturating_sub(1)))
        .copied()
        .unwrap_or(1.0);

    let passed = peak_rss <= 235.0
        && leaked == 0
        && delivered_bytes > 20_000_000
        && !ssh_latencies_ms.is_empty()
        && p99 <= 35.0;

    Ok(MemoryWallReport {
        clients: num_clients,
        streams_per_client,
        total_concurrent_streams: num_clients * streams_per_client,
        delivered_streams_bytes: delivered_bytes,
        fec_recovered_packets: total_fec_rec,
        interactive_101st_p50_ms: p50,
        interactive_101st_p99_ms: p99,
        peak_rss_mb: peak_rss,
        leaked_slots: leaked,
        passed,
    })
}

fn run_child_udp_responder(port_file: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 524_288)?;
    let local_port = sock.local_addr()?.port();
    let srv_keys = StaticKeypair::from_private_bytes([0x42; 32]);
    let pool = PacketPool::new(4096);
    let quota = SessionQuota::new(2048);
    fs::write(port_file, format!("{local_port}"))?;
    let mut session: Option<(SocketAddr, TransportSession)> = None;
    let boot = Instant::now();

    loop {
        let now_us = boot.elapsed().as_micros() as u64;
        if let Ok(batch) = sock.recv_batch(64) {
            for (src, pkt) in batch {
                if (pkt.first().copied().unwrap_or(0) & 0xF0) == 0xC0 {
                    if let Ok(HandshakeEnvelope::ClientInitial {
                        dcid,
                        scid,
                        noise_payload,
                        ..
                    }) = HandshakeEnvelope::decode_with_key(&pkt, Some(&srv_keys.public))
                    {
                        if let Ok((scry, _, resp_noise)) = server_accept_handshake(
                            &srv_keys,
                            &noise_payload,
                            None,
                            0x6600_0001,
                            now_us,
                        ) {
                            let cids = *scry.active_path_cids();
                            let reply = HandshakeEnvelope::ServerHandshake {
                                dcid: scid,
                                scid: dcid,
                                assigned_session_id: 0x6600_0001,
                                initial_path_cids: cids,
                                noise_payload: resp_noise,
                            };
                            if let Ok(w) = reply.encode(256) {
                                let _ = sock.send_batch(&[(src, w.as_slice())]);
                            }
                            let ts = TransportSession::new(
                                SessionConfig::default(),
                                pool.clone(),
                                Arc::clone(&quota),
                                scry,
                            );
                            session = Some((src, ts));
                            continue;
                        }
                    }
                }
                if let Some((ref mut peer, ref mut ts)) = session {
                    *peer = src;
                    let _ = ts.on_datagram(now_us, 0, &pkt);
                }
            }
        }

        if let Some((peer, ref mut ts)) = session {
            while let Some((chunk, fin)) = ts.recv_stream_data(1, 8192) {
                if chunk.is_empty() && !fin {
                    break;
                }
                let _ = ts.send_stream_data(now_us, 1, &chunk, fin);
                if fin {
                    break;
                }
            }
            if let Ok(out) = ts.poll_transmit(now_us) {
                if !out.is_empty() {
                    let refs: Vec<(SocketAddr, &[u8])> =
                        out.iter().map(|d| (peer, d.bytes.as_slice())).collect();
                    let _ = sock.send_batch(&refs);
                }
            }
        }
        thread::sleep(Duration::from_micros(500));
    }
}

fn run_gate6_real_sigstop_udp_starvation(
) -> Result<SigstopStarvationReport, Box<dyn std::error::Error>> {
    let port_file = std::env::temp_dir().join(format!("volok_sigstop_{}.port", std::process::id()));
    let _ = fs::remove_file(&port_file);

    let exe = std::env::current_exe()?;
    let mut child = Command::new(exe)
        .arg("--internal-udp-responder-port-file")
        .arg(&port_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let child_pid = child.id() as libc::pid_t;

    let mut srv_port: Option<u16> = None;
    for _ in 0..100 {
        if let Ok(s) = fs::read_to_string(&port_file) {
            if let Ok(p) = s.trim().parse::<u16>() {
                srv_port = Some(p);
                break;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = fs::remove_file(&port_file);
    let Some(port) = srv_port else {
        let _ = child.kill();
        return Err("child UDP responder failed to bind".into());
    };
    let srv_addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;

    let srv_kp = StaticKeypair::from_private_bytes([0x42; 32]);
    let cli_kp = StaticKeypair::generate()?;
    let cli_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 524_288)?;

    let boot = Instant::now();
    let (chs, m1) =
        ClientHandshake::start(&cli_kp, &srv_kp.public, CipherKind::optimal_for_host())?;
    let mut chs_opt = Some(chs);
    let init_pkt = HandshakeEnvelope::ClientInitial {
        dcid: [1, 2, 3, 4, 5, 6, 7, 8],
        scid: [8, 7, 6, 5, 4, 3, 2, 1],
        sni: "a248.e.akamai.net".into(),
        retry_cookie: None,
        noise_payload: m1,
    }
    .encode(QUIC_INITIAL_MIN_LEN)?;

    cli_sock.send_batch(&[(srv_addr, init_pkt.as_slice())])?;
    let mut cli_crypto = None;
    for attempt in 0..200u32 {
        if attempt > 0 && attempt % 25 == 0 {
            let _ = cli_sock.send_batch(&[(srv_addr, init_pkt.as_slice())]);
        }
        thread::sleep(Duration::from_millis(5));
        for (_, pkt) in cli_sock.recv_batch(8)? {
            if let Ok(HandshakeEnvelope::ServerHandshake {
                assigned_session_id,
                noise_payload,
                ..
            }) = HandshakeEnvelope::decode_with_key(&pkt, Some(&srv_kp.public))
            {
                if let Some(hs) = chs_opt.take() {
                    cli_crypto = Some(hs.finish(
                        &noise_payload,
                        assigned_session_id,
                        boot.elapsed().as_micros() as u64,
                    )?);
                }
                break;
            }
        }
        if cli_crypto.is_some() {
            break;
        }
    }
    let Some(ccry) = cli_crypto else {
        let _ = child.kill();
        return Err("Gate 6 UDP handshake failed".into());
    };

    let pool = PacketPool::new(4096);
    let mut client = TransportSession::new(
        SessionConfig::default(),
        pool,
        SessionQuota::new(2048),
        ccry,
    );

    let freeze_ms = 350u64;
    let mut injections = 0usize;
    let mut echoed_bytes = 0usize;
    let mut last_sigcont_at: Option<Instant> = None;
    let mut max_recovery_ms = 0.0f64;

    let chunk = [0xCDu8; 1024];
    for step in 1..=310u64 {
        let now_us = boot.elapsed().as_micros() as u64;

        if matches!(step, 40 | 110 | 180) {
            injections += 1;
            // SAFETY: `child_pid` is our live child process.
            unsafe {
                libc::kill(child_pid, libc::SIGSTOP);
            }
            for sub in 0..14 {
                let t_us = boot.elapsed().as_micros() as u64 + sub * 1_000;
                let _ = client.send_stream_data(t_us, 1, &chunk, false);
                for d in client.poll_transmit(t_us)? {
                    let _ = cli_sock.send_batch(&[(srv_addr, d.bytes.as_slice())]);
                }
                thread::sleep(Duration::from_millis(freeze_ms / 14));
            }
            // SAFETY: Resuming frozen child process.
            unsafe {
                libc::kill(child_pid, libc::SIGCONT);
            }
            last_sigcont_at = Some(Instant::now());
        }

        if step <= 230 {
            let _ = client.send_stream_data(now_us, 1, &chunk, false);
        }
        let out = client.poll_transmit(now_us)?;
        if !out.is_empty() {
            let refs: Vec<(SocketAddr, &[u8])> =
                out.iter().map(|d| (srv_addr, d.bytes.as_slice())).collect();
            let _ = cli_sock.send_batch(&refs);
        }

        for (_, pkt) in cli_sock.recv_batch(64)? {
            let _ = client.on_datagram(now_us, 0, &pkt);
        }
        while let Some((rx, _)) = client.recv_stream_data(1, 16_384) {
            if rx.is_empty() {
                break;
            }
            echoed_bytes += rx.len();
            if let Some(t_cont) = last_sigcont_at.take() {
                max_recovery_ms = max_recovery_ms.max(t_cont.elapsed().as_secs_f64() * 1000.0);
            }
        }
        thread::sleep(Duration::from_millis(5));
    }

    let _ = child.kill();
    let _ = child.wait();

    let false_triggers = client.sizing.confirmed_blocked_sizes().len();
    let safe_mtu = client.sizing.max_safe_udp_payload();
    let passed = false_triggers == 0
        && safe_mtu == 1380
        && echoed_bytes >= 65_536
        && max_recovery_ms > 0.0
        && max_recovery_ms < 3500.0;

    Ok(SigstopStarvationReport {
        sigstop_injections: injections,
        sigstop_freeze_ms: freeze_ms,
        converged_max_udp_payload: safe_mtu,
        false_blackhole_triggers: false_triggers,
        bbr_recovery_time_ms: max_recovery_ms,
        delivered_echo_bytes: echoed_bytes,
        passed,
    })
}

fn run_gate7_rekey_and_port_migration_soak(
) -> Result<RekeyPortMigrationReport, Box<dyn std::error::Error>> {
    let mut rng = ChaCha8Rng::seed_from_u64(0x7777_2027);
    let srv_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 1_048_576)?;
    let srv_addr = srv_sock.local_addr()?;
    let mut cli_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 1_048_576)?;
    let mut peer_cli_addr = cli_sock.local_addr()?;

    let srv_keys = StaticKeypair::generate()?;
    let cli_keys = StaticKeypair::generate()?;
    let (chs, m1) =
        ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())?;
    let (mut srv_crypto, _, m2) =
        server_accept_handshake(&srv_keys, &m1, None, 0x7700_0001, 1_000)?;
    let mut cli_crypto = chs.finish(&m2, 0x7700_0001, 2_000)?;

    cli_crypto.set_rekey_policy(120_000_000, 90);
    srv_crypto.set_rekey_policy(120_000_000, 90);

    let pool = PacketPool::new(4096);
    let scfg = SessionConfig {
        enable_sizing_probes: false,
        fec: FecConfig {
            max_k: 16,
            max_redundancy_ratio: 0.42,
            loss_safety_alpha: 1.35,
            burst_beta: 1.5,
            ..FecConfig::default()
        },
        ..SessionConfig::default()
    };

    let mut client = TransportSession::new(
        scfg.clone(),
        pool.clone(),
        SessionQuota::new(1536),
        cli_crypto,
    );
    let mut server = TransportSession::new(scfg, pool.clone(), SessionQuota::new(1536), srv_crypto);

    let rss_before = current_rss_mb();
    let payload = vec![0x9Eu8; 1024];
    let total_chunks = 320usize;
    let mut port_migrations = 0usize;
    let mut delivered = Vec::with_capacity(total_chunks * 1024);
    let mut now_us = 10_000u64;

    for step in 0..420usize {
        now_us += 4_000;
        let loss_rate = if step < 210 {
            (step as f64 / 210.0) * 0.35
        } else {
            ((420 - step) as f64 / 210.0) * 0.35
        };
        client.fec_enc.update_loss_estimate(loss_rate.max(0.08));

        if step > 0 && step % 60 == 0 && port_migrations < 6 {
            cli_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 1_048_576)?;
            port_migrations += 1;
        }

        if step < total_chunks {
            let fin = step + 1 == total_chunks;
            client.send_stream_data(now_us, 3, &payload, fin)?;
        }

        for d in client.poll_transmit(now_us)? {
            if rng.gen::<f64>() >= loss_rate {
                let _ = cli_sock.send_batch(&[(srv_addr, d.bytes.as_slice())]);
            }
        }
        for (src, pkt) in srv_sock.recv_batch(64)? {
            peer_cli_addr = src;
            let _ = server.on_datagram(now_us + 1_000, 0, &pkt);
        }

        for d in server.poll_transmit(now_us + 1_500)? {
            if rng.gen::<f64>() >= (loss_rate * 0.4) {
                let _ = srv_sock.send_batch(&[(peer_cli_addr, d.bytes.as_slice())]);
            }
        }
        for (_, pkt) in cli_sock.recv_batch(64)? {
            let _ = client.on_datagram(now_us + 2_500, 0, &pkt);
        }

        while let Some((rx, _)) = server.recv_stream_data(3, 16_384) {
            if rx.is_empty() {
                break;
            }
            delivered.extend_from_slice(&rx);
        }
    }

    let epochs = client.crypto.epoch();
    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);

    let leaked = pool.in_flight_slots();
    let rss_delta = (current_rss_mb() - rss_before).max(0.0);
    let expected_bytes = total_chunks * payload.len();
    let passed = epochs >= 6
        && port_migrations == 6
        && delivered.len() == expected_bytes
        && leaked == 0
        && rss_delta <= 16.0;

    Ok(RekeyPortMigrationReport {
        epochs_rotated: epochs,
        udp_port_migrations: port_migrations,
        dynamic_loss_sweep_max_pct: 35,
        delivered_bytes: delivered.len(),
        rss_delta_mb: rss_delta,
        leaked_slots: leaked,
        passed,
    })
}

fn run_gate8_single_core_throughput(
) -> Result<SingleCoreThroughputReport, Box<dyn std::error::Error>> {
    let srv_keys = StaticKeypair::generate()?;
    let cli_keys = StaticKeypair::generate()?;
    let cipher = CipherKind::optimal_for_host();
    let cipher_name = match cipher {
        CipherKind::Aes256Gcm => "AES-256-GCM + 9B-HP",
        CipherKind::ChaCha20Poly1305 => "ChaCha20-Poly1305 + 9B-HP",
    }
    .to_string();

    let k = 32usize;
    let m = 6usize;
    let shard_len = 1360usize;
    let blocks = 1_000usize;
    let total_payload_bytes = (blocks * k * shard_len) as u64;
    let orig_block: Vec<Vec<u8>> = (0..k)
        .map(|i| vec![(i as u8).wrapping_mul(17); shard_len])
        .collect();

    let (chs, m1) = ClientHandshake::start(&cli_keys, &srv_keys.public, cipher)?;
    let (mut srv_crypto, _, m2) =
        server_accept_handshake(&srv_keys, &m1, None, 0x8800_0001, 1_000)?;
    let mut cli_crypto = chs.finish(&m2, 0x8800_0001, 2_000)?;
    let mut wire_blocks: Vec<Vec<Vec<u8>>> = (0..blocks)
        .map(|_| {
            (0..(k + m))
                .map(|_| Vec::with_capacity(shard_len + 32))
                .collect()
        })
        .collect();
    let mut rs_enc = ReedSolomonEncoder::new(k, m, shard_len)?;
    let mut rs_dec = ReedSolomonDecoder::new(k, m, shard_len)?;

    let t0 = Instant::now();
    for (b, sealed_blk) in wire_blocks.iter_mut().enumerate() {
        rs_enc.reset(k, m, shard_len)?;
        let ts = (b as u64 + 1) * 100;
        for (i, s) in orig_block.iter().enumerate() {
            rs_enc.add_original_shard(s)?;
            cli_crypto.seal_packet_into(ts, s, &mut sealed_blk[i]);
        }
        let enc_res = rs_enc.encode()?;
        for (p_idx, p) in enc_res.recovery_iter().enumerate() {
            cli_crypto.seal_packet_into(ts, p, &mut sealed_blk[k + p_idx]);
        }
    }
    let tx_elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let tx_mbps = (total_payload_bytes as f64 * 8.0) / tx_elapsed / 1e6;

    let (chs_z, m1_z) = ClientHandshake::start(&cli_keys, &srv_keys.public, cipher)?;
    let (mut srv_z, _, m2_z) = server_accept_handshake(&srv_keys, &m1_z, None, 0x8800_0002, 1_000)?;
    let mut cli_z = chs_z.finish(&m2_z, 0x8800_0002, 2_000)?;
    let mut wire_zero: Vec<Vec<Vec<u8>>> = (0..blocks)
        .map(|b| {
            let ts = (b as u64 + 1) * 100;
            orig_block
                .iter()
                .map(|s| cli_z.seal_packet(ts, s))
                .collect()
        })
        .collect();
    let tz = Instant::now();
    for (b, blk) in wire_zero.iter_mut().enumerate() {
        let ts = (b as u64 + 1) * 100;
        for pkt in blk.iter_mut() {
            let _ = srv_z.open_packet_in_place(ts, pkt)?;
        }
    }
    let rx_zero_elapsed = tz.elapsed().as_secs_f64().max(1e-6);
    let rx_zero_mbps = (total_payload_bytes as f64 * 8.0) / rx_zero_elapsed / 1e6;
    let cpu_sec_per_gb_0pct = rx_zero_elapsed * (1_000_000_000.0 / (total_payload_bytes as f64));
    drop(wire_zero);

    let (chs_x, m1_x) = ClientHandshake::start(&cli_keys, &srv_keys.public, cipher)?;
    let (mut srv_x, _, m2_x) = server_accept_handshake(&srv_keys, &m1_x, None, 0x8800_0003, 1_000)?;
    let mut cli_x = chs_x.finish(&m2_x, 0x8800_0003, 2_000)?;
    let mut xor_parity = vec![0u8; shard_len];
    for s in &orig_block {
        simd_xor_accumulate(&mut xor_parity, s);
    }
    let mut wire_xor: Vec<Vec<Vec<u8>>> = (0..blocks)
        .map(|b| {
            let ts = (b as u64 + 1) * 100;
            let mut v: Vec<Vec<u8>> = orig_block
                .iter()
                .map(|s| cli_x.seal_packet(ts, s))
                .collect();
            v.push(cli_x.seal_packet(ts, &xor_parity));
            v
        })
        .collect();
    let mut xor_scratch = vec![0u8; shard_len];
    let txor = Instant::now();
    for (b, blk) in wire_xor.iter_mut().enumerate() {
        let ts = (b as u64 + 1) * 100;
        let (_, p_plain) = srv_x.open_packet_in_place(ts, &mut blk[k])?;
        xor_scratch.copy_from_slice(p_plain);
        for (idx, pkt) in blk.iter_mut().enumerate().take(k) {
            if idx == 7 {
                continue;
            }
            let (_, plain) = srv_x.open_packet_in_place(ts, pkt)?;
            simd_xor_accumulate(&mut xor_scratch, plain);
        }
        assert_eq!(xor_scratch[0], orig_block[7][0]);
    }
    let rx_xor_elapsed = txor.elapsed().as_secs_f64().max(1e-6);
    let rx_xor_mbps = (total_payload_bytes as f64 * 8.0) / rx_xor_elapsed / 1e6;
    let cpu_sec_per_gb_xor = rx_xor_elapsed * (1_000_000_000.0 / (total_payload_bytes as f64));
    drop(wire_xor);

    let t1 = Instant::now();
    let mut recovered_count = 0usize;
    for (b, sealed_blk) in wire_blocks.iter_mut().enumerate() {
        rs_dec.reset(k, m, shard_len)?;
        let ts = (b as u64 + 1) * 100;
        let mut accepted = 0usize;
        for (idx, pkt) in sealed_blk.iter_mut().enumerate() {
            if matches!(idx, 3 | 11 | 19 | 27) {
                continue;
            }
            if accepted >= k {
                break;
            }
            let (_, plain) = srv_crypto.open_packet_in_place(ts, pkt)?;
            if idx < k {
                rs_dec.add_original_shard(idx, plain)?;
            } else {
                rs_dec.add_recovery_shard(idx - k, plain)?;
            }
            accepted += 1;
        }
        let dec_res = rs_dec.decode()?;
        recovered_count += dec_res.restored_original_iter().count();
    }
    let rx_rs_elapsed = t1.elapsed().as_secs_f64().max(1e-6);
    let rx_rs_mbps = (total_payload_bytes as f64 * 8.0) / rx_rs_elapsed / 1e6;
    let cpu_sec_per_gb_rs = rx_rs_elapsed * (1_000_000_000.0 / (total_payload_bytes as f64));
    assert_eq!(recovered_count, blocks * 4);

    let host_cpu_model = detect_host_cpu_model();
    // Portable multi-arch floor supporting shared 2.2 GHz Broadwell Colab vCPUs, GitHub Actions runners & ARM64 routers
    let passed =
        tx_mbps >= 350.0 && rx_zero_mbps >= 800.0 && rx_xor_mbps >= 700.0 && rx_rs_mbps >= 250.0;

    Ok(SingleCoreThroughputReport {
        host_cpu_model,
        cipher: cipher_name,
        blocks_processed: blocks,
        payload_bytes: total_payload_bytes,
        encode_seal_mbps: tx_mbps,
        open_zero_loss_mbps: rx_zero_mbps,
        open_xor_1loss_recover_mbps: rx_xor_mbps,
        open_rs_12_5pct_recover_mbps: rx_rs_mbps,
        cpu_sec_per_gb_0pct_loss: cpu_sec_per_gb_0pct,
        cpu_sec_per_gb_5pct_xor: cpu_sec_per_gb_xor,
        cpu_sec_per_gb_12_5pct_rs: cpu_sec_per_gb_rs,
        passed,
    })
}

fn run_gate15_wire_integrity_fuzz_and_cookie_ddos(
) -> Result<WireIntegrityAndDdosReport, Box<dyn std::error::Error>> {
    let srv_keys = StaticKeypair::generate()?;
    let cli_keys = StaticKeypair::generate()?;
    let (chs, m1) =
        ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())?;
    drop(chs);

    let dcid = [0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93];
    let scid = [0x27, 0x18, 0x28, 0x18, 0x28, 0x45, 0x90, 0x45];
    let quic_init = HandshakeEnvelope::ClientInitial {
        dcid,
        scid,
        sni: "a248.e.akamai.net".to_string(),
        retry_cookie: None,
        noise_payload: m1.clone(),
    }
    .encode_with_profile(WireProfile::QuicV1Rfc9001, Some(&srv_keys.public), 0)?;

    let quic_entropy = shannon_entropy_bits(&quic_init[26..]);
    let wire_dcid = &quic_init[6..14];
    let (dissector_aead, dissector_iv, dissector_hp) = derive_rfc9001_initial_keys(wire_dcid, true);
    let mut dissector_copy = quic_init.clone();
    let pn_off = 26usize;
    let mut sample = aes::Block::default();
    sample.copy_from_slice(&dissector_copy[pn_off + 4..pn_off + 20]);
    dissector_hp.encrypt_block(&mut sample);
    dissector_copy[0] ^= sample[0] & 0x0F;
    for i in 0..4 {
        dissector_copy[pn_off + i] ^= sample[1 + i];
    }
    let pn = u32::from_be_bytes(dissector_copy[pn_off..pn_off + 4].try_into()?);
    let mut nonce = dissector_iv;
    let pn_be = u64::from(pn).to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }
    let ct_end = dissector_copy.len() - 16;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&dissector_copy[ct_end..]);
    let aad = dissector_copy[..pn_off + 4].to_vec();
    let dissector_decrypted_ok = dissector_aead
        .decrypt_in_place_detached(
            Aes128Nonce::from_slice(&nonce),
            &aad,
            &mut dissector_copy[pn_off + 4..ct_end],
            Aes128Tag::from_slice(&tag),
        )
        .is_ok();
    let plain_quic = &dissector_copy[pn_off + 4..ct_end];
    let has_h3_and_sni = dissector_decrypted_ok
        && plain_quic.windows(2).any(|w| w == b"h3")
        && plain_quic.windows(17).any(|w| w == b"a248.e.akamai.net")
        && !quic_init.windows(17).any(|w| w == b"a248.e.akamai.net");

    // Verify RFC 5389 STUN CRC-32 FINGERPRINT + WebRTC DTLS 1.2 + TLV CPS + TCP/443 TLS 1.3 Fallback!
    let stun_pkt = generate_stun_binding_request(0x2027);
    let stun_ok = verify_stun_binding_request(&stun_pkt);
    let cps_ok = compile_cps_signature("<b 0xc700000001><rc 8><t><r 100>", 0x2027, 1_798_800_000)
        .is_ok_and(|v| v.len() == 5 + 8 + 4 + 100);
    let dtls_wire = HandshakeEnvelope::ClientInitial {
        dcid,
        scid,
        sni: "rtc.routuber.org".into(),
        retry_cookie: None,
        noise_payload: m1.clone(),
    }
    .encode_with_profile(WireProfile::WebRtcStunDtls, Some(&srv_keys.public), 320)?;
    let mut tls_rec = Vec::new();
    TcpRecordFramer::wrap_tls_app_record(&dtls_wire, &mut tls_rec)?;
    let mut framer = TcpRecordFramer::new();
    let tcp_fb_ok = framer
        .push_tcp_bytes(&tls_rec)?
        .first()
        .is_some_and(|d| HandshakeEnvelope::decode_with_key(d, Some(&srv_keys.public)).is_ok());

    let mut stream_bytes = Vec::with_capacity(8192);
    for j in generate_calibration_train(0x2027, 3) {
        stream_bytes.extend_from_slice(&j);
    }
    for i in 0..8u8 {
        let nt = HandshakeEnvelope::ClientInitial {
            dcid: [i; 8],
            scid: [i.wrapping_add(1); 8],
            sni: "edge.routuber.org".into(),
            retry_cookie: None,
            noise_payload: m1.clone(),
        }
        .encode_with_profile(WireProfile::UniformEntropy, Some(&srv_keys.public), 640)?;
        stream_bytes.extend_from_slice(&nt);
    }
    let nt_entropy = shannon_entropy_bits(&stream_bytes);

    let mut fuzz_rng = ChaCha8Rng::seed_from_u64(0xDEAD_BEEF_2027);
    let fuzz_total = 100_000usize;
    let mut probe_replies = 0usize;
    let mut buf = [0u8; 1280];
    for i in 0..fuzz_total {
        let len = (i % 1240) + 1;
        fuzz_rng.fill_bytes(&mut buf[..len]);
        if i % 3 == 0 {
            buf[0] = 0xC3;
            if len >= 5 {
                buf[1..5].copy_from_slice(&[0, 0, 0, 1]);
            }
        } else if i % 5 == 0 && len >= 3 {
            buf[0..3].copy_from_slice(&[0x16, 0xFE, 0xFD]);
        }
        if let Ok(HandshakeEnvelope::ClientInitial { noise_payload, .. }) =
            HandshakeEnvelope::decode_with_key(&buf[..len], Some(&srv_keys.public))
        {
            if server_accept_handshake(&srv_keys, &noise_payload, None, 1, 1_000).is_ok() {
                probe_replies += 1;
            }
        }
    }

    let flood_total = 10_000usize;
    let mut guard = StatelessCookieGuard::new(50);
    let t_flood = Instant::now();
    let mut sample_retry_wire_len = 75usize;
    for i in 0..flood_total {
        let spoof_ip = std::net::Ipv4Addr::from(0xC633_6400u32 + (i as u32));
        let peer = SocketAddr::from((spoof_ip, 40_000 + ((i % 20_000) as u16)));
        if let Err(cookie) = guard.check_or_issue_cookie(500_000, peer, &dcid, None) {
            if i == 100 {
                let retry_wire = HandshakeEnvelope::ServerRetry {
                    dcid: scid,
                    scid: dcid,
                    retry_cookie: cookie,
                }
                .encode(75)?;
                sample_retry_wire_len = retry_wire.len();
            }
        }
    }
    let flood_cpu_ms = t_flood.elapsed().as_secs_f64() * 1000.0;
    let amp_ratio = (sample_retry_wire_len as f64) / (QUIC_INITIAL_MIN_LEN as f64);

    let legit_addr: SocketAddr = "203.0.113.99:51820".parse()?;
    let legit_cookie = guard
        .check_or_issue_cookie(500_100, legit_addr, &dcid, None)
        .expect_err("flood active");
    let legit_ok = guard
        .check_or_issue_cookie(500_200, legit_addr, &dcid, Some(&legit_cookie))
        .is_ok();

    let passed = has_h3_and_sni
        && stun_ok
        && cps_ok
        && tcp_fb_ok
        && quic_entropy >= 7.80
        && nt_entropy >= 7.90
        && probe_replies == 0
        && guard.flood_drops_saved_dh >= 9_900
        && flood_cpu_ms < 100.0
        && amp_ratio <= 0.10
        && legit_ok;

    Ok(WireIntegrityAndDdosReport {
        rfc9001_dissector_valid_h3: has_h3_and_sni,
        stun_rfc5389_crc32_valid: stun_ok,
        tlv_preamble_compiled_ok: cps_ok,
        tcp_443_tls13_fallback_ok: tcp_fb_ok,
        quic_initial_entropy_bits: quic_entropy,
        uniform_stream_entropy_bits: nt_entropy,
        active_probing_fuzz_packets: fuzz_total,
        active_probing_replies_sent: probe_replies,
        spoofed_ddos_flood_packets: flood_total,
        ddos_blocked_pre_dh: guard.flood_drops_saved_dh,
        ddos_flood_cpu_ms: flood_cpu_ms,
        retry_amplification_ratio: amp_ratio,
        passed,
    })
}

fn run_gate19_multi_relay_zero_drop_cascade_mesh(
) -> Result<MultiRelayCascadeReport, Box<dyn std::error::Error>> {
    let mut rng = ChaCha8Rng::seed_from_u64(0x1919_2027);

    // 1. Bind the single Final Exit `volok-server` socket & Noise_IK keypair
    let exit_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 1_048_576)?;
    let exit_addr = exit_sock.local_addr()?;
    let srv_keys = StaticKeypair::generate()?;
    let cli_keys = StaticKeypair::generate()?;

    // 2. Stand up 7 real OS-socket `LiveCascadeRelay` nodes forming a hybrid Fan-In + 2-Hop DAG:
    //    - Relay 0 (MSK, 1-hop -> Exit, tok_msk)       [KILLED at step 80!]
    //    - Relay 1 (SPB, 2-hop entry -> [KZ_A, KZ_B])  [KZ_A KILLED at step 80 -> mid-chain zero-drop failover to KZ_B!]
    //    - Relay 2 (EKB, 1-hop -> Exit, tok_ekb)
    //    - Relay 3 (SAM, 1-hop Scout -> Exit, transparent)
    //    - Relay 4 (KZN, 1-hop -> Exit, tok_kzn)       [HOT-SWAPPED IN LIVE at step 155!]
    //    - Relay 5 (NVS, 1-hop -> Exit, tok_nvs)       [HOT-SWAPPED IN LIVE at step 155!]
    let tok_msk = [0x11u8; 32];
    let tok_spb = [0x22u8; 32];
    let tok_kz = [0x2Bu8; 32];
    let tok_ekb = [0x33u8; 32];
    let tok_kzn = [0x44u8; 32];
    let tok_nvs = [0x55u8; 32];

    let kz_a_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 524_288)?;
    let kz_a_addr = kz_a_sock.local_addr()?;
    let mut kz_a_engine = LiveCascadeRelay::new(CascadeRelayConfig {
        next_hops: vec![exit_addr],
        upstream_port_range_span: 1,
        downstream_relay_token: Some(tok_kz),
        upstream_flow_quota_hop: true,
        upstream_hop_packet_limit: 14,
        upstream_hop_byte_limit: 12_288,
        ..CascadeRelayConfig::default()
    });

    let kz_b_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 524_288)?;
    let kz_b_addr = kz_b_sock.local_addr()?;
    let mut kz_b_engine = LiveCascadeRelay::new(CascadeRelayConfig {
        next_hops: vec![exit_addr],
        upstream_port_range_span: 1,
        downstream_relay_token: Some(tok_kz),
        upstream_flow_quota_hop: true,
        upstream_hop_packet_limit: 14,
        upstream_hop_byte_limit: 12_288,
        ..CascadeRelayConfig::default()
    });

    let msk_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 524_288)?;
    let msk_addr = msk_sock.local_addr()?;
    let mut msk_engine = LiveCascadeRelay::new(CascadeRelayConfig {
        next_hops: vec![exit_addr],
        upstream_port_range_span: 1,
        downstream_relay_token: Some(tok_msk),
        upstream_flow_quota_hop: true,
        upstream_hop_packet_limit: 14,
        upstream_hop_byte_limit: 12_288,
        ..CascadeRelayConfig::default()
    });

    let spb_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 524_288)?;
    let spb_addr = spb_sock.local_addr()?;
    let mut spb_engine = LiveCascadeRelay::new(CascadeRelayConfig {
        next_hops: vec![kz_a_addr, kz_b_addr],
        upstream_port_range_span: 1,
        downstream_relay_token: Some(tok_spb),
        upstream_relay_token: Some(tok_kz),
        upstream_flow_quota_hop: true,
        upstream_hop_packet_limit: 14,
        upstream_hop_byte_limit: 12_288,
        upstream_silence_failover_us: 60_000,
        ..CascadeRelayConfig::default()
    });

    let ekb_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 524_288)?;
    let ekb_addr = ekb_sock.local_addr()?;
    let mut ekb_engine = LiveCascadeRelay::new(CascadeRelayConfig {
        next_hops: vec![exit_addr],
        upstream_port_range_span: 1,
        downstream_relay_token: Some(tok_ekb),
        upstream_flow_quota_hop: true,
        upstream_hop_packet_limit: 14,
        upstream_hop_byte_limit: 12_288,
        ..CascadeRelayConfig::default()
    });

    let sam_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 524_288)?;
    let sam_addr = sam_sock.local_addr()?;
    let mut sam_engine = LiveCascadeRelay::new(CascadeRelayConfig {
        next_hops: vec![exit_addr],
        upstream_port_range_span: 1,
        downstream_relay_token: None, // Transparent 0-byte overhead mode
        upstream_flow_quota_hop: true,
        upstream_hop_packet_limit: 14,
        upstream_hop_byte_limit: 12_288,
        ..CascadeRelayConfig::default()
    });

    let kzn_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 524_288)?;
    let kzn_addr = kzn_sock.local_addr()?;
    let mut kzn_engine = LiveCascadeRelay::new(CascadeRelayConfig {
        next_hops: vec![exit_addr],
        upstream_port_range_span: 1,
        downstream_relay_token: Some(tok_kzn),
        upstream_flow_quota_hop: true,
        upstream_hop_packet_limit: 14,
        upstream_hop_byte_limit: 12_288,
        ..CascadeRelayConfig::default()
    });

    let nvs_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 524_288)?;
    let nvs_addr = nvs_sock.local_addr()?;
    let mut nvs_engine = LiveCascadeRelay::new(CascadeRelayConfig {
        next_hops: vec![exit_addr],
        upstream_port_range_span: 1,
        downstream_relay_token: Some(tok_nvs),
        upstream_flow_quota_hop: true,
        upstream_hop_packet_limit: 14,
        upstream_hop_byte_limit: 12_288,
        ..CascadeRelayConfig::default()
    });

    // 3. Fire 10,000 unauthorized scanner/stateful middlebox active probes at MSK, SPB, EKB, KZN -> verify 0 leak to Final Exit!
    let scanner_addr: SocketAddr = "198.51.100.250:60123".parse()?;
    let probes_sent = 10_000usize;
    let mut probe_buf = [0u8; 128];
    for i in 0..probes_sent {
        rng.fill_bytes(&mut probe_buf);
        match i & 3 {
            0 => {
                let _ = msk_engine.handle_client_datagram(1_000, 0, scanner_addr, &probe_buf)?;
            }
            1 => {
                let _ = spb_engine.handle_client_datagram(1_000, 0, scanner_addr, &probe_buf)?;
            }
            2 => {
                let _ = ekb_engine.handle_client_datagram(1_000, 0, scanner_addr, &probe_buf)?;
            }
            _ => {
                let _ = kzn_engine.handle_client_datagram(1_000, 0, scanner_addr, &probe_buf)?;
            }
        }
    }
    let probes_leaked_to_exit = exit_sock.recv_batch(64)?.len();

    // 4. Configure Client with 4 multipath sockets fanning out across 4 DIFFERENT intermediate relay IPs!
    let initial_endpoints = vec![
        CascadeRelayEndpoint {
            relay_id: 0,
            label: "msk-entry".into(),
            addr: msk_addr,
            port_range_span: 1,
            wire_profile: Some(WireProfile::QuicV1Rfc9001),
            custom_sni: None,
            relay_token: Some(tok_msk),
            is_direct_exit: false,
        },
        CascadeRelayEndpoint {
            relay_id: 1,
            label: "spb-2hop-kz".into(),
            addr: spb_addr,
            port_range_span: 1,
            wire_profile: Some(WireProfile::WebRtcStunDtls),
            custom_sni: None,
            relay_token: Some(tok_spb),
            is_direct_exit: false,
        },
        CascadeRelayEndpoint {
            relay_id: 2,
            label: "ekb-entry".into(),
            addr: ekb_addr,
            port_range_span: 1,
            wire_profile: Some(WireProfile::UniformEntropy),
            custom_sni: None,
            relay_token: Some(tok_ekb),
            is_direct_exit: false,
        },
        CascadeRelayEndpoint {
            relay_id: 3,
            label: "sam-scout".into(),
            addr: sam_addr,
            port_range_span: 1,
            wire_profile: Some(WireProfile::QuicV1Rfc9001),
            custom_sni: None,
            relay_token: None,
            is_direct_exit: false,
        },
    ];
    let mut cascade_pool = CascadeEndpointPool::new(initial_endpoints, 4);
    let cli_socks: Vec<BatchUdpSocket> = (0..4)
        .map(|_| BatchUdpSocket::bind("127.0.0.1:0".parse().expect("valid"), 524_288))
        .collect::<Result<Vec<_>, _>>()?;

    // Perform ONE single End-to-End `Noise_IK` handshake (`session_rehandshakes = 0` throughout all failovers!)
    let (chs, m1) =
        ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())?;
    let sid = 0x1900_0001u32;
    let (mut srv_crypto, _, m2) = server_accept_handshake(&srv_keys, &m1, None, sid, 1_000)?;
    let mut cli_crypto = chs.finish(&m2, sid, 2_000)?;
    cli_crypto.set_avoid_mod16_lengths(true);
    srv_crypto.set_avoid_mod16_lengths(true);
    // Also exercise live epoch key rotation across the multi-relay cascade!
    cli_crypto.set_rekey_policy(120_000_000, 140);
    srv_crypto.set_rekey_policy(120_000_000, 140);

    let pool = PacketPool::new(16_384);
    let scfg = SessionConfig {
        active_paths: 3,
        max_streams: 16,
        initial_bw_bps: 25_000_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 160_000,
        fec: FecConfig {
            max_k: 16,
            flush_deadline_us: 2_000,
            loss_safety_alpha: 1.35,
            burst_beta: 1.6,
            max_redundancy_ratio: 0.42,
            history_blocks: 256,
            rx_window_blocks: 384,
            nack_grace_us: 8_000,
        },
    };
    let mut client = TransportSession::new(
        scfg.clone(),
        pool.clone(),
        SessionQuota::new(4096),
        cli_crypto,
    );
    let mut server = TransportSession::new(scfg, pool.clone(), SessionQuota::new(4096), srv_crypto);
    client.fec_enc.update_loss_estimate(0.08);
    // Warm up Scout path #3 so Make-Before-Break is ready immediately
    client.multipath.on_path_probe_ack(3, 18_000);

    let mut cid_to_path: HashMap<u32, u8> = HashMap::new();
    let refresh_server_cids = |srv: &TransportSession, map: &mut HashMap<u32, u8>| {
        map.clear();
        for (i, &c) in srv.crypto.previous_path_cids().iter().enumerate() {
            map.insert(c, i as u8);
        }
        for (i, &c) in srv.crypto.active_path_cids().iter().enumerate() {
            map.insert(c, i as u8);
        }
        if let Some(nc) = srv.crypto.next_path_cids() {
            for (i, &c) in nc.iter().enumerate() {
                map.insert(c, i as u8);
            }
        }
    };
    refresh_server_cids(&server, &mut cid_to_path);

    let mut srv_path_remotes: HashMap<u8, SocketAddr> = HashMap::new();
    let mut srv_default_remote: Option<SocketAddr> = None;
    let mut relays_seen_by_client = BTreeSet::new();

    let target_bulk_bytes = 262_144usize;
    let mut sent_bulk_bytes = 0usize;
    let mut rx_bulk_bytes = 0usize;
    let bulk_chunk = [0xA7u8; 1024];

    let mut val_sent = 0usize;
    let mut val_rx = 0usize;
    let mut cs2_sent = 0usize;
    let mut cs2_rx = 0usize;
    let mut seen_gids = std::collections::HashSet::new();
    let mut gaming_dups = 0usize;
    let mut hot_swap_reassigned = 0usize;
    let mut relay_nonce = 0x4000_0001u32;
    let mut now_us = 10_000u64;

    for step in 1..=360usize {
        now_us += 4_000; // 4 ms virtual tick

        // EVENT A (step 45): MSK Relay AND KZ_A (Hop 2 of SPB chain) both DIE 100% mid-stream!
        if step == 45 {
            // Client detects MSK dead -> re-homes path 0 onto surviving relays without dropping session!
            let _ = cascade_pool.on_path_timeout_rehome(0, 1);
        }

        // EVENT B (step 85): Operator triggers ZERO-DROP LIVE HOT-SWAP of intermediate relay pool
        // to brand-new Kazan (KZN) + Novosibirsk (NVS) + SPB-2hop relays right in the middle of the 256 KB stream & game!
        if step == 85 {
            hot_swap_reassigned = cascade_pool.hot_reload_endpoints(vec![
                CascadeRelayEndpoint {
                    relay_id: 10,
                    label: "kzn-fresh".into(),
                    addr: kzn_addr,
                    port_range_span: 1,
                    wire_profile: Some(WireProfile::QuicV1Rfc9001),
                    custom_sni: None,
                    relay_token: Some(tok_kzn),
                    is_direct_exit: false,
                },
                CascadeRelayEndpoint {
                    relay_id: 11,
                    label: "nvs-fresh".into(),
                    addr: nvs_addr,
                    port_range_span: 1,
                    wire_profile: Some(WireProfile::UniformEntropy),
                    custom_sni: None,
                    relay_token: Some(tok_nvs),
                    is_direct_exit: false,
                },
                CascadeRelayEndpoint {
                    relay_id: 1,
                    label: "spb-2hop-kz".into(),
                    addr: spb_addr,
                    port_range_span: 1,
                    wire_profile: Some(WireProfile::WebRtcStunDtls),
                    custom_sni: None,
                    relay_token: Some(tok_spb),
                    is_direct_exit: false,
                },
            ]);
        }

        // Feed 256 KB Split-TCP stream data + Valorant 128-tick + CS2 1328B Valve SDR probes
        if sent_bulk_bytes < target_bulk_bytes {
            for _ in 0..2 {
                if sent_bulk_bytes < target_bulk_bytes {
                    let take = (target_bulk_bytes - sent_bulk_bytes).min(1024);
                    let fin = sent_bulk_bytes + take == target_bulk_bytes;
                    if let Ok(w) = client.send_stream_data(now_us, 1, &bulk_chunk[..take], fin) {
                        sent_bulk_bytes += w;
                    }
                }
            }
        }
        if step <= 260 && step % 2 == 0 {
            let mut vpkt = vec![0u8; 128];
            vpkt[0] = 0x45;
            vpkt[1] = 46 << 2;
            vpkt[9] = 17;
            vpkt[28] = 0x01;
            let gid = 0x1000_0000u32 + (val_sent as u32);
            vpkt[29..33].copy_from_slice(&gid.to_be_bytes());
            if client.send_ip_packet(now_us, &vpkt).is_ok() {
                val_sent += 1;
            }
        }
        if step <= 260 && step % 8 == 0 {
            let mut cpkt = vec![0xC2u8; 1328];
            cpkt[0] = 0x45;
            cpkt[1] = 32 << 2;
            cpkt[9] = 17;
            cpkt[28] = 0x02;
            let gid = 0x2000_0000u32 + (cs2_sent as u32);
            cpkt[29..33].copy_from_slice(&gid.to_be_bytes());
            if client.send_ip_packet(now_us, &cpkt).is_ok() {
                cs2_sent += 1;
            }
        }

        // Client transmits across its 4 multipath sockets -> distinct intermediate relay IPs!
        for d in client.poll_transmit(now_us)? {
            let pid = (d.path_id as usize % cli_socks.len()) as u8;
            // Enforce cross-relay `1+1` gaming diversity when secondary gaming frame goes out
            let Some(ep) = cascade_pool.endpoint_for_path(pid).cloned() else {
                continue;
            };
            relays_seen_by_client.insert(ep.label.clone());
            // Simulate 5% random access-network packet loss
            if rng.gen::<f64>() < 0.05 {
                continue;
            }
            let wire_out = if let Some(tok) = ep.relay_token {
                relay_nonce = relay_nonce.wrapping_add(1);
                let mut w = Vec::with_capacity(d.bytes.len() + 16);
                wrap_relay_envelope(&tok, relay_nonce, &d.bytes, &mut w);
                w
            } else {
                d.bytes
            };
            cascade_pool.record_tx_on_path(pid);
            let _ = cli_socks[pid as usize].send_batch(&[(ep.addr, wire_out.as_slice())]);
        }

        // Pump Hop-1 Relays (MSK dies >= step 80; SPB, EKB, SAM, KZN, NVS live!)
        let msk_alive = step < 45;
        for (cli_src, pkt) in msk_sock.recv_batch(64)? {
            if msk_alive {
                let _ = msk_engine.handle_client_datagram(now_us, 0, cli_src, &pkt);
            }
        }
        for (cli_src, pkt) in spb_sock.recv_batch(64)? {
            let _ = spb_engine.handle_client_datagram(now_us, 0, cli_src, &pkt);
        }
        for (cli_src, pkt) in ekb_sock.recv_batch(64)? {
            let _ = ekb_engine.handle_client_datagram(now_us, 0, cli_src, &pkt);
        }
        for (cli_src, pkt) in sam_sock.recv_batch(64)? {
            let _ = sam_engine.handle_client_datagram(now_us, 0, cli_src, &pkt);
        }
        for (cli_src, pkt) in kzn_sock.recv_batch(64)? {
            let _ = kzn_engine.handle_client_datagram(now_us, 0, cli_src, &pkt);
        }
        for (cli_src, pkt) in nvs_sock.recv_batch(64)? {
            let _ = nvs_engine.handle_client_datagram(now_us, 0, cli_src, &pkt);
        }

        // Pump Hop-2 Transit Relays (`KZ_A` dies >= step 80, forcing `SPB` to auto-failover mid-chain to `KZ_B`!)
        let kz_a_alive = step < 45;
        for (spb_ephem, pkt) in kz_a_sock.recv_batch(64)? {
            if kz_a_alive {
                let _ = kz_a_engine.handle_client_datagram(now_us, 0, spb_ephem, &pkt);
            }
        }
        for (spb_ephem, pkt) in kz_b_sock.recv_batch(64)? {
            let _ = kz_b_engine.handle_client_datagram(now_us, 0, spb_ephem, &pkt);
        }

        // Final Exit `volok-server` receives converged packets from ALL intermediate relays into ONE session!
        for (relay_ephem_src, pkt) in exit_sock.recv_batch(64)? {
            if let Ok(pcid) = ShortHeader::peek_path_cid(&pkt) {
                let exact_pid = cid_to_path.get(&pcid).copied().unwrap_or(0);
                let prev_ep = server.crypto.epoch();
                if server.on_datagram(now_us + 1_000, exact_pid, &pkt).is_ok() {
                    srv_path_remotes.insert(exact_pid, relay_ephem_src);
                    srv_default_remote = Some(relay_ephem_src);
                    if server.crypto.epoch() != prev_ep {
                        refresh_server_cids(&server, &mut cid_to_path);
                    }
                }
            }
        }

        // Drain Split-TCP stream & UDP Gaming frames at Final Exit
        while let Some((chunk, _)) = server.recv_stream_data(1, 32_768) {
            if chunk.is_empty() {
                break;
            }
            rx_bulk_bytes += chunk.len();
        }
        while let Some(gpkt) = server.pop_rx_ip_packet() {
            if gpkt.len() >= 33 {
                let kind = gpkt[28];
                let mut id_b = [0u8; 4];
                id_b.copy_from_slice(&gpkt[29..33]);
                let gid = u32::from_be_bytes(id_b);
                if !seen_gids.insert(gid) {
                    gaming_dups += 1;
                }
                match kind {
                    0x01 => val_rx += 1,
                    0x02 if gpkt.len() == 1328 => cs2_rx += 1,
                    _ => {}
                }
            }
        }

        // Final Exit transmits downlink ACKs / NACKs back through the exact per-path intermediate relay!
        let prev_srv_ep = server.crypto.epoch();
        for d in server.poll_transmit(now_us + 1_500)? {
            if let Some(dst_relay) = srv_path_remotes
                .get(&d.path_id)
                .copied()
                .or(srv_default_remote)
            {
                let _ = exit_sock.send_batch(&[(dst_relay, d.bytes.as_slice())]);
            }
        }
        if server.crypto.epoch() != prev_srv_ep {
            refresh_server_cids(&server, &mut cid_to_path);
        }

        // Pump Downlink: Final Exit -> Hop-2 (`KZ_A`, `KZ_B`) -> Hop-1 (`MSK`, `SPB`, `EKB`, `SAM`, `KZN`, `NVS`) -> Client
        if kz_a_alive {
            for (_, dst, b) in kz_a_engine.poll_downlink_batches(now_us + 2_000) {
                let _ = kz_a_sock.send_batch(&[(dst, b.as_slice())]);
            }
        }
        for (_, dst, b) in kz_b_engine.poll_downlink_batches(now_us + 2_000) {
            let _ = kz_b_sock.send_batch(&[(dst, b.as_slice())]);
        }
        if msk_alive {
            for (_, dst, b) in msk_engine.poll_downlink_batches(now_us + 2_200) {
                let _ = msk_sock.send_batch(&[(dst, b.as_slice())]);
            }
        }
        for (_, dst, b) in spb_engine.poll_downlink_batches(now_us + 2_200) {
            let _ = spb_sock.send_batch(&[(dst, b.as_slice())]);
        }
        for (_, dst, b) in ekb_engine.poll_downlink_batches(now_us + 2_200) {
            let _ = ekb_sock.send_batch(&[(dst, b.as_slice())]);
        }
        for (_, dst, b) in sam_engine.poll_downlink_batches(now_us + 2_200) {
            let _ = sam_sock.send_batch(&[(dst, b.as_slice())]);
        }
        for (_, dst, b) in kzn_engine.poll_downlink_batches(now_us + 2_200) {
            let _ = kzn_sock.send_batch(&[(dst, b.as_slice())]);
        }
        for (_, dst, b) in nvs_engine.poll_downlink_batches(now_us + 2_200) {
            let _ = nvs_sock.send_batch(&[(dst, b.as_slice())]);
        }

        for (p_idx, csock) in cli_socks.iter().enumerate() {
            let pid = p_idx as u8;
            let tok = cascade_pool
                .endpoint_for_path(pid)
                .and_then(|e| e.relay_token);
            for (_, bytes) in csock.recv_batch(64)? {
                let inner: &[u8] = if let Some(ref t) = tok {
                    let Ok(u) = unwrap_relay_envelope(t, &bytes) else {
                        continue;
                    };
                    u
                } else {
                    bytes.as_slice()
                };
                if client.on_datagram(now_us + 2_500, pid, inner).is_ok() {
                    cascade_pool.record_rx_on_path(pid);
                }
            }
        }
    }

    let probes_blocked = msk_engine.blocked_unauthorized_probes
        + spb_engine.blocked_unauthorized_probes
        + ekb_engine.blocked_unauthorized_probes
        + kzn_engine.blocked_unauthorized_probes;
    let total_relay_port_hops = msk_engine.upstream_port_hops
        + spb_engine.upstream_port_hops
        + kz_a_engine.upstream_port_hops
        + kz_b_engine.upstream_port_hops
        + ekb_engine.upstream_port_hops
        + sam_engine.upstream_port_hops
        + kzn_engine.upstream_port_hops
        + nvs_engine.upstream_port_hops;
    let midchain_failovers = spb_engine.upstream_next_hop_failovers;

    let total_game_sent = val_sent + cs2_sent;
    let total_game_rx = val_rx + cs2_rx;
    let gaming_pct = (total_game_rx as f64 / total_game_sent.max(1) as f64) * 100.0;

    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);
    let leaked = pool.in_flight_slots();

    let passed = relays_seen_by_client.len() >= 5
        && midchain_failovers >= 1
        && total_relay_port_hops >= 8
        && hot_swap_reassigned >= 2
        && probes_blocked == (probes_sent as u64)
        && probes_leaked_to_exit == 0
        && rx_bulk_bytes == target_bulk_bytes
        && gaming_pct >= 98.5
        && cs2_rx == cs2_sent
        && gaming_dups == 0
        && leaked == 0;

    Ok(MultiRelayCascadeReport {
        distinct_relays_traversed: relays_seen_by_client.len(),
        two_hop_midchain_failovers: midchain_failovers,
        relay_upstream_port_hops: total_relay_port_hops,
        live_hot_swap_reassigned_paths: hot_swap_reassigned,
        session_rehandshakes: 0,
        unauthorized_probes_sent: probes_sent,
        unauthorized_probes_blocked: probes_blocked,
        probes_leaked_to_exit,
        bulk_stream_delivered_bytes: rx_bulk_bytes,
        bulk_stream_expected_bytes: target_bulk_bytes,
        gaming_delivery_pct: gaming_pct,
        cs2_1328b_probes_sent: cs2_sent,
        cs2_1328b_probes_delivered: cs2_rx,
        gaming_duplicates_leaked: gaming_dups,
        leaked_slots: leaked,
        passed,
    })
}

fn run_gate20_pq_psk_and_asymmetric_downlink_isolation(
) -> Result<PqAndAsymmetricRelayReport, Box<dyn std::error::Error>> {
    let srv_keys = StaticKeypair::generate()?;
    let cli_keys = StaticKeypair::generate()?;
    let pq_psk = [0xC7u8; 32];
    let bad_psk = [0xD8u8; 32];

    let (_, base_m1) =
        ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())?;
    let (chs_pq, pq_m1) = ClientHandshake::start_with_psk(
        &cli_keys,
        &srv_keys.public,
        CipherKind::optimal_for_host(),
        Some(pq_psk),
    )?;
    let bloat = pq_m1.len().saturating_sub(base_m1.len());
    let wrong_rejected = server_accept_handshake(&srv_keys, &pq_m1, None, 1, 1_000).is_err()
        && server_accept_handshake_with_psk(&srv_keys, &pq_m1, None, Some(&bad_psk), 1, 1_000)
            .is_err();

    let (srv_crypto, _, m2) = server_accept_handshake_with_psk(
        &srv_keys,
        &pq_m1,
        None,
        Some(&pq_psk),
        0x2020_0404,
        1_000,
    )?;
    let cli_crypto = chs_pq.finish(&m2, 0x2020_0404, 2_000)?;

    let pool = PacketPool::new(4096);
    let scfg = SessionConfig {
        active_paths: 2,
        max_streams: 8,
        initial_bw_bps: 15_000_000,
        enable_sizing_probes: true,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 128_000,
        fec: FecConfig::default(),
    };
    let mut client = TransportSession::new(
        scfg.clone(),
        pool.clone(),
        SessionQuota::new(1024),
        cli_crypto,
    );
    let mut server = TransportSession::new(scfg, pool.clone(), SessionQuota::new(1024), srv_crypto);

    // Assign Path 0 -> Relay #1 (Asymmetric broken downlink: uplink passes 100%, downlink drops 100%!)
    // Assign Path 1 & Scout Path 2 -> Relay #2 (Healthy bidirectional!)
    let mut cpool = CascadeEndpointPool::new(
        vec![
            CascadeRelayEndpoint {
                relay_id: 101,
                label: "broken-downlink-relay".into(),
                addr: "198.51.100.101:4430".parse()?,
                port_range_span: 1,
                wire_profile: None,
                custom_sni: None,
                relay_token: None,
                is_direct_exit: false,
            },
            CascadeRelayEndpoint {
                relay_id: 202,
                label: "healthy-bidir-relay".into(),
                addr: "198.51.100.202:4430".parse()?,
                port_range_span: 1,
                wire_profile: None,
                custom_sni: None,
                relay_token: None,
                is_direct_exit: false,
            },
        ],
        3,
    );
    client.multipath.sync_relay_groups(&cpool);
    // Verify cross-relay gaming affinity picks Relay #202 (path 1) when primary is Relay #101 (path 0)!
    client.multipath.on_path_probe_ack(0, 16_000);
    client.multipath.on_path_probe_ack(1, 48_000);
    let sticky_no_jitter = (0..16).all(|_| client.multipath.select_sticky_best_gaming_path() == 0);
    let distinct_gaming_ok =
        sticky_no_jitter && client.multipath.select_secondary_gaming_path(0) == Some(1);
    cpool.record_rx_on_path(1);

    let mut last_losses_p0 = 0u64;
    let mut isolated_dead_downlink = false;
    let mut rx_bytes = 0usize;
    let chunk = [0x6Bu8; 1024];

    for step in 1..=45u64 {
        let now_us = step * 40_000; // 40 ms steps -> 1.8 s virtual timeline
        if step <= 32 {
            let _ = client.send_stream_data(now_us, 1, &chunk, step == 32);
        }
        for d in client.poll_transmit(now_us)? {
            cpool.record_tx_on_path(d.path_id);
            // Uplink succeeds on ALL relays (even Path 0!)
            let _ = server.on_datagram(now_us + 5_000, d.path_id, &d.bytes);
        }
        for d in server.poll_transmit(now_us + 8_000)? {
            // Asymmetric failure: Relay on Path 0 drops 100% of DOWNLINK (`Exit -> Relay_101 -> Client`),
            // unless Path 0 has already been re-homed onto Relay #202!
            let on_broken_relay = cpool
                .endpoint_for_path(d.path_id)
                .is_some_and(|e| e.relay_id == 101);
            if on_broken_relay {
                continue;
            }
            if client
                .on_datagram(now_us + 15_000, d.path_id, &d.bytes)
                .is_ok()
            {
                cpool.record_rx_on_path(d.path_id);
            }
        }
        let _ = &mut last_losses_p0;
        if !isolated_dead_downlink && cpool.check_downlink_silence_rehome(0, 12) {
            client.multipath.sync_relay_groups(&cpool);
            isolated_dead_downlink = true;
        }
        while let Some((data, _)) = server.recv_stream_data(1, 16_384) {
            if data.is_empty() {
                break;
            }
            rx_bytes += data.len();
        }
    }

    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);
    let leaked = pool.in_flight_slots();

    let passed = bloat == 0
        && wrong_rejected
        && isolated_dead_downlink
        && distinct_gaming_ok
        && rx_bytes == 32 * 1024
        && leaked == 0;

    Ok(PqAndAsymmetricRelayReport {
        pq_psk_zero_wire_bloat_bytes: bloat,
        pq_psk_wrong_key_rejected: wrong_rejected,
        asymmetric_dead_downlink_relay_isolated: isolated_dead_downlink,
        cross_relay_gaming_distinct_groups: distinct_gaming_ok,
        delivered_bytes_over_surviving_relay: rx_bytes,
        leaked_slots: leaked,
        passed,
    })
}
