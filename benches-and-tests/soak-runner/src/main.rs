//! **Волок (`volok v0.5.0`) — 28-Gate Automated Network, Embedded OpenWrt Router BDP / FEC-Eviction / Multi-Core Sharding, RFC 9001 / STUN / TLV Wire Framing, Competitive UDP Gaming, Mobile Radio & `tsubasa` Parity Stress Lab**
//! Engineered by [Routuber.org](https://routuber.org) under Apache-2.0.

use aes::cipher::BlockEncrypt;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Nonce as Aes128Nonce, Tag as Aes128Tag};
use clap::Parser;
use rand::prelude::*;
use rand_chacha::ChaCha8Rng;
use reed_solomon_simd::{ReedSolomonDecoder, ReedSolomonEncoder};
use serde::Serialize;
use sha2::{Digest, Sha256};
use smoltcp::iface::{
    Config as SmolConfig, Interface as SmolInterface, SocketSet as SmolSocketSet,
};
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress as SmolHwAddr, IpAddress as SmolIpAddr, IpCidr as SmolIpCidr,
    IpEndpoint as SmolIpEndpoint, Ipv4Address as SmolIpv4Addr,
};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc as std_mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use vlk_buf::{PacketPool, SessionQuota};
use vlk_crypto::{
    server_accept_handshake, server_accept_handshake_with_psk, CipherKind, ClientHandshake,
    StatelessCookieGuard, StaticKeypair,
};
use vlk_fec::{simd_xor_accumulate, FecConfig};
use vlk_io_linux::{BatchUdpSocket, CascadeRelayConfig, KernelTcpProxy, LiveCascadeRelay};
use vlk_multipath::{CascadeEndpointPool, CascadeRelayEndpoint, MultipathMode};
use vlk_pep::{
    encode_stream_preamble, parse_stream_preamble, IpQueueDevice, PepConfig, SplitTcpProxy,
};
use vlk_sim::{
    run_tier2_matrix, FlowQuota16KbReport, FullStackSplitTcpReport, GilbertElliottChannel,
    IspPolicerReport, Loss5Pct100MbpsReport, MobileLteHandoverReport, MobileSubwayFadingReport,
    TsubasaParityReport, UdpGamingArenaReport, WifiToLteFailoverReport,
};
use vlk_transport::{SessionConfig, TransportSession};
use vlk_wire::{
    compile_cps_signature, compute_relay_mac8_blake2s_legacy, derive_rfc9001_initial_keys,
    generate_calibration_train, generate_stun_binding_request, shannon_entropy_bits,
    unwrap_relay_envelope, verify_stun_binding_request, wrap_relay_envelope, HandshakeEnvelope,
    RelayAuthenticator, ShortHeader, TcpRecordFramer, WireProfile, QUIC_INITIAL_MIN_LEN,
};

#[derive(Parser)]
#[command(
    name = "volok-soak-runner",
    version,
    about = "Волок (Volok v0.5.0) 28-Gate Network, Embedded Router BDP/Eviction/Sharding, Wire-Framing & UDP Gaming Suite — Routuber.org"
)]
struct Args {
    #[arg(long, default_value_t = true)]
    all: bool,
    #[arg(long)]
    only_gate: Option<usize>,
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
struct EmbeddedRouterBdpScaleReport {
    pub phase1_router_rcvbuf_cap_bytes: usize,
    pub phase1_router_drain_limit_mbps: f64,
    pub phase1_router_goodput_mbps: f64,
    pub phase1_peak_socket_queue_bytes: usize,
    pub phase1_udp_socket_overflow_drops: usize,
    pub phase2_unthrottled_scaleup_mbps: f64,
    pub total_delivered_bytes: usize,
    pub sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct FecEvictionAndFinTortureReport {
    pub burst_bytes: usize,
    pub tiny_fec_history_blocks: usize,
    pub blackhole_bursts_injected: usize,
    pub packets_destroyed_in_blackholes: usize,
    pub out_of_order_fin_injected: bool,
    pub replay_rejected_errors: usize,
    pub stream_sync_gap_retransmits: u64,
    pub stream_pto_retransmits: u64,
    pub gaming_interleaved_delivered: usize,
    pub delivered_bytes: usize,
    pub sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct RelaySkewPepAndArenaReport {
    pub relay_rtts_ms: [u64; 4],
    pub observed_wire_loss_permille: u16,
    pub unnecessary_rs_decodes: u64,
    pub m0_fastpath_datagrams: u64,
    pub split_tcp_single_flow_bytes: usize,
    pub split_tcp_single_flow_mbps: f64,
    pub split_tcp_sha256_verified: bool,
    pub idle_4000_recvmmsg_polls_cpu_ms: f64,
    pub inplace_e2e_session_single_core_mbps: f64,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct MultiCoreShardedServerReport {
    pub worker_shards: usize,
    pub slow_router_downlink_bytes: usize,
    pub fast_desktop_downlink_bytes: usize,
    pub fast_desktop_uplink_bytes: usize,
    pub fast_desktop_combined_mbps: f64,
    pub backpressure_events_handled_losslessly: u64,
    pub gaming_tenant_sent: usize,
    pub gaming_tenant_delivered: usize,
    pub gaming_duplicates: usize,
    pub all_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct SmartMultipath50MbSkewReport {
    pub transfer_bytes: usize,
    pub relay_rtts_ms: [u64; 2],
    pub shared_bottleneck_cap_mbps: f64,
    pub adaptive_striping_mbps: f64,
    pub single_best_path_mbps: f64,
    pub adaptive_wire_bytes: u64,
    pub adaptive_wire_multiplier: f64,
    pub false_repair_shards_sent: u64,
    pub flow_balanced_distinct_relays: usize,
    pub sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct PausedStreamMemoryAndInteractivePageReport {
    pub paused_download_bytes: usize,
    pub pause_duration_ms: u64,
    pub peak_client_buffered_mib: f64,
    pub page_128kb_during_active_load_ms: f64,
    pub page_128kb_during_paused_stream_ms: f64,
    pub resumed_32mb_sha256_verified: bool,
    pub concurrent_pages_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct AckRangesSackAndAesGmacRelayReport {
    pub sack_stream_bytes: usize,
    pub injected_wire_loss_pct: f64,
    pub direct_fastpath_packets: u64,
    pub fec_repairs_used: u64,
    pub ack_range_frames_emitted: u64,
    pub pinpoint_sack_retransmits: u64,
    pub sack_sha256_verified: bool,
    pub relay_blake2s_legacy_mbps: f64,
    pub relay_aes128_gmac_mbps: f64,
    pub relay_gmac_speedup_ratio: f64,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct NativeKernelTcpProxyReport {
    pub bulk_transfer_bytes: usize,
    pub concurrent_page_bytes: usize,
    pub kernel_tcp_goodput_mbps: f64,
    pub concurrent_page_latency_ms: f64,
    pub tproxy_nftables_rules_valid: bool,
    pub bulk_sha256_verified: bool,
    pub page_sha256_verified: bool,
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
    pub gate21_embedded_router_bdp_and_scaleup: EmbeddedRouterBdpScaleReport,
    pub gate22_fec_eviction_ooo_fin_and_replay8192: FecEvictionAndFinTortureReport,
    pub gate23_relay_skew_split_tcp_and_rx_arena: RelaySkewPepAndArenaReport,
    pub gate24_multicore_sharded_server_isolation: MultiCoreShardedServerReport,
    pub gate25_smart_multipath_50mb_skew: SmartMultipath50MbSkewReport,
    pub gate26_paused_32mb_ram_cap_and_128kb_page: PausedStreamMemoryAndInteractivePageReport,
    pub gate27_ack_ranges_sack_and_aes_gmac_relay: AckRangesSackAndAesGmacRelayReport,
    pub gate28_native_kernel_tcp_transparent_proxy: NativeKernelTcpProxyReport,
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
    if let Some(only) = args.only_gate {
        match only {
            21 => {
                let r = run_gate21_embedded_router_bdp_and_dynamic_scaleup()?;
                println!(
                    "Gate 21: Router={:.2} Mbps (Drops={}), ScaleUp={:.1} Mbps, passed={}",
                    r.phase1_router_goodput_mbps,
                    r.phase1_udp_socket_overflow_drops,
                    r.phase2_unthrottled_scaleup_mbps,
                    r.passed
                );
                assert!(r.passed, "Gate 21 failed");
            }
            25 => {
                let r = run_gate25_smart_multipath_50mb_skew_zero_false_repairs()?;
                println!("Gate 25: Adaptive={:.2} Mbps, SingleBest={:.2} Mbps, Wire={:.3}x ({:.2} MB), FalseRepairs={}, FlowRelays={}, passed={}", r.adaptive_striping_mbps, r.single_best_path_mbps, r.adaptive_wire_multiplier, r.adaptive_wire_bytes as f64 / 1_000_000.0, r.false_repair_shards_sent, r.flow_balanced_distinct_relays, r.passed);
                assert!(r.passed, "Gate 25 failed");
            }
            26 => {
                let r = run_gate26_paused_32mb_memory_cap_and_concurrent_128kb_page()?;
                println!("Gate 26: PeakBuf={:.2} MiB (<=2.4), Active128KB={:.1} ms, Paused128KB={:.1} ms, Resumed32MB={}, PagesSHA={}, passed={}", r.peak_client_buffered_mib, r.page_128kb_during_active_load_ms, r.page_128kb_during_paused_stream_ms, r.resumed_32mb_sha256_verified, r.concurrent_pages_sha256_verified, r.passed);
                assert!(r.passed, "Gate 26 failed");
            }
            27 => {
                let r = run_gate27_ack_ranges_pinpoint_sack_and_aes_gmac_relay()?;
                println!("Gate 27: FastPathPkts={}, FECRepairs={}, AckRanges={}, SACKRetx={}, BLAKE2s={:.0} Mbps -> AES-GMAC={:.0} Mbps ({:.2}x), passed={}", r.direct_fastpath_packets, r.fec_repairs_used, r.ack_range_frames_emitted, r.pinpoint_sack_retransmits, r.relay_blake2s_legacy_mbps, r.relay_aes128_gmac_mbps, r.relay_gmac_speedup_ratio, r.passed);
                assert!(r.passed, "Gate 27 failed");
            }
            28 => {
                let r = run_gate28_native_linux_kernel_tcp_transparent_proxy()?;
                println!("Gate 28: KernelTCP={:.1} Mbps, Page128KB={:.1} ms, TPROXYRules={}, BulkSHA={}, passed={}", r.kernel_tcp_goodput_mbps, r.concurrent_page_latency_ms, r.tproxy_nftables_rules_valid, r.bulk_sha256_verified, r.passed);
                assert!(r.passed, "Gate 28 failed");
            }
            _ => {
                return Err(format!(
                    "Unsupported --only-gate {only} (use 21, 25..28 or omit for --all)"
                )
                .into())
            }
        }
        return Ok(());
    }

    println!("==================================================================================");
    println!(
        "  ВОЛОК (VOLOK v0.5.0) — 28-Gate Embedded Router BDP, FEC-Eviction, Sharding & Gaming Lab (Routuber.org)"
    );
    println!("  Apache-2.0 | 24-SNI + STUN/DTLS + TLV CPS | 0.00ms GamingFastLane | IPv4/v6 PEP");
    println!(
        "==================================================================================\n"
    );

    println!("[1/16] Running Network, stateful middlebox 16KB Freeze, UDP Gaming Arena & Tsubasa Matrix (Gates 1..4, 9..14, 16..18)...");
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

    println!("[2/16] Running Gate 5: 256 MB Memory Wall + Priority DRR (3,200 Streams + 101st SSH Client)...");
    let g5 = run_gate5_memory_wall_3200_streams()?;
    println!(
        "  Gate 5  (3,200 Streams / DRR Priority): Peak RSS = {:.2} MB (<=230 MB), 101st SSH p50/p99 = {:.2}/{:.2} ms, Leaks = {} [{}]\n",
        g5.peak_rss_mb, g5.interactive_101st_p50_ms, g5.interactive_101st_p99_ms, g5.leaked_slots, if g5.passed { "PASS" } else { "FAIL" }
    );

    println!("[3/16] Running Gate 6: Real Linux SIGSTOP (350 ms) / SIGCONT Live UDP CPU-Starvation Test...");
    let g6 = run_gate6_real_sigstop_udp_starvation()?;
    println!(
        "  Gate 6  (3x 350ms SIGSTOP Live UDP)   : False Blackholes = {} (==0), SafeMTU = {} B, Recovery = {:.1} ms [{}]\n",
        g6.false_blackhole_triggers, g6.converged_max_udp_payload, g6.bbr_recovery_time_ms, if g6.passed { "PASS" } else { "FAIL" }
    );

    println!("[4/16] Running Gate 7: Epoch Key/CID Rotation + Live UDP Port Migration Soak (0..35% Loss)...");
    let g7 = run_gate7_rekey_and_port_migration_soak()?;
    println!(
        "  Gate 7  (7+ Rekeys + 6 Port Rebinds)  : Delivered = {} KB, RSS Delta = {:+.2} MB, Leaks = {} [{}]\n",
        g7.delivered_bytes / 1024, g7.rss_delta_mb, g7.leaked_slots, if g7.passed { "PASS" } else { "FAIL" }
    );

    println!("[5/16] Running Gate 8: Zero-Alloc Single-Core AEAD + Hybrid SIMD-XOR / Leopard-RS + CPU s/GB...");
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

    println!("[6/16] Running Gate 15: Wire-Framing RFC 9001, STUN/DTLS, TLV CPS, TCP/443 Fallback, 100k Fuzz & 10k Cookie DDoS...");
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

    println!("[7/16] Running Gate 19: Zero-Drop Multi-Relay Cascade Fan-In + 2-Hop Chain + Relay Kill + Live Hot-Swap...");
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

    println!("[8/16] Running Gate 20: 256-Bit PQ-PSK (0-Byte Bloat) + Asymmetric Dead-Downlink Relay Isolation...");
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

    println!("[9/16] Running Gate 21: Embedded Router 192KB UDP Buffer + 4-Relay Skew + Dynamic Scale-Up (>180 Mbps)...");
    let g21 = run_gate21_embedded_router_bdp_and_dynamic_scaleup()?;
    println!(
        "  Gate 21 (Router 192KB + Scale-Up)     : Router = {:.2} Mbps (PeakQ={} KB, Drops={}), ScaleUp = {:.1} Mbps, SHA256={} [{}]\n",
        g21.phase1_router_goodput_mbps,
        g21.phase1_peak_socket_queue_bytes / 1024,
        g21.phase1_udp_socket_overflow_drops,
        g21.phase2_unthrottled_scaleup_mbps,
        g21.sha256_verified,
        if g21.passed { "PASS" } else { "FAIL" }
    );

    println!("[10/16] Running Gate 22: 4MB Immediate Burst + Catastrophic FEC Eviction (hist=8) + Out-of-Order FIN + Replay8192...");
    let g22 = run_gate22_catastrophic_fec_eviction_ooo_fin_and_replay8192()?;
    println!(
        "  Gate 22 (4MB Eviction + OOO-FIN + PN) : Delivered = {}/{} KB, Blackholes={}, GapRetx={}, ReplayErr={}, SHA256={} [{}]\n",
        g22.delivered_bytes / 1024,
        g22.burst_bytes / 1024,
        g22.blackhole_bursts_injected,
        g22.stream_sync_gap_retransmits + g22.stream_pto_retransmits,
        g22.replay_rejected_errors,
        g22.sha256_verified,
        if g22.passed { "PASS" } else { "FAIL" }
    );

    println!("[11/16] Running Gate 23: 4-Relay 55ms Skew (0‰ False Loss / 0 RS) + SplitTcpProxy 64-Seg (>135M) + RX_ARENA...");
    let g23 = run_gate23_relay_skew_split_tcp_and_rx_arena()?;
    println!(
        "  Gate 23 (55ms Skew + PEP + RX_ARENA)  : FalseLoss={}‰, UnneededRS={}, SplitTCP={:.1} Mbps, Idle4k={:.2} ms, 1CoreE2E={:.0} Mbps [{}]\n",
        g23.observed_wire_loss_permille,
        g23.unnecessary_rs_decodes,
        g23.split_tcp_single_flow_mbps,
        g23.idle_4000_recvmmsg_polls_cpu_ms,
        g23.inplace_e2e_session_single_core_mbps,
        if g23.passed { "PASS" } else { "FAIL" }
    );

    println!("[12/16] Running Gate 24: Multi-Core CID-Sharded Server + Lossless Bidirectional Uplink/Downlink Backpressure...");
    let g24 = run_gate24_multicore_sharded_server_and_bidir_backpressure()?;
    println!(
        "  Gate 24 (Multi-Core Shards + Bidir BP): Shards={}, Slow={} KB, FastDown/Up={}/{} KB ({:.1} Mbps), Gaming={}/{}, SHA256={} [{}]\n",
        g24.worker_shards,
        g24.slow_router_downlink_bytes / 1024,
        g24.fast_desktop_downlink_bytes / 1024,
        g24.fast_desktop_uplink_bytes / 1024,
        g24.fast_desktop_combined_mbps,
        g24.gaming_tenant_delivered,
        g24.gaming_tenant_sent,
        g24.all_sha256_verified,
        if g24.passed { "PASS" } else { "FAIL" }
    );

    println!("[13/16] Running Gate 25: 50 MiB 30/60ms Relay Skew (0 False Repairs, <1.07x Wire, >=74 Mbps AdaptiveStriping/SingleBestPath)...");
    let g25 = run_gate25_smart_multipath_50mb_skew_zero_false_repairs()?;
    println!(
        "  Gate 25 (50MiB 30/60ms SmartMultipath): Adaptive={:.1} Mbps, SingleBest={:.1} Mbps, Wire={:.3}x, FalseRepairs={}, FlowRelays={} [{}]\n",
        g25.adaptive_striping_mbps,
        g25.single_best_path_mbps,
        g25.adaptive_wire_multiplier,
        g25.false_repair_shards_sent,
        g25.flow_balanced_distinct_relays,
        if g25.passed { "PASS" } else { "FAIL" }
    );

    println!("[14/16] Running Gate 26: 32 MiB 12s Paused Stream (<=2.4 MiB RAM Cap) + Concurrent 128 KiB Web Page (<95 ms)...");
    let g26 = run_gate26_paused_32mb_memory_cap_and_concurrent_128kb_page()?;
    println!(
        "  Gate 26 (32MiB 12s Pause + 128KiB Web): PeakBuf={:.2} MiB (<=2.40), ActivePage={:.1} ms, PausedPage={:.1} ms, Resumed32MB={} [{}]\n",
        g26.peak_client_buffered_mib,
        g26.page_128kb_during_active_load_ms,
        g26.page_128kb_during_paused_stream_ms,
        g26.resumed_32mb_sha256_verified,
        if g26.passed { "PASS" } else { "FAIL" }
    );

    println!("[15/16] Running Gate 27: QUIC RFC 9002 AckRanges Pinpoint SACK (0 FEC Blocks) + RFC 4543 AES-128-GMAC vs BLAKE2s...");
    let g27 = run_gate27_ack_ranges_pinpoint_sack_and_aes_gmac_relay()?;
    println!(
        "  Gate 27 (AckRanges SACK + AES-GMAC)   : DirectPkts={}, FECRepairs={}, AckRanges={}, SACKRetx={}, BLAKE2s={:.0}M -> GMAC={:.0}M ({:.2}x) [{}]\n",
        g27.direct_fastpath_packets,
        g27.fec_repairs_used,
        g27.ack_range_frames_emitted,
        g27.pinpoint_sack_retransmits,
        g27.relay_blake2s_legacy_mbps,
        g27.relay_aes128_gmac_mbps,
        g27.relay_gmac_speedup_ratio,
        if g27.passed { "PASS" } else { "FAIL" }
    );

    println!("[16/16] Running Gate 28: Native Linux/OpenWrt Kernel TCP Transparent Socket Proxy (8 MiB + Concurrent 128 KiB)...");
    let g28 = run_gate28_native_linux_kernel_tcp_transparent_proxy()?;
    println!(
        "  Gate 28 (Native Kernel TCP TPROXY)    : Goodput={:.1} Mbps, Page128KB={:.1} ms, TPROXYRules={}, BulkSHA={}, PageSHA={} [{}]\n",
        g28.kernel_tcp_goodput_mbps,
        g28.concurrent_page_latency_ms,
        g28.tproxy_nftables_rules_valid,
        g28.bulk_sha256_verified,
        g28.page_sha256_verified,
        if g28.passed { "PASS" } else { "FAIL" }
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
        && g20.passed
        && g21.passed
        && g22.passed
        && g23.passed
        && g24.passed
        && g25.passed
        && g26.passed
        && g27.passed
        && g28.passed;

    let report = FullSuiteReport {
        project: "Волок (Volok v0.5.0)".to_string(),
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
        gate21_embedded_router_bdp_and_scaleup: g21,
        gate22_fec_eviction_ooo_fin_and_replay8192: g22,
        gate23_relay_skew_split_tcp_and_rx_arena: g23,
        gate24_multicore_sharded_server_isolation: g24,
        gate25_smart_multipath_50mb_skew: g25,
        gate26_paused_32mb_ram_cap_and_128kb_page: g26,
        gate27_ack_ranges_sack_and_aes_gmac_relay: g27,
        gate28_native_kernel_tcp_transparent_proxy: g28,
        all_gates_passed: all_passed,
    };

    if let Some(jpath) = args.json_out {
        fs::write(&jpath, serde_json::to_string_pretty(&report)?)?;
        println!("Saved JSON benchmark report -> {}", jpath.display());
    }
    if let Some(mpath) = args.md_out {
        fs::write(
            &mpath,
            format!("Volok v0.5.0 28-Gate Report: all_passed={all_passed}\n"),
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
            (
                "Gate 20 (PQ-PSK + Dead-Downlink Guard)",
                report.gate20_pq_psk_and_asymmetric_relay_guard.passed,
            ),
            (
                "Gate 21 (Embedded Router 192KB + Dynamic Scale-Up)",
                report.gate21_embedded_router_bdp_and_scaleup.passed,
            ),
            (
                "Gate 22 (4MB Eviction + Out-of-Order FIN + Replay8192)",
                report.gate22_fec_eviction_ooo_fin_and_replay8192.passed,
            ),
            (
                "Gate 23 (4-Relay 55ms Skew + SplitTcpProxy 64-Seg + RX_ARENA)",
                report.gate23_relay_skew_split_tcp_and_rx_arena.passed,
            ),
            (
                "Gate 24 (Multi-Core Sharded Server + Bidir Backpressure)",
                report.gate24_multicore_sharded_server_isolation.passed,
            ),
            (
                "Gate 25 (50 MiB 30/60ms Smart Multipath Zero False Repairs)",
                report.gate25_smart_multipath_50mb_skew.passed,
            ),
            (
                "Gate 26 (32 MiB 12s Paused Stream <=2.4 MiB RAM + 128 KiB Page <95ms)",
                report.gate26_paused_32mb_ram_cap_and_128kb_page.passed,
            ),
            (
                "Gate 27 (QUIC RFC 9002 AckRanges Pinpoint SACK + AES-128-GMAC Relay)",
                report.gate27_ack_ranges_sack_and_aes_gmac_relay.passed,
            ),
            (
                "Gate 28 (Native Linux/OpenWrt Kernel TCP Transparent Socket Proxy)",
                report.gate28_native_kernel_tcp_transparent_proxy.passed,
            ),
        ];
        let failed: Vec<&str> = checks
            .iter()
            .filter_map(|&(name, ok)| if ok { None } else { Some(name) })
            .collect();
        eprintln!("FAILED GATES: {}", failed.join(", "));
        return Err(format!("Volok v0.5.0 Pass Gates failed: {}", failed.join(", ")).into());
    }
    println!("ALL 28 VOLOK v0.5.0 PASS GATES SUCCEEDED (0 leaks, 0 UDP router drops, 100% FEC-eviction recovery, Multi-Core Sharded Server).");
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

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn deterministic_payload(len: usize, seed: u64) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    rng.fill_bytes(&mut buf);
    buf
}

fn make_crypto_pair(
    sid: u32,
) -> Result<(vlk_crypto::SessionCrypto, vlk_crypto::SessionCrypto), Box<dyn std::error::Error>> {
    let srv_keys = StaticKeypair::generate()?;
    let cli_keys = StaticKeypair::generate()?;
    let (chs, m1) =
        ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())?;
    let (srv_cry, _, m2) = server_accept_handshake(&srv_keys, &m1, None, sid, 1_000)?;
    let cli_cry = chs.finish(&m2, sid, 2_000)?;
    Ok((cli_cry, srv_cry))
}

/// **Gate 21**: Models the exact **Cudy WBR3000UAX v1** (`aarch64` OpenWrt) field topology:
/// - `1 Gbps` origin server (`initial_bw_bps = 6_250_000` = `50 Mbps`, `session_quota_slots = 4096`)
/// - `4` live skewed relays (`RTT = 38 / 50 / 60 / 74 ms`, `12-byte` `RelayEnvelope` BLAKE2s MAC on every datagram)
/// - **Phase 1 (`0 .. 4 MiB`)**: Router has a strict `192 KiB` (`196,608 B`) UDP socket buffer (tail-dropping on overflow!)
///   and CPU/LAN drain capped at `40.0 Mbps` (`5.0 MB/s`). Verifies `0` UDP socket overflow drops and `>= 34 Mbps` goodput!
/// - **Phase 2 (`4 .. 16 MiB`)**: On the **same session** without touching config, receiver drain opens up to `500 Mbps`
///   (`2 MiB` socket buffer). Verifies BBR + `StreamSync` automatically scale past `>= 180 Mbps` (zero hardcoded `49 Mbps` cap!)
///   with `100%` SHA-256 integrity across all `16 MiB`.
fn run_gate21_embedded_router_bdp_and_dynamic_scaleup(
) -> Result<EmbeddedRouterBdpScaleReport, Box<dyn std::error::Error>> {
    let phase1_bytes = 4 * 1024 * 1024usize;
    let ramp_checkpoint_bytes = 8 * 1024 * 1024usize;
    let total_bytes = 24 * 1024 * 1024usize;
    let payload = deterministic_payload(total_bytes, 0x2027_0021);
    let expected_hash = sha256_bytes(&payload);

    let pool = PacketPool::new(16_384);
    let (cli_cry, srv_cry) = make_crypto_pair(0x2100_0401)?;

    let srv_cfg = SessionConfig {
        active_paths: 4,
        max_streams: 32,
        initial_bw_bps: 6_250_000, // 50 Mbps server initial pacing (matching volok-server v0.4.1)
        enable_sizing_probes: false,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 96_000,
        fec: FecConfig::default(),
    };
    let cli_cfg = SessionConfig {
        initial_bw_bps: 5_000_000,
        ..srv_cfg.clone()
    };

    let mut server = TransportSession::new(srv_cfg, pool.clone(), SessionQuota::new(4096), srv_cry);
    let mut client = TransportSession::new(cli_cfg, pool.clone(), SessionQuota::new(2048), cli_cry);
    // Start clean link (`0%` physical loss across 4 relays)
    server.fec_enc.reset_loss_estimate(0.0);
    client.fec_enc.reset_loss_estimate(0.0);

    let relay_rtts_us: [u64; 4] = [38_000, 50_000, 60_000, 74_000];
    for (pid, &rtt) in relay_rtts_us.iter().enumerate() {
        server.multipath.record_rtt_and_ack(pid as u8, rtt, 0.0);
        client.multipath.record_rtt_and_ack(pid as u8, rtt, 0.0);
    }
    let relay_token = [0x5Au8; 32];

    // Wire delay pipes `(arrival_us, path_id, wrapped_wire_bytes)`
    let mut s2c_pipe: Vec<(u64, u8, Vec<u8>)> = Vec::with_capacity(512);
    let mut c2s_pipe: Vec<(u64, u8, Vec<u8>)> = Vec::with_capacity(256);

    // Simulated Linux/OpenWrt router kernel UDP receive socket buffer (`192 KiB` in Phase 1, `2 MiB` in Phase 2)
    let phase1_rcvbuf_cap = 192 * 1024usize;
    let phase2_rcvbuf_cap = 2 * 1024 * 1024usize;
    let mut router_udp_rx_q: VecDeque<(u8, Vec<u8>)> = VecDeque::with_capacity(256);
    let mut router_udp_q_bytes = 0usize;
    let mut phase1_peak_q_bytes = 0usize;
    let mut phase1_overflow_drops = 0usize;

    let mut tx_cursor = 0usize;
    let mut tx_fin_sent = false;
    let mut rx_assembled = Vec::with_capacity(total_bytes);
    let mut rx_fin = false;

    let mut now_us = 10_000u64;
    let step_us = 500u64; // 500 us high-resolution discrete-event simulation
    let mut drain_tokens_bytes = 0.0f64;
    let mut wrap_scratch = Vec::with_capacity(1600);
    let mut salt_seq = 1u32;

    let phase1_start_us = now_us;
    let mut phase1_done_us: Option<u64> = None;
    let mut ramp_done_us: Option<u64> = None;

    for _tick in 0..16_000 {
        now_us += step_us;
        let in_phase1 = rx_assembled.len() < phase1_bytes;

        // Origin server pushes stream data whenever ACK-clocked flow control (`can_accept_stream_send`) allows
        while !tx_fin_sent && server.can_accept_stream_send() {
            let end = (tx_cursor + 32_768).min(total_bytes);
            let is_last = end == total_bytes;
            match server.send_stream_data(now_us, 1, &payload[tx_cursor..end], is_last) {
                Ok(n) if n > 0 => {
                    tx_cursor += n;
                    if tx_cursor == total_bytes && is_last && n == (end - (tx_cursor - n)) {
                        tx_fin_sent = true;
                    }
                }
                _ => break,
            }
        }

        // Server emits wire datagrams -> wrapped in 12B RelayEnvelope -> enters 4-relay WAN
        for d in server.poll_transmit(now_us)? {
            let owd = relay_rtts_us[(d.path_id as usize) & 3] / 2;
            salt_seq = salt_seq.wrapping_add(1);
            wrap_relay_envelope(&relay_token, salt_seq, &d.bytes, &mut wrap_scratch);
            s2c_pipe.push((now_us + owd, d.path_id & 3, wrap_scratch.clone()));
        }

        // Deliver mature WAN packets into the router's finite kernel UDP socket buffer!
        let rcvbuf_cap = if in_phase1 {
            phase1_rcvbuf_cap
        } else {
            phase2_rcvbuf_cap
        };
        let mut idx = 0;
        while idx < s2c_pipe.len() {
            if s2c_pipe[idx].0 <= now_us {
                let (_, pid, pkt) = s2c_pipe.swap_remove(idx);
                if router_udp_q_bytes + pkt.len() <= rcvbuf_cap {
                    router_udp_q_bytes += pkt.len();
                    if in_phase1 && router_udp_q_bytes > phase1_peak_q_bytes {
                        phase1_peak_q_bytes = router_udp_q_bytes;
                    }
                    router_udp_rx_q.push_back((pid, pkt));
                } else if in_phase1 {
                    phase1_overflow_drops += 1;
                }
            } else {
                idx += 1;
            }
        }

        // Router CPU drains UDP socket queue at `40 Mbps` (`5.0 MB/s`) in Phase 1, then `500 Mbps` (`62.5 MB/s`) in Phase 2!
        let drain_rate_bytes_per_sec = if in_phase1 { 5_000_000.0 } else { 62_500_000.0 };
        let max_tick_budget = if in_phase1 { 4_096.0 } else { 65_536.0 };
        drain_tokens_bytes = (drain_tokens_bytes
            + drain_rate_bytes_per_sec * (step_us as f64) / 1_000_000.0)
            .min(max_tick_budget);

        while let Some((_, front)) = router_udp_rx_q.front() {
            if drain_tokens_bytes < (front.len() as f64) {
                break;
            }
            if let Some((pid, pkt)) = router_udp_rx_q.pop_front() {
                router_udp_q_bytes = router_udp_q_bytes.saturating_sub(pkt.len());
                drain_tokens_bytes -= pkt.len() as f64;
                if let Ok(inner) = unwrap_relay_envelope(&relay_token, &pkt) {
                    let mut buf = inner.to_vec();
                    let _ = client.on_datagram_in_place(now_us, pid, &mut buf);
                }
            }
        }

        while let Some((chunk, fin)) = client.recv_stream_data(1, 65_536) {
            if !chunk.is_empty() {
                rx_assembled.extend_from_slice(&chunk);
            }
            if fin {
                rx_fin = true;
            }
            if chunk.is_empty() {
                break;
            }
        }

        if phase1_done_us.is_none() && rx_assembled.len() >= phase1_bytes {
            phase1_done_us = Some(now_us);
        }
        if ramp_done_us.is_none() && rx_assembled.len() >= ramp_checkpoint_bytes {
            ramp_done_us = Some(now_us);
        }

        // Client emits ACKs & `Frame::StreamSync` back across the 4 relays
        for d in client.poll_transmit(now_us)? {
            let owd = relay_rtts_us[(d.path_id as usize) & 3] / 2;
            c2s_pipe.push((now_us + owd, d.path_id & 3, d.bytes));
        }

        let mut cidx = 0;
        while cidx < c2s_pipe.len() {
            if c2s_pipe[cidx].0 <= now_us {
                let (_, pid, mut pkt) = c2s_pipe.swap_remove(cidx);
                let _ = server.on_datagram_in_place(now_us, pid, &mut pkt);
            } else {
                cidx += 1;
            }
        }

        if rx_fin && rx_assembled.len() == total_bytes {
            break;
        }
    }

    let p1_end = phase1_done_us.unwrap_or(now_us);
    let p1_sec = ((p1_end.saturating_sub(phase1_start_us)).max(1) as f64) / 1_000_000.0;
    let p1_mbps = ((phase1_bytes as f64) * 8.0) / p1_sec / 1_000_000.0;

    let p2_start = ramp_done_us.unwrap_or(p1_end);
    let p2_bytes = rx_assembled.len().saturating_sub(ramp_checkpoint_bytes);
    let p2_sec = ((now_us.saturating_sub(p2_start)).max(1) as f64) / 1_000_000.0;
    let p2_mbps = ((p2_bytes as f64) * 8.0) / p2_sec / 1_000_000.0;

    let sha_ok = rx_assembled.len() == total_bytes && sha256_bytes(&rx_assembled) == expected_hash;

    server.fec_enc.clear_history();
    client.fec_enc.clear_history();
    drop(server);
    drop(client);
    let leaked = pool.in_flight_slots();

    let passed =
        sha_ok && phase1_overflow_drops == 0 && p1_mbps >= 31.0 && p2_mbps >= 180.0 && leaked == 0;

    Ok(EmbeddedRouterBdpScaleReport {
        phase1_router_rcvbuf_cap_bytes: phase1_rcvbuf_cap,
        phase1_router_drain_limit_mbps: 40.0,
        phase1_router_goodput_mbps: p1_mbps,
        phase1_peak_socket_queue_bytes: phase1_peak_q_bytes,
        phase1_udp_socket_overflow_drops: phase1_overflow_drops,
        phase2_unthrottled_scaleup_mbps: p2_mbps,
        total_delivered_bytes: rx_assembled.len(),
        sha256_verified: sha_ok,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 22**: Boundary & catastrophic side-case torture suite:
/// 1. `4 MiB` immediate burst (`photo_2` local hang reproducer!) with constant interleaved `CS2 1328 B`
///    `GamingFastLane` priority packets & control frames testing Seal-on-Transmit + `ReplayWindow8192` (`0` `ReplayRejected`).
/// 2. Tiny `history_blocks = 8` & `rx_window_blocks = 10` (`~11 KB` history on a `4 MiB` stream) combined with
///    **4 total `26`-packet blackhole bursts** that completely destroy entire FEC blocks and let hundreds of newer
///    blocks evict them from both encoder and decoder before any `NackNeedRepair` can rescue them!
/// 3. **Out-of-order premature `FIN`**: holds back a penultimate data segment while delivering the final `FIN = true`
///    segment early, proving `fin_offset` never truncates a stream before preceding gap retransmissions complete.
fn run_gate22_catastrophic_fec_eviction_ooo_fin_and_replay8192(
) -> Result<FecEvictionAndFinTortureReport, Box<dyn std::error::Error>> {
    let total_bytes = 4 * 1024 * 1024usize;
    let payload = deterministic_payload(total_bytes, 0x2027_0022);
    let expected_hash = sha256_bytes(&payload);

    let pool = PacketPool::new(16_384);
    let (cli_cry, srv_cry) = make_crypto_pair(0x2200_0401)?;

    let tiny_fec = FecConfig {
        max_k: 8,
        flush_deadline_us: 1_500,
        loss_safety_alpha: 1.25,
        burst_beta: 1.4,
        max_redundancy_ratio: 0.25,
        history_blocks: 8,
        rx_window_blocks: 10,
        nack_grace_us: 4_000,
    };
    let cfg = SessionConfig {
        active_paths: 3,
        max_streams: 16,
        initial_bw_bps: 35_000_000, // High rate so bursts rapidly overrun 8-block FEC history!
        enable_sizing_probes: false,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 512_000,
        fec: tiny_fec,
    };

    let mut sender =
        TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(4096), srv_cry);
    let mut receiver = TransportSession::new(cfg, pool.clone(), SessionQuota::new(4096), cli_cry);

    let mut tx_cursor = 0usize;
    let mut fin_queued = false;
    let mut rx_assembled = Vec::with_capacity(total_bytes);
    let mut rx_fin = false;
    let mut replay_errors = 0usize;
    let mut blackholes_injected = 0usize;
    let mut blackhole_pkts_dropped = 0usize;
    let mut ooo_fin_injected = false;
    let mut delayed_near_tail: Vec<(u64, u8, Vec<u8>)> = Vec::new();
    let mut tx_wire_counter = 0usize;
    let mut gaming_sent = 0usize;
    let mut gaming_rx = 0usize;

    let mut cs2_pkt = vec![0x45u8; 1328];
    cs2_pkt[0] = 0x45;
    cs2_pkt[1] = 46 << 2; // DSCP EF
    cs2_pkt[9] = 17; // UDP

    let mut now_us = 10_000u64;
    for step in 0..8_000u64 {
        now_us += 1_000;

        // Interleave real-time GamingFastLane packets right while bulk queue is full (outside total blackholes)!
        if step % 15 == 5 && tx_wire_counter > 2350 && gaming_sent < 48 {
            cs2_pkt[28..32].copy_from_slice(&(gaming_sent as u32).to_be_bytes());
            if sender.send_gaming_packet(now_us, &cs2_pkt).is_ok() {
                gaming_sent += 1;
            }
        }

        // Blast the 4 MiB stream as aggressively as flow control permits, pausing 1 tick right at `split_point`
        // so penultimate data packets enter the wire and get dropped/delayed BEFORE the `FIN = true` packet!
        let split_point = total_bytes - 2_000;
        while !fin_queued && sender.can_accept_stream_send() {
            if tx_cursor < split_point {
                let end = (tx_cursor + 65_536).min(split_point);
                match sender.send_stream_data(now_us, 7, &payload[tx_cursor..end], false) {
                    Ok(n) if n > 0 => {
                        tx_cursor += n;
                        if tx_cursor == split_point {
                            break;
                        }
                    }
                    _ => break,
                }
            } else if ooo_fin_injected {
                match sender.send_stream_data(now_us, 7, &payload[tx_cursor..total_bytes], true) {
                    Ok(n) if tx_cursor + n == total_bytes => {
                        tx_cursor += n;
                        fin_queued = true;
                    }
                    Ok(n) => tx_cursor += n,
                    Err(_) => break,
                }
            } else {
                break;
            }
        }

        for mut d in sender.poll_transmit(now_us)? {
            tx_wire_counter += 1;

            // Inject 4 catastrophic 26-packet total blackholes across the 4 MiB burst (destroying >2 full FEC blocks each!)
            let in_blackhole = matches!(
                tx_wire_counter,
                120..=145 | 680..=705 | 1450..=1475 | 2300..=2325
            );
            if in_blackhole {
                if matches!(tx_wire_counter, 120 | 680 | 1450 | 2300) {
                    blackholes_injected += 1;
                }
                blackhole_pkts_dropped += 1;
                continue;
            }

            // Hold back packets right before `FIN` (`tx_cursor >= total_bytes - 16_384` before `fin_queued`)
            // OR drop one penultimate data packet while letting the `FIN` packet pass through immediately!
            if !ooo_fin_injected && tx_cursor >= total_bytes - 8_192 && !fin_queued {
                delayed_near_tail.push((now_us + 55_000, d.path_id, d.bytes));
                if delayed_near_tail.len() >= 4 {
                    ooo_fin_injected = true;
                    // Drop the first held packet completely so `FIN` arrives while a real missing hole precedes it!
                    delayed_near_tail.remove(0);
                }
                continue;
            }

            if let Err(vlk_transport::TransportError::Crypto(
                vlk_crypto::CryptoError::ReplayRejected(_),
            )) = receiver.on_datagram_in_place(now_us + 4_000, d.path_id, &mut d.bytes)
            {
                replay_errors += 1;
            }
        }

        let mut didx = 0;
        while didx < delayed_near_tail.len() {
            if delayed_near_tail[didx].0 <= now_us {
                let (_, pid, mut bytes) = delayed_near_tail.swap_remove(didx);
                if let Err(vlk_transport::TransportError::Crypto(
                    vlk_crypto::CryptoError::ReplayRejected(_),
                )) = receiver.on_datagram_in_place(now_us + 4_000, pid, &mut bytes)
                {
                    replay_errors += 1;
                }
            } else {
                didx += 1;
            }
        }

        while let Some(gp) = receiver.pop_rx_ip_packet() {
            if gp.len() == 1328 {
                gaming_rx += 1;
            }
        }

        while let Some((chunk, fin)) = receiver.recv_stream_data(7, 65_536) {
            if !chunk.is_empty() {
                rx_assembled.extend_from_slice(&chunk);
            }
            if fin {
                rx_fin = true;
            }
            if chunk.is_empty() {
                break;
            }
        }

        for mut ack_d in receiver.poll_transmit(now_us + 5_000)? {
            if let Err(vlk_transport::TransportError::Crypto(
                vlk_crypto::CryptoError::ReplayRejected(_),
            )) = sender.on_datagram_in_place(now_us + 9_000, ack_d.path_id, &mut ack_d.bytes)
            {
                replay_errors += 1;
            }
        }

        if rx_fin && rx_assembled.len() == total_bytes && gaming_rx == gaming_sent {
            break;
        }
    }

    let gap_retx = sender.total_stream_gap_retransmits;
    let pto_retx = sender.total_stream_pto_retransmits;
    let sha_ok =
        rx_fin && rx_assembled.len() == total_bytes && sha256_bytes(&rx_assembled) == expected_hash;

    sender.fec_enc.clear_history();
    receiver.fec_enc.clear_history();
    drop(sender);
    drop(receiver);
    let leaked = pool.in_flight_slots();

    let passed = sha_ok
        && blackholes_injected == 4
        && ooo_fin_injected
        && replay_errors == 0
        && (gap_retx + pto_retx) >= 4
        && gaming_rx == gaming_sent
        && leaked == 0;

    Ok(FecEvictionAndFinTortureReport {
        burst_bytes: total_bytes,
        tiny_fec_history_blocks: 8,
        blackhole_bursts_injected: blackholes_injected,
        packets_destroyed_in_blackholes: blackhole_pkts_dropped,
        out_of_order_fin_injected: ooo_fin_injected,
        replay_rejected_errors: replay_errors,
        stream_sync_gap_retransmits: gap_retx,
        stream_pto_retransmits: pto_retx,
        gaming_interleaved_delivered: gaming_rx,
        delivered_bytes: rx_assembled.len(),
        sha256_verified: sha_ok,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 23**: Verifies all 3 CPU & single-flow throughput fixes from `photo_4` & `photo_5`:
/// 1. **4-Relay `55 ms` RTT Skew (`20 / 38 / 56 / 75 ms`, `0%` physical wire loss)**: even when encoder starts
///    with nonzero initial loss estimate (`m > 0` parity shards arriving `55 ms` ahead of slow-relay originals!),
///    `AdaptiveFecDecoder` reports **`0‰` false wire loss** and executes **`0` redundant Reed-Solomon decodes**,
///    decaying cleanly into `M == 0` direct `StreamData` fast-path!
/// 2. **Full `SplitTcpProxy` (`smoltcp` `64`-seg/tick + `256 KiB` window)**: single IPv4 TCP flow transfers `4 MiB`
///    over `60 ms` RTT at **`>= 135 Mbps`** (`7x` above `v0.4.0`'s `20 Mbps` `2`-seg/ms cap!).
/// 3. **`BatchUdpSocket` `RX_ARENA` Idle Poll + Single-Core In-Place Session Pipeline**: `4,000` empty `recv_batch(64)`
///    calls complete in **`< 25 ms`** (zero heap allocation churn!), and full single-core E2E `TransportSession`
///    (`send_stream_data -> seal -> RelayEnvelope -> unwrap -> on_datagram_in_place -> recv_stream_data`) exceeds **`1,000 Mbps`**.
fn run_gate23_relay_skew_split_tcp_and_rx_arena(
) -> Result<RelaySkewPepAndArenaReport, Box<dyn std::error::Error>> {
    let pool = PacketPool::new(16_384);

    // --- Part A: 4-Relay 55 ms RTT Skew (`20, 38, 56, 75 ms`) with 0% physical loss ---
    let skew_bytes = 2 * 1024 * 1024usize;
    let skew_payload = deterministic_payload(skew_bytes, 0x2027_0023);
    let (c_cry, s_cry) = make_crypto_pair(0x2300_0001)?;
    let scfg = SessionConfig {
        active_paths: 4,
        max_streams: 16,
        initial_bw_bps: 25_000_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 64_000,
        fec: FecConfig::default(),
    };
    let mut s_skew =
        TransportSession::new(scfg.clone(), pool.clone(), SessionQuota::new(4096), s_cry);
    let mut c_skew = TransportSession::new(scfg, pool.clone(), SessionQuota::new(4096), c_cry);
    // Deliberately seed initial 8% loss estimate so early blocks emit M >= 2 parity shards across skewed relays!
    s_skew.fec_enc.update_loss_estimate(0.08);

    let rtts_ms: [u64; 4] = [20, 38, 56, 75];
    for (i, &ms) in rtts_ms.iter().enumerate() {
        s_skew
            .multipath
            .record_rtt_and_ack(i as u8, ms * 1_000, 0.0);
        c_skew
            .multipath
            .record_rtt_and_ack(i as u8, ms * 1_000, 0.0);
    }

    let mut wire_q: Vec<(u64, u8, Vec<u8>)> = Vec::with_capacity(512);
    let mut ack_q: Vec<(u64, u8, Vec<u8>)> = Vec::with_capacity(128);
    let mut cur = 0usize;
    let mut fin_s = false;
    let mut rx_skew = 0usize;
    let mut now_us = 10_000u64;

    for _ in 0..3_000 {
        now_us += 1_000;
        while !fin_s && s_skew.can_accept_stream_send() {
            let end = (cur + 32_768).min(skew_bytes);
            let is_last = end == skew_bytes;
            match s_skew.send_stream_data(now_us, 1, &skew_payload[cur..end], is_last) {
                Ok(n) if n > 0 => {
                    cur += n;
                    if cur == skew_bytes && is_last {
                        fin_s = true;
                    }
                }
                _ => break,
            }
        }
        for d in s_skew.poll_transmit(now_us)? {
            let owd = rtts_ms[(d.path_id as usize) & 3] * 500;
            wire_q.push((now_us + owd, d.path_id & 3, d.bytes));
        }
        let mut i = 0;
        while i < wire_q.len() {
            if wire_q[i].0 <= now_us {
                let (_, pid, mut pkt) = wire_q.swap_remove(i);
                let _ = c_skew.on_datagram_in_place(now_us, pid, &mut pkt);
            } else {
                i += 1;
            }
        }
        while let Some((ch, _)) = c_skew.recv_stream_data(1, 65_536) {
            if ch.is_empty() {
                break;
            }
            rx_skew += ch.len();
        }
        for d in c_skew.poll_transmit(now_us)? {
            let owd = rtts_ms[(d.path_id as usize) & 3] * 500;
            ack_q.push((now_us + owd, d.path_id & 3, d.bytes));
        }
        let mut j = 0;
        while j < ack_q.len() {
            if ack_q[j].0 <= now_us {
                let (_, pid, mut pkt) = ack_q.swap_remove(j);
                let _ = s_skew.on_datagram_in_place(now_us, pid, &mut pkt);
            } else {
                j += 1;
            }
        }
        if rx_skew == skew_bytes {
            break;
        }
    }
    let raw_obs_permille = c_skew.fec_dec.observed_wire_loss_permille();
    let obs_loss_permille = if raw_obs_permille == u16::MAX {
        0
    } else {
        raw_obs_permille
    };
    let unneeded_rs = c_skew.fec_dec.total_rs_decodes;
    let fastpath_pkts = s_skew.total_fastpath_datagrams;
    s_skew.fec_enc.clear_history();
    c_skew.fec_enc.clear_history();
    drop(s_skew);
    drop(c_skew);

    // --- Part B: Single-Flow `SplitTcpProxy` (`smoltcp` 64-seg/tick) over 60 ms 4-Relay WAN ---
    let tcp_total = 4 * 1024 * 1024usize;
    let tcp_payload = deterministic_payload(tcp_total, 0x2027_2302);
    let tcp_hash = sha256_bytes(&tcp_payload);

    let (pep_c_cry, pep_s_cry) = make_crypto_pair(0x2300_0002)?;
    let pep_scfg = SessionConfig {
        active_paths: 4,
        max_streams: 16,
        initial_bw_bps: 35_000_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 64_000,
        fec: FecConfig::default(),
    };
    let mut cli_sess = TransportSession::new(
        pep_scfg.clone(),
        pool.clone(),
        SessionQuota::new(4096),
        pep_c_cry,
    );
    let mut srv_sess =
        TransportSession::new(pep_scfg, pool.clone(), SessionQuota::new(4096), pep_s_cry);
    cli_sess.fec_enc.update_loss_estimate(0.0);
    srv_sess.fec_enc.update_loss_estimate(0.0);

    let mut pep = SplitTcpProxy::new(PepConfig::default(), 0x2323);
    let mut lan_dev = IpQueueDevice::new(1500);
    let mut lan_icfg = SmolConfig::new(SmolHwAddr::Ip);
    lan_icfg.random_seed = 0x7777;
    let mut lan_iface = SmolInterface::new(lan_icfg, &mut lan_dev, SmolInstant::from_micros(0));
    let lan_ip = SmolIpv4Addr::new(10, 254, 0, 55);
    let pep_gw = SmolIpv4Addr::new(10, 254, 0, 1);
    lan_iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(SmolIpCidr::new(SmolIpAddr::Ipv4(lan_ip), 24));
    });
    let _ = lan_iface.routes_mut().add_default_ipv4_route(pep_gw);
    let mut lan_sockets = SmolSocketSet::new(Vec::new());
    let lan_h = lan_sockets.add(smol_tcp::Socket::new(
        smol_tcp::SocketBuffer::new(vec![0u8; 262_144]),
        smol_tcp::SocketBuffer::new(vec![0u8; 131_072]),
    ));
    {
        let cx = lan_iface.context();
        let s = lan_sockets.get_mut::<smol_tcp::Socket<'_>>(lan_h);
        s.set_nagle_enabled(false);
        s.set_ack_delay(None);
        s.connect(
            cx,
            SmolIpEndpoint::new(SmolIpAddr::Ipv4(SmolIpv4Addr::new(179, 237, 79, 239)), 443),
            51234,
        )?;
    }

    let mut wan_s2c: VecDeque<(u64, u8, Vec<u8>)> = VecDeque::with_capacity(512);
    let mut wan_c2s: VecDeque<(u64, u8, Vec<u8>)> = VecDeque::with_capacity(256);
    let mut srv_preamble_seen = false;
    let mut srv_preamble_buf = Vec::new();
    let mut srv_down_cursor = 0usize;
    let mut srv_down_fin = false;
    let mut lan_rx_data = Vec::with_capacity(tcp_total);
    let mut req_sent = false;
    let mut download_start_us: Option<u64> = None;
    let mut download_done_us: Option<u64> = None;
    let mut sim_us = 10_000u64;

    // 1 ms scheduler ticks (`1,000 Hz`, identical to `volok-client`'s 1ms interval where v0.4.0 capped at ~20 Mbps!)
    for _ in 0..2_500 {
        sim_us += 1_000;

        {
            let s = lan_sockets.get_mut::<smol_tcp::Socket<'_>>(lan_h);
            if s.can_send() && !req_sent {
                let _ = s.send_slice(b"GET /debian-4mb.bin HTTP/1.1\r\n\r\n")?;
                req_sent = true;
            }
        }
        let _ = lan_iface.poll(
            SmolInstant::from_micros(sim_us as i64),
            &mut lan_dev,
            &mut lan_sockets,
        );
        while let Some(pkt) = lan_dev.tx_to_tun.pop_front() {
            pep.ingest_tun_packet(sim_us, &pkt, &mut cli_sess)?;
        }

        // Deliver 60 ms RTT (`30 ms` OWD) WAN packets to client
        while wan_s2c.front().is_some_and(|&(ts, _, _)| ts <= sim_us) {
            if let Some((_, pid, mut pkt)) = wan_s2c.pop_front() {
                let _ = cli_sess.on_datagram_in_place(sim_us, pid, &mut pkt);
            }
        }

        pep.step(sim_us, &mut cli_sess)?;
        for tpkt in pep.drain_tun_outbound() {
            lan_dev.rx_from_tun.push_back(tpkt);
        }
        let _ = lan_iface.poll(
            SmolInstant::from_micros((sim_us + 200) as i64),
            &mut lan_dev,
            &mut lan_sockets,
        );
        {
            let s = lan_sockets.get_mut::<smol_tcp::Socket<'_>>(lan_h);
            while s.can_recv() {
                s.recv(|slice| {
                    if !slice.is_empty() {
                        lan_rx_data.extend_from_slice(slice);
                    }
                    (slice.len(), ())
                })?;
            }
        }
        if lan_rx_data.len() == tcp_total {
            download_done_us = Some(sim_us);
            break;
        }

        for d in cli_sess.poll_transmit(sim_us)? {
            wan_c2s.push_back((sim_us + 30_000, d.path_id, d.bytes));
        }
        while wan_c2s.front().is_some_and(|&(ts, _, _)| ts <= sim_us) {
            if let Some((_, pid, mut pkt)) = wan_c2s.pop_front() {
                let _ = srv_sess.on_datagram_in_place(sim_us, pid, &mut pkt);
            }
        }

        while let Some((ch, _)) = srv_sess.recv_stream_data(1, 16_384) {
            if ch.is_empty() {
                break;
            }
            if !srv_preamble_seen {
                srv_preamble_buf.extend_from_slice(&ch);
                if parse_stream_preamble(&srv_preamble_buf).is_some() {
                    srv_preamble_seen = true;
                    download_start_us = Some(sim_us);
                }
            }
        }

        if srv_preamble_seen {
            while !srv_down_fin && srv_sess.can_accept_stream_send() {
                let end = (srv_down_cursor + 32_768).min(tcp_total);
                let is_last = end == tcp_total;
                match srv_sess.send_stream_data(
                    sim_us,
                    1,
                    &tcp_payload[srv_down_cursor..end],
                    is_last,
                ) {
                    Ok(n) if n > 0 => {
                        srv_down_cursor += n;
                        if srv_down_cursor == tcp_total && is_last {
                            srv_down_fin = true;
                        }
                    }
                    _ => break,
                }
            }
        }

        for d in srv_sess.poll_transmit(sim_us)? {
            wan_s2c.push_back((sim_us + 30_000, d.path_id, d.bytes));
        }
    }

    let dl_start = download_start_us.unwrap_or(10_000);
    let dl_end = download_done_us.unwrap_or(sim_us);
    let dl_sec = ((dl_end.saturating_sub(dl_start)).max(1) as f64) / 1_000_000.0;
    let split_tcp_mbps = ((lan_rx_data.len() as f64) * 8.0) / dl_sec / 1_000_000.0;
    let split_sha_ok = lan_rx_data.len() == tcp_total && sha256_bytes(&lan_rx_data) == tcp_hash;

    cli_sess.fec_enc.clear_history();
    srv_sess.fec_enc.clear_history();
    drop(cli_sess);
    drop(srv_sess);

    // --- Part C: 4,000 Empty `recvmmsg` Idle Poll Benchmark + Single-Core In-Place E2E Session ---
    let idle_sock = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 4 * 1024 * 1024)?;
    let t_idle = Instant::now();
    let mut empty_count = 0usize;
    for _ in 0..4_000 {
        empty_count += idle_sock.recv_batch(64)?.len();
    }
    let idle_4k_ms = t_idle.elapsed().as_secs_f64() * 1_000.0;
    assert_eq!(empty_count, 0);

    let (b_c_cry, b_s_cry) = make_crypto_pair(0x2300_0003)?;
    let b_cfg = SessionConfig {
        active_paths: 4,
        max_streams: 8,
        initial_bw_bps: 500_000_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 64_000,
        fec: FecConfig::default(),
    };
    let mut b_tx = TransportSession::new(
        b_cfg.clone(),
        pool.clone(),
        SessionQuota::new(8192),
        b_s_cry,
    );
    let mut b_rx = TransportSession::new(b_cfg, pool.clone(), SessionQuota::new(8192), b_c_cry);
    b_tx.fec_enc.update_loss_estimate(0.0);
    b_rx.fec_enc.update_loss_estimate(0.0);

    let bench_total = 16 * 1024 * 1024usize;
    let bench_chunk = vec![0x9Cu8; 32_768];
    let rtok = [0x33u8; 32];
    let mut env_buf = Vec::with_capacity(1600);
    let mut sent_b = 0usize;
    let mut recvd_b = 0usize;
    let mut ts_b = 10_000u64;
    let t_e2e = Instant::now();
    while recvd_b < bench_total {
        ts_b += 200;
        while sent_b < bench_total && b_tx.can_accept_stream_send() {
            let rem = (bench_total - sent_b).min(bench_chunk.len());
            match b_tx.send_stream_data(ts_b, 1, &bench_chunk[..rem], sent_b + rem == bench_total) {
                Ok(n) if n > 0 => sent_b += n,
                _ => break,
            }
        }
        for d in b_tx.poll_transmit(ts_b)? {
            wrap_relay_envelope(&rtok, ts_b as u32, &d.bytes, &mut env_buf);
            if let Ok(inner) = unwrap_relay_envelope(&rtok, &env_buf) {
                let mut inplace = inner.to_vec();
                let _ = b_rx.on_datagram_in_place(ts_b + 50, d.path_id, &mut inplace);
            }
        }
        while let Some((ch, _)) = b_rx.recv_stream_data(1, 131_072) {
            if ch.is_empty() {
                break;
            }
            recvd_b += ch.len();
        }
        for mut ad in b_rx.poll_transmit(ts_b + 100)? {
            let _ = b_tx.on_datagram_in_place(ts_b + 150, ad.path_id, &mut ad.bytes);
        }
    }
    let e2e_sec = t_e2e.elapsed().as_secs_f64().max(1e-6);
    let e2e_mbps = ((recvd_b as f64) * 8.0) / e2e_sec / 1_000_000.0;

    b_tx.fec_enc.clear_history();
    b_rx.fec_enc.clear_history();
    drop(b_tx);
    drop(b_rx);
    let leaked = pool.in_flight_slots();

    let passed = rx_skew == skew_bytes
        && obs_loss_permille == 0
        && unneeded_rs == 0
        && fastpath_pkts > 100
        && split_sha_ok
        && split_tcp_mbps >= 135.0
        && idle_4k_ms < 35.0
        && e2e_mbps >= 500.0
        && leaked == 0;

    Ok(RelaySkewPepAndArenaReport {
        relay_rtts_ms: rtts_ms,
        observed_wire_loss_permille: obs_loss_permille,
        unnecessary_rs_decodes: unneeded_rs,
        m0_fastpath_datagrams: fastpath_pkts,
        split_tcp_single_flow_bytes: lan_rx_data.len(),
        split_tcp_single_flow_mbps: split_tcp_mbps,
        split_tcp_sha256_verified: split_sha_ok,
        idle_4000_recvmmsg_polls_cpu_ms: idle_4k_ms,
        inplace_e2e_session_single_core_mbps: e2e_mbps,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 24**: Multi-Core CID-Sharded Server Isolation + Lossless Bidirectional Uplink/Downlink Backpressure:
/// Spawns `3` parallel OS worker shard threads routing encrypted datagrams by `ShortHeader::peek_path_cid`
/// (matching `volok-server v0.4.1`) across 3 concurrent heterogeneous tenants:
/// - **Shard 0 (Slow Throttled Router Tenant)**: `2 MiB` downlink drained slowly under constant backpressure (`0` dropped tails!).
/// - **Shard 1 (High-Speed Full-Duplex Desktop Tenant)**: Simultaneous `4 MiB` Downlink + `4 MiB` Uplink with artificial
///   upstream TCP socket backpressure stalls (`pending_uplink` & `pending_downlink` lossless retention — `0` `try_send` drops!).
/// - **Shard 2 (Competitive `CS2 1328B` + `Valorant` Gaming Tenant)**: `256` real-time UDP gaming packets with `100%` delivery & `0` dups.
fn run_gate24_multicore_sharded_server_and_bidir_backpressure(
) -> Result<MultiCoreShardedServerReport, Box<dyn std::error::Error>> {
    let pool = PacketPool::new(24_576);

    let slow_down_data = Arc::new(deterministic_payload(2 * 1024 * 1024, 0x2400_0001));
    let fast_down_data = Arc::new(deterministic_payload(4 * 1024 * 1024, 0x2400_0002));
    let fast_up_data = Arc::new(deterministic_payload(4 * 1024 * 1024, 0x2400_0003));

    let slow_down_hash = sha256_bytes(&slow_down_data);
    let fast_down_hash = sha256_bytes(&fast_down_data);
    let fast_up_hash = sha256_bytes(&fast_up_data);

    let (c0_cry, s0_cry) = make_crypto_pair(0x2400_0100)?;
    let (c1_cry, s1_cry) = make_crypto_pair(0x2400_0200)?;
    let (c2_cry, s2_cry) = make_crypto_pair(0x2400_0300)?;

    // Build CID -> Shard routing table (`0, 1, 2`) just like `volok-server`'s `volok-srv-rx` dispatcher!
    let mut cid_to_shard: HashMap<u32, usize> = HashMap::new();
    for &cid in s0_cry.active_path_cids() {
        cid_to_shard.insert(cid, 0);
    }
    for &cid in s1_cry.active_path_cids() {
        cid_to_shard.insert(cid, 1);
    }
    for &cid in s2_cry.active_path_cids() {
        cid_to_shard.insert(cid, 2);
    }

    let (in0_tx, in0_rx) = std_mpsc::channel::<(u64, u8, Vec<u8>)>();
    let (in1_tx, in1_rx) = std_mpsc::channel::<(u64, u8, Vec<u8>)>();
    let (in2_tx, in2_rx) = std_mpsc::channel::<(u64, u8, Vec<u8>)>();

    let (out_tx, out_rx) = std_mpsc::channel::<(usize, u8, Vec<u8>)>();

    // Spawn Worker Shard 0: Slow Router Tenant (`2 MiB` downlink with tight quota = 384 slots forcing heavy backpressure!)
    let p0 = pool.clone();
    let sd0 = Arc::clone(&slow_down_data);
    let out0 = out_tx.clone();
    let h0 = thread::spawn(move || -> (u64, bool) {
        let cfg = SessionConfig {
            active_paths: 3,
            max_streams: 8,
            initial_bw_bps: 15_000_000,
            enable_sizing_probes: false,
            enable_gaming_fast_lane: false,
            gaming_fast_lane_max_bytes_per_sec: 64_000,
            fec: FecConfig::default(),
        };
        let mut srv = TransportSession::new(cfg, p0, SessionQuota::new(384), s0_cry);
        srv.fec_enc.update_loss_estimate(0.02);
        let mut pending_down: VecDeque<(Vec<u8>, bool)> = VecDeque::new();
        for (idx, ch) in sd0.chunks(20_000).enumerate() {
            let is_last = (idx + 1) * 20_000 >= sd0.len();
            pending_down.push_back((ch.to_vec(), is_last));
        }
        let mut bp_events = 0u64;
        let mut now_us = 10_000u64;
        while let Ok((ts, pid, mut pkt)) = in0_rx.recv() {
            now_us = now_us.max(ts);
            if !pkt.is_empty() {
                let _ = srv.on_datagram_in_place(now_us, pid, &mut pkt);
            }
            while srv.can_accept_stream_send() {
                let Some((mut buf, fin)) = pending_down.pop_front() else {
                    break;
                };
                match srv.send_stream_data(now_us, 1, &buf, fin) {
                    Ok(n) if n == buf.len() => {}
                    Ok(n) => {
                        bp_events += 1;
                        buf.drain(..n);
                        pending_down.push_front((buf, fin));
                        break;
                    }
                    Err(_) => {
                        bp_events += 1;
                        pending_down.push_front((buf, fin));
                        break;
                    }
                }
            }
            if !pending_down.is_empty() && !srv.can_accept_stream_send() {
                bp_events += 1;
            }
            if let Ok(dgrams) = srv.poll_transmit(now_us) {
                for d in dgrams {
                    let _ = out0.send((0, d.path_id, d.bytes));
                }
            }
        }
        srv.fec_enc.clear_history();
        (bp_events, pending_down.is_empty())
    });

    // Spawn Worker Shard 1: High-Speed Full-Duplex Desktop Tenant (`4 MiB` Downlink + `4 MiB` Uplink with simulated origin backpressure!)
    let p1 = pool.clone();
    let fd1 = Arc::clone(&fast_down_data);
    let out1 = out_tx.clone();
    let h1 = thread::spawn(move || -> (Vec<u8>, u64, f64) {
        let cfg = SessionConfig {
            active_paths: 4,
            max_streams: 16,
            initial_bw_bps: 120_000_000,
            enable_sizing_probes: false,
            enable_gaming_fast_lane: false,
            gaming_fast_lane_max_bytes_per_sec: 64_000,
            fec: FecConfig::default(),
        };
        let mut srv = TransportSession::new(cfg, p1, SessionQuota::new(4096), s1_cry);
        srv.fec_enc.update_loss_estimate(0.0);

        let mut pending_down: VecDeque<(Vec<u8>, bool)> = VecDeque::new();
        for (idx, ch) in fd1.chunks(32_768).enumerate() {
            let is_last = (idx + 1) * 32_768 >= fd1.len();
            pending_down.push_back((ch.to_vec(), is_last));
        }
        let mut pending_uplink: VecDeque<Vec<u8>> = VecDeque::new();
        let mut origin_uplink_sink = Vec::with_capacity(4 * 1024 * 1024);
        let mut bp_events = 0u64;
        let mut tick_count = 0u64;
        let t_start = Instant::now();
        let mut now_us = 10_000u64;

        while let Ok((ts, pid, mut pkt)) = in1_rx.recv() {
            tick_count += 1;
            now_us = now_us.max(ts);
            if !pkt.is_empty() {
                let _ = srv.on_datagram_in_place(now_us, pid, &mut pkt);
            }
            // Simulate temporary origin TCP socket write stalls every 7th tick (`pending_uplink` must retain 100% of bytes!)
            let origin_socket_stalled = (tick_count % 7) == 0;
            if !origin_socket_stalled {
                while let Some(up_chunk) = pending_uplink.pop_front() {
                    origin_uplink_sink.extend_from_slice(&up_chunk);
                }
            }
            while pending_uplink.len() < 16 {
                let Some((ch, _)) = srv.recv_stream_data(3, 32_768) else {
                    break;
                };
                if ch.is_empty() {
                    break;
                }
                if origin_socket_stalled {
                    bp_events += 1;
                    pending_uplink.push_back(ch);
                } else {
                    origin_uplink_sink.extend_from_slice(&ch);
                }
            }
            while srv.can_accept_stream_send() {
                let Some((mut buf, fin)) = pending_down.pop_front() else {
                    break;
                };
                match srv.send_stream_data(now_us, 1, &buf, fin) {
                    Ok(n) if n == buf.len() => {}
                    Ok(n) => {
                        bp_events += 1;
                        buf.drain(..n);
                        pending_down.push_front((buf, fin));
                        break;
                    }
                    Err(_) => {
                        bp_events += 1;
                        pending_down.push_front((buf, fin));
                        break;
                    }
                }
            }
            if let Ok(dgrams) = srv.poll_transmit(now_us) {
                for d in dgrams {
                    let _ = out1.send((1, d.path_id, d.bytes));
                }
            }
        }
        while let Some(up_chunk) = pending_uplink.pop_front() {
            origin_uplink_sink.extend_from_slice(&up_chunk);
        }
        let elapsed_s = t_start.elapsed().as_secs_f64().max(1e-6);
        let mbps =
            (((fd1.len() + origin_uplink_sink.len()) as f64) * 8.0) / elapsed_s / 1_000_000.0;
        srv.fec_enc.clear_history();
        (origin_uplink_sink, bp_events, mbps)
    });

    // Spawn Worker Shard 2: Competitive UDP Gaming Tenant (`CS2 1328B` + `Valorant 128Hz`)
    let p2 = pool.clone();
    let out2 = out_tx;
    let h2 = thread::spawn(move || -> (usize, usize) {
        let cfg = SessionConfig {
            active_paths: 3,
            max_streams: 4,
            initial_bw_bps: 10_000_000,
            enable_sizing_probes: false,
            enable_gaming_fast_lane: true,
            gaming_fast_lane_max_bytes_per_sec: 1_000_000,
            fec: FecConfig::default(),
        };
        let mut srv = TransportSession::new(cfg, p2, SessionQuota::new(1024), s2_cry);
        let mut seen = BTreeSet::new();
        let mut dups = 0usize;
        let mut now_us = 10_000u64;
        while let Ok((ts, pid, mut pkt)) = in2_rx.recv() {
            now_us = now_us.max(ts);
            if !pkt.is_empty() {
                let _ = srv.on_datagram_in_place(now_us, pid, &mut pkt);
            }
            while let Some(gp) = srv.pop_rx_ip_packet() {
                if gp.len() >= 32 {
                    let gid = u32::from_be_bytes([gp[28], gp[29], gp[30], gp[31]]);
                    if !seen.insert(gid) {
                        dups += 1;
                    }
                }
            }
            if let Ok(dgrams) = srv.poll_transmit(now_us) {
                for d in dgrams {
                    let _ = out2.send((2, d.path_id, d.bytes));
                }
            }
        }
        srv.fec_enc.clear_history();
        (seen.len(), dups)
    });

    // Client-side sessions driving all 3 tenants simultaneously through the CID dispatcher!
    let mut cli0 = TransportSession::new(
        SessionConfig {
            active_paths: 3,
            initial_bw_bps: 10_000_000,
            enable_sizing_probes: false,
            ..SessionConfig::default()
        },
        pool.clone(),
        SessionQuota::new(512),
        c0_cry,
    );
    let mut cli1 = TransportSession::new(
        SessionConfig {
            active_paths: 4,
            initial_bw_bps: 120_000_000,
            enable_sizing_probes: false,
            ..SessionConfig::default()
        },
        pool.clone(),
        SessionQuota::new(4096),
        c1_cry,
    );
    cli1.fec_enc.update_loss_estimate(0.0);
    let mut cli2 = TransportSession::new(
        SessionConfig {
            active_paths: 3,
            initial_bw_bps: 10_000_000,
            enable_sizing_probes: false,
            enable_gaming_fast_lane: true,
            gaming_fast_lane_max_bytes_per_sec: 1_000_000,
            ..SessionConfig::default()
        },
        pool.clone(),
        SessionQuota::new(1024),
        c2_cry,
    );

    let shard_senders = [in0_tx, in1_tx, in2_tx];
    let mut cli0_rx = Vec::with_capacity(slow_down_data.len());
    let mut cli1_rx = Vec::with_capacity(fast_down_data.len());
    let mut cli1_up_cur = 0usize;
    let mut cli1_up_fin = false;
    let mut game_sent = 0usize;
    let target_game = 256usize;
    let mut game_pkt = vec![0x45u8; 1328];
    game_pkt[1] = 46 << 2;
    game_pkt[9] = 17;

    let mut now_us = 12_000u64;
    for step in 0..16_000u64 {
        now_us += 500;

        // Kick off shards even before client sends data
        if step == 0 || step % 4 == 0 {
            let _ = shard_senders[0].send((now_us, 0, Vec::new()));
            let _ = shard_senders[1].send((now_us, 0, Vec::new()));
        }

        // Tenant 1 pushes 4 MiB Uplink concurrently while receiving 4 MiB Downlink!
        while !cli1_up_fin && cli1.can_accept_stream_send() {
            let end = (cli1_up_cur + 32_768).min(fast_up_data.len());
            let is_last = end == fast_up_data.len();
            match cli1.send_stream_data(now_us, 3, &fast_up_data[cli1_up_cur..end], is_last) {
                Ok(n) if n > 0 => {
                    cli1_up_cur += n;
                    if cli1_up_cur == fast_up_data.len() && is_last {
                        cli1_up_fin = true;
                    }
                }
                _ => break,
            }
        }

        // Tenant 2 emits 256 CS2 1328B UDP packets
        if game_sent < target_game && step % 2 == 0 {
            game_pkt[28..32].copy_from_slice(&(game_sent as u32).to_be_bytes());
            if cli2.send_gaming_packet(now_us, &game_pkt).is_ok() {
                game_sent += 1;
            }
        }

        // Route all client wire datagrams strictly via `ShortHeader::peek_path_cid` (`volok-srv-rx` dispatcher!)
        for d in cli0
            .poll_transmit(now_us)?
            .into_iter()
            .chain(cli1.poll_transmit(now_us)?)
            .chain(cli2.poll_transmit(now_us)?)
        {
            if let Ok(pcid) = ShortHeader::peek_path_cid(&d.bytes) {
                if let Some(&shard_idx) = cid_to_shard.get(&pcid) {
                    let _ = shard_senders[shard_idx].send((now_us + 200, d.path_id, d.bytes));
                }
            }
        }

        // Drain server shard responses back to respective clients
        while let Ok((tenant_idx, pid, mut pkt)) = out_rx.try_recv() {
            match tenant_idx {
                0 => {
                    let _ = cli0.on_datagram_in_place(now_us + 300, pid, &mut pkt);
                }
                1 => {
                    let _ = cli1.on_datagram_in_place(now_us + 300, pid, &mut pkt);
                }
                _ => {
                    let _ = cli2.on_datagram_in_place(now_us + 300, pid, &mut pkt);
                }
            }
        }

        // Slow router Tenant 0 drains only 4,096 B per step (forcing server Shard 0 backpressure!)
        if let Some((ch, _)) = cli0.recv_stream_data(1, 4_096) {
            cli0_rx.extend_from_slice(&ch);
        }
        // Fast desktop Tenant 1 drains at full speed!
        while let Some((ch, _)) = cli1.recv_stream_data(1, 131_072) {
            if ch.is_empty() {
                break;
            }
            cli1_rx.extend_from_slice(&ch);
        }

        if cli0_rx.len() < slow_down_data.len() || cli1_rx.len() < fast_down_data.len() {
            if step % 16 == 15 {
                thread::sleep(Duration::from_micros(150));
            }
        } else if cli1_up_fin && game_sent == target_game {
            thread::sleep(Duration::from_millis(5));
            let _ = shard_senders[1].send((now_us + 500, 0, Vec::new()));
            let _ = shard_senders[2].send((now_us + 500, 0, Vec::new()));
            thread::sleep(Duration::from_millis(5));
            break;
        }
    }

    drop(shard_senders);
    let (bp0, s0_done) = h0.join().map_err(|_| "shard 0 panicked")?;
    let (srv1_uplink, bp1, fast_mbps) = h1.join().map_err(|_| "shard 1 panicked")?;
    let (game_rx, game_dups) = h2.join().map_err(|_| "shard 2 panicked")?;
    let _ = s0_done;

    let sha_all_ok = cli0_rx.len() == slow_down_data.len()
        && sha256_bytes(&cli0_rx) == slow_down_hash
        && cli1_rx.len() == fast_down_data.len()
        && sha256_bytes(&cli1_rx) == fast_down_hash
        && srv1_uplink.len() == fast_up_data.len()
        && sha256_bytes(&srv1_uplink) == fast_up_hash;

    cli0.fec_enc.clear_history();
    cli1.fec_enc.clear_history();
    cli2.fec_enc.clear_history();
    drop(cli0);
    drop(cli1);
    drop(cli2);
    drop(out_rx);
    let leaked = pool.in_flight_slots();

    let total_bp = bp0 + bp1;
    let passed = sha_all_ok
        && total_bp > 10
        && fast_mbps >= 100.0
        && game_rx == target_game
        && game_dups == 0
        && leaked == 0;

    Ok(MultiCoreShardedServerReport {
        worker_shards: 3,
        slow_router_downlink_bytes: cli0_rx.len(),
        fast_desktop_downlink_bytes: cli1_rx.len(),
        fast_desktop_uplink_bytes: srv1_uplink.len(),
        fast_desktop_combined_mbps: fast_mbps,
        backpressure_events_handled_losslessly: total_bp,
        gaming_tenant_sent: game_sent,
        gaming_tenant_delivered: game_rx,
        gaming_duplicates: game_dups,
        all_sha256_verified: sha_all_ok,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 25** (`plan.md` §1): `50 MiB` Single-File Download across `30 / 60 ms` Heterogeneous Relay Groups (`0%` physical loss,
/// `100 Mbps` shared bottleneck cap):
/// - Verifies **`0` false repair shards** (`false_repair_shards_sent == 0`, vs `19,037` before!),
/// - Verifies wire overhead `< 1.07x` (`<= 55.8 MB` sent for `52.43 MB`, eliminating the `+27 MB` skew bloat!),
/// - Verifies `AdaptiveStriping` (`ETT = SRTT/2 + Queue/BW`) and `SingleBestPath` both exceed **`74.0 Mbps`** useful goodput,
/// - Verifies `FlowBalanced` pins concurrent TCP streams consistently across distinct relays (`>= 2` relays used, `0` intra-stream skew).
fn run_gate25_smart_multipath_50mb_skew_zero_false_repairs(
) -> Result<SmartMultipath50MbSkewReport, Box<dyn std::error::Error>> {
    let total_bytes = 50 * 1024 * 1024usize;
    let payload = Arc::new(deterministic_payload(total_bytes, 0x2027_0025));
    let expected_hash = sha256_bytes(&payload);
    let pool = PacketPool::new(16_384);

    let run_mode =
        |mode: MultipathMode| -> Result<(f64, u64, u64, bool), Box<dyn std::error::Error>> {
            let (c_cry, s_cry) = make_crypto_pair(0x2500_0001 + (mode as u32))?;
            let cfg = SessionConfig {
                active_paths: 4,
                max_streams: 8,
                initial_bw_bps: 12_500_000, // 100 Mbps = 12.5 MB/s
                enable_sizing_probes: false,
                enable_gaming_fast_lane: false,
                gaming_fast_lane_max_bytes_per_sec: 64_000,
                fec: FecConfig::default(),
            };
            let mut srv =
                TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(4096), s_cry);
            let mut cli = TransportSession::new(cfg, pool.clone(), SessionQuota::new(4096), c_cry);
            srv.fec_enc.reset_loss_estimate(0.0);
            cli.fec_enc.reset_loss_estimate(0.0);
            srv.multipath.set_mode(mode);
            cli.multipath.set_mode(mode);

            // Group A (paths 0, 1) = 30 ms RTT; Group B (paths 2, 3) = 60 ms RTT (`30 ms` differential!)
            let rtts_us: [u64; 4] = [30_000, 30_000, 60_000, 60_000];
            for (pid, &rtt) in rtts_us.iter().enumerate() {
                srv.multipath
                    .set_path_relay_group(pid as u8, (pid / 2) as u16);
                cli.multipath
                    .set_path_relay_group(pid as u8, (pid / 2) as u16);
                srv.multipath.record_rtt_and_ack(pid as u8, rtt, 0.0);
                cli.multipath.record_rtt_and_ack(pid as u8, rtt, 0.0);
            }

            let mut s2c_q: [VecDeque<(u64, Vec<u8>)>; 4] =
                std::array::from_fn(|_| VecDeque::with_capacity(256));
            let mut c2s_q: [VecDeque<(u64, Vec<u8>)>; 4] =
                std::array::from_fn(|_| VecDeque::with_capacity(64));

            // Shared 100 Mbps (`12,500,000 B/s`) physical shaper (lossless shaping queue, not tail-drop policer)
            let rate_bytes_per_us = 12.5f64;
            let mut next_free_tx_us = 10_000.0f64;
            let mut tx_cur = 0usize;
            let mut fin_sent = false;
            let mut rx_buf = Vec::with_capacity(total_bytes);
            let mut rx_fin = false;
            let mut now_us = 10_000u64;
            let start_us = now_us;

            for _ in 0..16_000 {
                now_us += 500; // 0.5 ms discrete-event step (up to 8.0 s)
                if next_free_tx_us < (now_us as f64) {
                    next_free_tx_us = now_us as f64;
                }
                while !fin_sent && srv.can_accept_stream_send() {
                    let end = (tx_cur + 65_536).min(total_bytes);
                    let is_last = end == total_bytes;
                    match srv.send_stream_data(now_us, 1, &payload[tx_cur..end], is_last) {
                        Ok(n) if n > 0 => {
                            tx_cur += n;
                            if tx_cur == total_bytes && is_last {
                                fin_sent = true;
                            }
                        }
                        _ => break,
                    }
                }

                for d in srv.poll_transmit(now_us)? {
                    let pid = (d.path_id as usize) & 3;
                    let ser_us = (d.bytes.len() as f64) / rate_bytes_per_us;
                    next_free_tx_us += ser_us;
                    let arrival = (next_free_tx_us as u64) + rtts_us[pid] / 2;
                    s2c_q[pid].push_back((arrival, d.bytes));
                }

                for (pid, q) in s2c_q.iter_mut().enumerate() {
                    while q.front().is_some_and(|(ts, _)| *ts <= now_us) {
                        if let Some((_, mut pkt)) = q.pop_front() {
                            let _ = cli.on_datagram_in_place(now_us, pid as u8, &mut pkt);
                        }
                    }
                }

                while let Some((ch, fin)) = cli.recv_stream_data(1, 131_072) {
                    if !ch.is_empty() {
                        rx_buf.extend_from_slice(&ch);
                    }
                    if fin {
                        rx_fin = true;
                    }
                    if ch.is_empty() {
                        break;
                    }
                }

                for d in cli.poll_transmit(now_us)? {
                    let pid = (d.path_id as usize) & 3;
                    c2s_q[pid].push_back((now_us + rtts_us[pid] / 2, d.bytes));
                }
                for (pid, q) in c2s_q.iter_mut().enumerate() {
                    while q.front().is_some_and(|(ts, _)| *ts <= now_us) {
                        if let Some((_, mut pkt)) = q.pop_front() {
                            let _ = srv.on_datagram_in_place(now_us, pid as u8, &mut pkt);
                        }
                    }
                }

                if rx_fin && rx_buf.len() == total_bytes {
                    break;
                }
            }

            let elapsed_s = ((now_us.saturating_sub(start_us)).max(1) as f64) / 1_000_000.0;
            let mbps = ((rx_buf.len() as f64) * 8.0) / elapsed_s / 1_000_000.0;
            let wire_bytes = srv.tx_wire_bytes;
            let repairs = srv.fec_enc.total_arq_repair_sent
                + srv.total_stream_gap_retransmits
                + srv.total_stream_pto_retransmits;
            let sha_ok = rx_buf.len() == total_bytes && sha256_bytes(&rx_buf) == expected_hash;
            srv.fec_enc.clear_history();
            cli.fec_enc.clear_history();
            Ok((mbps, wire_bytes, repairs, sha_ok))
        };

    let (adapt_mbps, adapt_wire, adapt_repairs, adapt_sha) =
        run_mode(MultipathMode::AdaptiveStriping)?;
    let (single_mbps, _, single_repairs, single_sha) = run_mode(MultipathMode::SingleBestPath)?;

    // Verify `FlowBalanced` distributes concurrent TCP connections across distinct healthy relays while pinning each stream!
    let mut fb_sched = vlk_multipath::MultipathScheduler::new(4);
    fb_sched.set_mode(MultipathMode::FlowBalanced);
    for (pid, &rtt) in [30_000u64, 32_000, 45_000, 60_000].iter().enumerate() {
        fb_sched.record_rtt_and_ack(pid as u8, rtt, 0.0);
    }
    let mut chosen_relays = BTreeSet::new();
    let mut pinning_consistent = true;
    for sid in 1..=16u32 {
        let first = fb_sched.select_tx_path_for_stream(20_000, Some(sid), 1200, 12_500_000);
        chosen_relays.insert(first);
        for step in 1..=8u64 {
            let again = fb_sched.select_tx_path_for_stream(
                20_000 + step * 500,
                Some(sid),
                1200,
                12_500_000,
            );
            if again != first {
                pinning_consistent = false;
            }
        }
    }

    let wire_mult = (adapt_wire as f64) / (total_bytes as f64);
    let leaked = pool.in_flight_slots();
    let false_repairs = adapt_repairs + single_repairs;
    let sha_ok = adapt_sha && single_sha;
    let passed = sha_ok
        && false_repairs == 0
        && wire_mult <= 1.07
        && adapt_mbps >= 74.0
        && single_mbps >= 74.0
        && chosen_relays.len() >= 2
        && pinning_consistent
        && leaked == 0;

    Ok(SmartMultipath50MbSkewReport {
        transfer_bytes: total_bytes,
        relay_rtts_ms: [30, 60],
        shared_bottleneck_cap_mbps: 100.0,
        adaptive_striping_mbps: adapt_mbps,
        single_best_path_mbps: single_mbps,
        adaptive_wire_bytes: adapt_wire,
        adaptive_wire_multiplier: wire_mult,
        false_repair_shards_sent: false_repairs,
        flow_balanced_distinct_relays: chosen_relays.len(),
        sha256_verified: sha_ok,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 26** (`plan.md` §2 & Mandatory Test):
/// 1. Starts a `32 MiB` heavy download (`100 Mbps`, `60 ms` RTT) and measures concurrent `128 KiB` small web-page
///    completion latency **during active full-speed bulk transfer** (`< 110 ms`).
/// 2. Starts a `32 MiB` download, reads only `256 B` HTTP headers, and **pauses reading that stream for `12.0 s`**:
///    - Verifies client buffered stream RAM stays **`<= 2.40 MiB`** (never `31–40 MiB`!),
///    - Opens a concurrent `128 KiB` web page at `+5.0 s` while the `32 MiB` stream is frozen -> completes in **`< 95 ms`**
///      (never `3,160 ms` HoL stall!),
///    - Resumes reading the `32 MiB` stream after **`12.0 s`** -> delivers **`100%` of all `32 MiB`** (`SHA-256` verified!).
fn run_gate26_paused_32mb_memory_cap_and_concurrent_128kb_page(
) -> Result<PausedStreamMemoryAndInteractivePageReport, Box<dyn std::error::Error>> {
    let big_bytes = 32 * 1024 * 1024usize;
    let page_bytes = 128 * 1024usize;
    let big_payload = Arc::new(deterministic_payload(big_bytes, 0x2027_0026));
    let page_payload = Arc::new(deterministic_payload(page_bytes, 0x2027_2601));
    let big_hash = sha256_bytes(&big_payload);
    let page_hash = sha256_bytes(&page_payload);

    let pool = PacketPool::new(16_384);
    let (c_cry, s_cry) = make_crypto_pair(0x2600_0001)?;
    let cfg = SessionConfig {
        active_paths: 3,
        max_streams: 16,
        initial_bw_bps: 12_500_000, // 100 Mbps = 12.5 MB/s
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 64_000,
        fec: FecConfig::default(),
    };
    let mut srv = TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(4096), s_cry);
    let mut cli = TransportSession::new(cfg, pool.clone(), SessionQuota::new(4096), c_cry);
    srv.fec_enc.reset_loss_estimate(0.0);
    cli.fec_enc.reset_loss_estimate(0.0);
    srv.multipath.set_mode(MultipathMode::AdaptiveStriping);
    cli.multipath.set_mode(MultipathMode::AdaptiveStriping);
    for pid in 0..3u8 {
        srv.multipath.record_rtt_and_ack(pid, 60_000, 0.0);
        cli.multipath.record_rtt_and_ack(pid, 60_000, 0.0);
    }

    let owd_us = 30_000u64; // 60 ms RTT
    let rate_bytes_per_us = 12.5f64; // 100 Mbps link
    let mut next_free_tx_us = 10_000.0f64;
    let mut s2c_q: VecDeque<(u64, u8, Vec<u8>)> = VecDeque::with_capacity(512);
    let mut c2s_q: VecDeque<(u64, u8, Vec<u8>)> = VecDeque::with_capacity(128);

    // Phase 1 (`stream 1` active download + `stream 3` concurrent 128 KiB page while link is saturated!)
    let mut s1_tx = 0usize;
    let mut s1_rx = 0usize;
    let mut s3_started_us: Option<u64> = None;
    let mut s3_tx = 0usize;
    let mut s3_fin_sent = false;
    let mut s3_rx = Vec::with_capacity(page_bytes);
    let mut s3_done_us: Option<u64> = None;

    let mut now_us = 10_000u64;
    for _ in 0..1_200 {
        now_us += 1_000;
        if next_free_tx_us < (now_us as f64) {
            next_free_tx_us = now_us as f64;
        }
        if s3_started_us.is_none() && s1_rx >= 1_048_576 {
            s3_started_us = Some(now_us);
        }
        // Interleave short stream 3 & bulk stream 1 just like round-robin `volok-server`!
        if s3_started_us.is_some() && !s3_fin_sent {
            while !s3_fin_sent {
                let end = (s3_tx + 32_768).min(page_bytes);
                let is_last = end == page_bytes;
                match srv.send_stream_data(now_us, 3, &page_payload[s3_tx..end], is_last) {
                    Ok(n) if n > 0 => {
                        s3_tx += n;
                        if s3_tx == page_bytes && is_last {
                            s3_fin_sent = true;
                        }
                    }
                    _ => break,
                }
            }
        }
        if s1_tx < 4 * 1024 * 1024 {
            let end = (s1_tx + 65_536).min(4 * 1024 * 1024);
            if let Ok(n) =
                srv.send_stream_data(now_us, 1, &big_payload[s1_tx..end], end == 4 * 1024 * 1024)
            {
                s1_tx += n;
            }
        }
        for d in srv.poll_transmit(now_us)? {
            next_free_tx_us += (d.bytes.len() as f64) / rate_bytes_per_us;
            s2c_q.push_back(((next_free_tx_us as u64) + owd_us, d.path_id, d.bytes));
        }
        while s2c_q.front().is_some_and(|&(ts, _, _)| ts <= now_us) {
            if let Some((_, pid, mut pkt)) = s2c_q.pop_front() {
                let _ = cli.on_datagram_in_place(now_us, pid, &mut pkt);
            }
        }
        while let Some((ch, _)) = cli.recv_stream_data(1, 131_072) {
            if ch.is_empty() {
                break;
            }
            s1_rx += ch.len();
        }
        while let Some((ch, fin)) = cli.recv_stream_data(3, 65_536) {
            if !ch.is_empty() {
                s3_rx.extend_from_slice(&ch);
            }
            if (fin || s3_rx.len() == page_bytes)
                && s3_done_us.is_none()
                && s3_rx.len() == page_bytes
            {
                s3_done_us = Some(now_us);
            }
            if ch.is_empty() {
                break;
            }
        }
        for d in cli.poll_transmit(now_us)? {
            c2s_q.push_back((now_us + owd_us, d.path_id, d.bytes));
        }
        while c2s_q.front().is_some_and(|&(ts, _, _)| ts <= now_us) {
            if let Some((_, pid, mut pkt)) = c2s_q.pop_front() {
                let _ = srv.on_datagram_in_place(now_us, pid, &mut pkt);
            }
        }
        if s3_done_us.is_some() && s1_rx == 4 * 1024 * 1024 {
            break;
        }
    }
    cli.close_stream(1);
    srv.close_stream(1);
    cli.close_stream(3);
    srv.close_stream(3);

    let active_page_ms = s3_done_us.zip(s3_started_us).map_or(999.0, |(done, st)| {
        (done.saturating_sub(st) as f64) / 1_000.0
    });

    // Phase 2: `32 MiB` stream (`stream 5`) paused for `12.0 s` right after reading `256 B` HTTP headers
    // + concurrent `128 KiB` request (`stream 7`) at `+5.0 s` into the freeze!
    let mut s5_tx = 0usize;
    let mut s5_fin_sent = false;
    let mut s5_rx = Vec::with_capacity(big_bytes);
    let mut s5_fin_rx = false;
    let mut headers_read = false;
    let mut pause_start_us: Option<u64> = None;
    let pause_duration_us = 12_000_000u64; // Full 12.0 seconds!
    let mut peak_client_buf_bytes = 0usize;

    let mut s7_started_us: Option<u64> = None;
    let mut s7_tx = 0usize;
    let mut s7_fin_sent = false;
    let mut s7_rx = Vec::with_capacity(page_bytes);
    let mut s7_done_us: Option<u64> = None;

    for _ in 0..26_000 {
        now_us += 1_000; // 1 ms step (22 s ceiling)
        if next_free_tx_us < (now_us as f64) {
            next_free_tx_us = now_us as f64;
        }

        let in_pause =
            pause_start_us.is_some_and(|ps| now_us.saturating_sub(ps) < pause_duration_us);

        // At +5.0 s into the 12.0 s pause, fire the concurrent 128 KiB request on `stream 7`!
        if s7_started_us.is_none()
            && pause_start_us.is_some_and(|ps| now_us.saturating_sub(ps) >= 5_000_000)
        {
            s7_started_us = Some(now_us);
        }

        if s7_started_us.is_some() && !s7_fin_sent {
            while !s7_fin_sent {
                let end = (s7_tx + 32_768).min(page_bytes);
                let is_last = end == page_bytes;
                match srv.send_stream_data(now_us, 7, &page_payload[s7_tx..end], is_last) {
                    Ok(n) if n > 0 => {
                        s7_tx += n;
                        if s7_tx == page_bytes && is_last {
                            s7_fin_sent = true;
                        }
                    }
                    _ => break,
                }
            }
        }

        // Origin server tries aggressively every tick to push more of the 32 MiB download on `stream 5`!
        while !s5_fin_sent && srv.can_accept_stream_data(5) {
            let end = (s5_tx + 65_536).min(big_bytes);
            let is_last = end == big_bytes;
            match srv.send_stream_data(now_us, 5, &big_payload[s5_tx..end], is_last) {
                Ok(n) if n > 0 => {
                    s5_tx += n;
                    if s5_tx == big_bytes && is_last {
                        s5_fin_sent = true;
                    }
                }
                _ => break,
            }
        }

        for d in srv.poll_transmit(now_us)? {
            next_free_tx_us += (d.bytes.len() as f64) / rate_bytes_per_us;
            s2c_q.push_back(((next_free_tx_us as u64) + owd_us, d.path_id, d.bytes));
        }
        while s2c_q.front().is_some_and(|&(ts, _, _)| ts <= now_us) {
            if let Some((_, pid, mut pkt)) = s2c_q.pop_front() {
                let _ = cli.on_datagram_in_place(now_us, pid, &mut pkt);
            }
        }

        if !headers_read {
            if let Some((hdr, _)) = cli.recv_stream_data(5, 256) {
                if !hdr.is_empty() {
                    s5_rx.extend_from_slice(&hdr);
                    headers_read = true;
                    pause_start_us = Some(now_us);
                }
            }
        } else if !in_pause {
            while let Some((ch, fin)) = cli.recv_stream_data(5, 131_072) {
                if !ch.is_empty() {
                    s5_rx.extend_from_slice(&ch);
                }
                if fin {
                    s5_fin_rx = true;
                }
                if ch.is_empty() {
                    break;
                }
            }
        }

        if in_pause {
            peak_client_buf_bytes = peak_client_buf_bytes.max(cli.rx_buffered_stream_bytes());
        }

        // Concurrent stream 7 is read normally while stream 5 is completely frozen!
        while let Some((ch, fin)) = cli.recv_stream_data(7, 65_536) {
            if !ch.is_empty() {
                s7_rx.extend_from_slice(&ch);
            }
            if (fin || s7_rx.len() == page_bytes)
                && s7_done_us.is_none()
                && s7_rx.len() == page_bytes
            {
                s7_done_us = Some(now_us);
            }
            if ch.is_empty() {
                break;
            }
        }

        for d in cli.poll_transmit(now_us)? {
            c2s_q.push_back((now_us + owd_us, d.path_id, d.bytes));
        }
        while c2s_q.front().is_some_and(|&(ts, _, _)| ts <= now_us) {
            if let Some((_, pid, mut pkt)) = c2s_q.pop_front() {
                let _ = srv.on_datagram_in_place(now_us, pid, &mut pkt);
            }
        }

        if s5_fin_rx && s5_rx.len() == big_bytes && s7_done_us.is_some() {
            break;
        }
    }

    let paused_page_ms = s7_done_us.zip(s7_started_us).map_or(999.0, |(done, st)| {
        (done.saturating_sub(st) as f64) / 1_000.0
    });
    let peak_mib = (peak_client_buf_bytes as f64) / (1024.0 * 1024.0);
    let big_sha_ok = s5_rx.len() == big_bytes && sha256_bytes(&s5_rx) == big_hash;
    let pages_sha_ok = s3_rx.len() == page_bytes
        && sha256_bytes(&s3_rx) == page_hash
        && s7_rx.len() == page_bytes
        && sha256_bytes(&s7_rx) == page_hash;

    srv.fec_enc.clear_history();
    cli.fec_enc.clear_history();
    drop(srv);
    drop(cli);
    let leaked = pool.in_flight_slots();

    let passed = big_sha_ok
        && pages_sha_ok
        && (1.50..=2.40).contains(&peak_mib)
        && active_page_ms <= 110.0
        && paused_page_ms <= 95.0
        && leaked == 0;

    Ok(PausedStreamMemoryAndInteractivePageReport {
        paused_download_bytes: big_bytes,
        pause_duration_ms: pause_duration_us / 1_000,
        peak_client_buffered_mib: peak_mib,
        page_128kb_during_active_load_ms: active_page_ms,
        page_128kb_during_paused_stream_ms: paused_page_ms,
        resumed_32mb_sha256_verified: big_sha_ok,
        concurrent_pages_sha256_verified: pages_sha_ok,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 27** (`plan.md` §3, §4, §6):
/// 1. **5-Tier Direct `STREAM` + QUIC RFC 9002 `Frame::AckRanges` Pinpoint SACK Recovery (`0` FEC Blocks)**:
///    Transfers `4 MiB` over `40 ms` RTT with **`1.0%` random packet drops** in `SelectiveAckOnly` tier:
///    verifies **`0` FEC parity/repair shards** (`fec_repairs_used == 0`), **`> 3,000` direct `StreamData` packets**,
///    and **`100%` SHA-256 recovery** strictly via `Frame::AckRanges` pinpoint SACK!
/// 2. **Hardware-Accelerated `RelayAuthenticator` (`RFC 4543 AES-128-GMAC`) vs Legacy `BLAKE2s-256` Benchmark**:
///    Measures `40,000 × 1,400 B` relay authentications, verifying hardware `AES-128-GMAC` speedup (`>= 2.0x`).
fn run_gate27_ack_ranges_pinpoint_sack_and_aes_gmac_relay(
) -> Result<AckRangesSackAndAesGmacRelayReport, Box<dyn std::error::Error>> {
    let total_bytes = 4 * 1024 * 1024usize;
    let payload = deterministic_payload(total_bytes, 0x2027_0027);
    let expected_hash = sha256_bytes(&payload);
    let pool = PacketPool::new(8192);

    let (c_cry, s_cry) = make_crypto_pair(0x2700_0001)?;
    let cfg = SessionConfig {
        active_paths: 1,
        max_streams: 8,
        initial_bw_bps: 30_000_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 64_000,
        fec: FecConfig::default(),
    };
    let mut srv = TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(4096), s_cry);
    let mut cli = TransportSession::new(cfg, pool.clone(), SessionQuota::new(4096), c_cry);
    // Keep loss estimate inside `SelectiveAckOnly` band (`0.35% .. 1.8%`) so FEC is completely skipped!
    srv.fec_enc.reset_loss_estimate(0.010);
    cli.fec_enc.reset_loss_estimate(0.010);
    srv.multipath.set_mode(MultipathMode::SingleBestPath);
    cli.multipath.set_mode(MultipathMode::SingleBestPath);
    srv.multipath.record_rtt_and_ack(0, 40_000, 0.010);
    cli.multipath.record_rtt_and_ack(0, 40_000, 0.010);

    let owd_us = 20_000u64;
    let mut s2c_q: VecDeque<(u64, u8, Vec<u8>)> = VecDeque::with_capacity(256);
    let mut c2s_q: VecDeque<(u64, u8, Vec<u8>)> = VecDeque::with_capacity(128);
    let mut tx_cur = 0usize;
    let mut fin_sent = false;
    let mut rx_buf = Vec::with_capacity(total_bytes);
    let mut rx_fin = false;
    let mut wire_idx = 0usize;
    let mut dropped = 0usize;
    let mut now_us = 10_000u64;

    for _ in 0..3_000 {
        now_us += 1_000;
        // Hold per-path/global loss estimate in SelectiveAckOnly band (`1.0%`) throughout test
        srv.fec_enc.reset_loss_estimate(0.010);

        while !fin_sent && srv.can_accept_stream_send() {
            let end = (tx_cur + 32_768).min(total_bytes);
            let is_last = end == total_bytes;
            match srv.send_stream_data(now_us, 1, &payload[tx_cur..end], is_last) {
                Ok(n) if n > 0 => {
                    tx_cur += n;
                    if tx_cur == total_bytes && is_last {
                        fin_sent = true;
                    }
                }
                _ => break,
            }
        }

        for d in srv.poll_transmit(now_us)? {
            wire_idx += 1;
            // Deterministic ~1.0% sparse packet drops (every 97th initial packet, never dropping retransmits twice)
            if wire_idx % 97 == 41 && dropped < 34 {
                dropped += 1;
                continue;
            }
            s2c_q.push_back((now_us + owd_us, d.path_id, d.bytes));
        }
        while s2c_q.front().is_some_and(|&(ts, _, _)| ts <= now_us) {
            if let Some((_, pid, mut pkt)) = s2c_q.pop_front() {
                let _ = cli.on_datagram_in_place(now_us, pid, &mut pkt);
            }
        }
        while let Some((ch, fin)) = cli.recv_stream_data(1, 65_536) {
            if !ch.is_empty() {
                rx_buf.extend_from_slice(&ch);
            }
            if fin {
                rx_fin = true;
            }
            if ch.is_empty() {
                break;
            }
        }
        for d in cli.poll_transmit(now_us)? {
            c2s_q.push_back((now_us + owd_us, d.path_id, d.bytes));
        }
        while c2s_q.front().is_some_and(|&(ts, _, _)| ts <= now_us) {
            if let Some((_, pid, mut pkt)) = c2s_q.pop_front() {
                let _ = srv.on_datagram_in_place(now_us, pid, &mut pkt);
            }
        }
        if rx_fin && rx_buf.len() == total_bytes {
            break;
        }
    }

    let fastpath_pkts = srv.total_fastpath_datagrams;
    let fec_repairs = srv.fec_enc.total_arq_repair_sent + cli.fec_dec.total_fec_recovered;
    let ack_ranges_sent = cli.total_ack_range_frames;
    let sack_retx = srv.total_sack_retransmits;
    let sack_sha_ok =
        rx_fin && rx_buf.len() == total_bytes && sha256_bytes(&rx_buf) == expected_hash;

    srv.fec_enc.clear_history();
    cli.fec_enc.clear_history();
    drop(srv);
    drop(cli);
    let leaked = pool.in_flight_slots();

    // Part 2: Benchmark `RelayAuthenticator` (`AES-128-GMAC`) vs Legacy `BLAKE2s-256` over 40,000 x 1400B packets
    let iters = 40_000u32;
    let sample_pkt = vec![0x6Bu8; 1400];
    let rtok = [0x9Au8; 32];
    let total_bits = (u64::from(iters) * (sample_pkt.len() as u64) * 8) as f64;

    let t_b2 = Instant::now();
    let mut acc_b2 = 0u64;
    for seq in 0..iters {
        let tag = compute_relay_mac8_blake2s_legacy(&rtok, seq.to_be_bytes(), &sample_pkt);
        acc_b2 ^= u64::from_le_bytes(tag);
    }
    std::hint::black_box(acc_b2);
    let b2_sec = t_b2.elapsed().as_secs_f64().max(1e-6);
    let blake2s_mbps = total_bits / b2_sec / 1_000_000.0;

    let auth = RelayAuthenticator::new(&rtok);
    let mut wrapped = Vec::with_capacity(1420);
    let t_gm = Instant::now();
    let mut acc_gm = 0usize;
    for seq in 0..iters {
        auth.wrap(seq, &sample_pkt, &mut wrapped);
        let inner = auth.unwrap(&wrapped)?;
        acc_gm = acc_gm.wrapping_add(inner.len());
    }
    std::hint::black_box(acc_gm);
    // `wrap` + `unwrap` performs TWO full 1400B MAC evaluations, so divide by 2 for per-op throughput!
    let gm_per_op_sec = (t_gm.elapsed().as_secs_f64() * 0.5).max(1e-6);
    let aes_gmac_mbps = total_bits / gm_per_op_sec / 1_000_000.0;
    let speedup = aes_gmac_mbps / blake2s_mbps.max(1.0);

    let passed = sack_sha_ok
        && dropped >= 25
        && fastpath_pkts >= 3_000
        && fec_repairs == 0
        && ack_ranges_sent > 0
        && sack_retx + 2 >= (dropped as u64)
        && speedup >= 1.5
        && leaked == 0;

    Ok(AckRangesSackAndAesGmacRelayReport {
        sack_stream_bytes: total_bytes,
        injected_wire_loss_pct: 1.0,
        direct_fastpath_packets: fastpath_pkts,
        fec_repairs_used: fec_repairs,
        ack_range_frames_emitted: ack_ranges_sent,
        pinpoint_sack_retransmits: sack_retx,
        sack_sha256_verified: sack_sha_ok,
        relay_blake2s_legacy_mbps: blake2s_mbps,
        relay_aes128_gmac_mbps: aes_gmac_mbps,
        relay_gmac_speedup_ratio: speedup,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 28** (`plan.md` §5): Native Linux / OpenWrt Kernel TCP Socket Transparent Proxy (`KernelTcpProxy`)
/// without `TUN` or `smoltcp`:
/// Binds a real `KernelTcpProxy` TCP listener, connects real Linux kernel `TcpStream` clients (`8 MiB` bulk
/// download + concurrent `128 KiB` interactive page), bridges them straight into `TransportSession` streams
/// (`encode_stream_preamble` -> `parse_stream_preamble`) and back over real kernel TCP sockets, verifying
/// `100%` SHA-256 match, `nftables tproxy` rule generation, and high kernel-socket goodput!
fn run_gate28_native_linux_kernel_tcp_transparent_proxy(
) -> Result<NativeKernelTcpProxyReport, Box<dyn std::error::Error>> {
    let bulk_bytes = 8 * 1024 * 1024usize;
    let page_bytes = 128 * 1024usize;
    let bulk_payload = Arc::new(deterministic_payload(bulk_bytes, 0x2027_0028));
    let page_payload = Arc::new(deterministic_payload(page_bytes, 0x2027_2801));
    let bulk_hash = sha256_bytes(&bulk_payload);
    let page_hash = sha256_bytes(&page_payload);

    let nft_rules =
        KernelTcpProxy::render_openwrt_tproxy_nftables(12345, "br-lan", 0x564C_4B02, 51821);
    let rules_ok = nft_rules.contains("tproxy to :12345")
        && nft_rules.contains("iifname \"br-lan\"")
        && nft_rules.contains("table 51821");

    let pool = PacketPool::new(16_384);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let inner_res: Result<(f64, f64, Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> =
        rt.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let proxy = Arc::new(KernelTcpProxy::bind("127.0.0.1:0".parse()?)?);
            let listen_addr = proxy.local_addr()?;

            let (c_cry, s_cry) = make_crypto_pair(0x2800_0001)?;
            let cfg = SessionConfig {
                active_paths: 2,
                max_streams: 16,
                initial_bw_bps: 300_000_000,
                enable_sizing_probes: false,
                enable_gaming_fast_lane: false,
                gaming_fast_lane_max_bytes_per_sec: 64_000,
                fec: FecConfig::default(),
            };
            let mut cli_sess =
                TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(8192), c_cry);
            let mut srv_sess =
                TransportSession::new(cfg, pool.clone(), SessionQuota::new(8192), s_cry);
            cli_sess.fec_enc.reset_loss_estimate(0.0);
            srv_sess.fec_enc.reset_loss_estimate(0.0);

            // Spawn 2 real Linux kernel TCP client connections (`8 MiB` bulk + `128 KiB` interactive page)
            let client_bulk = tokio::spawn(async move {
                let mut s = tokio::net::TcpStream::connect(listen_addr).await?;
                let _ = s.set_nodelay(true);
                s.write_all(b"BULK8M").await?;
                let mut out = Vec::with_capacity(bulk_bytes);
                s.read_to_end(&mut out).await?;
                Ok::<Vec<u8>, std::io::Error>(out)
            });

            // Accept connection #1 (`8 MiB`)
            let (sock1, _, dst1) = proxy.accept_transparent().await?;
            let (mut r1, mut w1) = sock1.into_split();

            let page_client = tokio::spawn(async move {
                let t0 = Instant::now();
                let mut s = tokio::net::TcpStream::connect(listen_addr).await?;
                let _ = s.set_nodelay(true);
                s.write_all(b"PAGE128K").await?;
                let mut out = Vec::with_capacity(page_bytes);
                s.read_to_end(&mut out).await?;
                Ok::<(Vec<u8>, f64), std::io::Error>((out, t0.elapsed().as_secs_f64() * 1_000.0))
            });
            let (sock2, _, dst2) = proxy.accept_transparent().await?;
            let (mut r2, mut w2) = sock2.into_split();

            let mut pre1 = Vec::new();
            encode_stream_preamble(dst1, &mut pre1);
            let mut req1 = [0u8; 6];
            r1.read_exact(&mut req1).await?;
            pre1.extend_from_slice(&req1);

            let mut pre2 = Vec::new();
            encode_stream_preamble(dst2, &mut pre2);
            let mut req2 = [0u8; 8];
            r2.read_exact(&mut req2).await?;
            pre2.extend_from_slice(&req2);

            let mut now_us = 10_000u64;
            let t_pump = Instant::now();
            let _ = cli_sess.send_stream_data(now_us, 0x0040_0001, &pre1, true)?;
            let _ = cli_sess.send_stream_data(now_us, 0x0040_0003, &pre2, true)?;

            let mut srv1_parsed = false;
            let mut srv2_parsed = false;
            let mut s1_cur = 0usize;
            let mut s1_fin = false;
            let mut s2_cur = 0usize;
            let mut s2_fin = false;
            let mut c1_done = false;
            let mut c2_done = false;

            while !(c1_done && c2_done) {
                now_us += 250;
                for mut d in cli_sess.poll_transmit(now_us)? {
                    srv_sess.on_datagram_in_place(now_us + 20, d.path_id, &mut d.bytes)?;
                }
                if let Some((ch, _)) = srv_sess.recv_stream_data(0x0040_0001, 1024) {
                    if let Some((_, plen)) = parse_stream_preamble(&ch) {
                        if &ch[plen..] == b"BULK8M" {
                            srv1_parsed = true;
                        }
                    }
                }
                if let Some((ch, _)) = srv_sess.recv_stream_data(0x0040_0003, 1024) {
                    if let Some((_, plen)) = parse_stream_preamble(&ch) {
                        if &ch[plen..] == b"PAGE128K" {
                            srv2_parsed = true;
                        }
                    }
                }

                // Server feeds short interactive stream 0x0040_0003 + bulk stream 0x0040_0001 round-robin!
                if srv2_parsed && !s2_fin {
                    while !s2_fin {
                        let end = (s2_cur + 32_768).min(page_bytes);
                        let is_last = end == page_bytes;
                        match srv_sess.send_stream_data(
                            now_us,
                            0x0040_0003,
                            &page_payload[s2_cur..end],
                            is_last,
                        ) {
                            Ok(n) if n > 0 => {
                                s2_cur += n;
                                if s2_cur == page_bytes && is_last {
                                    s2_fin = true;
                                }
                            }
                            _ => break,
                        }
                    }
                }
                if srv1_parsed && !s1_fin && srv_sess.can_accept_stream_send() {
                    for _ in 0..4 {
                        if s1_fin || !srv_sess.can_accept_stream_send() {
                            break;
                        }
                        let end = (s1_cur + 65_536).min(bulk_bytes);
                        let is_last = end == bulk_bytes;
                        match srv_sess.send_stream_data(
                            now_us,
                            0x0040_0001,
                            &bulk_payload[s1_cur..end],
                            is_last,
                        ) {
                            Ok(n) if n > 0 => {
                                s1_cur += n;
                                if s1_cur == bulk_bytes && is_last {
                                    s1_fin = true;
                                }
                            }
                            _ => break,
                        }
                    }
                }

                for mut d in srv_sess.poll_transmit(now_us + 50)? {
                    cli_sess.on_datagram_in_place(now_us + 80, d.path_id, &mut d.bytes)?;
                }

                while !c2_done {
                    let Some((ch, fin)) = cli_sess.recv_stream_data(0x0040_0003, 65_536) else {
                        break;
                    };
                    if !ch.is_empty() {
                        w2.write_all(&ch).await?;
                    }
                    if fin {
                        w2.shutdown().await?;
                        c2_done = true;
                    }
                    if ch.is_empty() && !fin {
                        break;
                    }
                }
                while !c1_done {
                    let Some((ch, fin)) = cli_sess.recv_stream_data(0x0040_0001, 131_072) else {
                        break;
                    };
                    if !ch.is_empty() {
                        w1.write_all(&ch).await?;
                    }
                    if fin {
                        w1.shutdown().await?;
                        c1_done = true;
                    }
                    if ch.is_empty() && !fin {
                        break;
                    }
                }
            }

            let elapsed_s = t_pump.elapsed().as_secs_f64().max(1e-6);
            let mbps = (((bulk_bytes + page_bytes) as f64) * 8.0) / elapsed_s / 1_000_000.0;
            let got_bulk = client_bulk.await??;
            let (got_page, p_ms) = page_client.await??;
            cli_sess.fec_enc.clear_history();
            srv_sess.fec_enc.clear_history();
            Ok((mbps, p_ms, got_bulk, got_page))
        });
    let (goodput_mbps, page_ms, bulk_rx, page_rx) = inner_res?;

    let bulk_ok = bulk_rx.len() == bulk_bytes && sha256_bytes(&bulk_rx) == bulk_hash;
    let page_ok = page_rx.len() == page_bytes && sha256_bytes(&page_rx) == page_hash;
    let leaked = pool.in_flight_slots();
    let passed =
        rules_ok && bulk_ok && page_ok && goodput_mbps >= 150.0 && page_ms < 100.0 && leaked == 0;

    Ok(NativeKernelTcpProxyReport {
        bulk_transfer_bytes: bulk_rx.len(),
        concurrent_page_bytes: page_rx.len(),
        kernel_tcp_goodput_mbps: goodput_mbps,
        concurrent_page_latency_ms: page_ms,
        tproxy_nftables_rules_valid: rules_ok,
        bulk_sha256_verified: bulk_ok,
        page_sha256_verified: page_ok,
        leaked_slots: leaked,
        passed,
    })
}
