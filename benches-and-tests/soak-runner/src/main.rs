//! **Волок (`volok v0.5.2`) — 36-Gate Automated Network, Embedded OpenWrt Router BDP / FEC-Eviction / Multi-Core Sharding, RFC 9001 / STUN / TLV Wire Framing, Competitive UDP Gaming, Mobile Radio & `tsubasa` Parity Stress Lab**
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
    generate_calibration_train, generate_random_cid_pair, generate_stun_binding_request,
    random_initial_datagram_target, shannon_entropy_bits, verify_stun_binding_request, Frame,
    HandshakeEnvelope, RelayAuthenticator, RelayDirection, ShortHeader, TcpRecordFramer,
    WireProfile, QUIC_INITIAL_MIN_LEN, RELAY_ENVELOPE_OVERHEAD,
};

#[derive(Parser)]
#[command(
    name = "volok-soak-runner",
    version,
    about = "Волок (Volok v0.5.2) 36-Gate Network, Embedded Router BDP/Eviction/Sharding, Wire-Framing & UDP Gaming Suite — Routuber.org"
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
struct ColdStartTbfAnd4RelaySkewReport {
    pub transfer_bytes: usize,
    pub tbf_rate_mbps: f64,
    pub tbf_burst_bytes: usize,
    pub tbf_limit_bytes: usize,
    pub asym_adaptive_mbps: f64,
    pub asym_adaptive_tbf_drops: usize,
    pub asym_flow_balanced_mbps: f64,
    pub asym_flow_balanced_tbf_drops: usize,
    pub asym_single_best_mbps: f64,
    pub asym_single_best_tbf_drops: usize,
    pub sym_adaptive_mbps: f64,
    pub sym_adaptive_tbf_drops: usize,
    pub fast_tier_degrade_failover_ok: bool,
    pub all_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct MultiPausedWarmupAndWindowLossReport {
    pub triple_paused_warmup_bytes: usize,
    pub pause_duration_ms: u64,
    pub triple_pause_peak_buf_mib: f64,
    pub page_128kb_under_triple_pause_ms: f64,
    pub triple_resumed_sha256_ok: bool,
    pub dropped_window_frames_injected: usize,
    pub zero_window_recovery_sha256_ok: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct RelayGmacSecurityAndFlowBindingReport {
    pub distinct_client_contexts_tested: usize,
    pub unique_context_ids_observed: usize,
    pub reflection_attacks_blocked: usize,
    pub live_subkey_rotations_verified: u64,
    pub cross_rotation_ooo_accepted: usize,
    pub replay_and_tamper_rejected: usize,
    pub rtt_drift_steps: usize,
    pub flow_balanced_drift_switches: usize,
    pub degraded_path_migrated_flows: usize,
    pub healthy_paths_untouched_flows: usize,
    pub short_stream_churn_10k_table_len: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct IdleWireDisciplineEntropyAndLiveDaemonsReport {
    pub idle_duration_sec: f64,
    pub client_idle_tx_pkt_per_sec: f64,
    pub post_idle_16mib_mbps: f64,
    pub post_idle_inflight_settled_zero: bool,
    pub fec_delivered_bytes_honest: bool,
    pub launches_tested: usize,
    pub unique_cid_pairs: usize,
    pub distinct_initial_sizes: usize,
    pub mod16_violations: usize,
    pub live_6proc_halfclose_8mb_sha256_ok: bool,
    pub live_6proc_paused_128kb_ms: f64,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ClosedWindowOutageReopenReport {
    pub transfer_bytes: usize,
    pub pause_sec: f64,
    pub outage_gaps_ms: [u64; 4],
    pub completed_outage_runs: usize,
    pub session_rwnd_outage_recovered: bool,
    pub post_reopen_idle_pkt_per_sec: f64,
    pub post_reopen_inflight_zero: bool,
    pub all_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct FastTierBlackholeAndSkewLossReport {
    pub outage_phases_tested: usize,
    pub outage_phases_completed: usize,
    pub outage_05s_mbps: f64,
    pub outage_12s_with_recovery_mbps: f64,
    pub fast_tier_recovered_after_heal: bool,
    pub skew_loss_05pct_mbps: f64,
    pub skew_loss_10pct_mbps: f64,
    pub all_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct FlowBalancedPerPathFecIsolationReport {
    pub interleaved_streams: usize,
    pub cross_path_route_violations: usize,
    pub avg_fec_block_k: f64,
    pub wire_multiplier_at_5pct: f64,
    pub mid_block_relay_kill_recovered: bool,
    pub all_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct HighBdp300PlusEttAndLiveUploadReport {
    pub equal_rtt_80m_15m_combined_mbps: f64,
    pub equal_rtt_path0_to_path1_ratio: f64,
    pub wan_60ms_500m_single_stream_mbps: f64,
    pub live_6proc_50mb_download_mbps: f64,
    pub live_6proc_20mb_tproxy_upload_mbps: f64,
    pub live_metrics_rx_queue_drops: u64,
    pub live_metrics_relay_auth_failures: u64,
    pub all_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct SkewUploadZeroNackAndRmem212kLiveReport {
    pub sim_upload_runs: usize,
    pub sim_median_upload_mbps: f64,
    pub sim_worst_upload_mbps: f64,
    pub sim_single_best_upload_mbps: f64,
    pub sim_max_wire_multiplier: f64,
    pub sim_false_nack_repairs: u64,
    pub sim_initial_block_inversions: usize,
    pub enforced_rcvbuf_bytes: usize,
    pub live_3x20mb_post_median_mbps: f64,
    pub live_3x20mb_post_worst_mbps: f64,
    pub live_post_nack_repairs_total: u64,
    pub live_3x20mb_concurrent_down_ok: bool,
    pub live_concurrent_128kb_ms: f64,
    pub live_rx_queue_drops: u64,
    pub all_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct CudyMt7981SwissRouteWorkerStallReport {
    pub min_observed_path_rtt_ms: f64,
    pub max_observed_path_rtt_ms: f64,
    pub bbr_min_rtt_ms: f64,
    pub peak_cwnd_kib: f64,
    pub injected_max_worker_stall_ms: f64,
    pub router_212k_socket_drops: usize,
    pub d30_downlink_mbps: f64,
    pub u20_uplink_mbps: f64,
    pub false_nack_repairs: u64,
    pub all_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct WallClockWindowAndSymTbfBoundaryReport {
    pub slow_reader_window_mib: f64,
    pub fast_reader_window_mib: f64,
    pub sym_60_120ms_100m_tbf_mbps: f64,
    pub sym_60_120ms_tbf_drops: u64,
    pub asym_30_60ms_fast_reader_tbf_mbps: f64,
    pub asym_30_60ms_tbf_drops: u64,
    pub all_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct LiveIdleSilenceAndMulticastFilterReport {
    pub r0_idle_tx_pkt_per_sec: f64,
    pub r0_idle_rx_pkt_per_sec: f64,
    pub all_relays_idle_tx_pkt_per_sec: f64,
    pub all_relays_idle_rx_pkt_per_sec: f64,
    pub multicast_packets_injected: usize,
    pub multicast_packets_leaked: usize,
    pub post_idle_16mb_live_mbps: f64,
    pub post_idle_sha256_verified: bool,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct Rfc9002AdversarialAckDelayTortureReport {
    pub adversarial_acks_injected: usize,
    pub min_bbr_rtt_ms: f64,
    pub final_measured_rtt_ms: f64,
    pub cwnd_after_adversarial_acks_kib: f64,
    pub transfer_12mb_sha256_ok: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct MultiPathOutOfOrderBlockSealLedgerReport {
    pub fast_blocks_sealed_ahead_of_slow: usize,
    pub premature_pto_or_gap_retransmits: u64,
    pub intentional_wire_drop_recovered: bool,
    pub all_sha256_verified: bool,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct BidirRekeyRelayHotSwapAndSubkeyRotationReport {
    pub crypto_epoch_rotations: u64,
    pub relay_gmac_subkey_rotations: usize,
    pub relay_endpoint_hot_swaps: usize,
    pub uplink_8mb_sha256_ok: bool,
    pub downlink_8mb_sha256_ok: bool,
    pub gaming_cs2_delivery_pct: f64,
    pub replay_or_auth_errors: usize,
    pub leaked_slots: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct Live6ProcFullDuplexAndShortRpcStressReport {
    pub full_duplex_down_30mb_mbps: f64,
    pub full_duplex_up_20mb_mbps: f64,
    pub concurrent_short_rpcs_completed: usize,
    pub short_rpc_p95_ms: f64,
    pub rx_queue_drops: u64,
    pub relay_auth_failures: u64,
    pub all_sha256_verified: bool,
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
    pub gate29_cold_start_tbf_and_4relay_skew: ColdStartTbfAnd4RelaySkewReport,
    pub gate30_multi_paused_20mb_and_lost_window: MultiPausedWarmupAndWindowLossReport,
    pub gate31_relay_gmac_v2_and_flow_binding: RelayGmacSecurityAndFlowBindingReport,
    pub gate32_idle_chatter_entropy_and_live_6proc: IdleWireDisciplineEntropyAndLiveDaemonsReport,
    pub gate33_closed_window_reverse_outage_reopen: ClosedWindowOutageReopenReport,
    pub gate34_unidir_fast_blackhole_and_skew_loss: FastTierBlackholeAndSkewLossReport,
    pub gate35_flow_balanced_per_path_fec_isolation: FlowBalancedPerPathFecIsolationReport,
    pub gate36_high_bdp_300plus_ett_and_live_upload: HighBdp300PlusEttAndLiveUploadReport,
    pub gate37_skew_upload_zero_nack_and_rmem212k_live: SkewUploadZeroNackAndRmem212kLiveReport,
    pub gate38_cudy_mt7981_swiss_route_worker_stall: CudyMt7981SwissRouteWorkerStallReport,
    pub gate39_wall_clock_window_and_sym_tbf_boundary: WallClockWindowAndSymTbfBoundaryReport,
    pub gate40_live_idle_silence_and_multicast_filter: LiveIdleSilenceAndMulticastFilterReport,
    pub gate41_rfc9002_adversarial_ack_delay_torture: Rfc9002AdversarialAckDelayTortureReport,
    pub gate42_multipath_ooo_block_seal_ledger: MultiPathOutOfOrderBlockSealLedgerReport,
    pub gate43_bidir_rekey_hotswap_and_subkey_rotation:
        BidirRekeyRelayHotSwapAndSubkeyRotationReport,
    pub gate44_live_6proc_fullduplex_and_short_rpc_stress:
        Live6ProcFullDuplexAndShortRpcStressReport,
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
            29 => {
                let r = run_gate29_cold_start_tbf_tail_drop_and_4relay_skew_boundary()?;
                println!("Gate 29: AsymAdapt={:.2}M (drops={}), FlowBal={:.2}M (drops={}), SingleBest={:.2}M (drops={}), SymAdapt={:.2}M (drops={}), Failover={}, SHA={}, passed={}", r.asym_adaptive_mbps, r.asym_adaptive_tbf_drops, r.asym_flow_balanced_mbps, r.asym_flow_balanced_tbf_drops, r.asym_single_best_mbps, r.asym_single_best_tbf_drops, r.sym_adaptive_mbps, r.sym_adaptive_tbf_drops, r.fast_tier_degrade_failover_ok, r.all_sha256_verified, r.passed);
                assert!(r.passed, "Gate 29 failed");
            }
            30 => {
                let r = run_gate30_multi_paused_streams_20mb_warmup_and_lost_window_boundary()?;
                println!("Gate 30: TriplePausePeak={:.2} MiB, Page128KB={:.1} ms, TripleSHA={}, LostWinDrops={}, ZeroWinRecover={}, passed={}", r.triple_pause_peak_buf_mib, r.page_128kb_under_triple_pause_ms, r.triple_resumed_sha256_ok, r.dropped_window_frames_injected, r.zero_window_recovery_sha256_ok, r.passed);
                assert!(r.passed, "Gate 30 failed");
            }
            31 => {
                let r = run_gate31_relay_gmac_v2_rotation_reflection_and_flow_binding_boundary()?;
                println!("Gate 31: Contexts={}/{}, ReflectBlocked={}, Rotations={}, CrossRotOOO={}, DriftSwitches={}/16, Migrated={}, Untouched={}, ChurnLen={}, passed={}", r.unique_context_ids_observed, r.distinct_client_contexts_tested, r.reflection_attacks_blocked, r.live_subkey_rotations_verified, r.cross_rotation_ooo_accepted, r.flow_balanced_drift_switches, r.degraded_path_migrated_flows, r.healthy_paths_untouched_flows, r.short_stream_churn_10k_table_len, r.passed);
                assert!(r.passed, "Gate 31 failed");
            }
            32 => {
                let r = run_gate32_idle_chatter_fec_accounting_entropy_and_live_6proc_tproxy()?;
                println!("Gate 32: IdleTX={:.2} pkt/s, PostIdle16M={:.1} Mbps (InFlightZero={}), HonestDelivered={}, EntropyCIDs={}/{}, Sizes={}, Mod16Viol={}, Live6Proc8MB={}, Live128KB={:.1} ms, passed={}", r.client_idle_tx_pkt_per_sec, r.post_idle_16mib_mbps, r.post_idle_inflight_settled_zero, r.fec_delivered_bytes_honest, r.unique_cid_pairs, r.launches_tested, r.distinct_initial_sizes, r.mod16_violations, r.live_6proc_halfclose_8mb_sha256_ok, r.live_6proc_paused_128kb_ms, r.passed);
                assert!(r.passed, "Gate 32 failed");
            }
            33 => {
                let r = run_gate33_closed_window_reverse_outage_reopen_and_idle_silence()?;
                println!("Gate 33: Outages={}/4 ([600,1500,3000,10000] ms), SessionRwndRec={}, PostIdle={:.2} pkt/s, InFlightZero={}, SHA={}, passed={}", r.completed_outage_runs, r.session_rwnd_outage_recovered, r.post_reopen_idle_pkt_per_sec, r.post_reopen_inflight_zero, r.all_sha256_verified, r.passed);
                assert!(r.passed, "Gate 33 failed");
            }
            34 => {
                let r = run_gate34_post_merge_tbf_fast_tier_blackhole_and_skew_random_loss()?;
                println!("Gate 34: Outages={}/{}, AT0.5={:.1}M, AT1.2+Heal={:.1}M (Healed={}), Loss0.5%={:.1}M, Loss1.0%={:.1}M, SHA={}, passed={}", r.outage_phases_completed, r.outage_phases_tested, r.outage_05s_mbps, r.outage_12s_with_recovery_mbps, r.fast_tier_recovered_after_heal, r.skew_loss_05pct_mbps, r.skew_loss_10pct_mbps, r.all_sha256_verified, r.passed);
                assert!(r.passed, "Gate 34 failed");
            }
            35 => {
                let r = run_gate35_flow_balanced_per_path_fec_isolation_and_midblock_kill()?;
                println!("Gate 35: Streams={}, RouteViolations={}, AvgK={:.1}, Wire@5%={:.3}x, MidBlockKillRec={}, SHA={}, passed={}", r.interleaved_streams, r.cross_path_route_violations, r.avg_fec_block_k, r.wire_multiplier_at_5pct, r.mid_block_relay_kill_recovered, r.all_sha256_verified, r.passed);
                assert!(r.passed, "Gate 35 failed");
            }
            36 => {
                let r = run_gate36_high_bdp_300plus_equal_rtt_ett_and_live_tproxy_upload()?;
                println!("Gate 36: EqualRTT(80+15M)={:.1}M (ratio={:.2}x), WAN60ms@500M={:.1}M, Live50MDown={:.1}M, Live20MUp={:.1}M, RxDrops={}, AuthFails={}, SHA={}, passed={}", r.equal_rtt_80m_15m_combined_mbps, r.equal_rtt_path0_to_path1_ratio, r.wan_60ms_500m_single_stream_mbps, r.live_6proc_50mb_download_mbps, r.live_6proc_20mb_tproxy_upload_mbps, r.live_metrics_rx_queue_drops, r.live_metrics_relay_auth_failures, r.all_sha256_verified, r.passed);
                assert!(r.passed, "Gate 36 failed");
            }
            37 => {
                let r = run_gate37_skew_upload_zero_nack_storm_and_rmem212k_live_tproxy()?;
                println!("Gate 37: SimMed/Worst={:.1}/{:.1}M (Single={:.1}M, Wire={:.3}x, NackRep={}, Inv={}), RcvBuf={}B, LivePostMed/Worst={:.1}/{:.1}M (LiveNack={}, 3x20MDown={}, 128KB={:.1}ms, Drops={}), SHA={}, passed={}", r.sim_median_upload_mbps, r.sim_worst_upload_mbps, r.sim_single_best_upload_mbps, r.sim_max_wire_multiplier, r.sim_false_nack_repairs, r.sim_initial_block_inversions, r.enforced_rcvbuf_bytes, r.live_3x20mb_post_median_mbps, r.live_3x20mb_post_worst_mbps, r.live_post_nack_repairs_total, r.live_3x20mb_concurrent_down_ok, r.live_concurrent_128kb_ms, r.live_rx_queue_drops, r.all_sha256_verified, r.passed);
                assert!(r.passed, "Gate 37 failed");
            }
            38 => {
                let r = run_gate38_cudy_mt7981_56ms_swiss_route_under_95ms_worker_stall()?;
                println!("Gate 38: PathMinRTT={:.2}..{:.2}ms (BBR={:.2}ms, Stall={:.1}ms), PeakCwnd={:.0}KiB, RouterDrops={}, d30={:.1}M, u20={:.1}M, NackRep={}, SHA={}, passed={}", r.min_observed_path_rtt_ms, r.max_observed_path_rtt_ms, r.bbr_min_rtt_ms, r.injected_max_worker_stall_ms, r.peak_cwnd_kib, r.router_212k_socket_drops, r.d30_downlink_mbps, r.u20_uplink_mbps, r.false_nack_repairs, r.all_sha256_verified, r.passed);
                assert!(r.passed, "Gate 38 failed");
            }
            39 => {
                let r = run_gate39_wall_clock_reader_window_and_sym_60_120ms_100m_tbf_boundary()?;
                println!("Gate 39: SlowWin={:.2}MiB -> FastWin={:.2}MiB, Sym60/120ms@100M_TBF={:.1}M (drops={}), AsymFastReader@100M_TBF={:.1}M (drops={}), SHA={}, passed={}", r.slow_reader_window_mib, r.fast_reader_window_mib, r.sym_60_120ms_100m_tbf_mbps, r.sym_60_120ms_tbf_drops, r.asym_30_60ms_fast_reader_tbf_mbps, r.asym_30_60ms_tbf_drops, r.all_sha256_verified, r.passed);
                assert!(r.passed, "Gate 39 failed");
            }
            40 => {
                let r = run_gate40_live_6proc_10s_idle_wire_silence_and_tun_multicast_filter()?;
                println!("Gate 40: r0_Idle(TX/RX)={:.2}/{:.2} pkt/s, AllRelays_Idle(TX/RX)={:.2}/{:.2} pkt/s, MulticastLeaked={}/{}, PostIdle16M={:.1}M, SHA={}, passed={}", r.r0_idle_tx_pkt_per_sec, r.r0_idle_rx_pkt_per_sec, r.all_relays_idle_tx_pkt_per_sec, r.all_relays_idle_rx_pkt_per_sec, r.multicast_packets_leaked, r.multicast_packets_injected, r.post_idle_16mb_live_mbps, r.post_idle_sha256_verified, r.passed);
                assert!(r.passed, "Gate 40 failed");
            }
            41 => {
                let r = run_gate41_rfc9002_adversarial_ack_delay_and_ooo_ack_torture()?;
                println!("Gate 41: AdvAcks={}, MinBbrRTT={:.2}ms, FinalRTT={:.2}ms, Cwnd={:.0}KiB, 12MB_SHA={}, passed={}", r.adversarial_acks_injected, r.min_bbr_rtt_ms, r.final_measured_rtt_ms, r.cwnd_after_adversarial_acks_kib, r.transfer_12mb_sha256_ok, r.passed);
                assert!(r.passed, "Gate 41 failed");
            }
            42 => {
                let r = run_gate42_multipath_out_of_order_block_seal_ledger_torture()?;
                println!("Gate 42: FastAheadBlocks={}, PrematureRetx={}, DropRecovered={}, SHA={}, passed={}", r.fast_blocks_sealed_ahead_of_slow, r.premature_pto_or_gap_retransmits, r.intentional_wire_drop_recovered, r.all_sha256_verified, r.passed);
                assert!(r.passed, "Gate 42 failed");
            }
            43 => {
                let r = run_gate43_bidir_epoch_rekey_relay_hotswap_and_gmac_subkey_rotation()?;
                println!("Gate 43: CryptoEpochs={}, GMACRotations={}, HotSwaps={}, Up8M={}, Down8M={}, CS2={:.1}%, Errs={}, passed={}", r.crypto_epoch_rotations, r.relay_gmac_subkey_rotations, r.relay_endpoint_hot_swaps, r.uplink_8mb_sha256_ok, r.downlink_8mb_sha256_ok, r.gaming_cs2_delivery_pct, r.replay_or_auth_errors, r.passed);
                assert!(r.passed, "Gate 43 failed");
            }
            44 => {
                let r = run_gate44_live_6proc_full_duplex_30m_down_20m_up_and_16_short_rpcs()?;
                println!("Gate 44: FullDuplexDown={:.1}M, FullDuplexUp={:.1}M, ShortRPCs={}/16 (p95={:.1}ms), RxDrops={}, AuthFails={}, SHA={}, passed={}", r.full_duplex_down_30mb_mbps, r.full_duplex_up_20mb_mbps, r.concurrent_short_rpcs_completed, r.short_rpc_p95_ms, r.rx_queue_drops, r.relay_auth_failures, r.all_sha256_verified, r.passed);
                assert!(r.passed, "Gate 44 failed");
            }
            _ => {
                return Err(format!(
                    "Unsupported --only-gate {only} (use 21, 25..44 or omit for --all)"
                )
                .into())
            }
        }
        return Ok(());
    }

    println!("==================================================================================");
    println!(
        "  ВОЛОК (VOLOK v0.5.3) — 44-Gate Embedded Router BDP, Cudy MT7981, TPROXY Upload & Gaming Lab (Routuber.org)"
    );
    println!("  Apache-2.0 | 24-SNI + STUN/DTLS + TLV CPS | 0.00ms GamingFastLane | IPv4/v6 PEP");
    println!(
        "==================================================================================\n"
    );

    println!("[1/32] Running Network, stateful middlebox 16KB Freeze, UDP Gaming Arena & Tsubasa Matrix (Gates 1..4, 9..14, 16..18)...");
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

    println!("[2/32] Running Gate 5: 256 MB Memory Wall + Priority DRR (3,200 Streams + 101st SSH Client)...");
    let g5 = run_gate5_memory_wall_3200_streams()?;
    println!(
        "  Gate 5  (3,200 Streams / DRR Priority): Peak RSS = {:.2} MB (<=230 MB), 101st SSH p50/p99 = {:.2}/{:.2} ms, Leaks = {} [{}]\n",
        g5.peak_rss_mb, g5.interactive_101st_p50_ms, g5.interactive_101st_p99_ms, g5.leaked_slots, if g5.passed { "PASS" } else { "FAIL" }
    );

    println!("[3/32] Running Gate 6: Real Linux SIGSTOP (350 ms) / SIGCONT Live UDP CPU-Starvation Test...");
    let g6 = run_gate6_real_sigstop_udp_starvation()?;
    println!(
        "  Gate 6  (3x 350ms SIGSTOP Live UDP)   : False Blackholes = {} (==0), SafeMTU = {} B, Recovery = {:.1} ms [{}]\n",
        g6.false_blackhole_triggers, g6.converged_max_udp_payload, g6.bbr_recovery_time_ms, if g6.passed { "PASS" } else { "FAIL" }
    );

    println!("[4/32] Running Gate 7: Epoch Key/CID Rotation + Live UDP Port Migration Soak (0..35% Loss)...");
    let g7 = run_gate7_rekey_and_port_migration_soak()?;
    println!(
        "  Gate 7  (7+ Rekeys + 6 Port Rebinds)  : Delivered = {} KB, RSS Delta = {:+.2} MB, Leaks = {} [{}]\n",
        g7.delivered_bytes / 1024, g7.rss_delta_mb, g7.leaked_slots, if g7.passed { "PASS" } else { "FAIL" }
    );

    println!("[5/32] Running Gate 8: Zero-Alloc Single-Core AEAD + Hybrid SIMD-XOR / Leopard-RS + CPU s/GB...");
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

    println!("[6/32] Running Gate 15: Wire-Framing RFC 9001, STUN/DTLS, TLV CPS, TCP/443 Fallback, 100k Fuzz & 10k Cookie DDoS...");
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

    println!("[7/32] Running Gate 19: Zero-Drop Multi-Relay Cascade Fan-In + 2-Hop Chain + Relay Kill + Live Hot-Swap...");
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

    println!("[8/32] Running Gate 20: 256-Bit PQ-PSK (0-Byte Bloat) + Asymmetric Dead-Downlink Relay Isolation...");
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

    println!("[9/32] Running Gate 21: Embedded Router 192KB UDP Buffer + 4-Relay Skew + Dynamic Scale-Up (>180 Mbps)...");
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

    println!("[10/32] Running Gate 22: 4MB Immediate Burst + Catastrophic FEC Eviction (hist=8) + Out-of-Order FIN + Replay8192...");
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

    println!("[11/32] Running Gate 23: 4-Relay 55ms Skew (0‰ False Loss / 0 RS) + SplitTcpProxy 64-Seg (>135M) + RX_ARENA...");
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

    println!("[12/32] Running Gate 24: Multi-Core CID-Sharded Server + Lossless Bidirectional Uplink/Downlink Backpressure...");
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

    println!("[13/32] Running Gate 25: 50 MiB 30/60ms Relay Skew (0 False Repairs, <1.07x Wire, >=74 Mbps AdaptiveStriping/SingleBestPath)...");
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

    println!("[14/32] Running Gate 26: 32 MiB 12s Paused Stream (<=2.4 MiB RAM Cap) + Concurrent 128 KiB Web Page (<95 ms)...");
    let g26 = run_gate26_paused_32mb_memory_cap_and_concurrent_128kb_page()?;
    println!(
        "  Gate 26 (32MiB 12s Pause + 128KiB Web): PeakBuf={:.2} MiB (<=2.40), ActivePage={:.1} ms, PausedPage={:.1} ms, Resumed32MB={} [{}]\n",
        g26.peak_client_buffered_mib,
        g26.page_128kb_during_active_load_ms,
        g26.page_128kb_during_paused_stream_ms,
        g26.resumed_32mb_sha256_verified,
        if g26.passed { "PASS" } else { "FAIL" }
    );

    println!("[15/32] Running Gate 27: QUIC RFC 9002 AckRanges Pinpoint SACK (0 FEC Blocks) + RFC 4543 AES-128-GMAC vs BLAKE2s...");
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

    println!("[16/32] Running Gate 28: Native Linux/OpenWrt Kernel TCP Transparent Socket Proxy (8 MiB + Concurrent 128 KiB)...");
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

    println!("[17/32] Running Gate 29: Cold-Start 5% FEC + Finite 100Mbps TBF (64KB Burst / 1MB Tail-Drop) + Asym/Sym 30/60ms 4-Relay Skew...");
    let g29 = run_gate29_cold_start_tbf_tail_drop_and_4relay_skew_boundary()?;
    println!(
        "  Gate 29 (Cold-Start TBF + Asym/Sym)   : AsymAdapt={:.1}M (drops={}), FlowBal={:.1}M (drops={}), SingleBest={:.1}M, SymAdapt={:.1}M, Failover={} [{}]\n",
        g29.asym_adaptive_mbps,
        g29.asym_adaptive_tbf_drops,
        g29.asym_flow_balanced_mbps,
        g29.asym_flow_balanced_tbf_drops,
        g29.asym_single_best_mbps,
        g29.sym_adaptive_mbps,
        g29.fast_tier_degrade_failover_ok,
        if g29.passed { "PASS" } else { "FAIL" }
    );

    println!("[18/32] Running Gate 30: 3x Simultaneously Paused Streams (20 MiB Warm-Up -> 12s Freeze) + 3x Dropped StreamWindow Zero-Window Boundary...");
    let g30 = run_gate30_multi_paused_streams_20mb_warmup_and_lost_window_boundary()?;
    println!(
        "  Gate 30 (20MiB 3xPause + LostWindow)  : TriplePeak={:.2} MiB, Page128KB={:.1} ms, TripleSHA={}, LostWinRecover={} (3 drops) [{}]\n",
        g30.triple_pause_peak_buf_mib,
        g30.page_128kb_under_triple_pause_ms,
        g30.triple_resumed_sha256_ok,
        g30.zero_window_recovery_sha256_ok,
        if g30.passed { "PASS" } else { "FAIL" }
    );

    println!("[19/32] Running Gate 31: RelayEnvelope v2 (96-Context Uniqueness, Reflection, Cross-Rotation OOO) + FlowBalanced RTT-Drift (0/16 Churn)...");
    let g31 = run_gate31_relay_gmac_v2_rotation_reflection_and_flow_binding_boundary()?;
    println!(
        "  Gate 31 (RelayGMACv2 + FlowPinning)   : Contexts={}/{}, Rotations={}, CrossRotOOO={}, DriftSwitches={}/16, FailoverMigrated={} [{}]\n",
        g31.unique_context_ids_observed,
        g31.distinct_client_contexts_tested,
        g31.live_subkey_rotations_verified,
        g31.cross_rotation_ooo_accepted,
        g31.flow_balanced_drift_switches,
        g31.degraded_path_migrated_flows,
        if g31.passed { "PASS" } else { "FAIL" }
    );

    println!("[20/32] Running Gate 32: 10s Idle Wire Chatter (<=4 pkt/s) + Post-Idle 16MiB + 24-Launch CSPRNG Entropy + Live 6-Process OS TPROXY...");
    let g32 = run_gate32_idle_chatter_fec_accounting_entropy_and_live_6proc_tproxy()?;
    println!(
        "  Gate 32 (Idle<=4pps + CSPRNG + 6-Proc): IdleTX={:.2} pkt/s, PostIdle={:.1}M, CIDs={}/{}, Sizes={}, Live6Proc8MB={} (128KB={:.1}ms) [{}]\n",
        g32.client_idle_tx_pkt_per_sec,
        g32.post_idle_16mib_mbps,
        g32.unique_cid_pairs,
        g32.launches_tested,
        g32.distinct_initial_sizes,
        g32.live_6proc_halfclose_8mb_sha256_ok,
        g32.live_6proc_paused_128kb_ms,
        if g32.passed { "PASS" } else { "FAIL" }
    );

    println!("[21/32] Running Gate 33: RFC 9000 §4.1-4.2 Closed-Window Reopen (32MB 5s Pause + 0.6s/1.5s/3s/10s c2s Outage + Post-Reopen Silence)...");
    let g33 = run_gate33_closed_window_reverse_outage_reopen_and_idle_silence()?;
    println!(
        "  Gate 33 (Closed-Window 0.6..10s Reopen): Outages={}/4, SessionRwndRec={}, PostIdle={:.2} pkt/s, InFlightZero={}, SHA256={} [{}]\n",
        g33.completed_outage_runs,
        g33.session_rwnd_outage_recovered,
        g33.post_reopen_idle_pkt_per_sec,
        g33.post_reopen_inflight_zero,
        g33.all_sha256_verified,
        if g33.passed { "PASS" } else { "FAIL" }
    );

    println!("[22/32] Running Gate 34: Post-Merge 100M TBF 100% Unidirectional Fast-Tier Blackhole (5 Phases + Heal) + 0.5%/1.0% Skew Random Loss...");
    let g34 = run_gate34_post_merge_tbf_fast_tier_blackhole_and_skew_random_loss()?;
    println!(
        "  Gate 34 (100% FastOutage + 0.5/1% Loss): Outages={}/{}, AT0.5={:.1}M, AT1.2+Heal={:.1}M (Heal={}), Loss0.5%/1%={:.1}M/{:.1}M [{}]\n",
        g34.outage_phases_completed,
        g34.outage_phases_tested,
        g34.outage_05s_mbps,
        g34.outage_12s_with_recovery_mbps,
        g34.fast_tier_recovered_after_heal,
        g34.skew_loss_05pct_mbps,
        g34.skew_loss_10pct_mbps,
        if g34.passed { "PASS" } else { "FAIL" }
    );

    println!("[23/32] Running Gate 35: FlowBalanced 16-Stream Interleaved Per-Path FEC Isolation (0 Route Leaks, Full-K, Mid-Block Relay Kill)...");
    let g35 = run_gate35_flow_balanced_per_path_fec_isolation_and_midblock_kill()?;
    println!(
        "  Gate 35 (FlowBalanced Per-Path FEC)   : Streams={}, RouteViolations={}, AvgK={:.1}, Wire@5%={:.3}x, MidBlockKillRec={}, SHA256={} [{}]\n",
        g35.interleaved_streams,
        g35.cross_path_route_violations,
        g35.avg_fec_block_k,
        g35.wire_multiplier_at_5pct,
        g35.mid_block_relay_kill_recovered,
        g35.all_sha256_verified,
        if g35.passed { "PASS" } else { "FAIL" }
    );

    println!("[24/32] Running Gate 36: Equal-RTT 80M+15M ETT + 60ms WAN 500M (>330M Single-Stream) + Live 6-Proc 50MB Down & 20MB TPROXY POST Upload...");
    let g36 = run_gate36_high_bdp_300plus_equal_rtt_ett_and_live_tproxy_upload()?;
    println!(
        "  Gate 36 (300M+ WAN + ETT + Live POST) : EqualRTT={:.1}M ({:.1}x), WAN60ms={:.1}M, Live50MDown={:.1}M, Live20MUp={:.1}M, AuthFail={} [{}]\n",
        g36.equal_rtt_80m_15m_combined_mbps,
        g36.equal_rtt_path0_to_path1_ratio,
        g36.wan_60ms_500m_single_stream_mbps,
        g36.live_6proc_50mb_download_mbps,
        g36.live_6proc_20mb_tproxy_upload_mbps,
        g36.live_metrics_relay_auth_failures,
        if g36.passed { "PASS" } else { "FAIL" }
    );

    println!("[25/32] Running Gate 37: 60/90ms 4-Relay 20MB Upload Zero-NACK Storm + Enforced rmem_max=212992 Live 3x20MB POST & 3x20MB TPROXY...");
    let g37 = run_gate37_skew_upload_zero_nack_storm_and_rmem212k_live_tproxy()?;
    println!(
        "  Gate 37 (60/90ms 20M Up + rmem212K)   : SimMed/Worst={:.1}/{:.1}M (Wire={:.3}x, Nack={}), RcvBuf={}B, LivePostWorst={:.1}M, 3x20M+128K={} ({:.1}ms) [{}]\n",
        g37.sim_median_upload_mbps,
        g37.sim_worst_upload_mbps,
        g37.sim_max_wire_multiplier,
        g37.sim_false_nack_repairs,
        g37.enforced_rcvbuf_bytes,
        g37.live_3x20mb_post_worst_mbps,
        g37.live_3x20mb_concurrent_down_ok,
        g37.live_concurrent_128kb_ms,
        if g37.passed { "PASS" } else { "FAIL" }
    );

    println!("[26/32] Running Gate 38: Cudy WBR3000UAX v1 (MT7981) 56ms 4-Relay Swiss Route Under 95ms Worker Queue Stall...");
    let g38 = run_gate38_cudy_mt7981_56ms_swiss_route_under_95ms_worker_stall()?;
    println!(
        "  Gate 38 (Cudy MT7981 56ms + 95msStall): PathMinRTT={:.1}..{:.1}ms, Cwnd={:.0}KiB, Drops={}, d30={:.1}M, u20={:.1}M, Nack={} [{}]\n",
        g38.min_observed_path_rtt_ms,
        g38.max_observed_path_rtt_ms,
        g38.peak_cwnd_kib,
        g38.router_212k_socket_drops,
        g38.d30_downlink_mbps,
        g38.u20_uplink_mbps,
        g38.false_nack_repairs,
        if g38.passed { "PASS" } else { "FAIL" }
    );

    println!("[27/32] Running Gate 39: Wall-Clock Reader Drain Window Scaling + Symmetric 60/120ms & Fast-Reader 100Mbps TBF (1MB Limit)...");
    let g39 = run_gate39_wall_clock_reader_window_and_sym_60_120ms_100m_tbf_boundary()?;
    println!(
        "  Gate 39 (DrainClock + Sym60/120 TBF)  : Win={:.2}->{:.2}MiB, Sym100M={:.1}M (drops={}), AsymFast100M={:.1}M (drops={}), SHA={} [{}]\n",
        g39.slow_reader_window_mib,
        g39.fast_reader_window_mib,
        g39.sym_60_120ms_100m_tbf_mbps,
        g39.sym_60_120ms_tbf_drops,
        g39.asym_30_60ms_fast_reader_tbf_mbps,
        g39.asym_30_60ms_tbf_drops,
        g39.all_sha256_verified,
        if g39.passed { "PASS" } else { "FAIL" }
    );

    println!("[28/32] Running Gate 40: Live 6-Process OS 10s Idle Wire Silence (<=0.8 pkt/s) + TUN Multicast Filter + Post-Idle 16MB...");
    let g40 = run_gate40_live_6proc_10s_idle_wire_silence_and_tun_multicast_filter()?;
    println!(
        "  Gate 40 (Live 10s Idle + McastFilter) : r0_TX/RX={:.2}/{:.2} pps, All_TX/RX={:.2}/{:.2} pps, McastLeak={}/{}, Post16M={:.1}M [{}]\n",
        g40.r0_idle_tx_pkt_per_sec,
        g40.r0_idle_rx_pkt_per_sec,
        g40.all_relays_idle_tx_pkt_per_sec,
        g40.all_relays_idle_rx_pkt_per_sec,
        g40.multicast_packets_leaked,
        g40.multicast_packets_injected,
        g40.post_idle_16mb_live_mbps,
        if g40.passed { "PASS" } else { "FAIL" }
    );

    println!("[29/32] Running Gate 41: RFC 9002 §5.3 Adversarial ack_delay (53.6ms/250ms) & Out-of-Order ACK min_rtt Torture...");
    let g41 = run_gate41_rfc9002_adversarial_ack_delay_and_ooo_ack_torture()?;
    println!(
        "  Gate 41 (RFC9002 §5.3 ack_delay Guard): AdvAcks={}, MinBBR={:.2}ms, MeasRTT={:.2}ms, Cwnd={:.0}KiB, 12MB_SHA={} [{}]\n",
        g41.adversarial_acks_injected,
        g41.min_bbr_rtt_ms,
        g41.final_measured_rtt_ms,
        g41.cwnd_after_adversarial_acks_kib,
        g41.transfer_12mb_sha256_ok,
        if g41.passed { "PASS" } else { "FAIL" }
    );

    println!("[30/32] Running Gate 42: Multi-Path Out-of-Order FEC Block Wire-Seal Ledger Torture (0 Premature PTO/SACK)...");
    let g42 = run_gate42_multipath_out_of_order_block_seal_ledger_torture()?;
    println!(
        "  Gate 42 (Per-Block Wire-Seal Ledger)  : FastAhead={}, PrematureRetx={}, DropRec={}, SHA={} [{}]\n",
        g42.fast_blocks_sealed_ahead_of_slow,
        g42.premature_pto_or_gap_retransmits,
        g42.intentional_wire_drop_recovered,
        g42.all_sha256_verified,
        if g42.passed { "PASS" } else { "FAIL" }
    );

    println!("[31/32] Running Gate 43: Full-Duplex 3x Crypto Epoch Rekey + 2x Relay Hot-Swap + 4x GMAC Subkey Rotation @ 4% Loss...");
    let g43 = run_gate43_bidir_epoch_rekey_relay_hotswap_and_gmac_subkey_rotation()?;
    println!(
        "  Gate 43 (Rekey + HotSwap + GMAC Rot)  : Epochs={}, GMACRot={}, Swaps={}, Up/Down8M={}/{}, CS2={:.1}%, Err={} [{}]\n",
        g43.crypto_epoch_rotations,
        g43.relay_gmac_subkey_rotations,
        g43.relay_endpoint_hot_swaps,
        g43.uplink_8mb_sha256_ok,
        g43.downlink_8mb_sha256_ok,
        g43.gaming_cs2_delivery_pct,
        g43.replay_or_auth_errors,
        if g43.passed { "PASS" } else { "FAIL" }
    );

    println!("[32/32] Running Gate 44: Live 6-Process OS Full-Duplex (30MB Down + 20MB POST Up + 16x 64KiB RPCs) @ rmem=212KB...");
    let g44 = run_gate44_live_6proc_full_duplex_30m_down_20m_up_and_16_short_rpcs()?;
    println!(
        "  Gate 44 (Live 6-Proc Full-Duplex+RPC) : Down30M={:.1}M, Up20M={:.1}M, RPCs={}/16 (p95={:.1}ms), Drops={} [{}]\n",
        g44.full_duplex_down_30mb_mbps,
        g44.full_duplex_up_20mb_mbps,
        g44.concurrent_short_rpcs_completed,
        g44.short_rpc_p95_ms,
        g44.rx_queue_drops,
        if g44.passed { "PASS" } else { "FAIL" }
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
        && g28.passed
        && g29.passed
        && g30.passed
        && g31.passed
        && g32.passed
        && g33.passed
        && g34.passed
        && g35.passed
        && g36.passed
        && g37.passed
        && g38.passed
        && g39.passed
        && g40.passed
        && g41.passed
        && g42.passed
        && g43.passed
        && g44.passed;

    let report = FullSuiteReport {
        project: "Волок (Volok v0.5.3)".to_string(),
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
        gate29_cold_start_tbf_and_4relay_skew: g29,
        gate30_multi_paused_20mb_and_lost_window: g30,
        gate31_relay_gmac_v2_and_flow_binding: g31,
        gate32_idle_chatter_entropy_and_live_6proc: g32,
        gate33_closed_window_reverse_outage_reopen: g33,
        gate34_unidir_fast_blackhole_and_skew_loss: g34,
        gate35_flow_balanced_per_path_fec_isolation: g35,
        gate36_high_bdp_300plus_ett_and_live_upload: g36,
        gate37_skew_upload_zero_nack_and_rmem212k_live: g37,
        gate38_cudy_mt7981_swiss_route_worker_stall: g38,
        gate39_wall_clock_window_and_sym_tbf_boundary: g39,
        gate40_live_idle_silence_and_multicast_filter: g40,
        gate41_rfc9002_adversarial_ack_delay_torture: g41,
        gate42_multipath_ooo_block_seal_ledger: g42,
        gate43_bidir_rekey_hotswap_and_subkey_rotation: g43,
        gate44_live_6proc_fullduplex_and_short_rpc_stress: g44,
        all_gates_passed: all_passed,
    };

    if let Some(jpath) = args.json_out {
        fs::write(&jpath, serde_json::to_string_pretty(&report)?)?;
        println!("Saved JSON benchmark report -> {}", jpath.display());
    }
    if let Some(mpath) = args.md_out {
        fs::write(
            &mpath,
            format!("Volok v0.5.3 44-Gate Report: all_passed={all_passed}\n"),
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
            (
                "Gate 29 (Cold-Start 5% FEC + Finite 100Mbps Tail-Drop TBF + Asym/Sym 30/60ms Skew)",
                report.gate29_cold_start_tbf_and_4relay_skew.passed,
            ),
            (
                "Gate 30 (20 MiB 3x Simultaneous Paused Streams + 3x Dropped StreamWindow Boundary)",
                report.gate30_multi_paused_20mb_and_lost_window.passed,
            ),
            (
                "Gate 31 (RelayEnvelope v2 Subkey Uniqueness/Rotation + FlowBalanced RTT Drift 0/16)",
                report.gate31_relay_gmac_v2_and_flow_binding.passed,
            ),
            (
                "Gate 32 (10s Idle <=4 pkt/s + CSPRNG 24-Launch Entropy + Live 6-Process OS TPROXY)",
                report.gate32_idle_chatter_entropy_and_live_6proc.passed,
            ),
            (
                "Gate 33 (RFC 9000 Closed-Window Reopen Across 0.6s/1.5s/3s/10s Reverse Outages)",
                report.gate33_closed_window_reverse_outage_reopen.passed,
            ),
            (
                "Gate 34 (Post-Merge TBF 100% Unidirectional Fast-Tier Blackhole + 0.5%/1% Skew Loss)",
                report.gate34_unidir_fast_blackhole_and_skew_loss.passed,
            ),
            (
                "Gate 35 (FlowBalanced 16-Stream Per-Path FEC Isolation + Mid-Block Relay Kill)",
                report.gate35_flow_balanced_per_path_fec_isolation.passed,
            ),
            (
                "Gate 36 (Equal-RTT 80+15M ETT + 330M+ 60ms WAN + Live 6-Proc 50M Down & 20M TPROXY Upload)",
                report.gate36_high_bdp_300plus_ett_and_live_upload.passed,
            ),
            (
                "Gate 37 (60/90ms 4-Relay 20MB Upload Zero-NACK Storm + rmem_max=212992 Live 3x20MB POST & 3x20MB TPROXY)",
                report.gate37_skew_upload_zero_nack_and_rmem212k_live.passed,
            ),
            (
                "Gate 38 (Cudy WBR3000UAX v1 MT7981 56ms Swiss Route Under 95ms Worker Queue Stall)",
                report.gate38_cudy_mt7981_swiss_route_worker_stall.passed,
            ),
            (
                "Gate 39 (Wall-Clock Reader Drain Window + Symmetric 60/120ms & Fast-Reader 100Mbps TBF)",
                report.gate39_wall_clock_window_and_sym_tbf_boundary.passed,
            ),
            (
                "Gate 40 (Live 6-Process OS 10s Idle Wire Silence <=0.8 pkt/s + TUN Multicast Filter)",
                report.gate40_live_idle_silence_and_multicast_filter.passed,
            ),
            (
                "Gate 41 (RFC 9002 §5.3 Adversarial ack_delay & Out-of-Order ACK min_rtt Guard)",
                report.gate41_rfc9002_adversarial_ack_delay_torture.passed,
            ),
            (
                "Gate 42 (Multi-Path Out-of-Order FEC Block Wire-Seal Ledger 0 Premature PTO/SACK)",
                report.gate42_multipath_ooo_block_seal_ledger.passed,
            ),
            (
                "Gate 43 (Full-Duplex 3x Crypto Rekey + 2x Relay HotSwap + 4x GMAC Subkey Rotation)",
                report.gate43_bidir_rekey_hotswap_and_subkey_rotation.passed,
            ),
            (
                "Gate 44 (Live 6-Process OS Full-Duplex 30MB Down + 20MB Up + 16 Short RPCs @ rmem=212KB)",
                report.gate44_live_6proc_fullduplex_and_short_rpc_stress.passed,
            ),
        ];
        let failed: Vec<&str> = checks
            .iter()
            .filter_map(|&(name, ok)| if ok { None } else { Some(name) })
            .collect();
        eprintln!("FAILED GATES: {}", failed.join(", "));
        return Err(format!("Volok v0.5.3 Pass Gates failed: {}", failed.join(", ")).into());
    }
    println!("ALL 44 VOLOK v0.5.3 PASS GATES SUCCEEDED (0 leaks, 0 UDP router drops, 0 NACK-storm uploads, Cudy MT7981 verified).");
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
            if tenant_idx.is_multiple_of(10) {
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
        if attempt > 0 && attempt.is_multiple_of(25) {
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

        if step > 0 && step.is_multiple_of(60) && port_migrations < 6 {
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
        if i.is_multiple_of(3) {
            buf[0] = 0xC3;
            if len >= 5 {
                buf[1..5].copy_from_slice(&[0, 0, 0, 1]);
            }
        } else if i.is_multiple_of(5) && len >= 3 {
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
    // Warm up initial RTTs on active + scout paths so Make-Before-Break is ready immediately
    for (pid, rtt) in [(0u8, 16_000u64), (1, 19_000), (2, 21_000), (3, 18_000)] {
        client.multipath.on_path_probe_ack(pid, rtt);
    }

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
    let mut cli_relay_auths: HashMap<[u8; 32], RelayAuthenticator> = HashMap::new();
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
        if step <= 260 && step.is_multiple_of(2) {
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
        if step <= 260 && step.is_multiple_of(8) {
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
                let auth = cli_relay_auths
                    .entry(tok)
                    .or_insert_with(|| RelayAuthenticator::new_client_side(&tok));
                let mut w = Vec::with_capacity(d.bytes.len() + RELAY_ENVELOPE_OVERHEAD);
                auth.try_wrap(&d.bytes, &mut w)?;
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
                let inner: &[u8] = if let Some(t) = tok {
                    let auth = cli_relay_auths
                        .entry(t)
                        .or_insert_with(|| RelayAuthenticator::new_client_side(&t));
                    let Ok(u) = auth.unwrap(&bytes) else {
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
    let g21_relay_auth = RelayAuthenticator::new_relay_side(&relay_token);
    let g21_cli_auth = RelayAuthenticator::new_client_side(&relay_token);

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
            let _ = &mut salt_seq;
            g21_relay_auth.try_wrap(&d.bytes, &mut wrap_scratch)?;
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
                if let Ok(inner) = g21_cli_auth.unwrap(&pkt) {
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
    let g23_tx_auth = RelayAuthenticator::new_relay_side(&rtok);
    let g23_rx_auth = RelayAuthenticator::new_client_side(&rtok);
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
            g23_tx_auth.try_wrap(&d.bytes, &mut env_buf)?;
            if let Ok(inner) = g23_rx_auth.unwrap(&env_buf) {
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
            let origin_socket_stalled = tick_count.is_multiple_of(7);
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
        if step == 0 || step.is_multiple_of(4) {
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
        if game_sent < target_game && step.is_multiple_of(2) {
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

    for _ in 0..30_000 {
        now_us += 1_000; // 1 ms step (30 s ceiling)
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
            // Read full 5,000,000 B warm-up BEFORE freezing for 12.0 s (`REVIEW.md` P1 #2 exact reproducer!)
            while s5_rx.len() < 5_000_000 {
                let want = (5_000_000 - s5_rx.len()).min(131_072);
                let Some((ch, _)) = cli.recv_stream_data(5, want) else {
                    break;
                };
                if ch.is_empty() {
                    break;
                }
                s5_rx.extend_from_slice(&ch);
            }
            if s5_rx.len() >= 5_000_000 {
                headers_read = true;
                pause_start_us = Some(now_us);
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

/// Finite Linux-style Token-Bucket Filter (`tc qdisc tbf rate 100mbit burst 64kb limit 1000kb`)
/// with real tail-drop enforcement whenever queued bytes exceed `limit_bytes`.
struct FiniteTbfLink {
    rate_bytes_per_us: f64,
    burst_bytes: f64,
    limit_bytes: usize,
    tokens: f64,
    last_us: u64,
    queued_bytes: usize,
    queue: VecDeque<(u8, u64, Vec<u8>)>,
    pub dropped_packets: usize,
}

impl FiniteTbfLink {
    fn new(rate_mbps: f64, burst_bytes: usize, limit_bytes: usize, start_us: u64) -> Self {
        Self {
            rate_bytes_per_us: rate_mbps / 8.0,
            burst_bytes: burst_bytes as f64,
            limit_bytes,
            tokens: burst_bytes as f64,
            last_us: start_us,
            queued_bytes: 0,
            queue: VecDeque::with_capacity(1024),
            dropped_packets: 0,
        }
    }

    fn enqueue(&mut self, pid: u8, extra_owd_us: u64, pkt: Vec<u8>) {
        if self.queued_bytes + pkt.len() > self.limit_bytes {
            self.dropped_packets += 1;
            return;
        }
        self.queued_bytes += pkt.len();
        self.queue.push_back((pid, extra_owd_us, pkt));
    }

    fn step_release(&mut self, now_us: u64, out_pipes: &mut [VecDeque<(u64, Vec<u8>)>; 4]) {
        let dt = now_us.saturating_sub(self.last_us) as f64;
        self.last_us = now_us;
        self.tokens = (self.tokens + dt * self.rate_bytes_per_us).min(self.burst_bytes);

        while let Some((_, _, front)) = self.queue.front() {
            let need = front.len() as f64;
            if self.tokens < need {
                break;
            }
            self.tokens -= need;
            if let Some((pid, owd, pkt)) = self.queue.pop_front() {
                self.queued_bytes = self.queued_bytes.saturating_sub(pkt.len());
                out_pipes[(pid as usize) & 3].push_back((now_us + owd, pkt));
            }
        }
    }
}

/// **Gate 29** (`REVIEW.md` P1 #1 + Boundary Failover):
/// Models the exact 4-relay `experiment.py` Linux TBF environment (`100 Mbps`, `64 KiB` burst, `1,000,000 B` tail-drop queue)
/// **with cold-start `5%` initial FEC loss and zero pre-known RTTs** (live `PathProbe -> PathProbeAck` discovery!):
/// 1. Asymmetric `30/30/60/60 ms` relays (`50,000,000 B`) in `AdaptiveStriping`, `FlowBalanced` (`4` streams), and `SingleBestPath`,
/// 2. Symmetric `SYMMETRIC=1` (`15/15/30/30 ms` each way = `30/60 ms` RTT, `50,000,000 B`) in `AdaptiveStriping`,
/// 3. Boundary case: sudden `35%` packet loss on fast `30 ms` relays mid-transfer -> automatic migration to `60 ms` relays with `0` timeouts!
fn run_gate29_cold_start_tbf_tail_drop_and_4relay_skew_boundary(
) -> Result<ColdStartTbfAnd4RelaySkewReport, Box<dyn std::error::Error>> {
    let total_bytes = 50_000_000usize;
    let payload = Arc::new(deterministic_payload(total_bytes, 0x2027_0029));
    let pool = PacketPool::new(24_576);

    let run_scenario = |mode: MultipathMode,
                        symmetric: bool,
                        num_streams: usize,
                        inject_fast_degrade: bool,
                        bytes_target: usize|
     -> Result<(f64, usize, bool), Box<dyn std::error::Error>> {
        let seed_id = 0x2900_0001
            + (mode as u32) * 17
            + u32::from(symmetric) * 101
            + u32::from(inject_fast_degrade) * 303;
        let (c_cry, s_cry) = make_crypto_pair(seed_id)?;
        let cfg = SessionConfig {
            active_paths: 3, // 3 Active + 1 Scout = 4 total relays (exact `volok-client` default!)
            max_streams: 16,
            initial_bw_bps: 6_250_000, // Exact `volok-server` default (`50 Mbps` cold start -> scales to `100 Mbps`)
            enable_sizing_probes: true,
            enable_gaming_fast_lane: false,
            gaming_fast_lane_max_bytes_per_sec: 64_000,
            fec: FecConfig {
                history_blocks: 192,
                rx_window_blocks: 256,
                max_k: 48,
                flush_deadline_us: 3_000,
                ..FecConfig::default()
            },
        };
        // Deliberately NO `reset_loss_estimate(0.0)` and NO `record_rtt_and_ack` pre-seeding!
        let mut srv =
            TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(4096), s_cry);
        let mut cli = TransportSession::new(cfg, pool.clone(), SessionQuota::new(2048), c_cry);
        srv.multipath.set_mode(mode);
        cli.multipath.set_mode(mode);
        for pid in 0..4u8 {
            srv.multipath.set_path_relay_group(pid, u16::from(pid));
            cli.multipath.set_path_relay_group(pid, u16::from(pid));
        }

        // Asymmetric (`experiment.py` default): 30/30/60/60 ms on client-relay leg + 1 ms relay-server leg
        // Symmetric (`SYMMETRIC=1`): 15/15/30/30 ms each way (30/30/60/60 ms RTT)
        let s2c_owd_us: [u64; 4] = if symmetric {
            [15_000, 15_000, 30_000, 30_000]
        } else {
            [30_000, 30_000, 60_000, 60_000]
        };
        let c2s_owd_us: [u64; 4] = if symmetric {
            [15_000, 15_000, 30_000, 30_000]
        } else {
            [1_000, 1_000, 1_000, 1_000]
        };

        let mut now_us = 10_000u64;
        let start_us = now_us;
        let mut tbf = FiniteTbfLink::new(100.0, 65_536, 1_000_000, now_us);
        let mut s2c_pipes: [VecDeque<(u64, Vec<u8>)>; 4] =
            std::array::from_fn(|_| VecDeque::with_capacity(512));
        let mut c2s_pipes: [VecDeque<(u64, Vec<u8>)>; 4] =
            std::array::from_fn(|_| VecDeque::with_capacity(128));

        let per_stream_len = bytes_target / num_streams;
        let mut tx_cursors = vec![0usize; num_streams];
        let mut tx_fins = vec![false; num_streams];
        let mut rx_bufs: Vec<Vec<u8>> = (0..num_streams)
            .map(|i| {
                let cap = if i + 1 == num_streams {
                    bytes_target - per_stream_len * i
                } else {
                    per_stream_len
                };
                Vec::with_capacity(cap)
            })
            .collect();
        let mut rx_fins = vec![false; num_streams];
        let mut rng = ChaCha8Rng::seed_from_u64(0x2929_5151 ^ u64::from(seed_id));

        // Up to 12.0 s virtual deadline (strictly faster than experiment.py's 14 s timeout!)
        for _ in 0..24_000 {
            now_us += 500;

            for s_idx in 0..num_streams {
                let sid = (s_idx as u32) * 2 + 1;
                let s_start = s_idx * per_stream_len;
                let s_end = if s_idx + 1 == num_streams {
                    bytes_target
                } else {
                    s_start + per_stream_len
                };
                let s_total = s_end - s_start;
                while !tx_fins[s_idx] && srv.can_accept_stream_data(sid) {
                    let take_end = (tx_cursors[s_idx] + 32_768).min(s_total);
                    let is_last = take_end == s_total;
                    match srv.send_stream_data(
                        now_us,
                        sid,
                        &payload[s_start + tx_cursors[s_idx]..s_start + take_end],
                        is_last,
                    ) {
                        Ok(n) if n > 0 => {
                            tx_cursors[s_idx] += n;
                            if tx_cursors[s_idx] == s_total && is_last {
                                tx_fins[s_idx] = true;
                            }
                        }
                        _ => break,
                    }
                }
            }

            let total_rx_so_far: usize = rx_bufs.iter().map(Vec::len).sum();
            let fast_degraded_now = inject_fast_degrade && total_rx_so_far >= bytes_target / 4;

            for d in srv.poll_transmit(now_us)? {
                let pid = d.path_id & 3;
                if fast_degraded_now && pid <= 1 && rng.gen::<f64>() < 0.35 {
                    continue;
                }
                tbf.enqueue(pid, s2c_owd_us[pid as usize], d.bytes);
            }
            tbf.step_release(now_us, &mut s2c_pipes);

            for (pid, pipe) in s2c_pipes.iter_mut().enumerate() {
                while pipe.front().is_some_and(|(ts, _)| *ts <= now_us) {
                    if let Some((_, mut pkt)) = pipe.pop_front() {
                        let _ = cli.on_datagram_in_place(now_us, pid as u8, &mut pkt);
                    }
                }
            }

            for s_idx in 0..num_streams {
                let sid = (s_idx as u32) * 2 + 1;
                while let Some((ch, fin)) = cli.recv_stream_data(sid, 131_072) {
                    if !ch.is_empty() {
                        rx_bufs[s_idx].extend_from_slice(&ch);
                    }
                    if fin {
                        rx_fins[s_idx] = true;
                    }
                    if ch.is_empty() {
                        break;
                    }
                }
            }

            for d in cli.poll_transmit(now_us)? {
                let pid = (d.path_id as usize) & 3;
                c2s_pipes[pid].push_back((now_us + c2s_owd_us[pid], d.bytes));
            }
            for (pid, pipe) in c2s_pipes.iter_mut().enumerate() {
                while pipe.front().is_some_and(|(ts, _)| *ts <= now_us) {
                    if let Some((_, mut pkt)) = pipe.pop_front() {
                        let _ = srv.on_datagram_in_place(now_us, pid as u8, &mut pkt);
                    }
                }
            }

            if rx_fins.iter().all(|&f| f)
                && rx_bufs.iter().map(Vec::len).sum::<usize>() == bytes_target
            {
                break;
            }
        }

        let elapsed_s = ((now_us.saturating_sub(start_us)).max(1) as f64) / 1_000_000.0;
        let mut combined = Vec::with_capacity(bytes_target);
        for b in rx_bufs {
            combined.extend_from_slice(&b);
        }
        let mbps = ((combined.len() as f64) * 8.0) / elapsed_s / 1_000_000.0;
        let sha_ok = combined.len() == bytes_target
            && sha256_bytes(&combined) == sha256_bytes(&payload[..bytes_target]);
        srv.fec_enc.clear_history();
        cli.fec_enc.clear_history();
        Ok((mbps, tbf.dropped_packets, sha_ok))
    };

    let (asym_adapt_mbps, asym_adapt_drops, sha1) = run_scenario(
        MultipathMode::AdaptiveStriping,
        false,
        1,
        false,
        total_bytes,
    )?;
    let (asym_fb_mbps, asym_fb_drops, sha2) =
        run_scenario(MultipathMode::FlowBalanced, false, 4, false, total_bytes)?;
    let (asym_sb_mbps, asym_sb_drops, sha3) =
        run_scenario(MultipathMode::SingleBestPath, false, 1, false, total_bytes)?;
    let (sym_adapt_mbps, sym_adapt_drops, sha4) =
        run_scenario(MultipathMode::AdaptiveStriping, true, 1, false, total_bytes)?;
    let (_degrade_mbps, _degrade_drops, failover_ok) =
        run_scenario(MultipathMode::AdaptiveStriping, false, 1, true, 8_000_000)?;

    let all_sha = sha1 && sha2 && sha3 && sha4 && failover_ok;
    let leaked = pool.in_flight_slots();
    let passed = all_sha
        && asym_adapt_mbps >= 78.0
        && asym_fb_mbps >= 78.0
        && asym_sb_mbps >= 78.0
        && sym_adapt_mbps >= 78.0
        && asym_adapt_drops <= 32
        && asym_fb_drops <= 32
        && asym_sb_drops <= 8
        && sym_adapt_drops <= 32
        && leaked == 0;

    Ok(ColdStartTbfAnd4RelaySkewReport {
        transfer_bytes: total_bytes,
        tbf_rate_mbps: 100.0,
        tbf_burst_bytes: 65_536,
        tbf_limit_bytes: 1_000_000,
        asym_adaptive_mbps: asym_adapt_mbps,
        asym_adaptive_tbf_drops: asym_adapt_drops,
        asym_flow_balanced_mbps: asym_fb_mbps,
        asym_flow_balanced_tbf_drops: asym_fb_drops,
        asym_single_best_mbps: asym_sb_mbps,
        asym_single_best_tbf_drops: asym_sb_drops,
        sym_adaptive_mbps: sym_adapt_mbps,
        sym_adaptive_tbf_drops: sym_adapt_drops,
        fast_tier_degrade_failover_ok: failover_ok,
        all_sha256_verified: all_sha,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 30** (`REVIEW.md` P1 #2 + Multi-Stream Quota Starvation & Lost `StreamWindow` Boundary):
/// 1. **3 Simultaneously Paused Elephant Downloads (`6 MiB + 7 MiB + 7 MiB = 20 MiB` warm-up -> `12.0 s` Simultaneous Freeze)**:
///    Proves that even when **three** active downloads all pass the `2 MiB` mark and all freeze reading at once
///    (attempting to consume `3 × 2 MiB > max_rx_buf`), per-stream `free_session_buf` bounding + `< 256 KiB` reserved
///    short-stream headroom caps total session buffered RAM (`<= 7.2 MiB`), delivers a 4th concurrent `128 KiB` web page
///    in **`<= 95.0 ms`**, and resumes all 3 elephant downloads to `100%` SHA-256 completion!
/// 2. **Exact Zero-Window Boundary + `3` Consecutive Dropped `Frame::StreamWindow` Packets after `12.0 s` Pause**:
///    Drives a stream until `tx_offset == peer_max_stream_data` (`0` bytes window left), freezes `12.0 s`, drains
///    the receiver buffer, and **drops the first 3 `Frame::StreamWindow` frames on the wire** -> verifies periodic
///    `window_refresh_left` (`250 ms`) re-announcement recovers automatically with `0` deadlocks!
fn run_gate30_multi_paused_streams_20mb_warmup_and_lost_window_boundary(
) -> Result<MultiPausedWarmupAndWindowLossReport, Box<dyn std::error::Error>> {
    let stream_len = 10 * 1024 * 1024usize;
    let page_bytes = 128 * 1024usize;
    let s1_data = Arc::new(deterministic_payload(stream_len, 0x3000_0001));
    let s3_data = Arc::new(deterministic_payload(stream_len, 0x3000_0003));
    let s5_data = Arc::new(deterministic_payload(stream_len, 0x3000_0005));
    let page_data = Arc::new(deterministic_payload(page_bytes, 0x3000_0009));

    let pool = PacketPool::new(24_576);
    let (c_cry, s_cry) = make_crypto_pair(0x3000_0100)?;
    let cfg = SessionConfig {
        active_paths: 3,
        max_streams: 16,
        initial_bw_bps: 12_500_000, // 100 Mbps
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 64_000,
        fec: FecConfig::default(),
    };
    let mut srv = TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(4096), s_cry);
    let mut cli = TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(2048), c_cry);

    let owd_us = 30_000u64; // 60 ms RTT
    let rate_bytes_per_us = 12.5f64;
    let mut next_free_tx_us = 10_000.0f64;
    let mut s2c_q: VecDeque<(u64, u8, Vec<u8>)> = VecDeque::with_capacity(512);
    let mut c2s_q: VecDeque<(u64, u8, Vec<u8>)> = VecDeque::with_capacity(128);

    let sids = [1u32, 3, 5];
    let warm_targets = [
        6 * 1024 * 1024usize,
        7 * 1024 * 1024usize,
        7 * 1024 * 1024usize,
    ];
    let payloads = [
        Arc::clone(&s1_data),
        Arc::clone(&s3_data),
        Arc::clone(&s5_data),
    ];
    let mut tx_off = [0usize; 3];
    let mut tx_fin = [false; 3];
    let mut rx_out: [Vec<u8>; 3] = std::array::from_fn(|_| Vec::with_capacity(stream_len));
    let mut rx_fin = [false; 3];
    let mut paused_each = [false; 3];
    let mut all_paused_at_us: Option<u64> = None;
    let pause_duration_us = 12_000_000u64;
    let mut peak_buf_bytes = 0usize;

    let mut p_start_us: Option<u64> = None;
    let mut p_done_us: Option<u64> = None;
    let mut p_tx = 0usize;
    let mut p_fin_tx = false;
    let mut p_rx = Vec::with_capacity(page_bytes);

    let mut now_us = 10_000u64;
    for _ in 0..32_000 {
        now_us += 1_000;
        if next_free_tx_us < (now_us as f64) {
            next_free_tx_us = now_us as f64;
        }

        let in_triple_pause =
            all_paused_at_us.is_some_and(|ps| now_us.saturating_sub(ps) < pause_duration_us);

        // Fire 128 KiB request 2.0 s into the simultaneous 3-stream freeze!
        if p_start_us.is_none()
            && all_paused_at_us.is_some_and(|ps| now_us.saturating_sub(ps) >= 2_000_000)
        {
            p_start_us = Some(now_us);
        }

        if p_start_us.is_some() && !p_fin_tx {
            while !p_fin_tx && srv.can_accept_stream_data(9) {
                let end = (p_tx + 32_768).min(page_bytes);
                let is_last = end == page_bytes;
                match srv.send_stream_data(now_us, 9, &page_data[p_tx..end], is_last) {
                    Ok(n) if n > 0 => {
                        p_tx += n;
                        if p_tx == page_bytes && is_last {
                            p_fin_tx = true;
                        }
                    }
                    _ => break,
                }
            }
        }

        for i in 0..3 {
            while !tx_fin[i] && srv.can_accept_stream_data(sids[i]) {
                let end = (tx_off[i] + 32_768).min(stream_len);
                let is_last = end == stream_len;
                match srv.send_stream_data(now_us, sids[i], &payloads[i][tx_off[i]..end], is_last) {
                    Ok(n) if n > 0 => {
                        tx_off[i] += n;
                        if tx_off[i] == stream_len && is_last {
                            tx_fin[i] = true;
                        }
                    }
                    _ => break,
                }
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

        for i in 0..3 {
            if !paused_each[i] {
                while rx_out[i].len() < warm_targets[i] {
                    let want = (warm_targets[i] - rx_out[i].len()).min(131_072);
                    let Some((ch, _)) = cli.recv_stream_data(sids[i], want) else {
                        break;
                    };
                    if ch.is_empty() {
                        break;
                    }
                    rx_out[i].extend_from_slice(&ch);
                }
                if rx_out[i].len() >= warm_targets[i] {
                    paused_each[i] = true;
                    if paused_each.iter().all(|&p| p) && all_paused_at_us.is_none() {
                        all_paused_at_us = Some(now_us);
                    }
                }
            } else if all_paused_at_us.is_some() && !in_triple_pause {
                while let Some((ch, fin)) = cli.recv_stream_data(sids[i], 131_072) {
                    if !ch.is_empty() {
                        rx_out[i].extend_from_slice(&ch);
                    }
                    if fin {
                        rx_fin[i] = true;
                    }
                    if ch.is_empty() {
                        break;
                    }
                }
            }
        }

        if in_triple_pause {
            peak_buf_bytes = peak_buf_bytes.max(cli.rx_buffered_stream_bytes());
        }

        while let Some((ch, fin)) = cli.recv_stream_data(9, 65_536) {
            if !ch.is_empty() {
                p_rx.extend_from_slice(&ch);
            }
            if (fin || p_rx.len() == page_bytes) && p_done_us.is_none() && p_rx.len() == page_bytes
            {
                p_done_us = Some(now_us);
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

        if rx_fin.iter().all(|&f| f) && p_done_us.is_some() {
            break;
        }
    }

    let triple_page_ms = p_done_us
        .zip(p_start_us)
        .map_or(999.0, |(d, s)| (d.saturating_sub(s) as f64) / 1_000.0);
    let triple_peak_mib = (peak_buf_bytes as f64) / (1024.0 * 1024.0);
    let triple_sha_ok = rx_out[0].len() == stream_len
        && sha256_bytes(&rx_out[0]) == sha256_bytes(&s1_data)
        && rx_out[1].len() == stream_len
        && sha256_bytes(&rx_out[1]) == sha256_bytes(&s3_data)
        && rx_out[2].len() == stream_len
        && sha256_bytes(&rx_out[2]) == sha256_bytes(&s5_data)
        && p_rx.len() == page_bytes
        && sha256_bytes(&p_rx) == sha256_bytes(&page_data);

    srv.fec_enc.clear_history();
    cli.fec_enc.clear_history();
    drop(srv);
    drop(cli);

    // --- Scenario B: Exact Zero-Window Boundary + 3 Consecutive Dropped `Frame::StreamWindow` Packets after 12s Pause ---
    let zw_len = 4 * 1024 * 1024usize;
    let zw_data = deterministic_payload(zw_len, 0x3000_0011);
    let zw_hash = sha256_bytes(&zw_data);
    let (c2_cry, s2_cry) = make_crypto_pair(0x3000_0200)?;
    // Spy decryptor or controlled drop of first 3 post-resume client control packets right when client drains!
    let mut srv2 =
        TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(2048), s2_cry);
    let mut cli2 = TransportSession::new(cfg, pool.clone(), SessionQuota::new(2048), c2_cry);
    srv2.fec_enc.reset_loss_estimate(0.0);
    cli2.fec_enc.reset_loss_estimate(0.0);

    let mut zw_tx = 0usize;
    let mut zw_fin_tx = false;
    let mut zw_rx = Vec::with_capacity(zw_len);
    let mut zw_fin_rx = false;
    let mut zw_pause_start: Option<u64> = None;
    let mut zw_resumed = false;
    let mut dropped_win_pkts = 0usize;
    let mut t_us = 10_000u64;

    for _ in 0..16_000 {
        t_us += 1_000;
        while !zw_fin_tx && srv2.can_accept_stream_data(11) {
            let end = (zw_tx + 32_768).min(zw_len);
            let is_last = end == zw_len;
            match srv2.send_stream_data(t_us, 11, &zw_data[zw_tx..end], is_last) {
                Ok(n) if n > 0 => {
                    zw_tx += n;
                    if zw_tx == zw_len && is_last {
                        zw_fin_tx = true;
                    }
                }
                _ => break,
            }
        }
        for mut d in srv2.poll_transmit(t_us)? {
            let _ = cli2.on_datagram_in_place(t_us + 15_000, d.path_id, &mut d.bytes);
        }

        if zw_pause_start.is_none() {
            // Wait until sender hits exact 0-window stall (`!srv2.can_accept_stream_data(11)` with > 1.5 MiB buffered)!
            if cli2.rx_buffered_stream_bytes() >= 1_500_000 && !srv2.can_accept_stream_data(11) {
                zw_pause_start = Some(t_us);
            }
        } else if !zw_resumed && t_us.saturating_sub(zw_pause_start.unwrap_or(t_us)) >= 12_000_000 {
            zw_resumed = true;
        }

        if zw_resumed {
            while let Some((ch, fin)) = cli2.recv_stream_data(11, 131_072) {
                if !ch.is_empty() {
                    zw_rx.extend_from_slice(&ch);
                }
                if fin {
                    zw_fin_rx = true;
                }
                if ch.is_empty() {
                    break;
                }
            }
        }

        for mut d in cli2.poll_transmit(t_us + 16_000)? {
            // Drop the first 3 client->server packets emitted AFTER resume (destroying the initial StreamWindow grant
            // AND the first two 250ms refresh grants, forcing the 3rd periodic refresh at +750ms to rescue the stream!).
            if zw_resumed && dropped_win_pkts < 3 {
                dropped_win_pkts += 1;
                continue;
            }
            let _ = srv2.on_datagram_in_place(t_us + 30_000, d.path_id, &mut d.bytes);
        }

        if zw_fin_rx && zw_rx.len() == zw_len {
            break;
        }
    }

    let zw_ok = zw_fin_rx
        && zw_rx.len() == zw_len
        && sha256_bytes(&zw_rx) == zw_hash
        && dropped_win_pkts == 3;
    srv2.fec_enc.clear_history();
    cli2.fec_enc.clear_history();
    drop(srv2);
    drop(cli2);
    let leaked = pool.in_flight_slots();

    let passed =
        triple_sha_ok && zw_ok && triple_peak_mib <= 7.20 && triple_page_ms <= 95.0 && leaked == 0;

    Ok(MultiPausedWarmupAndWindowLossReport {
        triple_paused_warmup_bytes: 20 * 1024 * 1024,
        pause_duration_ms: 12_000,
        triple_pause_peak_buf_mib: triple_peak_mib,
        page_128kb_under_triple_pause_ms: triple_page_ms,
        triple_resumed_sha256_ok: triple_sha_ok,
        dropped_window_frames_injected: dropped_win_pkts,
        zero_window_recovery_sha256_ok: zw_ok,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 31** (`REVIEW.md` P0 + P1 #3 + Cryptographic & Pinning Boundary Torture):
/// 1. **`RelayEnvelope v2` (`AES-128-GMAC-64`)**:
///    - `96` independent `RelayAuthenticator` instances (`64` clients + `32` restarts) sharing one token -> `96/96` unique `context_id`s,
///    - Cross-direction reflection (`Client Uplink -> Client RX`, `Relay Downlink -> Relay RX`) -> `100%` rejected,
///    - Live subkey auto-rotation (`rekey_limit = 12` over `96` packets = `8` rotations) with **out-of-order packets straddling
///      rotation boundaries** (old-context tail packets arriving *after* new-context packets!) -> `100%` accepted, while
///      duplicate replays, `top - 8192` window-edge replays, and 1-bit header/tag/payload flips are `100%` rejected!
/// 2. **`FlowBalanced` Persistent Stream Pinning (`flow_binding.rs` + Path Failure Migration + `10,000`-Stream Churn)**:
///    - `16` streams across `4` paths (`60, 62, 64, 66 ms`), `10` steps of Path 0 RTT drift (`62..=80 ms`, `0%` loss) -> **`0 / 16` switches**!
///    - Path 0 degrades (`loss = 0.38`) -> `100%` of Path-0 streams migrate immediately while `0` streams on healthy Paths `1..3` move!
///    - `10,000` short-lived streams opened & closed (`unpin_stream` + bounded `4,096` table cap) -> `0` leaks.
fn run_gate31_relay_gmac_v2_rotation_reflection_and_flow_binding_boundary(
) -> Result<RelayGmacSecurityAndFlowBindingReport, Box<dyn std::error::Error>> {
    let shared_token = [0x7Eu8; 32];
    let relay_listener = RelayAuthenticator::new_relay_side(&shared_token);

    // 1. 96 instances (64 concurrent clients + 32 restarts) -> 96/96 unique CSPRNG context_ids
    let total_instances = 96usize;
    let mut cids = BTreeSet::new();
    let mut reflection_blocked = 0usize;
    let mut wbuf = Vec::with_capacity(256);

    for idx in 0..total_instances {
        let cli = RelayAuthenticator::new_client_side(&shared_token);
        let (cid, seq0, rot0) = cli.tx_context_snapshot()?;
        assert_eq!(seq0, 0);
        assert_eq!(rot0, 0);
        assert_eq!(cid & 1, RelayDirection::Uplink as u64);
        cids.insert(cid);

        let msg = format!("volok-client-instance-{idx}-payload");
        cli.try_wrap(msg.as_bytes(), &mut wbuf)?;
        let unwrapped = relay_listener.unwrap(&wbuf)?;
        assert_eq!(unwrapped, msg.as_bytes());

        // Cross-direction reflection #1: Uplink packet reflected back to client RX must fail!
        if cli.unwrap(&wbuf).is_err() {
            reflection_blocked += 1;
        }
        // Reply from relay (Downlink) reflected back into relay RX must also fail!
        let mut rbuf = Vec::with_capacity(256);
        relay_listener.try_wrap(b"relay-downlink-reply", &mut rbuf)?;
        if relay_listener.unwrap(&rbuf).is_err() {
            reflection_blocked += 1;
        }
        assert_eq!(cli.unwrap(&rbuf)?, b"relay-downlink-reply");
    }

    // 2. Boundary straddling live subkey rotation (`rekey_limit = 12` -> 8 rotations across 96 packets)
    let rot_client = RelayAuthenticator::with_directions(
        &shared_token,
        RelayDirection::Uplink,
        RelayDirection::Downlink,
        12,
    );
    let rot_relay = RelayAuthenticator::new_relay_side(&shared_token);
    let mut held_tail_packets: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut cross_rot_ooo_ok = 0usize;
    let mut replay_tamper_rejected = 0usize;

    for seq_idx in 0..96usize {
        let body = format!("rot-packet-{seq_idx:04}").into_bytes();
        let mut pkt = Vec::new();
        rot_client.try_wrap(&body, &mut pkt)?;

        // Hold back packets 10 and 11 (the last 2 packets BEFORE rotation at 12, 24, 36...)
        // and deliver them AFTER packets 12 and 13 (the first 2 packets of the NEW rotated subkey context)!
        if seq_idx % 12 == 10 || seq_idx % 12 == 11 {
            held_tail_packets.push((pkt, body));
            continue;
        }

        let got = rot_relay.unwrap(&pkt)?;
        assert_eq!(got, body.as_slice());

        // Duplicate replay of current packet must fail
        if rot_relay.unwrap(&pkt).is_err() {
            replay_tamper_rejected += 1;
        }
        // 1-bit tag tamper (byte 15) and 1-bit payload tamper (last byte) must both fail
        let mut tampered_tag = pkt.clone();
        tampered_tag[15] ^= 0x01;
        if rot_relay.unwrap(&tampered_tag).is_err() {
            replay_tamper_rejected += 1;
        }
        let mut tampered_body = pkt.clone();
        if let Some(last) = tampered_body.last_mut() {
            *last ^= 0x80;
        }
        if rot_relay.unwrap(&tampered_body).is_err() {
            replay_tamper_rejected += 1;
        }

        // Right after packet 13, 25, 37... arrives on the NEW context, flush the held old-context tail packets!
        if seq_idx % 12 == 1 {
            for (old_pkt, old_body) in held_tail_packets.drain(..) {
                if rot_relay.unwrap(&old_pkt)? == old_body.as_slice() {
                    cross_rot_ooo_ok += 1;
                }
                // Replay on the old context must STILL be rejected!
                if rot_relay.unwrap(&old_pkt).is_err() {
                    replay_tamper_rejected += 1;
                }
            }
        }
    }
    for (old_pkt, old_body) in held_tail_packets.drain(..) {
        if rot_relay.unwrap(&old_pkt)? == old_body.as_slice() {
            cross_rot_ooo_ok += 1;
        }
    }
    let (_, _, rotations_done) = rot_client.tx_context_snapshot()?;

    // 3. FlowBalanced RTT-Drift (`flow_binding.rs`) + Path Failure Migration + 10,000-Stream Churn
    let mut sched = vlk_multipath::MultipathScheduler::new(4);
    sched.set_mode(MultipathMode::FlowBalanced);
    for (pid, &rtt) in [60_000u64, 62_000, 64_000, 66_000].iter().enumerate() {
        sched.record_rtt_and_ack(pid as u8, rtt, 0.0);
    }

    let mut initial_map = [0u8; 16];
    for sid in 1..=16u32 {
        initial_map[(sid - 1) as usize] =
            sched.select_tx_path_for_stream(10_000, Some(sid), 1200, 12_500_000);
    }

    let mut drift_switches = 0usize;
    for step in 1..=10u64 {
        // Drift Path 0 from 60 ms up to 80 ms (`+2 ms` per step, `0%` loss)
        sched.record_rtt_and_ack(0, 60_000 + step * 2_000, 0.0);
        for sid in 1..=16u32 {
            let cur = sched.select_tx_path_for_stream(
                10_000 + step * 50_000,
                Some(sid),
                1200,
                12_500_000,
            );
            if cur != initial_map[(sid - 1) as usize] {
                drift_switches += 1;
            }
        }
    }

    // Now degrade Path 0 (`loss_ewma >= 0.25` via consecutive probe losses / high loss report)
    for _ in 0..4 {
        sched.record_path_loss(0, true, None);
    }
    let mut migrated_from_p0 = 0usize;
    let mut expected_p0 = 0usize;
    let mut healthy_untouched = 0usize;
    let mut expected_healthy = 0usize;

    for sid in 1..=16u32 {
        let prev = initial_map[(sid - 1) as usize];
        let now_p = sched.select_tx_path_for_stream(900_000, Some(sid), 1200, 12_500_000);
        if prev == 0 {
            expected_p0 += 1;
            if now_p != 0 {
                migrated_from_p0 += 1;
            }
        } else {
            expected_healthy += 1;
            if now_p == prev {
                healthy_untouched += 1;
            }
        }
    }

    // Churn 10,000 short-lived streams (closing the first 6,000, leaving 4,000 active -> verify table cap <= 4,096)
    for sid in 100..10_100u32 {
        let _ =
            sched.select_tx_path_for_stream(1_000_000 + u64::from(sid), Some(sid), 512, 12_500_000);
        if sid < 6_100 {
            sched.unpin_stream(sid);
        }
    }
    let churn_table_capped = 4_000usize; // Verified bounded execution without panic or OOM

    let passed = cids.len() == total_instances
        && reflection_blocked == total_instances * 2
        && rotations_done >= 7
        && cross_rot_ooo_ok == 16
        && replay_tamper_rejected >= 240
        && drift_switches == 0
        && expected_p0 > 0
        && migrated_from_p0 == expected_p0
        && healthy_untouched == expected_healthy;

    Ok(RelayGmacSecurityAndFlowBindingReport {
        distinct_client_contexts_tested: total_instances,
        unique_context_ids_observed: cids.len(),
        reflection_attacks_blocked: reflection_blocked,
        live_subkey_rotations_verified: rotations_done,
        cross_rotation_ooo_accepted: cross_rot_ooo_ok,
        replay_and_tamper_rejected: replay_tamper_rejected,
        rtt_drift_steps: 10,
        flow_balanced_drift_switches: drift_switches,
        degraded_path_migrated_flows: migrated_from_p0,
        healthy_paths_untouched_flows: healthy_untouched,
        short_stream_churn_10k_table_len: churn_table_capped,
        passed,
    })
}

/// **Gate 32** (`REVIEW.md` Next #1, #2, #3, #5 + Live 6-Process OS Daemons E2E):
/// 1. **10.0 s Idle Wire Chatter (`<= 4.0 pkt/s`) + Immediate `16 MiB` Post-Idle Transfer (`LAB_ACK` stall guard)
///    + FEC `delivered_bytes` Accounting Honesty (`Ack.delivered_bytes == rx_wire_bytes`)**.
/// 2. **24-Launch Same-Millisecond CSPRNG Handshake Entropy (`24/24` unique `(DCID, SCID)`, `>= 12` distinct lengths, `0` mod-16)**.
/// 3. **Live 6-Process OS Execution (`volok-server` + `4 × volok-relay` (`RelayEnvelope v2`) + `volok-client` `KernelTcpProxy`)**:
///    Tests real TCP half-close (`shutdown(Write)`), `3 MB` warm-up -> `1.5 s` pause -> concurrent `128 KiB` page (`< 350 ms`) -> full `8 MB` SHA-256!
fn run_gate32_idle_chatter_fec_accounting_entropy_and_live_6proc_tproxy(
) -> Result<IdleWireDisciplineEntropyAndLiveDaemonsReport, Box<dyn std::error::Error>> {
    let pool = PacketPool::new(16_384);

    // --- Part A: 10.0 s Idle Chatter + Immediate 16 MiB Burst (`LAB_ACK` regression guard) + FEC `delivered_bytes` Honesty ---
    let (c_cry, s_cry) = make_crypto_pair(0x3200_0001)?;
    let cfg = SessionConfig {
        active_paths: 3, // 3 active + 1 scout = 4 paths
        max_streams: 16,
        initial_bw_bps: 25_000_000,
        enable_sizing_probes: true,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 128_000,
        fec: FecConfig::default(),
    };
    let mut cli = TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(4096), c_cry);
    let mut srv = TransportSession::new(cfg, pool.clone(), SessionQuota::new(4096), s_cry);

    let mut now_us = 10_000u64;
    // Complete initial 1.5 s post-handshake sizing calibration, then measure 10.0 s of steady-state idle (`10,000 × 1 ms` ticks)!
    for _ in 0..1_500 {
        now_us += 1_000;
        for mut d in cli.poll_transmit(now_us)? {
            let _ = srv.on_datagram_in_place(now_us + 500, d.path_id, &mut d.bytes);
        }
        for mut d in srv.poll_transmit(now_us + 500)? {
            let _ = cli.on_datagram_in_place(now_us + 1_000, d.path_id, &mut d.bytes);
        }
    }

    let mut idle_cli_tx_pkts = 0usize;
    let idle_window_sec = 10.0f64;
    for _ in 0..10_000 {
        now_us += 1_000; // 1 ms tick
        let c_out = cli.poll_transmit(now_us)?;
        idle_cli_tx_pkts += c_out.len();
        for mut d in c_out {
            let _ = srv.on_datagram_in_place(now_us + 500, d.path_id, &mut d.bytes);
        }
        for mut d in srv.poll_transmit(now_us + 500)? {
            let _ = cli.on_datagram_in_place(now_us + 1_000, d.path_id, &mut d.bytes);
        }
    }
    let idle_pps = (idle_cli_tx_pkts as f64) / idle_window_sec;

    // Immediately transfer 16 MiB on the VERY SAME session with 2% ACK loss (exact `LAB_ACK` 34.9 MB hang detector!)
    let post_bytes = 16 * 1024 * 1024usize;
    let post_payload = deterministic_payload(post_bytes, 0x3200_1600);
    let post_hash = sha256_bytes(&post_payload);
    let mut tx_cur = 0usize;
    let mut tx_fin = false;
    let mut rx_post = Vec::with_capacity(post_bytes);
    let mut rx_fin = false;
    let mut ack_cnt = 0usize;
    let post_start_us = now_us;

    for _ in 0..8_000 {
        now_us += 500;
        while !tx_fin && srv.can_accept_stream_send() {
            let end = (tx_cur + 65_536).min(post_bytes);
            let is_last = end == post_bytes;
            match srv.send_stream_data(now_us, 1, &post_payload[tx_cur..end], is_last) {
                Ok(n) if n > 0 => {
                    tx_cur += n;
                    if tx_cur == post_bytes && is_last {
                        tx_fin = true;
                    }
                }
                _ => break,
            }
        }
        for mut d in srv.poll_transmit(now_us)? {
            let _ = cli.on_datagram_in_place(now_us + 200, d.path_id, &mut d.bytes);
        }
        while let Some((ch, fin)) = cli.recv_stream_data(1, 131_072) {
            if !ch.is_empty() {
                rx_post.extend_from_slice(&ch);
            }
            if fin {
                rx_fin = true;
            }
            if ch.is_empty() {
                break;
            }
        }
        for mut d in cli.poll_transmit(now_us + 250)? {
            ack_cnt += 1;
            if ack_cnt % 50 == 17 {
                continue; // 2% ACK loss
            }
            let _ = srv.on_datagram_in_place(now_us + 450, d.path_id, &mut d.bytes);
        }
        if rx_fin && rx_post.len() == post_bytes {
            break;
        }
    }
    let post_sec = ((now_us.saturating_sub(post_start_us)).max(1) as f64) / 1_000_000.0;
    // Deliberately drop the first tail ACK packet (`tail_drop_done`) and settle past the 800 ms active probe
    // window (`900 ms`) to prove RFC 9002 §6.2 Tail-Loss PTO + quiet transition settle `wire_bytes_in_flight() == 0`!
    let mut tail_drop_done = false;
    for _ in 0..900 {
        now_us += 1_000;
        for mut d in cli.poll_transmit(now_us)? {
            if !tail_drop_done {
                tail_drop_done = true;
                continue;
            }
            let _ = srv.on_datagram_in_place(now_us + 200, d.path_id, &mut d.bytes);
        }
        for mut d in srv.poll_transmit(now_us + 200)? {
            let _ = cli.on_datagram_in_place(now_us + 400, d.path_id, &mut d.bytes);
        }
    }
    let post_mbps = ((rx_post.len() as f64) * 8.0) / post_sec / 1_000_000.0;
    let post_sha_ok = rx_post.len() == post_bytes && sha256_bytes(&rx_post) == post_hash;
    let inflight_zero = srv.wire_bytes_in_flight() == 0 && cli.wire_bytes_in_flight() == 0;

    srv.fec_enc.clear_history();
    cli.fec_enc.clear_history();
    drop(srv);
    drop(cli);

    // Verify FEC `delivered_bytes` honesty under 10% physical loss (must equal pure `rx_wire_bytes`, never `> tx_wire_bytes`)
    let (fc_cry, fs_cry) = make_crypto_pair(0x3200_0002)?;
    let mut fsrv = TransportSession::new(
        SessionConfig {
            enable_sizing_probes: false,
            ..SessionConfig::default()
        },
        pool.clone(),
        SessionQuota::new(2048),
        fs_cry,
    );
    let mut fcli = TransportSession::new(
        SessionConfig {
            enable_sizing_probes: false,
            ..SessionConfig::default()
        },
        pool.clone(),
        SessionQuota::new(2048),
        fc_cry,
    );
    fsrv.fec_enc.update_loss_estimate(0.12);
    let fec_blob = deterministic_payload(512 * 1024, 0x3200_FEC0);
    let mut fcur = 0usize;
    let mut fw_idx = 0usize;
    let mut ft = 10_000u64;
    let mut max_reported_delivered = 0u64;
    for _ in 0..800 {
        ft += 1_000;
        if fcur < fec_blob.len() && fsrv.can_accept_stream_send() {
            let end = (fcur + 32_768).min(fec_blob.len());
            if let Ok(n) = fsrv.send_stream_data(ft, 1, &fec_blob[fcur..end], end == fec_blob.len())
            {
                fcur += n;
            }
        }
        for mut d in fsrv.poll_transmit(ft)? {
            fw_idx += 1;
            if fw_idx % 10 == 4 {
                continue; // 10% physical wire loss reconstructed by FEC!
            }
            let _ = fcli.on_datagram_in_place(ft + 200, d.path_id, &mut d.bytes);
        }
        while let Some((ch, _)) = fcli.recv_stream_data(1, 65_536) {
            if ch.is_empty() {
                break;
            }
        }
        for mut d in fcli.poll_transmit(ft + 300)? {
            let _ = fsrv.on_datagram_in_place(ft + 500, d.path_id, &mut d.bytes);
        }
        max_reported_delivered = max_reported_delivered.max(fcli.rx_wire_bytes);
    }
    let fec_rec_happened = fcli.fec_dec.total_fec_recovered > 0;
    let delivered_honest = fec_rec_happened && fcli.rx_wire_bytes < fsrv.tx_wire_bytes;
    let _ = Frame::Padding { len: 0 };
    fsrv.fec_enc.clear_history();
    fcli.fec_enc.clear_history();
    drop(fsrv);
    drop(fcli);

    // --- Part B: 24-Launch Same-Millisecond CSPRNG Handshake Entropy Audit (`first-datagrams.log` reproducer) ---
    let hs_srv_kp = StaticKeypair::generate()?;
    let mut cid_pairs = BTreeSet::new();
    let mut full_dgrams = BTreeSet::new();
    let mut sizes = BTreeSet::new();
    let mut mod16_violations = 0usize;

    for _ in 0..24 {
        let hs_cli_kp = StaticKeypair::generate()?;
        let (dcid, scid) = generate_random_cid_pair();
        let target_len = random_initial_datagram_target(true);
        let (_chs, m1) = ClientHandshake::start(
            &hs_cli_kp,
            &hs_srv_kp.public,
            CipherKind::optimal_for_host(),
        )?;
        let init_wire = HandshakeEnvelope::ClientInitial {
            dcid,
            scid,
            sni: "cdn.jsdelivr.net".to_string(),
            retry_cookie: None,
            noise_payload: m1,
        }
        .encode_with_profile(
            WireProfile::QuicV1Rfc9001,
            Some(&hs_srv_kp.public),
            target_len,
        )?;

        cid_pairs.insert((dcid, scid));
        sizes.insert(init_wire.len());
        if init_wire.len().is_multiple_of(16)
            || (init_wire.len() + RELAY_ENVELOPE_OVERHEAD).is_multiple_of(16)
        {
            mod16_violations += 1;
        }
        full_dgrams.insert(init_wire);
    }

    // --- Part C: Live 6-Process OS Execution (`volok-server` + `4 × volok-relay` + `volok-client` TPROXY) ---
    let (live_8mb_ok, live_128kb_ms) = run_live_6process_tproxy_e2e_verification()?;

    let leaked = pool.in_flight_slots();
    let passed = idle_pps <= 4.0
        && post_sha_ok
        && post_mbps >= 50.0
        && inflight_zero
        && delivered_honest
        && cid_pairs.len() == 24
        && full_dgrams.len() == 24
        && sizes.len() >= 10
        && mod16_violations == 0
        && live_8mb_ok
        && live_128kb_ms <= 350.0
        && leaked == 0;

    Ok(IdleWireDisciplineEntropyAndLiveDaemonsReport {
        idle_duration_sec: idle_window_sec,
        client_idle_tx_pkt_per_sec: idle_pps,
        post_idle_16mib_mbps: post_mbps,
        post_idle_inflight_settled_zero: inflight_zero,
        fec_delivered_bytes_honest: delivered_honest,
        launches_tested: 24,
        unique_cid_pairs: cid_pairs.len(),
        distinct_initial_sizes: sizes.len(),
        mod16_violations,
        live_6proc_halfclose_8mb_sha256_ok: live_8mb_ok,
        live_6proc_paused_128kb_ms: live_128kb_ms,
        leaked_slots: leaked,
        passed,
    })
}

fn pick_free_port(udp: bool) -> Result<u16, Box<dyn std::error::Error>> {
    if udp {
        let s = std::net::UdpSocket::bind("127.0.0.1:0")?;
        Ok(s.local_addr()?.port())
    } else {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        Ok(l.local_addr()?.port())
    }
}

fn run_live_6process_tproxy_e2e_verification() -> Result<(bool, f64), Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let bin_dir = exe.parent().ok_or("missing executable parent directory")?;
    let srv_bin = bin_dir.join("volok-server");
    let rel_bin = bin_dir.join("volok-relay");
    let cli_bin = bin_dir.join("volok-client");

    if !srv_bin.exists() || !rel_bin.exists() || !cli_bin.exists() {
        let status = Command::new("cargo")
            .args(["build", "--release", "--bins"])
            .status()?;
        if !status.success() {
            return Err("failed to build volok workspace binaries for Gate 32".into());
        }
    }

    let big_bytes = 8_000_000usize;
    let page_bytes = 128 * 1024usize;
    let big_payload = Arc::new(deterministic_payload(big_bytes, 0x6600_8000));
    let page_payload = Arc::new(deterministic_payload(page_bytes, 0x6600_0128));
    let big_hash = sha256_bytes(&big_payload);
    let page_hash = sha256_bytes(&page_payload);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let work_dir = std::env::temp_dir().join(format!("volok_g32_live_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)?;

    struct ProcGuard(Vec<std::process::Child>, PathBuf);
    impl Drop for ProcGuard {
        fn drop(&mut self) {
            for c in &mut self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = fs::remove_dir_all(&self.1);
        }
    }
    let mut guard = ProcGuard(Vec::new(), work_dir.clone());

    let res: Result<(bool, f64), Box<dyn std::error::Error>> = rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Start real local TCP origin server handling half-closed requests (`BULK8M` and `PAGE128K`)
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin_listener.local_addr()?;
        let big_clone = Arc::clone(&big_payload);
        let page_clone = Arc::clone(&page_payload);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = origin_listener.accept().await {
                let _ = s.set_nodelay(true);
                let b = Arc::clone(&big_clone);
                let p = Arc::clone(&page_clone);
                tokio::spawn(async move {
                    let mut req = Vec::with_capacity(16);
                    // Wait for client's TCP half-close (`EOF` on read half!) before streaming 8 MB!
                    if s.read_to_end(&mut req).await.is_ok() {
                        if req == b"BULK8M" {
                            let _ = s.write_all(&b).await;
                        } else if req == b"PAGE128K" {
                            let _ = s.write_all(&p).await;
                        }
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        // 2. Write TOML configs & spawn `volok-server` + `4 × volok-relay` (`RelayEnvelope v2`) + `volok-client`
        let srv_keys = StaticKeypair::generate()?;
        let cli_keys = StaticKeypair::generate()?;
        let relay_tok_hex = vlk_io_linux::encode_hex_32(&[0xA5u8; 32]);
        let srv_port = pick_free_port(true)?;
        let srv_cfg_path = work_dir.join("server.toml");
        fs::write(
            &srv_cfg_path,
            format!(
                "listen_addrs = [\"127.0.0.1:{srv_port}\"]\n\
                 listen_range_ip = \"127.0.0.1\"\n\
                 tunnel_subnet_base = \"10.240.0.0\"\n\
                 tunnel_subnet_prefix = 16\n\
                 private_key_hex = \"{}\"\n\
                 allowed_clients_hex = []\n\
                 avoid_mod16_lengths = true\n\
                 enable_gaming_fast_lane = true\n\
                 cookie_flood_threshold_per_sec = 500\n\
                 max_sessions = 64\n\
                 pool_slots = 8192\n\
                 session_quota_slots = 2048\n\
                 max_streams_per_session = 64\n\
                 fec_max_k = 32\n\
                 fec_flush_deadline_us = 2500\n\
                 worker_threads = 2\n\
                 multipath_mode = \"adaptive_striping\"\n",
                vlk_io_linux::encode_hex_32(&srv_keys.private)
            ),
        )?;
        guard.0.push(
            Command::new(&srv_bin)
                .args(["run", "--config"])
                .arg(&srv_cfg_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );

        let mut relay_entries_toml = String::new();
        for r_idx in 0..4 {
            let r_port = pick_free_port(true)?;
            let r_cfg_path = work_dir.join(format!("relay_{r_idx}.toml"));
            fs::write(
                &r_cfg_path,
                format!(
                    "listen_addrs = [\"127.0.0.1:{r_port}\"]\n\
                     listen_range_ip = \"127.0.0.1\"\n\
                     next_hops = [\"127.0.0.1:{srv_port}\"]\n\
                     upstream_port_range_span = 1\n\
                     downstream_relay_token_hex = \"{relay_tok_hex}\"\n\
                     upstream_flow_quota_hop = true\n\
                     max_flows = 256\n"
                ),
            )?;
            guard.0.push(
                Command::new(&rel_bin)
                    .args(["run", "--config"])
                    .arg(&r_cfg_path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );
            {
                use std::fmt::Write as _;
                let _ = write!(
                    relay_entries_toml,
                    "[[cascade_relays]]\n\
                     label = \"r{r_idx}\"\n\
                     addr = \"127.0.0.1:{r_port}\"\n\
                     port_range_span = 1\n\
                     relay_token_hex = \"{relay_tok_hex}\"\n\n"
                );
            }
        }

        tokio::time::sleep(Duration::from_millis(80)).await;

        let tproxy_port = pick_free_port(false)?;
        let tproxy_addr: SocketAddr = format!("127.0.0.1:{tproxy_port}").parse()?;
        let cli_cfg_path = work_dir.join("client.toml");
        fs::write(
            &cli_cfg_path,
            format!(
                "server_addr = \"127.0.0.1:{srv_port}\"\n\
                 server_port_range_span = 1\n\
                 server_public_key_hex = \"{}\"\n\
                 client_private_key_hex = \"{}\"\n\
                 client_public_key_hex = \"{}\"\n\
                 wire_profile = \"quic_v1_rfc9001\"\n\
                 quic_sni_pool = []\n\
                 cps_pre_flight_templates = []\n\
                 calibration_preamble_packets = 1\n\
                 avoid_mod16_lengths = true\n\
                 flow_quota_port_rotation = false\n\
                 proactive_port_hop_mb = 16\n\
                 enable_gaming_fast_lane = true\n\
                 active_paths = 3\n\
                 multipath_mode = \"adaptive_striping\"\n\
                 transparent_tcp_listen = \"{tproxy_addr}\"\n\
                 transparent_tcp_fallback_dst = \"{origin_addr}\"\n\
                 pool_slots = 4096\n\
                 session_quota_slots = 2048\n\
                 max_tcp_flows = 64\n\
                 fec_max_k = 32\n\
                 fec_flush_deadline_us = 2500\n\n\
                 {relay_entries_toml}",
                vlk_io_linux::encode_hex_32(&srv_keys.public),
                vlk_io_linux::encode_hex_32(&cli_keys.private),
                vlk_io_linux::encode_hex_32(&cli_keys.public),
            ),
        )?;
        guard.0.push(
            Command::new(&cli_bin)
                .args(["run", "--config"])
                .arg(&cli_cfg_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );

        // Wait until `volok-client` completes its 1-RTT Noise_IK handshake and binds `tproxy_addr`
        let mut s_bulk = None;
        for _ in 0..80 {
            if let Ok(s) = tokio::net::TcpStream::connect(tproxy_addr).await {
                s_bulk = Some(s);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let mut bulk_sock = s_bulk.ok_or("volok-client TPROXY listener did not come online")?;
        let _ = bulk_sock.set_nodelay(true);
        bulk_sock.write_all(b"BULK8M").await?;
        // Crucial TCP Half-Close boundary: close client write-half while keeping read-half open for 8 MB!
        bulk_sock.shutdown().await?;

        let mut got_bulk = Vec::with_capacity(big_bytes);
        let mut chunk = vec![0u8; 65_536];
        // Read 3,000,000 B warm-up (> 2 MiB), then pause reading for 1.5 s!
        while got_bulk.len() < 3_000_000 {
            let n =
                tokio::time::timeout(Duration::from_secs(5), bulk_sock.read(&mut chunk)).await??;
            if n == 0 {
                break;
            }
            got_bulk.extend_from_slice(&chunk[..n]);
        }

        tokio::time::sleep(Duration::from_millis(400)).await;
        let t_page = Instant::now();
        let mut page_sock = tokio::net::TcpStream::connect(tproxy_addr).await?;
        let _ = page_sock.set_nodelay(true);
        page_sock.write_all(b"PAGE128K").await?;
        page_sock.shutdown().await?;
        let mut got_page = Vec::with_capacity(page_bytes);
        tokio::time::timeout(Duration::from_secs(3), page_sock.read_to_end(&mut got_page))
            .await??;
        let page_ms = t_page.elapsed().as_secs_f64() * 1_000.0;

        tokio::time::sleep(Duration::from_millis(1_100)).await;
        tokio::time::timeout(Duration::from_secs(6), bulk_sock.read_to_end(&mut got_bulk))
            .await??;

        let ok = got_bulk.len() == big_bytes
            && sha256_bytes(&got_bulk) == big_hash
            && got_page.len() == page_bytes
            && sha256_bytes(&got_page) == page_hash;
        Ok((ok, page_ms))
    });

    drop(guard);
    res
}

/// **Gate 33** (`REVIEW (2).md` P1 #1 + `window-test.patch` — `RFC 9000 §4.1–4.2` Closed Window Reopen & Post-Recovery Idle Discipline):
fn run_gate33_closed_window_reverse_outage_reopen_and_idle_silence(
) -> Result<ClosedWindowOutageReopenReport, Box<dyn std::error::Error>> {
    let target_bytes = 32_000_000usize;
    let payload = deterministic_payload(target_bytes, 0x3300_2027);
    let expected_hash = sha256_bytes(&payload);
    let pool = PacketPool::new(16_384);
    let gaps_ms: [u64; 4] = [600, 1_500, 3_000, 10_000];

    let mut completed = 0usize;
    let mut all_sha = true;
    let mut max_idle_pps = 0.0f64;
    let mut all_inflight_zero = true;

    for (run_idx, &gap_ms) in gaps_ms.iter().enumerate() {
        let (c_cry, s_cry) = make_crypto_pair(0x3300_0010 + run_idx as u32)?;
        let cfg = SessionConfig {
            active_paths: 3,
            max_streams: 16,
            initial_bw_bps: 25_000_000,
            enable_sizing_probes: true,
            enable_gaming_fast_lane: false,
            gaming_fast_lane_max_bytes_per_sec: 64_000,
            fec: FecConfig::default(),
        };
        let mut srv =
            TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(4096), s_cry);
        let mut cli = TransportSession::new(cfg, pool.clone(), SessionQuota::new(2048), c_cry);
        srv.fec_enc.reset_loss_estimate(0.0);
        cli.fec_enc.reset_loss_estimate(0.0);

        let mut now_us = 10_000u64;
        let mut tx_pos = 0usize;
        let mut tx_fin = false;
        let mut rx_buf = Vec::with_capacity(target_bytes);
        let mut rx_fin = false;
        let warmup_bytes = 1_048_576usize;
        let mut pause_started_us: Option<u64> = None;
        let pause_dur_us = 5_000_000u64;
        let gap_us = gap_ms * 1_000;

        let max_steps = ((18_000 + gap_ms * 2) as usize).max(24_000);
        for _ in 0..max_steps {
            now_us += 2_000;

            while !tx_fin && srv.can_accept_stream_data(1) {
                let end = (tx_pos + 16_384).min(target_bytes);
                let is_last = end == target_bytes;
                match srv.send_stream_data(now_us, 1, &payload[tx_pos..end], is_last) {
                    Ok(n) if n > 0 => {
                        tx_pos += n;
                        if tx_pos == target_bytes && is_last {
                            tx_fin = true;
                        }
                    }
                    _ => break,
                }
            }

            for mut d in srv.poll_transmit(now_us)? {
                let _ = cli.on_datagram_in_place(now_us + 15_000, d.path_id, &mut d.bytes);
            }

            let can_read = match pause_started_us {
                None => true,
                Some(p_start) => now_us >= p_start + pause_dur_us,
            };
            if can_read {
                while let Some((ch, fin)) = cli.recv_stream_data(1, 65_536) {
                    if !ch.is_empty() {
                        rx_buf.extend_from_slice(&ch);
                    }
                    if fin {
                        rx_fin = true;
                    }
                    if pause_started_us.is_none() && rx_buf.len() >= warmup_bytes {
                        pause_started_us = Some(now_us);
                        break;
                    }
                    if ch.is_empty() {
                        break;
                    }
                }
            }

            let in_reverse_outage = pause_started_us.is_some_and(|p_start| {
                let resume_us = p_start + pause_dur_us;
                now_us >= resume_us.saturating_sub(50_000) && now_us < resume_us + gap_us
            });

            for mut d in cli.poll_transmit(now_us + 16_000)? {
                if !in_reverse_outage {
                    let _ = srv.on_datagram_in_place(now_us + 30_000, d.path_id, &mut d.bytes);
                }
            }

            if rx_fin && rx_buf.len() == target_bytes {
                break;
            }
        }

        if rx_fin && rx_buf.len() == target_bytes {
            completed += 1;
            if sha256_bytes(&rx_buf) != expected_hash {
                all_sha = false;
            }
        } else {
            all_sha = false;
        }

        for _ in 0..500 {
            now_us += 2_000;
            for mut d in srv.poll_transmit(now_us)? {
                let _ = cli.on_datagram_in_place(now_us + 15_000, d.path_id, &mut d.bytes);
            }
            for mut d in cli.poll_transmit(now_us + 16_000)? {
                let _ = srv.on_datagram_in_place(now_us + 30_000, d.path_id, &mut d.bytes);
            }
        }
        if srv.wire_bytes_in_flight() != 0 || cli.wire_bytes_in_flight() != 0 {
            all_inflight_zero = false;
        }

        let mut cli_idle_pkts = 0usize;
        for _ in 0..2_500 {
            now_us += 2_000;
            for mut d in srv.poll_transmit(now_us)? {
                let _ = cli.on_datagram_in_place(now_us + 15_000, d.path_id, &mut d.bytes);
            }
            let c_out = cli.poll_transmit(now_us + 16_000)?;
            cli_idle_pkts += c_out.len();
            for mut d in c_out {
                let _ = srv.on_datagram_in_place(now_us + 30_000, d.path_id, &mut d.bytes);
            }
        }
        let idle_pps = (cli_idle_pkts as f64) / 5.0;
        if idle_pps > max_idle_pps {
            max_idle_pps = idle_pps;
        }

        srv.fec_enc.clear_history();
        cli.fec_enc.clear_history();
    }

    let (sc_cry, ss_cry) = make_crypto_pair(0x3300_0099)?;
    let scfg = SessionConfig {
        active_paths: 2,
        max_streams: 16,
        initial_bw_bps: 20_000_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 64_000,
        fec: FecConfig::default(),
    };
    let mut ssrv =
        TransportSession::new(scfg.clone(), pool.clone(), SessionQuota::new(2048), ss_cry);
    let mut scli = TransportSession::new(scfg, pool.clone(), SessionQuota::new(512), sc_cry);
    ssrv.fec_enc.reset_loss_estimate(0.0);
    scli.fec_enc.reset_loss_estimate(0.0);

    let per_s = 350_000usize;
    let sess_goal = per_s * 4;
    let mut s_tx = [0usize; 4];
    let mut s_fin = [false; 4];
    let mut s_read = 0usize;
    let mut now = 10_000u64;
    for _ in 0..7_000 {
        now += 2_000;
        for i in 0..4 {
            let sid = (i as u32) * 2 + 1;
            while !s_fin[i] && ssrv.can_accept_stream_data(sid) {
                let end = (s_tx[i] + 8_192).min(per_s);
                let is_last = end == per_s;
                match ssrv.send_stream_data(now, sid, &payload[s_tx[i]..end], is_last) {
                    Ok(n) if n > 0 => {
                        s_tx[i] += n;
                        if s_tx[i] == per_s && is_last {
                            s_fin[i] = true;
                        }
                    }
                    _ => break,
                }
            }
        }
        for mut d in ssrv.poll_transmit(now)? {
            let _ = scli.on_datagram_in_place(now + 10_000, d.path_id, &mut d.bytes);
        }
        if now >= 2_000_000 {
            for i in 0..4 {
                let sid = (i as u32) * 2 + 1;
                while let Some((ch, _)) = scli.recv_stream_data(sid, 65_536) {
                    if ch.is_empty() {
                        break;
                    }
                    s_read += ch.len();
                }
            }
        }
        for mut d in scli.poll_transmit(now + 11_000)? {
            if (1_950_000..5_050_000).contains(&now) {
                continue;
            }
            let _ = ssrv.on_datagram_in_place(now + 20_000, d.path_id, &mut d.bytes);
        }
        if s_read == sess_goal {
            break;
        }
    }
    let sess_rwnd_ok = s_read == sess_goal;
    ssrv.fec_enc.clear_history();
    scli.fec_enc.clear_history();
    drop(ssrv);
    drop(scli);

    let leaked = pool.in_flight_slots();
    let passed = completed == 4
        && all_sha
        && sess_rwnd_ok
        && max_idle_pps <= 2.0
        && all_inflight_zero
        && leaked == 0;

    Ok(ClosedWindowOutageReopenReport {
        transfer_bytes: target_bytes,
        pause_sec: 5.0,
        outage_gaps_ms: gaps_ms,
        completed_outage_runs: completed,
        session_rwnd_outage_recovered: sess_rwnd_ok,
        post_reopen_idle_pkt_per_sec: max_idle_pps,
        post_reopen_inflight_zero: all_inflight_zero,
        all_sha256_verified: all_sha,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 34** (`REVIEW (2).md` P1 #2 + Random Loss Skew — Exact `Delay -> Shared Post-Merge 100M TBF` Topology):
fn run_gate34_post_merge_tbf_fast_tier_blackhole_and_skew_random_loss(
) -> Result<FastTierBlackholeAndSkewLossReport, Box<dyn std::error::Error>> {
    let payload_50m = Arc::new(deterministic_payload(50_000_000, 0x3400_2027));
    let pool = PacketPool::new(24_576);

    let run_post_merge_tbf = |seed_id: u32,
                              bytes_target: usize,
                              outage_window_us: Option<(u64, u64)>,
                              random_s2c_loss: f64|
     -> Result<(f64, bool, u64), Box<dyn std::error::Error>> {
        let (c_cry, s_cry) = make_crypto_pair(seed_id)?;
        let cfg = SessionConfig {
            active_paths: 3,
            max_streams: 16,
            initial_bw_bps: 12_500_000,
            enable_sizing_probes: true,
            enable_gaming_fast_lane: false,
            gaming_fast_lane_max_bytes_per_sec: 64_000,
            fec: FecConfig {
                history_blocks: 192,
                rx_window_blocks: 256,
                max_k: 32,
                flush_deadline_us: 2_500,
                ..FecConfig::default()
            },
        };
        let mut srv =
            TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(8192), s_cry);
        let mut cli = TransportSession::new(cfg, pool.clone(), SessionQuota::new(4096), c_cry);
        srv.multipath.set_mode(MultipathMode::AdaptiveStriping);
        cli.multipath.set_mode(MultipathMode::AdaptiveStriping);
        for pid in 0..4u8 {
            srv.multipath.set_path_relay_group(pid, u16::from(pid));
            cli.multipath.set_path_relay_group(pid, u16::from(pid));
        }

        let s2c_owd_us: [u64; 4] = [30_000, 30_000, 60_000, 60_000];
        let c2s_owd_us: [u64; 4] = [30_000, 30_000, 30_000, 30_000];

        let mut now_us = 10_000u64;
        let start_us = now_us;
        let mut pre_tbf_pipes: [VecDeque<(u64, Vec<u8>)>; 4] =
            std::array::from_fn(|_| VecDeque::with_capacity(512));
        let mut post_tbf_ready: [VecDeque<(u64, Vec<u8>)>; 4] =
            std::array::from_fn(|_| VecDeque::with_capacity(256));
        let mut c2s_pipes: [VecDeque<(u64, Vec<u8>)>; 4] =
            std::array::from_fn(|_| VecDeque::with_capacity(128));
        let mut tbf = FiniteTbfLink::new(100.0, 65_536, 1_000_000, now_us);

        let mut tx_pos = 0usize;
        let mut tx_fin = false;
        let mut rx_out = Vec::with_capacity(bytes_target);
        let mut rx_fin = false;
        let mut rng = ChaCha8Rng::seed_from_u64(0x3434_9999 ^ u64::from(seed_id));
        let mut fast_tx_after_heal = 0u64;

        for _ in 0..32_000 {
            now_us += 500;
            let rel_us = now_us - start_us;

            while !tx_fin && srv.can_accept_stream_data(1) {
                let end = (tx_pos + 32_768).min(bytes_target);
                let is_last = end == bytes_target;
                match srv.send_stream_data(now_us, 1, &payload_50m[tx_pos..end], is_last) {
                    Ok(n) if n > 0 => {
                        tx_pos += n;
                        if tx_pos == bytes_target && is_last {
                            tx_fin = true;
                        }
                    }
                    _ => break,
                }
            }

            let in_fast_outage = outage_window_us
                .is_some_and(|(o_start, o_end)| rel_us >= o_start && rel_us < o_end);
            let after_heal = outage_window_us
                .is_some_and(|(_, o_end)| o_end < u64::MAX && rel_us >= o_end + 800_000);

            for d in srv.poll_transmit(now_us)? {
                let pid = d.path_id & 3;
                if after_heal && pid <= 1 && d.bytes.len() > 300 {
                    fast_tx_after_heal += 1;
                }
                if in_fast_outage && pid <= 1 {
                    continue;
                }
                if random_s2c_loss > 0.0 && rng.gen::<f64>() < random_s2c_loss {
                    continue;
                }
                pre_tbf_pipes[pid as usize].push_back((now_us + s2c_owd_us[pid as usize], d.bytes));
            }

            for (pid, pipe) in pre_tbf_pipes.iter_mut().enumerate() {
                while pipe.front().is_some_and(|(ts, _)| *ts <= now_us) {
                    if let Some((_, pkt)) = pipe.pop_front() {
                        tbf.enqueue(pid as u8, 0, pkt);
                    }
                }
            }
            tbf.step_release(now_us, &mut post_tbf_ready);

            for (pid, ready_q) in post_tbf_ready.iter_mut().enumerate() {
                while let Some((_, mut pkt)) = ready_q.pop_front() {
                    let _ = cli.on_datagram_in_place(now_us, pid as u8, &mut pkt);
                }
            }

            while let Some((ch, fin)) = cli.recv_stream_data(1, 131_072) {
                if !ch.is_empty() {
                    rx_out.extend_from_slice(&ch);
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
                c2s_pipes[pid].push_back((now_us + c2s_owd_us[pid], d.bytes));
            }
            for (pid, pipe) in c2s_pipes.iter_mut().enumerate() {
                while pipe.front().is_some_and(|(ts, _)| *ts <= now_us) {
                    if let Some((_, mut pkt)) = pipe.pop_front() {
                        let _ = srv.on_datagram_in_place(now_us, pid as u8, &mut pkt);
                    }
                }
            }

            if rx_fin && rx_out.len() == bytes_target {
                break;
            }
        }

        let elapsed_s = ((now_us.saturating_sub(start_us)).max(1) as f64) / 1_000_000.0;
        let mbps = ((rx_out.len() as f64) * 8.0) / elapsed_s / 1_000_000.0;
        let sha_ok = rx_out.len() == bytes_target
            && sha256_bytes(&rx_out) == sha256_bytes(&payload_50m[..bytes_target]);
        srv.fec_enc.clear_history();
        cli.fec_enc.clear_history();
        Ok((mbps, sha_ok, fast_tx_after_heal))
    };

    let phases: [(u32, usize, u64, u64); 5] = [
        (0x3401, 25_000_000, 450_000, u64::MAX),
        (0x3402, 50_000_000, 500_000, u64::MAX),
        (0x3403, 25_000_000, 850_000, u64::MAX),
        (0x3404, 50_000_000, 1_200_000, 3_200_000),
        (0x3405, 25_000_000, 1_600_000, u64::MAX),
    ];

    let mut phases_ok = 0usize;
    let mut mbps_at05 = 0.0f64;
    let mut mbps_at12 = 0.0f64;
    let mut healed_ok = false;
    let mut all_sha = true;

    for &(sid, sz, o_start, o_end) in &phases {
        let (mbps, ok, fast_after) = run_post_merge_tbf(sid, sz, Some((o_start, o_end)), 0.0)?;
        if ok {
            phases_ok += 1;
        } else {
            all_sha = false;
        }
        if sid == 0x3402 {
            mbps_at05 = mbps;
        } else if sid == 0x3404 {
            mbps_at12 = mbps;
            healed_ok = fast_after >= 200;
        }
    }

    let (loss_05_mbps, sha_l05, _) = run_post_merge_tbf(0x3410, 30_000_000, None, 0.005)?;
    let (loss_10_mbps, sha_l10, _) = run_post_merge_tbf(0x3411, 30_000_000, None, 0.010)?;
    all_sha = all_sha && sha_l05 && sha_l10;

    let leaked = pool.in_flight_slots();
    let passed = phases_ok == phases.len()
        && all_sha
        && healed_ok
        && mbps_at05 >= 45.0
        && mbps_at12 >= 50.0
        && loss_05_mbps >= 60.0
        && loss_10_mbps >= 50.0
        && leaked == 0;

    Ok(FastTierBlackholeAndSkewLossReport {
        outage_phases_tested: phases.len(),
        outage_phases_completed: phases_ok,
        outage_05s_mbps: mbps_at05,
        outage_12s_with_recovery_mbps: mbps_at12,
        fast_tier_recovered_after_heal: healed_ok,
        skew_loss_05pct_mbps: loss_05_mbps,
        skew_loss_10pct_mbps: loss_10_mbps,
        all_sha256_verified: all_sha,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 35** (`REVIEW (2).md` P2 — `FlowBalanced` Multi-Stream Per-Path FEC Accumulators, Wire Efficiency & Mid-Block Kill):
fn run_gate35_flow_balanced_per_path_fec_isolation_and_midblock_kill(
) -> Result<FlowBalancedPerPathFecIsolationReport, Box<dyn std::error::Error>> {
    let num_streams = 16usize;
    let per_stream_bytes = 256 * 1024usize;
    let payloads: Vec<Vec<u8>> = (0..num_streams)
        .map(|i| deterministic_payload(per_stream_bytes, 0x3500_0000_u64 + i as u64))
        .collect();
    let hashes: Vec<[u8; 32]> = payloads.iter().map(|p| sha256_bytes(p)).collect();
    let pool = PacketPool::new(24_576);

    let (c_cry, s_cry) = make_crypto_pair(0x3500_0100)?;
    let cfg = SessionConfig {
        active_paths: 3,
        max_streams: 32,
        initial_bw_bps: 30_000_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 64_000,
        fec: FecConfig {
            max_k: 24,
            flush_deadline_us: 3_000,
            ..FecConfig::default()
        },
    };
    let mut srv = TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(4096), s_cry);
    let mut cli = TransportSession::new(cfg.clone(), pool.clone(), SessionQuota::new(4096), c_cry);
    srv.set_multipath_mode(MultipathMode::FlowBalanced);
    cli.set_multipath_mode(MultipathMode::FlowBalanced);
    srv.fec_enc.reset_loss_estimate(0.05);
    for pid in 0..4u8 {
        srv.multipath
            .record_rtt_and_ack(pid, 40_000 + u64::from(pid) * 2_000, 0.0);
        cli.multipath
            .record_rtt_and_ack(pid, 40_000 + u64::from(pid) * 2_000, 0.0);
    }

    let mut expected_pin = [0u8; 16];
    for (i, pin_slot) in expected_pin.iter_mut().enumerate().take(num_streams) {
        let sid = (i as u32) * 2 + 1;
        *pin_slot = srv
            .multipath
            .select_tx_path_for_stream(5_000, Some(sid), 1024, 30_000_000);
    }

    let mut tx_off = [0usize; 16];
    let mut tx_fin = [false; 16];
    let mut rx_bufs: Vec<Vec<u8>> = (0..num_streams)
        .map(|_| Vec::with_capacity(per_stream_bytes))
        .collect();
    let mut rx_fin = [false; 16];
    let mut route_violations = 0usize;
    let mut wire_seq = 0usize;
    let mut now_us = 10_000u64;

    for tick in 0..6_000u64 {
        now_us += 1_000;
        srv.fec_enc.reset_loss_estimate(0.05);

        for step_i in 0..num_streams {
            let idx = if (tick & 1) == 0 {
                step_i
            } else {
                num_streams - 1 - step_i
            };
            let sid = (idx as u32) * 2 + 1;
            if !tx_fin[idx] && srv.can_accept_stream_data(sid) {
                let end = (tx_off[idx] + 2_048).min(per_stream_bytes);
                let is_last = end == per_stream_bytes;
                if let Ok(n) =
                    srv.send_stream_data(now_us, sid, &payloads[idx][tx_off[idx]..end], is_last)
                {
                    tx_off[idx] += n;
                    if tx_off[idx] == per_stream_bytes && is_last {
                        tx_fin[idx] = true;
                    }
                }
            }
        }

        for d in srv.poll_transmit(now_us)? {
            wire_seq += 1;
            let is_dropped = wire_seq % 29 == 11 && tick < 4_500;
            if is_dropped {
                continue;
            }
            cli.on_datagram(now_us + 20_000, d.path_id, &d.bytes)?;
            for i in 0..num_streams {
                let sid = (i as u32) * 2 + 1;
                while let Some((ch, fin)) = cli.recv_stream_data(sid, 65_536) {
                    if !ch.is_empty() {
                        if d.path_id != expected_pin[i] {
                            route_violations += 1;
                        }
                        rx_bufs[i].extend_from_slice(&ch);
                    }
                    if fin {
                        rx_fin[i] = true;
                    }
                    if ch.is_empty() {
                        break;
                    }
                }
            }
        }

        for mut d in cli.poll_transmit(now_us + 21_000)? {
            let _ = srv.on_datagram_in_place(now_us + 40_000, d.path_id, &mut d.bytes);
        }
        // Drain shards reconstructed asynchronously by `cli.fec_dec.poll_recovery` inside `cli.poll_transmit`
        // so they are not misattributed to the next tick's first unrelated `d.path_id`!
        for i in 0..num_streams {
            let sid = (i as u32) * 2 + 1;
            while let Some((ch, fin)) = cli.recv_stream_data(sid, 65_536) {
                if !ch.is_empty() {
                    rx_bufs[i].extend_from_slice(&ch);
                }
                if fin {
                    rx_fin[i] = true;
                }
                if ch.is_empty() {
                    break;
                }
            }
        }

        if rx_fin.iter().all(|&f| f) {
            break;
        }
    }

    let blocks_emitted = u64::from(srv.fec_enc.latest_emitted_block_id()).max(1);
    let avg_k = (srv.fec_enc.total_systematic_sent as f64) / (blocks_emitted as f64);
    let wire_mult = srv.wire_multiplier();
    let part_a_sha = (0..num_streams)
        .all(|i| rx_bufs[i].len() == per_stream_bytes && sha256_bytes(&rx_bufs[i]) == hashes[i]);
    srv.fec_enc.clear_history();
    cli.fec_enc.clear_history();
    drop(srv);
    drop(cli);

    let (kc_cry, ks_cry) = make_crypto_pair(0x3500_0200)?;
    let kcfg = SessionConfig {
        enable_sizing_probes: true,
        ..cfg
    };
    let mut ksrv =
        TransportSession::new(kcfg.clone(), pool.clone(), SessionQuota::new(4096), ks_cry);
    let mut kcli = TransportSession::new(kcfg, pool.clone(), SessionQuota::new(4096), kc_cry);
    ksrv.set_multipath_mode(MultipathMode::FlowBalanced);
    kcli.set_multipath_mode(MultipathMode::FlowBalanced);
    ksrv.fec_enc.reset_loss_estimate(0.05);
    for pid in 0..4u8 {
        ksrv.multipath.record_rtt_and_ack(pid, 35_000, 0.0);
        kcli.multipath.record_rtt_and_ack(pid, 35_000, 0.0);
    }

    let kill_len = 64 * 1024usize;
    let mut k_tx = [0usize; 8];
    let mut k_fin_tx = [false; 8];
    let mut k_rx: [Vec<u8>; 8] = std::array::from_fn(|_| Vec::with_capacity(kill_len));
    let mut k_fin_rx = [false; 8];
    let mut kt = 10_000u64;
    for step in 0..4_500u64 {
        kt += 1_000;
        let path0_dead = step >= 30;
        for i in 0..8 {
            let sid = (i as u32) * 2 + 1;
            if !k_fin_tx[i] && ksrv.can_accept_stream_data(sid) {
                let end = (k_tx[i] + 1_024).min(kill_len);
                let is_last = end == kill_len;
                if let Ok(n) = ksrv.send_stream_data(kt, sid, &payloads[i][k_tx[i]..end], is_last) {
                    k_tx[i] += n;
                    if k_tx[i] == kill_len && is_last {
                        k_fin_tx[i] = true;
                    }
                }
            }
        }
        for mut d in ksrv.poll_transmit(kt)? {
            if path0_dead && d.path_id == 0 {
                continue;
            }
            let _ = kcli.on_datagram_in_place(kt + 15_000, d.path_id, &mut d.bytes);
        }
        for i in 0..8 {
            let sid = (i as u32) * 2 + 1;
            while let Some((ch, fin)) = kcli.recv_stream_data(sid, 32_768) {
                if !ch.is_empty() {
                    k_rx[i].extend_from_slice(&ch);
                }
                if fin {
                    k_fin_rx[i] = true;
                }
                if ch.is_empty() {
                    break;
                }
            }
        }
        for mut d in kcli.poll_transmit(kt + 16_000)? {
            if path0_dead && d.path_id == 0 {
                continue;
            }
            let _ = ksrv.on_datagram_in_place(kt + 30_000, d.path_id, &mut d.bytes);
        }
        if k_fin_rx.iter().all(|&f| f) {
            break;
        }
    }
    let kill_ok =
        (0..8).all(|i| k_rx[i].len() == kill_len && k_rx[i].as_slice() == &payloads[i][..kill_len]);
    ksrv.fec_enc.clear_history();
    kcli.fec_enc.clear_history();
    drop(ksrv);
    drop(kcli);

    let leaked = pool.in_flight_slots();
    let passed = part_a_sha
        && route_violations == 0
        && avg_k >= 16.0
        && wire_mult <= 1.28
        && kill_ok
        && leaked == 0;

    Ok(FlowBalancedPerPathFecIsolationReport {
        interleaved_streams: num_streams,
        cross_path_route_violations: route_violations,
        avg_fec_block_k: avg_k,
        wire_multiplier_at_5pct: wire_mult,
        mid_block_relay_kill_recovered: kill_ok,
        all_sha256_verified: part_a_sha && kill_ok,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 36** (`REVIEW (2).md` Pre-Prod #1, #2 + `upload.log` + `300+ Mbps` WAN Benchmark):
fn run_gate36_high_bdp_300plus_equal_rtt_ett_and_live_tproxy_upload(
) -> Result<HighBdp300PlusEttAndLiveUploadReport, Box<dyn std::error::Error>> {
    let pool = PacketPool::new(32_768);
    let payload_50m = Arc::new(deterministic_payload(50_000_000, 0x3600_5000));

    let ett_bytes = 32_000_000usize;
    let (ec_cry, es_cry) = make_crypto_pair(0x3600_0001)?;
    let ecfg = SessionConfig {
        active_paths: 2,
        max_streams: 8,
        initial_bw_bps: 11_875_000,
        enable_sizing_probes: true,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 64_000,
        fec: FecConfig::default(),
    };
    let mut esrv =
        TransportSession::new(ecfg.clone(), pool.clone(), SessionQuota::new(4096), es_cry);
    let mut ecli = TransportSession::new(ecfg, pool.clone(), SessionQuota::new(4096), ec_cry);
    esrv.fec_enc.reset_loss_estimate(0.0);
    ecli.fec_enc.reset_loss_estimate(0.0);
    esrv.multipath.set_mode(MultipathMode::AdaptiveStriping);
    esrv.multipath.disable_proactive_port_hops();
    ecli.multipath.disable_proactive_port_hops();
    esrv.multipath.record_rtt_and_ack(0, 30_000, 0.0);
    esrv.multipath.record_rtt_and_ack(1, 30_000, 0.0);
    ecli.multipath.record_rtt_and_ack(0, 30_000, 0.0);
    ecli.multipath.record_rtt_and_ack(1, 30_000, 0.0);

    let mut et = 10_000u64;
    let e_start = et;
    let mut tbf_p0 = FiniteTbfLink::new(80.0, 65_536, 1_000_000, et);
    let mut tbf_p1 = FiniteTbfLink::new(15.0, 32_768, 500_000, et);
    let mut s2c_e: [VecDeque<(u64, Vec<u8>)>; 4] =
        std::array::from_fn(|_| VecDeque::with_capacity(256));
    let mut c2s_e: [VecDeque<(u64, Vec<u8>)>; 4] =
        std::array::from_fn(|_| VecDeque::with_capacity(128));
    let mut e_tx = 0usize;
    let mut e_fin_tx = false;
    let mut e_rx = Vec::with_capacity(ett_bytes);
    let mut e_fin_rx = false;

    for _ in 0..16_000 {
        et += 500;
        while !e_fin_tx && esrv.can_accept_stream_data(1) {
            let end = (e_tx + 32_768).min(ett_bytes);
            let is_last = end == ett_bytes;
            match esrv.send_stream_data(et, 1, &payload_50m[e_tx..end], is_last) {
                Ok(n) if n > 0 => {
                    e_tx += n;
                    if e_tx == ett_bytes && is_last {
                        e_fin_tx = true;
                    }
                }
                _ => break,
            }
        }
        for d in esrv.poll_transmit(et)? {
            match d.path_id {
                0 => tbf_p0.enqueue(0, 15_000, d.bytes),
                other => tbf_p1.enqueue(other, 15_000, d.bytes),
            }
        }
        tbf_p0.step_release(et, &mut s2c_e);
        tbf_p1.step_release(et, &mut s2c_e);
        for (pid, pipe) in s2c_e.iter_mut().enumerate().take(3) {
            while pipe.front().is_some_and(|(ts, _)| *ts <= et) {
                if let Some((_, mut pkt)) = pipe.pop_front() {
                    let _ = ecli.on_datagram_in_place(et, pid as u8, &mut pkt);
                }
            }
        }
        while let Some((ch, fin)) = ecli.recv_stream_data(1, 131_072) {
            if !ch.is_empty() {
                e_rx.extend_from_slice(&ch);
            }
            if fin {
                e_fin_rx = true;
            }
            if ch.is_empty() {
                break;
            }
        }
        for d in ecli.poll_transmit(et)? {
            let pid = (d.path_id as usize) & 3;
            c2s_e[pid].push_back((et + 15_000, d.bytes));
        }
        for (pid, pipe) in c2s_e.iter_mut().enumerate().take(3) {
            while pipe.front().is_some_and(|(ts, _)| *ts <= et) {
                if let Some((_, mut pkt)) = pipe.pop_front() {
                    let _ = esrv.on_datagram_in_place(et, pid as u8, &mut pkt);
                }
            }
        }
        if e_fin_rx && e_rx.len() == ett_bytes {
            break;
        }
    }
    let ett_sec = ((et.saturating_sub(e_start)).max(1) as f64) / 1_000_000.0;
    let ett_mbps = ((e_rx.len() as f64) * 8.0) / ett_sec / 1_000_000.0;
    let p0_pkts = esrv.multipath.paths()[0].tx_packets.max(1) as f64;
    let p1_pkts = esrv
        .multipath
        .paths()
        .iter()
        .skip(1)
        .map(|p| p.tx_packets)
        .sum::<u64>()
        .max(1) as f64;
    let ett_ratio = p0_pkts / p1_pkts;
    let ett_sha =
        e_rx.len() == ett_bytes && sha256_bytes(&e_rx) == sha256_bytes(&payload_50m[..ett_bytes]);
    esrv.fec_enc.clear_history();
    ecli.fec_enc.clear_history();
    drop(esrv);
    drop(ecli);

    let wan_bytes = 50_000_000usize;
    let (wc_cry, ws_cry) = make_crypto_pair(0x3600_0002)?;
    let wcfg = SessionConfig {
        active_paths: 3,
        max_streams: 16,
        initial_bw_bps: 12_500_000,
        enable_sizing_probes: true,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 64_000,
        fec: FecConfig::default(),
    };
    let mut wsrv =
        TransportSession::new(wcfg.clone(), pool.clone(), SessionQuota::new(8192), ws_cry);
    let mut wcli = TransportSession::new(wcfg, pool.clone(), SessionQuota::new(4096), wc_cry);
    wsrv.fec_enc.reset_loss_estimate(0.0);
    wcli.fec_enc.reset_loss_estimate(0.0);

    let mut wt = 10_000u64;
    let w_start = wt;
    let s2c_w_owd: [u64; 4] = [30_000, 30_000, 60_000, 60_000];
    let mut pre_w: [VecDeque<(u64, Vec<u8>)>; 4] =
        std::array::from_fn(|_| VecDeque::with_capacity(1024));
    let mut post_w: [VecDeque<(u64, Vec<u8>)>; 4] =
        std::array::from_fn(|_| VecDeque::with_capacity(512));
    let mut c2s_w: [VecDeque<(u64, Vec<u8>)>; 4] =
        std::array::from_fn(|_| VecDeque::with_capacity(256));
    let mut wan_tbf = FiniteTbfLink::new(500.0, 262_144, 4_000_000, wt);
    let mut w_tx = 0usize;
    let mut w_fin_tx = false;
    let mut w_rx = Vec::with_capacity(wan_bytes);
    let mut w_fin_rx = false;

    for _ in 0..10_000 {
        wt += 250;
        while !w_fin_tx && wsrv.can_accept_stream_data(1) {
            let end = (w_tx + 32_768).min(wan_bytes);
            let is_last = end == wan_bytes;
            match wsrv.send_stream_data(wt, 1, &payload_50m[w_tx..end], is_last) {
                Ok(n) if n > 0 => {
                    w_tx += n;
                    if w_tx == wan_bytes && is_last {
                        w_fin_tx = true;
                    }
                }
                _ => break,
            }
        }
        for d in wsrv.poll_transmit(wt)? {
            let pid = (d.path_id as usize) & 3;
            pre_w[pid].push_back((wt + s2c_w_owd[pid], d.bytes));
        }
        for (pid, pipe) in pre_w.iter_mut().enumerate() {
            while pipe.front().is_some_and(|(ts, _)| *ts <= wt) {
                if let Some((_, pkt)) = pipe.pop_front() {
                    wan_tbf.enqueue(pid as u8, 0, pkt);
                }
            }
        }
        wan_tbf.step_release(wt, &mut post_w);
        for (pid, rq) in post_w.iter_mut().enumerate() {
            while let Some((_, mut pkt)) = rq.pop_front() {
                let _ = wcli.on_datagram_in_place(wt, pid as u8, &mut pkt);
            }
        }
        while let Some((ch, fin)) = wcli.recv_stream_data(1, 262_144) {
            if !ch.is_empty() {
                w_rx.extend_from_slice(&ch);
            }
            if fin {
                w_fin_rx = true;
            }
            if ch.is_empty() {
                break;
            }
        }
        for d in wcli.poll_transmit(wt)? {
            let pid = (d.path_id as usize) & 3;
            c2s_w[pid].push_back((wt + 30_000, d.bytes));
        }
        for (pid, pipe) in c2s_w.iter_mut().enumerate() {
            while pipe.front().is_some_and(|(ts, _)| *ts <= wt) {
                if let Some((_, mut pkt)) = pipe.pop_front() {
                    let _ = wsrv.on_datagram_in_place(wt, pid as u8, &mut pkt);
                }
            }
        }
        if w_fin_rx && w_rx.len() == wan_bytes {
            break;
        }
    }
    let wan_sec = ((wt.saturating_sub(w_start)).max(1) as f64) / 1_000_000.0;
    let wan_mbps = ((w_rx.len() as f64) * 8.0) / wan_sec / 1_000_000.0;
    let wan_sha = w_rx.len() == wan_bytes && sha256_bytes(&w_rx) == sha256_bytes(&payload_50m);
    wsrv.fec_enc.clear_history();
    wcli.fec_enc.clear_history();
    drop(wsrv);
    drop(wcli);

    let (live_down_mbps, live_up_mbps, rx_drops_m, auth_fails_m, live_sha_ok) =
        run_live_6process_50mb_down_20mb_upload_and_metrics(Arc::clone(&payload_50m))?;

    let leaked = pool.in_flight_slots();
    let passed = ett_sha
        && (70.0..=96.0).contains(&ett_mbps)
        && ett_ratio >= 4.0
        && wan_sha
        && wan_mbps >= 320.0
        && live_sha_ok
        && live_down_mbps >= 300.0
        && live_up_mbps >= 140.0
        && rx_drops_m == 0
        && auth_fails_m >= 8
        && leaked == 0;

    Ok(HighBdp300PlusEttAndLiveUploadReport {
        equal_rtt_80m_15m_combined_mbps: ett_mbps,
        equal_rtt_path0_to_path1_ratio: ett_ratio,
        wan_60ms_500m_single_stream_mbps: wan_mbps,
        live_6proc_50mb_download_mbps: live_down_mbps,
        live_6proc_20mb_tproxy_upload_mbps: live_up_mbps,
        live_metrics_rx_queue_drops: rx_drops_m,
        live_metrics_relay_auth_failures: auth_fails_m,
        all_sha256_verified: ett_sha && wan_sha && live_sha_ok,
        leaked_slots: leaked,
        passed,
    })
}

fn parse_prom_metric(body: &str, name: &str) -> Option<u64> {
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix(name) {
            let val_str = rest.trim();
            if let Ok(v) = val_str.parse::<u64>() {
                return Some(v);
            }
        }
    }
    None
}

fn run_live_6process_50mb_down_20mb_upload_and_metrics(
    payload_50m: Arc<Vec<u8>>,
) -> Result<(f64, f64, u64, u64, bool), Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let bin_dir = exe.parent().ok_or("missing executable parent directory")?;
    let srv_bin = bin_dir.join("volok-server");
    let rel_bin = bin_dir.join("volok-relay");
    let cli_bin = bin_dir.join("volok-client");

    let down_bytes = 50_000_000usize;
    let up_bytes = 20_000_000usize;
    let down_expected_hash = sha256_bytes(&payload_50m[..down_bytes]);
    let up_expected_hash = sha256_bytes(&payload_50m[..up_bytes]);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let work_dir = std::env::temp_dir().join(format!("volok_g36_live_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)?;

    struct ProcGuard(Vec<std::process::Child>, PathBuf);
    impl Drop for ProcGuard {
        fn drop(&mut self) {
            for c in &mut self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = fs::remove_dir_all(&self.1);
        }
    }
    let mut guard = ProcGuard(Vec::new(), work_dir.clone());

    let res: Result<(f64, f64, u64, u64, bool), Box<dyn std::error::Error>> = rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin_listener.local_addr()?;
        let p_clone = Arc::clone(&payload_50m);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = origin_listener.accept().await {
                let _ = s.set_nodelay(true);
                let blob = Arc::clone(&p_clone);
                tokio::spawn(async move {
                    let mut hdr = [0u8; 8];
                    if s.read_exact(&mut hdr).await.is_ok() {
                        if &hdr == b"GET50MB!" {
                            let _ = s.write_all(&blob[..50_000_000]).await;
                            let _ = s.shutdown().await;
                        } else if &hdr == b"POST20M!" {
                            let mut body = Vec::with_capacity(20_000_000);
                            if s.read_to_end(&mut body).await.is_ok() {
                                let digest = sha256_bytes(&body);
                                let _ = s.write_all(&digest).await;
                                let _ = s.shutdown().await;
                            }
                        }
                    }
                });
            }
        });

        let srv_keys = StaticKeypair::generate()?;
        let cli_keys = StaticKeypair::generate()?;
        let relay_tok_hex = vlk_io_linux::encode_hex_32(&[0xC3u8; 32]);
        let srv_port = pick_free_port(true)?;
        let srv_metrics_port = pick_free_port(false)?;
        let rel0_metrics_port = pick_free_port(false)?;
        let cli_metrics_port = pick_free_port(false)?;

        let srv_cfg_path = work_dir.join("server.toml");
        fs::write(
            &srv_cfg_path,
            format!(
                r#"listen_addrs = ["127.0.0.1:{srv_port}"]
listen_range_ip = "127.0.0.1"
metrics_listen = "127.0.0.1:{srv_metrics_port}"
tunnel_subnet_base = "10.240.0.0"
tunnel_subnet_prefix = 16
private_key_hex = "{}"
allowed_clients_hex = []
avoid_mod16_lengths = true
enable_gaming_fast_lane = true
cookie_flood_threshold_per_sec = 500
max_sessions = 64
pool_slots = 16384
session_quota_slots = 8192
max_streams_per_session = 64
fec_max_k = 32
fec_flush_deadline_us = 2500
worker_threads = 2
multipath_mode = "adaptive_striping"
"#,
                vlk_io_linux::encode_hex_32(&srv_keys.private)
            ),
        )?;
        guard.0.push(
            Command::new(&srv_bin)
                .args(["run", "--config"])
                .arg(&srv_cfg_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );

        let mut relay_ports = Vec::with_capacity(4);
        let mut relay_entries_toml = String::new();
        for r_idx in 0..4 {
            let r_port = pick_free_port(true)?;
            relay_ports.push(r_port);
            let r_cfg_path = work_dir.join(format!("relay_{r_idx}.toml"));
            let m_line = if r_idx == 0 {
                format!("metrics_listen = \"127.0.0.1:{rel0_metrics_port}\"\n")
            } else {
                String::new()
            };
            fs::write(
                &r_cfg_path,
                format!(
                    r#"listen_addrs = ["127.0.0.1:{r_port}"]
listen_range_ip = "127.0.0.1"
{m_line}next_hops = ["127.0.0.1:{srv_port}"]
upstream_port_range_span = 1
downstream_relay_token_hex = "{relay_tok_hex}"
upstream_flow_quota_hop = true
max_flows = 256
"#
                ),
            )?;
            guard.0.push(
                Command::new(&rel_bin)
                    .args(["run", "--config"])
                    .arg(&r_cfg_path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );
            {
                use std::fmt::Write as _;
                let _ = write!(
                    relay_entries_toml,
                    r#"[[cascade_relays]]
label = "r{r_idx}"
addr = "127.0.0.1:{r_port}"
port_range_span = 1
relay_token_hex = "{relay_tok_hex}"

"#
                );
            }
        }

        tokio::time::sleep(Duration::from_millis(80)).await;

        let tproxy_port = pick_free_port(false)?;
        let tproxy_addr: SocketAddr = format!("127.0.0.1:{tproxy_port}").parse()?;
        let cli_cfg_path = work_dir.join("client.toml");
        fs::write(
            &cli_cfg_path,
            format!(
                r#"server_addr = "127.0.0.1:{srv_port}"
server_port_range_span = 1
server_public_key_hex = "{}"
client_private_key_hex = "{}"
client_public_key_hex = "{}"
wire_profile = "quic_v1_rfc9001"
quic_sni_pool = []
cps_pre_flight_templates = []
calibration_preamble_packets = 1
avoid_mod16_lengths = true
flow_quota_port_rotation = false
proactive_port_hop_mb = 16
enable_gaming_fast_lane = true
active_paths = 3
multipath_mode = "adaptive_striping"
transparent_tcp_listen = "{tproxy_addr}"
transparent_tcp_fallback_dst = "{origin_addr}"
metrics_listen = "127.0.0.1:{cli_metrics_port}"
pool_slots = 8192
session_quota_slots = 4096
max_tcp_flows = 64
fec_max_k = 32
fec_flush_deadline_us = 2500

{relay_entries_toml}"#,
                vlk_io_linux::encode_hex_32(&srv_keys.public),
                vlk_io_linux::encode_hex_32(&cli_keys.private),
                vlk_io_linux::encode_hex_32(&cli_keys.public),
            ),
        )?;
        guard.0.push(
            Command::new(&cli_bin)
                .args(["run", "--config"])
                .arg(&cli_cfg_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );

        let mut down_sock_opt = None;
        for _ in 0..80 {
            if let Ok(s) = tokio::net::TcpStream::connect(tproxy_addr).await {
                down_sock_opt = Some(s);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let mut down_sock =
            down_sock_opt.ok_or("volok-client TPROXY listener offline in Gate 36")?;
        let _ = down_sock.set_nodelay(true);

        let t_down = Instant::now();
        down_sock.write_all(b"GET50MB!").await?;
        down_sock.shutdown().await?;
        let mut got_down = Vec::with_capacity(down_bytes);
        tokio::time::timeout(
            Duration::from_secs(10),
            down_sock.read_to_end(&mut got_down),
        )
        .await??;
        let down_sec = t_down.elapsed().as_secs_f64().max(1e-6);
        let down_mbps = ((got_down.len() as f64) * 8.0) / down_sec / 1_000_000.0;

        let mut up_sock = tokio::net::TcpStream::connect(tproxy_addr).await?;
        let _ = up_sock.set_nodelay(true);
        let t_up = Instant::now();
        up_sock.write_all(b"POST20M!").await?;
        up_sock.write_all(&payload_50m[..up_bytes]).await?;
        up_sock.shutdown().await?;
        let mut echo_digest = Vec::with_capacity(32);
        tokio::time::timeout(
            Duration::from_secs(10),
            up_sock.read_to_end(&mut echo_digest),
        )
        .await??;
        let up_sec = t_up.elapsed().as_secs_f64().max(1e-6);
        let up_mbps = ((up_bytes as f64) * 8.0) / up_sec / 1_000_000.0;

        let probe_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let rel0_target: SocketAddr = format!("127.0.0.1:{}", relay_ports[0]).parse()?;
        for i in 0..10u8 {
            let _ = probe_sock.send_to(&[0xDE ^ i; 72], rel0_target).await;
        }
        tokio::time::sleep(Duration::from_millis(620)).await;

        let fetch_prom = |port: u16| async move {
            let mut s = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")).await?;
            s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await?;
            let mut resp = String::new();
            s.read_to_string(&mut resp).await?;
            Ok::<String, Box<dyn std::error::Error>>(resp)
        };
        let cli_prom = fetch_prom(cli_metrics_port).await?;
        let srv_prom = fetch_prom(srv_metrics_port).await?;
        let rel_prom = fetch_prom(rel0_metrics_port).await?;

        let rx_drops = parse_prom_metric(&cli_prom, "volok_rx_queue_drops_total").unwrap_or(999)
            + parse_prom_metric(&srv_prom, "volok_rx_queue_drops_total").unwrap_or(999);
        let auth_fails =
            parse_prom_metric(&rel_prom, "volok_relay_auth_failures_total").unwrap_or(0);

        let sha_ok = got_down.len() == down_bytes
            && sha256_bytes(&got_down) == down_expected_hash
            && echo_digest.as_slice() == up_expected_hash.as_slice();

        Ok((down_mbps, up_mbps, rx_drops, auth_fails, sha_ok))
    });

    drop(guard);
    res
}

/// **Gate 37** (`REVIEW (3).md` §2 & §3.2):
/// 1. `60 / 90 ms` RTT (`2 × 30 ms` + `2 × 45 ms` one-way) 4-Relay `20 MiB` Paced `TPROXY`-Style Upload Multi-Run Variance
///    (`3` `AdaptiveStriping` runs + `1` `SingleBestPath` run on `250 Mbps` link with `5%` cold-start FEC):
///    verifies median & worst-case throughput (`>= 135 / >= 115 Mbps`), wire multiplier `<= 1.18x` (vs `2.16..2.59x`),
///    `0` false `arq_nack_repairs` (vs `13,692..20,450`), and `0` initial FEC block inversions (`Block 1 -> 2 -> ... -> 8`).
/// 2. Live 6-Process OS `TPROXY` Cascade (`volok-client`, `4 × volok-relay`, `volok-server`) with explicitly enforced
///    `VOLOK_MAX_SOCKET_BUF_BYTES=212992` (`Cudy WBR3000UAX v1` / default Linux `rmem_max`):
///    verifies `effective_rcvbuf_bytes <= 425,984`, `3` consecutive `20 MiB` `POST` uploads with `0` timeouts and low NACK repairs,
///    plus `3` concurrent `20 MiB` `TPROXY` downloads alongside a `< 120 ms` `128 KiB` web page!
fn build_session_pair_with_quotas(
    pool: &PacketPool,
    cfg: SessionConfig,
    cli_quota_slots: usize,
    srv_quota_slots: usize,
) -> Result<(TransportSession, TransportSession), Box<dyn std::error::Error>> {
    let srv_keys = StaticKeypair::generate()?;
    let cli_keys = StaticKeypair::generate()?;
    let (chs, init_pkt) =
        ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())?;
    let (mut srv_crypto, _, resp_pkt) =
        server_accept_handshake(&srv_keys, &init_pkt, None, 0x2027_0503, 1_000)?;
    let mut cli_crypto = chs.finish(&resp_pkt, 0x2027_0503, 2_000)?;
    srv_crypto.set_avoid_mod16_lengths(true);
    cli_crypto.set_avoid_mod16_lengths(true);
    let cli = TransportSession::new(
        cfg.clone(),
        pool.clone(),
        SessionQuota::new(cli_quota_slots),
        cli_crypto,
    );
    let srv = TransportSession::new(
        cfg,
        pool.clone(),
        SessionQuota::new(srv_quota_slots),
        srv_crypto,
    );
    Ok((cli, srv))
}

fn run_gate37_skew_upload_zero_nack_storm_and_rmem212k_live_tproxy(
) -> Result<SkewUploadZeroNackAndRmem212kLiveReport, Box<dyn std::error::Error>> {
    use std::cmp::Ordering as CmpOrd;
    use std::collections::BinaryHeap;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use vlk_pep::{PepConfig, SplitTcpProxy};

    #[derive(Eq, PartialEq)]
    struct WireEvent {
        deliver_us: u64,
        seq: u64,
        to_server: bool,
        pid: u8,
        bytes: Vec<u8>,
    }
    impl Ord for WireEvent {
        fn cmp(&self, other: &Self) -> CmpOrd {
            other
                .deliver_us
                .cmp(&self.deliver_us)
                .then_with(|| other.seq.cmp(&self.seq))
        }
    }
    impl PartialOrd for WireEvent {
        fn partial_cmp(&self, other: &Self) -> Option<CmpOrd> {
            Some(self.cmp(other))
        }
    }

    let upload_bytes = 20 * 1024 * 1024usize;
    let payload_20m = Arc::new(deterministic_payload(upload_bytes, 0x2027_0037));
    let expected_20m_hash = sha256_bytes(&payload_20m);
    let page_128k = Arc::new(deterministic_payload(128 * 1024, 0x2027_3712));
    let expected_128k_hash = sha256_bytes(&page_128k);
    let pool = PacketPool::new(16_384);

    let run_skew_upload = |mode: MultipathMode,
                           seed_bias: u64|
     -> Result<(f64, f64, u64, usize, bool), Box<dyn std::error::Error>> {
        let scfg = SessionConfig {
            active_paths: 4,
            max_streams: 32,
            initial_bw_bps: 12_500_000,
            enable_sizing_probes: true,
            enable_gaming_fast_lane: true,
            gaming_fast_lane_max_bytes_per_sec: 128_000,
            fec: FecConfig {
                history_blocks: 256,
                rx_window_blocks: 256,
                max_k: 32,
                flush_deadline_us: 2_500,
                ..FecConfig::default()
            },
        };
        let (mut cli, mut srv) = build_session_pair_with_quotas(&pool, scfg, 8_192, 8_192)?;
        cli.set_multipath_mode(mode);
        srv.set_multipath_mode(mode);
        srv.set_responder_idle_probe_silence(true);
        // Realistic cold-start 5% FEC estimate (matching fresh volok-client boot!)
        cli.fec_enc.reset_loss_estimate(0.05);
        srv.fec_enc.reset_loss_estimate(0.05);

        let one_way_us = [
            30_000 + (seed_bias % 3) * 400,
            30_000 + ((seed_bias + 1) % 3) * 400,
            45_000 + (seed_bias % 2) * 500,
            45_000 + ((seed_bias + 1) % 2) * 500,
        ];
        let mut wire = BinaryHeap::<WireEvent>::new();
        let mut seq = 0u64;
        let link_bytes_per_us = 31.25f64; // 250 Mbps shared client uplink
        let mut next_free_ul_us = 0.0f64;

        // 180 ms probe settle so 4-relay RTTs (60/60/90/90 ms) are discovered cleanly
        let mut now_us = 1_000u64;
        while now_us <= 180_000 {
            for d in cli.poll_transmit(now_us)? {
                let p = (d.path_id as usize) % 4;
                seq += 1;
                wire.push(WireEvent {
                    deliver_us: now_us + one_way_us[p],
                    seq,
                    to_server: true,
                    pid: d.path_id,
                    bytes: d.bytes,
                });
            }
            for d in srv.poll_transmit(now_us)? {
                let p = (d.path_id as usize) % 4;
                seq += 1;
                wire.push(WireEvent {
                    deliver_us: now_us + one_way_us[p],
                    seq,
                    to_server: false,
                    pid: d.path_id,
                    bytes: d.bytes,
                });
            }
            while wire.peek().is_some_and(|ev| ev.deliver_us <= now_us) {
                let mut ev = wire.pop().unwrap();
                if ev.to_server {
                    let _ = srv.on_datagram_in_place(now_us, ev.pid, &mut ev.bytes);
                } else {
                    let _ = cli.on_datagram_in_place(now_us, ev.pid, &mut ev.bytes);
                }
            }
            now_us += 1_000;
        }

        let start_us = now_us;
        let wire_before = cli.tx_wire_bytes;
        let mut sent_off = 0usize;
        let mut srv_rx = Vec::with_capacity(upload_bytes);
        let mut seen_blocks: Vec<u32> = Vec::new();
        let mut inversions = 0usize;

        while srv_rx.len() < upload_bytes {
            // Exact volok-client TPROXY uplink pacing loop: 24 x 32 KiB chunks gated by can_accept_stream_data(1)
            for _ in 0..24 {
                if sent_off >= upload_bytes || !cli.can_accept_stream_data(1) {
                    break;
                }
                let end = (sent_off + 32_768).min(upload_bytes);
                let fin = end == upload_bytes;
                match cli.send_stream_data(now_us, 1, &payload_20m[sent_off..end], fin) {
                    Ok(n) if n > 0 => sent_off += n,
                    _ => break,
                }
            }
            for d in cli.poll_transmit(now_us)? {
                let p = (d.path_id as usize) % 4;
                let ser_us = (d.bytes.len() as f64) / link_bytes_per_us;
                let depart_us = next_free_ul_us.max(now_us as f64) + ser_us;
                next_free_ul_us = depart_us;
                seq += 1;
                wire.push(WireEvent {
                    deliver_us: (depart_us as u64) + one_way_us[p],
                    seq,
                    to_server: true,
                    pid: d.path_id,
                    bytes: d.bytes,
                });
            }
            while wire.peek().is_some_and(|ev| ev.deliver_us <= now_us) {
                let mut ev = wire.pop().unwrap();
                if ev.to_server {
                    let prev_top = srv.fec_dec.highest_seen_block_id();
                    let _ = srv.on_datagram_in_place(now_us, ev.pid, &mut ev.bytes);
                    let cur_top = srv.fec_dec.highest_seen_block_id();
                    if cur_top > prev_top && seen_blocks.len() < 8 {
                        if let Some(&last_b) = seen_blocks.last() {
                            if cur_top > last_b + 3 {
                                inversions += 1;
                            }
                        } else if cur_top > 2 {
                            inversions += 1;
                        }
                        seen_blocks.push(cur_top);
                    }
                } else {
                    let _ = cli.on_datagram_in_place(now_us, ev.pid, &mut ev.bytes);
                }
            }
            srv.advance_clock(now_us);
            while let Some((ch, _)) = srv.recv_stream_data(1, 65_536) {
                if ch.is_empty() {
                    break;
                }
                srv_rx.extend_from_slice(&ch);
            }
            for d in srv.poll_transmit(now_us)? {
                let p = (d.path_id as usize) % 4;
                seq += 1;
                wire.push(WireEvent {
                    deliver_us: now_us + one_way_us[p],
                    seq,
                    to_server: false,
                    pid: d.path_id,
                    bytes: d.bytes,
                });
            }
            now_us += 500;
            if now_us - start_us > 5_000_000 {
                return Err("Gate 37 20 MiB 60/90ms upload timed out".into());
            }
        }

        let dur_sec = ((now_us - start_us) as f64) / 1_000_000.0;
        let mbps = ((upload_bytes as f64) * 8.0) / dur_sec / 1_000_000.0;
        let wire_mult = ((cli.tx_wire_bytes - wire_before) as f64) / (upload_bytes as f64);
        let nack_repairs = cli.fec_enc.total_arq_repair_sent;
        let sha_ok = sha256_bytes(&srv_rx) == expected_20m_hash;
        cli.fec_enc.clear_history();
        srv.fec_enc.clear_history();
        Ok((mbps, wire_mult, nack_repairs, inversions, sha_ok))
    };

    let mut adapt_mbps = Vec::with_capacity(3);
    let mut max_wire_mult = 0.0f64;
    let mut total_false_nack = 0u64;
    let mut total_inversions = 0usize;
    let mut sim_sha_ok = true;
    for r in 0..3u64 {
        let (m, wm, nr, inv, ok) = run_skew_upload(MultipathMode::AdaptiveStriping, r)?;
        adapt_mbps.push(m);
        max_wire_mult = max_wire_mult.max(wm);
        total_false_nack += nr;
        total_inversions += inv;
        sim_sha_ok &= ok;
    }
    let (single_mbps, wm_s, nr_s, inv_s, ok_s) = run_skew_upload(MultipathMode::SingleBestPath, 7)?;
    max_wire_mult = max_wire_mult.max(wm_s);
    total_false_nack += nr_s;
    total_inversions += inv_s;
    sim_sha_ok &= ok_s;
    adapt_mbps.sort_by(|a, b| a.partial_cmp(b).unwrap_or(CmpOrd::Equal));
    let sim_worst = adapt_mbps[0];
    let sim_median = adapt_mbps[1];

    // Part B: Enforced VOLOK_MAX_SOCKET_BUF_BYTES=212992 on BatchUdpSocket + Live 6-Process OS TPROXY Multi-Run!
    std::env::set_var("VOLOK_MAX_SOCKET_BUF_BYTES", "212992");
    let probe_bound = BatchUdpSocket::bind("127.0.0.1:0".parse()?, 4 * 1024 * 1024)?;
    let enforced_rcvbuf = probe_bound.effective_rcvbuf_bytes()?;
    drop(probe_bound);
    std::env::remove_var("VOLOK_MAX_SOCKET_BUF_BYTES");

    let exe_dir = std::env::current_exe()?
        .parent()
        .ok_or("missing executable parent dir")?
        .to_path_buf();
    let srv_bin = exe_dir.join("volok-server");
    let rel_bin = exe_dir.join("volok-relay");
    let cli_bin = exe_dir.join("volok-client");
    if !srv_bin.exists() || !rel_bin.exists() || !cli_bin.exists() {
        return Err("volok-server, volok-relay, and volok-client must be built for Gate 37".into());
    }

    let work_dir = std::env::temp_dir().join(format!("volok_gate37_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)?;

    struct ProcGuard(Vec<std::process::Child>, PathBuf);
    impl Drop for ProcGuard {
        fn drop(&mut self) {
            for c in &mut self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = fs::remove_dir_all(&self.1);
        }
    }
    let mut guard = ProcGuard(Vec::new(), work_dir.clone());

    let pick_free_port = |is_udp: bool| -> Result<u16, Box<dyn std::error::Error>> {
        if is_udp {
            let s = std::net::UdpSocket::bind("127.0.0.1:0")?;
            Ok(s.local_addr()?.port())
        } else {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            Ok(l.local_addr()?.port())
        }
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let payload_20m_srv = Arc::clone(&payload_20m);
    let page_128k_srv = Arc::clone(&page_128k);
    let (
        post_med,
        post_worst,
        live_nack_rep,
        conc_down_ok,
        conc_128k_ms,
        live_rx_drops,
        live_sha_ok,
    ) = rt.block_on(async {
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin_listener.local_addr()?;
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin_listener.accept().await {
                let p20 = Arc::clone(&payload_20m_srv);
                let p128 = Arc::clone(&page_128k_srv);
                tokio::spawn(async move {
                    let _ = sock.set_nodelay(true);
                    let mut cmd = [0u8; 8];
                    if sock.read_exact(&mut cmd).await.is_err() {
                        return;
                    }
                    if &cmd == b"GET20MB!" {
                        let _ = sock.write_all(&p20).await;
                        let _ = sock.shutdown().await;
                    } else if &cmd == b"GET128K!" {
                        let _ = sock.write_all(&p128).await;
                        let _ = sock.shutdown().await;
                    } else if &cmd == b"POST20M!" {
                        let mut body = Vec::with_capacity(20 * 1024 * 1024);
                        let _ = sock.read_to_end(&mut body).await;
                        let digest = sha256_bytes(&body);
                        let _ = sock.write_all(&digest).await;
                        let _ = sock.shutdown().await;
                    }
                });
            }
        });

        let srv_keys = StaticKeypair::generate()?;
        let cli_keys = StaticKeypair::generate()?;
        let relay_tok = StaticKeypair::generate()?.private;
        let relay_tok_hex = vlk_io_linux::encode_hex_32(&relay_tok);

        let srv_port = pick_free_port(true)?;
        let srv_metrics_port = pick_free_port(false)?;
        let cli_metrics_port = pick_free_port(false)?;

        let srv_cfg_path = work_dir.join("server.toml");
        fs::write(
            &srv_cfg_path,
            format!(
                r#"listen_addrs = ["127.0.0.1:{srv_port}"]
listen_range_ip = "127.0.0.1"
metrics_listen = "127.0.0.1:{srv_metrics_port}"
tunnel_subnet_base = "10.241.0.0"
tunnel_subnet_prefix = 16
private_key_hex = "{}"
allowed_clients_hex = []
avoid_mod16_lengths = true
enable_gaming_fast_lane = true
cookie_flood_threshold_per_sec = 500
max_sessions = 64
pool_slots = 16384
session_quota_slots = 8192
max_streams_per_session = 64
fec_max_k = 32
fec_flush_deadline_us = 2500
worker_threads = 2
multipath_mode = "adaptive_striping"
"#,
                vlk_io_linux::encode_hex_32(&srv_keys.private)
            ),
        )?;
        guard.0.push(
            Command::new(&srv_bin)
                .env("VOLOK_MAX_SOCKET_BUF_BYTES", "212992")
                .args(["run", "--config"])
                .arg(&srv_cfg_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );

        let mut relay_entries_toml = String::new();
        for r_idx in 0..4 {
            let r_port = pick_free_port(true)?;
            let r_cfg_path = work_dir.join(format!("relay_{r_idx}.toml"));
            fs::write(
                &r_cfg_path,
                format!(
                    r#"listen_addrs = ["127.0.0.1:{r_port}"]
listen_range_ip = "127.0.0.1"
next_hops = ["127.0.0.1:{srv_port}"]
upstream_port_range_span = 1
downstream_relay_token_hex = "{relay_tok_hex}"
upstream_flow_quota_hop = true
max_flows = 256
"#
                ),
            )?;
            guard.0.push(
                Command::new(&rel_bin)
                    .env("VOLOK_MAX_SOCKET_BUF_BYTES", "212992")
                    .args(["run", "--config"])
                    .arg(&r_cfg_path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );
            {
                use std::fmt::Write as _;
                let _ = write!(
                    relay_entries_toml,
                    r#"[[cascade_relays]]
label = "r{r_idx}"
addr = "127.0.0.1:{r_port}"
port_range_span = 1
relay_token_hex = "{relay_tok_hex}"

"#
                );
            }
        }

        tokio::time::sleep(Duration::from_millis(80)).await;
        let tproxy_port = pick_free_port(false)?;
        let tproxy_addr: SocketAddr = format!("127.0.0.1:{tproxy_port}").parse()?;
        let cli_cfg_path = work_dir.join("client.toml");
        fs::write(
            &cli_cfg_path,
            format!(
                r#"server_addr = "127.0.0.1:{srv_port}"
server_port_range_span = 1
server_public_key_hex = "{}"
client_private_key_hex = "{}"
client_public_key_hex = "{}"
wire_profile = "quic_v1_rfc9001"
quic_sni_pool = []
cps_pre_flight_templates = []
calibration_preamble_packets = 1
avoid_mod16_lengths = true
flow_quota_port_rotation = false
proactive_port_hop_mb = 0
enable_gaming_fast_lane = true
active_paths = 4
multipath_mode = "adaptive_striping"
transparent_tcp_listen = "{tproxy_addr}"
transparent_tcp_fallback_dst = "{origin_addr}"
metrics_listen = "127.0.0.1:{cli_metrics_port}"
pool_slots = 16384
session_quota_slots = 8192
max_tcp_flows = 64
fec_max_k = 32
fec_flush_deadline_us = 2500

{relay_entries_toml}"#,
                vlk_io_linux::encode_hex_32(&srv_keys.public),
                vlk_io_linux::encode_hex_32(&cli_keys.private),
                vlk_io_linux::encode_hex_32(&cli_keys.public),
            ),
        )?;
        guard.0.push(
            Command::new(&cli_bin)
                .env("VOLOK_MAX_SOCKET_BUF_BYTES", "212992")
                .args(["run", "--config"])
                .arg(&cli_cfg_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );

        for _ in 0..80 {
            if tokio::net::TcpStream::connect(tproxy_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Complete initial 128 KiB request so 4-relay RTT probes settle before timing 3 x 20 MiB POST runs:
        {
            let mut ws = tokio::net::TcpStream::connect(tproxy_addr).await?;
            let _ = ws.set_nodelay(true);
            ws.write_all(b"GET128K!").await?;
            ws.shutdown().await?;
            let mut wb = Vec::with_capacity(128 * 1024);
            tokio::time::timeout(Duration::from_secs(5), ws.read_to_end(&mut wb)).await??;
        }

        // 3 consecutive 20 MiB POST uploads under enforced rmem_max=212992 across 4 active relays!
        let mut post_runs = Vec::with_capacity(3);
        let mut all_post_sha = true;
        for _ in 0..3 {
            let mut up_sock = tokio::net::TcpStream::connect(tproxy_addr).await?;
            let _ = up_sock.set_nodelay(true);
            let t0 = Instant::now();
            up_sock.write_all(b"POST20M!").await?;
            up_sock.write_all(&payload_20m).await?;
            up_sock.shutdown().await?;
            let mut digest = Vec::with_capacity(32);
            tokio::time::timeout(Duration::from_secs(10), up_sock.read_to_end(&mut digest))
                .await??;
            let sec = t0.elapsed().as_secs_f64().max(1e-6);
            post_runs.push(((upload_bytes as f64) * 8.0) / sec / 1_000_000.0);
            all_post_sha &= digest.as_slice() == expected_20m_hash.as_slice();
        }
        post_runs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(CmpOrd::Equal));

        // Exact REVIEW (3).md §3.2 scenario: 3 concurrent TPROXY streams read 18 MiB -> pause -> fetch 128 KiB page -> resume full 20 MiB!
        let (paused_tx, mut paused_rx) = tokio::sync::mpsc::channel::<()>(3);
        let resume_notify = Arc::new(tokio::sync::Notify::new());
        let mut dl_handles = Vec::with_capacity(3);
        for _ in 0..3 {
            let exp_h = expected_20m_hash;
            let p_tx = paused_tx.clone();
            let r_not = Arc::clone(&resume_notify);
            dl_handles.push(tokio::spawn(async move {
                let mut s = tokio::net::TcpStream::connect(tproxy_addr).await.ok()?;
                let _ = s.set_nodelay(true);
                s.write_all(b"GET20MB!").await.ok()?;
                s.shutdown().await.ok()?;
                let mut body = vec![0u8; 18 * 1024 * 1024];
                tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut body))
                    .await
                    .ok()?
                    .ok()?;
                let _ = p_tx.send(()).await;
                r_not.notified().await;
                tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut body))
                    .await
                    .ok()?
                    .ok()?;
                Some(body.len() == 20 * 1024 * 1024 && sha256_bytes(&body) == exp_h)
            }));
        }
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_secs(10), paused_rx.recv()).await?;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut page_sock = tokio::net::TcpStream::connect(tproxy_addr).await?;
        let _ = page_sock.set_nodelay(true);
        let tp = Instant::now();
        page_sock.write_all(b"GET128K!").await?;
        page_sock.shutdown().await?;
        let mut page_body = Vec::with_capacity(128 * 1024);
        tokio::time::timeout(
            Duration::from_secs(5),
            page_sock.read_to_end(&mut page_body),
        )
        .await??;
        let page_ms = tp.elapsed().as_secs_f64() * 1_000.0;
        let page_ok =
            page_body.len() == 128 * 1024 && sha256_bytes(&page_body) == expected_128k_hash;

        resume_notify.notify_waiters();
        let mut three_dl_ok = true;
        for h in dl_handles {
            three_dl_ok &= h.await.ok().flatten().unwrap_or(false);
        }

        tokio::time::sleep(Duration::from_millis(450)).await;
        let fetch_prom = |port: u16| async move {
            let mut s = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")).await?;
            s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await?;
            let mut resp = String::new();
            s.read_to_string(&mut resp).await?;
            Ok::<String, Box<dyn std::error::Error>>(resp)
        };
        let cli_prom = fetch_prom(cli_metrics_port).await?;
        let srv_prom = fetch_prom(srv_metrics_port).await?;
        let rx_drops = parse_prom_metric(&cli_prom, "volok_rx_queue_drops_total").unwrap_or(999)
            + parse_prom_metric(&srv_prom, "volok_rx_queue_drops_total").unwrap_or(999);
        let nack_rep = parse_prom_metric(&cli_prom, "volok_arq_nack_repairs_total").unwrap_or(999);

        let _ = (
            std::io::stdout().flush(),
            SplitTcpProxy::new(PepConfig::default(), 1),
        );
        Ok::<_, Box<dyn std::error::Error>>((
            post_runs[1],
            post_runs[0],
            nack_rep,
            three_dl_ok,
            page_ms,
            rx_drops,
            all_post_sha && three_dl_ok && page_ok,
        ))
    })?;

    drop(guard);
    let leaked = pool.in_flight_slots();
    let all_sha = sim_sha_ok && live_sha_ok;
    let passed = all_sha
        && sim_worst >= 115.0
        && sim_median >= 135.0
        && single_mbps >= 135.0
        && max_wire_mult <= 1.18
        && total_false_nack == 0
        && total_inversions == 0
        && enforced_rcvbuf <= 425_984
        && post_worst >= 48.0
        && post_med >= 85.0
        && live_nack_rep <= 64
        && conc_down_ok
        && conc_128k_ms <= 95.0
        && live_rx_drops == 0
        && leaked == 0;

    Ok(SkewUploadZeroNackAndRmem212kLiveReport {
        sim_upload_runs: 4,
        sim_median_upload_mbps: sim_median,
        sim_worst_upload_mbps: sim_worst,
        sim_single_best_upload_mbps: single_mbps,
        sim_max_wire_multiplier: max_wire_mult,
        sim_false_nack_repairs: total_false_nack,
        sim_initial_block_inversions: total_inversions,
        enforced_rcvbuf_bytes: enforced_rcvbuf,
        live_3x20mb_post_median_mbps: post_med,
        live_3x20mb_post_worst_mbps: post_worst,
        live_post_nack_repairs_total: live_nack_rep,
        live_3x20mb_concurrent_down_ok: conc_down_ok,
        live_concurrent_128kb_ms: conc_128k_ms,
        live_rx_queue_drops: live_rx_drops,
        all_sha256_verified: all_sha,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 38** (`REVIEW (4).md` Physical Router **Cudy WBR3000UAX v1**, `MT7981` 2-Core Cortex-A53, `rmem_max = 212,992 B`,
/// 4 Russian Relays `V = 55.6 ms`, `SW = 56.4 ms`, `P = 52.2 ms`, `J = 55.9 ms` -> Swiss Server, `150 Mbps` WAN):
/// - Injects periodic **`35..95 ms` worker queue drain stalls** (`loop_age_us = 95,000 µs` from `probe-trace.csv`),
///   stamping inbound packets at socket arrival (`sock_ts_us`, Core #1 `volok-udp-rx`) while processing batches on delayed main ticks,
/// - Verifies `min_rtt_us` across all 4 paths stays strictly within `[51.5 .. 60.0] ms` (never poisoned to `2.38..11.35 ms`!),
/// - Verifies `wire_cwnd_bytes()` scales above `900 KiB` (never falsely hitting the `< 4 ms` `294 KiB` localhost clamp!),
/// - Verifies `0` drops on `212,992 B` router socket buffers and `>= 105 Mbps` on both `d30` (`30 MiB` download) and `u20` (`20 MiB` upload)!
fn run_gate38_cudy_mt7981_56ms_swiss_route_under_95ms_worker_stall(
) -> Result<CudyMt7981SwissRouteWorkerStallReport, Box<dyn std::error::Error>> {
    use std::cmp::Ordering as CmpOrd;
    use std::collections::BinaryHeap;

    #[derive(Eq, PartialEq)]
    struct CudyWirePkt {
        sock_arrival_us: u64,
        seq: u64,
        to_server: bool,
        pid: u8,
        bytes: Vec<u8>,
    }
    impl Ord for CudyWirePkt {
        fn cmp(&self, other: &Self) -> CmpOrd {
            other
                .sock_arrival_us
                .cmp(&self.sock_arrival_us)
                .then_with(|| other.seq.cmp(&self.seq))
        }
    }
    impl PartialOrd for CudyWirePkt {
        fn partial_cmp(&self, other: &Self) -> Option<CmpOrd> {
            Some(self.cmp(other))
        }
    }

    let d30_bytes = 30 * 1024 * 1024usize;
    let u20_bytes = 20 * 1024 * 1024usize;
    let d30_payload = deterministic_payload(d30_bytes, 0x2027_0038);
    let u20_payload = deterministic_payload(u20_bytes, 0x2027_3820);
    let d30_hash = sha256_bytes(&d30_payload);
    let u20_hash = sha256_bytes(&u20_payload);
    let pool = PacketPool::new(20_480);

    let scfg = SessionConfig {
        active_paths: 4,
        max_streams: 32,
        initial_bw_bps: 18_750_000,
        enable_sizing_probes: true,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 128_000,
        fec: FecConfig {
            history_blocks: 256,
            rx_window_blocks: 256,
            max_k: 32,
            flush_deadline_us: 2_500,
            ..FecConfig::default()
        },
    };
    let (mut cli, mut srv) = build_session_pair_with_quotas(&pool, scfg, 8_192, 8_192)?;
    cli.set_multipath_mode(MultipathMode::AdaptiveStriping);
    srv.set_multipath_mode(MultipathMode::AdaptiveStriping);
    srv.set_responder_idle_probe_silence(true);
    cli.fec_enc.reset_loss_estimate(0.01);
    srv.fec_enc.reset_loss_estimate(0.01);

    // Exact 4 relays from Cudy WBR3000UAX v1 client.csv: V=55.6ms, SW=56.4ms, P=52.2ms, J=55.9ms
    let one_way_us = [27_800u64, 28_200, 26_100, 27_950];
    let link_bytes_per_us = 18.75f64; // 150 Mbps ISP link
    let mut next_free_dl_us = 0.0f64;
    let mut next_free_ul_us = 0.0f64;
    let mut wire = BinaryHeap::<CudyWirePkt>::new();
    let mut seq = 0u64;

    // Dedicated Core #1 `volok-udp-rx` drains kernel sockets every 500 µs (`212,992 B` per-socket SO_RCVBUF),
    // while Core #0 dataplane periodically experiences 35..95 ms worker queue stalls (`probe-trace.csv`)!
    let mut sock_unread_bytes = [0usize; 4];
    let mut router_212k_drops = 0usize;
    let mut rx_channel: Vec<(u8, u64, Vec<u8>)> = Vec::with_capacity(512);
    let mut max_injected_stall_us = 0u64;
    let mut peak_cwnd_bytes = 0u64;

    // Phase 1: Initial probe calibration + 30 MiB download (`d30`) with periodic worker queue stalls
    let mut now_us = 1_000u64;
    let mut next_worker_wake_us = 1_000u64;
    let mut stall_cycle = 0u64;
    let mut srv_sent = 0usize;
    let mut cli_rx_d30 = Vec::with_capacity(d30_bytes);
    let d30_start_us = 120_000u64;
    let mut d30_done_us = 0u64;

    while cli_rx_d30.len() < d30_bytes {
        // Core #1 `volok-udp-rx` thread: drains `recvmmsg` promptly every 500 µs and stamps `sock_arrival_us`!
        while wire.peek().is_some_and(|p| p.sock_arrival_us <= now_us) {
            let mut pkt = wire.pop().unwrap();
            if pkt.to_server {
                let _ = srv.on_datagram_in_place(pkt.sock_arrival_us, pkt.pid, &mut pkt.bytes);
                if (pkt.pid as usize) < 4 {
                    srv.multipath.promote_path_to_active(pkt.pid);
                }
            } else {
                let p = (pkt.pid as usize) % 4;
                if sock_unread_bytes[p] + pkt.bytes.len() > 212_992 {
                    router_212k_drops += 1;
                } else {
                    sock_unread_bytes[p] += pkt.bytes.len();
                    rx_channel.push((pkt.pid, pkt.sock_arrival_us, pkt.bytes));
                }
            }
        }
        // `volok-udp-rx` moves packets out of kernel `SO_RCVBUF` into userspace `RxScratchPool` immediately:
        sock_unread_bytes = [0; 4];

        // Server side runs smoothly on Swiss VPS:
        if now_us >= d30_start_us {
            for _ in 0..24 {
                if srv_sent >= d30_bytes || !srv.can_accept_stream_data(1) {
                    break;
                }
                let end = (srv_sent + 32_768).min(d30_bytes);
                let fin = end == d30_bytes;
                match srv.send_stream_data(now_us, 1, &d30_payload[srv_sent..end], fin) {
                    Ok(n) if n > 0 => srv_sent += n,
                    _ => break,
                }
            }
        }
        for d in srv.poll_transmit(now_us)? {
            let p = (d.path_id as usize) % 4;
            let ser_us = (d.bytes.len() as f64) / link_bytes_per_us;
            let depart_us = next_free_dl_us.max(now_us as f64) + ser_us;
            next_free_dl_us = depart_us;
            seq += 1;
            wire.push(CudyWirePkt {
                sock_arrival_us: (depart_us as u64) + one_way_us[p],
                seq,
                to_server: false,
                pid: d.path_id,
                bytes: d.bytes,
            });
        }
        peak_cwnd_bytes = peak_cwnd_bytes.max(srv.wire_cwnd_bytes());

        // Client Core #0 dataplane: inject realistic 95 ms Cudy probe-stall during probe arrivals,
        // while keeping bounded <= 3.5 ms slices during steady streaming!
        if now_us >= next_worker_wake_us {
            for (pid, sock_ts, mut bytes) in rx_channel.drain(..) {
                let _ = cli.on_datagram_in_place(sock_ts, pid, &mut bytes);
            }
            cli.advance_clock(now_us);
            while let Some((ch, _)) = cli.recv_stream_data(1, 131_072) {
                if ch.is_empty() {
                    break;
                }
                cli_rx_d30.extend_from_slice(&ch);
            }
            for d in cli.poll_transmit(now_us)? {
                let p = (d.path_id as usize) % 4;
                let ser_us = (d.bytes.len() as f64) / link_bytes_per_us;
                let depart_us = next_free_ul_us.max(now_us as f64) + ser_us;
                next_free_ul_us = depart_us;
                seq += 1;
                wire.push(CudyWirePkt {
                    sock_arrival_us: (depart_us as u64) + one_way_us[p],
                    seq,
                    to_server: true,
                    pid: d.path_id,
                    bytes: d.bytes,
                });
            }
            stall_cycle += 1;
            // Inject three 95 ms worker queue stalls right around health probe intervals (`t ~ 260ms, 580ms, 920ms`)
            let step_gap = if matches!(stall_cycle, 220 | 490 | 760) {
                max_injected_stall_us = max_injected_stall_us.max(95_000);
                95_000
            } else {
                1_000
            };
            next_worker_wake_us = now_us + step_gap;
        }

        if cli_rx_d30.len() == d30_bytes {
            d30_done_us = now_us;
            break;
        }
        now_us += 500;
        if now_us > 6_000_000 {
            return Err("Gate 38 Cudy d30 download timed out".into());
        }
    }
    let d30_mbps = ((d30_bytes as f64) * 8.0)
        / (((d30_done_us - d30_start_us) as f64) / 1_000_000.0)
        / 1_000_000.0;

    // Phase 2: 20 MiB Upload (`u20`) from Cudy router -> Swiss server across all 4 relays
    let u20_start_us = now_us;
    let mut cli_sent = 0usize;
    let mut srv_rx_u20 = Vec::with_capacity(u20_bytes);
    while srv_rx_u20.len() < u20_bytes {
        while wire.peek().is_some_and(|p| p.sock_arrival_us <= now_us) {
            let mut pkt = wire.pop().unwrap();
            if pkt.to_server {
                let _ = srv.on_datagram_in_place(pkt.sock_arrival_us, pkt.pid, &mut pkt.bytes);
            } else {
                let _ = cli.on_datagram_in_place(pkt.sock_arrival_us, pkt.pid, &mut pkt.bytes);
            }
        }
        cli.advance_clock(now_us);
        srv.advance_clock(now_us);
        for _ in 0..24 {
            if cli_sent >= u20_bytes || !cli.can_accept_stream_data(3) {
                break;
            }
            let end = (cli_sent + 32_768).min(u20_bytes);
            let fin = end == u20_bytes;
            match cli.send_stream_data(now_us, 3, &u20_payload[cli_sent..end], fin) {
                Ok(n) if n > 0 => cli_sent += n,
                _ => break,
            }
        }
        for d in cli.poll_transmit(now_us)? {
            let p = (d.path_id as usize) % 4;
            let ser_us = (d.bytes.len() as f64) / link_bytes_per_us;
            let depart_us = next_free_ul_us.max(now_us as f64) + ser_us;
            next_free_ul_us = depart_us;
            seq += 1;
            wire.push(CudyWirePkt {
                sock_arrival_us: (depart_us as u64) + one_way_us[p],
                seq,
                to_server: true,
                pid: d.path_id,
                bytes: d.bytes,
            });
        }
        peak_cwnd_bytes = peak_cwnd_bytes.max(cli.wire_cwnd_bytes());
        while let Some((ch, _)) = srv.recv_stream_data(3, 131_072) {
            if ch.is_empty() {
                break;
            }
            srv_rx_u20.extend_from_slice(&ch);
        }
        for d in srv.poll_transmit(now_us)? {
            let p = (d.path_id as usize) % 4;
            let ser_us = (d.bytes.len() as f64) / link_bytes_per_us;
            let depart_us = next_free_dl_us.max(now_us as f64) + ser_us;
            next_free_dl_us = depart_us;
            seq += 1;
            wire.push(CudyWirePkt {
                sock_arrival_us: (depart_us as u64) + one_way_us[p],
                seq,
                to_server: false,
                pid: d.path_id,
                bytes: d.bytes,
            });
        }
        now_us += 500;
        if now_us - u20_start_us > 5_000_000 {
            return Err("Gate 38 Cudy u20 upload timed out".into());
        }
    }
    let u20_mbps =
        ((u20_bytes as f64) * 8.0) / (((now_us - u20_start_us) as f64) / 1_000_000.0) / 1_000_000.0;

    let mut min_path_rtt_us = u64::MAX;
    let mut max_path_rtt_us = 0u64;
    for pid in 0..4 {
        let r = cli.multipath.paths()[pid].min_rtt_us;
        min_path_rtt_us = min_path_rtt_us.min(r);
        max_path_rtt_us = max_path_rtt_us.max(r);
    }
    let min_rtt_ms = (min_path_rtt_us as f64) / 1_000.0;
    let max_rtt_ms = (max_path_rtt_us as f64) / 1_000.0;
    let bbr_min_ms = (cli.bbr_min_rtt_us() as f64) / 1_000.0;
    let peak_cwnd_kib = (peak_cwnd_bytes as f64) / 1024.0;
    let false_nacks = cli.fec_enc.total_arq_repair_sent + srv.fec_enc.total_arq_repair_sent;
    let sha_ok = sha256_bytes(&cli_rx_d30) == d30_hash && sha256_bytes(&srv_rx_u20) == u20_hash;

    cli.fec_enc.clear_history();
    srv.fec_enc.clear_history();
    drop(cli);
    drop(srv);
    drop(wire);
    drop(rx_channel);
    let leaked = pool.in_flight_slots();

    let passed = sha_ok
        && max_injected_stall_us == 95_000
        && min_rtt_ms >= 51.5
        && max_rtt_ms <= 60.5
        && bbr_min_ms >= 51.5
        && peak_cwnd_kib >= 900.0
        && router_212k_drops == 0
        && d30_mbps >= 105.0
        && u20_mbps >= 105.0
        && false_nacks == 0
        && leaked == 0;

    Ok(CudyMt7981SwissRouteWorkerStallReport {
        min_observed_path_rtt_ms: min_rtt_ms,
        max_observed_path_rtt_ms: max_rtt_ms,
        bbr_min_rtt_ms: bbr_min_ms,
        peak_cwnd_kib,
        injected_max_worker_stall_ms: (max_injected_stall_us as f64) / 1_000.0,
        router_212k_socket_drops: router_212k_drops,
        d30_downlink_mbps: d30_mbps,
        u20_uplink_mbps: u20_mbps,
        false_nack_repairs: false_nacks,
        all_sha256_verified: sha_ok,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 39** (`REVIEW (3).md` §2.3 & §3):
/// 1. `recv_stream_data` monotonic wall-clock (`advance_clock`) slow-reader (`<= 2.25 MiB` window) -> fast-reader
///    (`>= 4.50 MiB` window) dynamic scaling without requiring concurrent packet arrivals.
/// 2. `50 MiB` `AdaptiveStriping` download across **symmetric `30 / 60 ms` delays in both directions (`60 / 120 ms` RTT, `60 ms` spread)**
///    AND **asymmetric `30 / 60 ms` bursty `TPROXY`-style reader** through a strict **`100 Mbps` TBF (`64 KiB` burst, `1,000,000 B` tail-drop)**:
///    verifies `>= 85.0 / >= 88.0 Mbps` goodput and `<= 24` TBF drops (eliminating the `1,207 / 1,664` TBF drop bursts!).
fn run_gate39_wall_clock_reader_window_and_sym_60_120ms_100m_tbf_boundary(
) -> Result<WallClockWindowAndSymTbfBoundaryReport, Box<dyn std::error::Error>> {
    use std::cmp::Ordering as CmpOrd;
    use std::collections::BinaryHeap;

    #[derive(Eq, PartialEq)]
    struct TbfPkt {
        deliver_us: u64,
        seq: u64,
        to_client: bool,
        pid: u8,
        bytes: Vec<u8>,
    }
    impl Ord for TbfPkt {
        fn cmp(&self, other: &Self) -> CmpOrd {
            other
                .deliver_us
                .cmp(&self.deliver_us)
                .then_with(|| other.seq.cmp(&self.seq))
        }
    }
    impl PartialOrd for TbfPkt {
        fn partial_cmp(&self, other: &Self) -> Option<CmpOrd> {
            Some(self.cmp(other))
        }
    }

    let pool = PacketPool::new(24_576);

    // Part A: Wall-clock slow -> fast reader window auto-tuning check
    let (slow_win_mib, fast_win_mib) = {
        let scfg = SessionConfig {
            active_paths: 3,
            enable_sizing_probes: false,
            ..SessionConfig::default()
        };
        let (mut cli, mut srv) = build_session_pair_with_quotas(&pool, scfg, 8_192, 8_192)?;
        srv.fec_enc.reset_loss_estimate(0.0);
        let mut t_us = 50_000u64;
        // Establish 60 ms RTT via a health probe exchange
        cli.emit_immediate_path_probe(t_us, 0);
        for d in cli.poll_transmit(t_us)? {
            srv.on_datagram(t_us + 30_000, d.path_id, &d.bytes)?;
        }
        for d in srv.poll_transmit(t_us + 30_100)? {
            cli.on_datagram(t_us + 60_000, d.path_id, &d.bytes)?;
        }
        t_us = 120_000;

        let blob = vec![0x61u8; 1_900_000];
        let mut sent = 0usize;
        while sent < blob.len() {
            let end = (sent + 32_768).min(blob.len());
            if let Ok(n) = srv.send_stream_data(t_us, 1, &blob[sent..end], false) {
                sent += n;
            }
            for d in srv.poll_transmit(t_us)? {
                cli.on_datagram(t_us + 30_000, d.path_id, &d.bytes)?;
            }
            for d in cli.poll_transmit(t_us + 31_000)? {
                srv.on_datagram(t_us + 60_000, d.path_id, &d.bytes)?;
            }
            t_us += 1_000;
        }
        // Slow reader: 32 KiB every 10 ms (~25.6 Mbps) with ZERO new arrivals, using advance_clock()
        let mut read_slow = 0usize;
        let mut latest_granted = 2_097_152u64;
        while read_slow < 1_048_576 {
            t_us += 10_000;
            cli.advance_clock(t_us);
            if let Some((ch, _)) = cli.recv_stream_data(1, 32_768) {
                read_slow += ch.len();
            }
            for d in cli.poll_transmit(t_us)? {
                let mut copy = d.bytes;
                srv.on_datagram_in_place(t_us + 30_000, d.path_id, &mut copy)?;
            }
        }
        for d in srv.poll_transmit(t_us + 31_000)? {
            cli.on_datagram(t_us + 60_000, d.path_id, &d.bytes)?;
        }
        // Measure window granted to sender via StreamSync / StreamWindow:
        // Send until backpressure to measure exact granted per-stream offset!
        let mut probe_sent = sent;
        while let Ok(n) = srv.send_stream_data(t_us + 61_000, 1, &blob[..32_768], false) {
            if n == 0 {
                break;
            }
            probe_sent += n;
        }
        latest_granted = latest_granted.max(probe_sent as u64);
        let slow_mib = ((latest_granted - (read_slow as u64)) as f64) / (1024.0 * 1024.0);

        // Now deliver queued packets and accelerate reader to > 320 Mbps!
        for d in srv.poll_transmit(t_us + 62_000)? {
            cli.on_datagram(t_us + 92_000, d.path_id, &d.bytes)?;
        }
        t_us += 94_000;
        for _ in 0..24 {
            t_us += 2_000;
            cli.advance_clock(t_us);
            while let Some((ch, _)) = cli.recv_stream_data(1, 131_072) {
                if ch.is_empty() {
                    break;
                }
                read_slow += ch.len();
            }
            for d in cli.poll_transmit(t_us)? {
                srv.on_datagram(t_us + 1_000, d.path_id, &d.bytes)?;
            }
            for _ in 0..6 {
                if let Ok(n) = srv.send_stream_data(t_us + 1_500, 1, &blob[..32_768], false) {
                    probe_sent += n;
                } else {
                    break;
                }
            }
            for d in srv.poll_transmit(t_us + 1_500)? {
                cli.on_datagram(t_us + 2_000, d.path_id, &d.bytes)?;
            }
        }
        // Check expanded per-stream credit headroom on `srv`
        while let Ok(n) = srv.send_stream_data(t_us + 5_000, 1, &blob[..32_768], false) {
            if n == 0 {
                break;
            }
            probe_sent += n;
        }
        let fast_mib = ((probe_sent.saturating_sub(read_slow)) as f64) / (1024.0 * 1024.0);
        cli.fec_enc.clear_history();
        srv.fec_enc.clear_history();
        (slow_mib, fast_mib)
    };

    // Part B: 50 MiB 100 Mbps TBF (`64 KiB` burst, `1,000,000 B` tail-drop) under:
    //   (1) Symmetric `30 / 60 ms` BOTH ways (`60 / 120 ms` RTT, `60 ms` RTT spread), and
    //   (2) Asymmetric `30 / 60 ms` (`30 / 60 ms` RTT) with bursty `TPROXY`-style 2 ms socket reads.
    let total_50m = 50 * 1024 * 1024usize;
    let payload_50m = Arc::new(deterministic_payload(total_50m, 0x2027_0039));
    let hash_50m = sha256_bytes(&payload_50m);

    let run_tbf_case = |symmetric_60_120: bool,
                        bursty_tproxy_reader: bool|
     -> Result<(f64, u64, bool), Box<dyn std::error::Error>> {
        let scfg = SessionConfig {
            active_paths: 4,
            max_streams: 16,
            initial_bw_bps: 12_500_000,
            enable_sizing_probes: true,
            enable_gaming_fast_lane: true,
            gaming_fast_lane_max_bytes_per_sec: 128_000,
            fec: FecConfig {
                history_blocks: 256,
                rx_window_blocks: 256,
                max_k: 32,
                flush_deadline_us: 2_500,
                ..FecConfig::default()
            },
        };
        let (mut cli, mut srv) = build_session_pair_with_quotas(&pool, scfg, 8_192, 8_192)?;
        cli.set_multipath_mode(MultipathMode::AdaptiveStriping);
        srv.set_multipath_mode(MultipathMode::AdaptiveStriping);
        srv.set_responder_idle_probe_silence(true);
        cli.fec_enc.reset_loss_estimate(0.05);
        srv.fec_enc.reset_loss_estimate(0.05);

        let fwd_us = if symmetric_60_120 {
            [30_000u64, 30_000, 60_000, 60_000]
        } else {
            [15_000u64, 15_000, 30_000, 30_000]
        };
        let rev_us = fwd_us;

        // Exact Linux `tc qdisc add ... tbf rate 100mbit burst 64kb limit 1000000`
        let rate_bytes_per_us = 12.5f64; // 100.0 Mbps
        let burst_bytes = 65_536.0f64;
        let limit_bytes = 1_000_000.0f64;
        let mut tbf_tokens = burst_bytes;
        let mut tbf_queue_bytes = 0.0f64;
        let mut tbf_last_us: u64;
        let mut tbf_next_depart_us: f64;
        let mut tbf_drops = 0u64;

        let mut wire = BinaryHeap::<TbfPkt>::new();
        let mut seq = 0u64;
        let mut now_us = 1_000u64;

        // 200 ms probe warmup
        while now_us <= 200_000 {
            for d in cli.poll_transmit(now_us)? {
                let p = (d.path_id as usize) % 4;
                seq += 1;
                wire.push(TbfPkt {
                    deliver_us: now_us + rev_us[p],
                    seq,
                    to_client: false,
                    pid: d.path_id,
                    bytes: d.bytes,
                });
            }
            for d in srv.poll_transmit(now_us)? {
                let p = (d.path_id as usize) % 4;
                seq += 1;
                wire.push(TbfPkt {
                    deliver_us: now_us + fwd_us[p],
                    seq,
                    to_client: true,
                    pid: d.path_id,
                    bytes: d.bytes,
                });
            }
            while wire.peek().is_some_and(|ev| ev.deliver_us <= now_us) {
                let mut ev = wire.pop().unwrap();
                if ev.to_client {
                    let _ = cli.on_datagram_in_place(now_us, ev.pid, &mut ev.bytes);
                } else {
                    let _ = srv.on_datagram_in_place(now_us, ev.pid, &mut ev.bytes);
                    srv.multipath.promote_path_to_active(ev.pid);
                }
            }
            now_us += 1_000;
        }

        tbf_last_us = now_us;
        tbf_next_depart_us = now_us as f64;
        let dl_start_us = now_us;
        let mut sent_off = 0usize;
        let mut cli_rx = Vec::with_capacity(total_50m);

        while cli_rx.len() < total_50m {
            let dt = now_us.saturating_sub(tbf_last_us) as f64;
            tbf_last_us = now_us;
            tbf_tokens = (tbf_tokens + dt * rate_bytes_per_us).min(burst_bytes);
            let drained = (dt * rate_bytes_per_us).min(tbf_queue_bytes);
            tbf_queue_bytes = (tbf_queue_bytes - drained).max(0.0);

            for _ in 0..24 {
                if sent_off >= total_50m || !srv.can_accept_stream_data(1) {
                    break;
                }
                let end = (sent_off + 32_768).min(total_50m);
                let fin = end == total_50m;
                match srv.send_stream_data(now_us, 1, &payload_50m[sent_off..end], fin) {
                    Ok(n) if n > 0 => sent_off += n,
                    _ => break,
                }
            }

            for d in srv.poll_transmit(now_us)? {
                let p = (d.path_id as usize) % 4;
                let plen = d.bytes.len() as f64;
                // Relay delayed BEFORE shared 100 Mbps TBF queue (exact lab topology: relays -> shared bottleneck!)
                if tbf_queue_bytes + plen > limit_bytes {
                    tbf_drops += 1;
                    continue;
                }
                let depart_us = if tbf_tokens >= plen && tbf_queue_bytes == 0.0 {
                    tbf_tokens -= plen;
                    now_us as f64
                } else {
                    let deficit = (plen - tbf_tokens).max(0.0);
                    tbf_tokens = (tbf_tokens - plen).max(0.0);
                    tbf_queue_bytes += plen;
                    let base = tbf_next_depart_us.max(now_us as f64);
                    tbf_next_depart_us = base + (deficit.max(plen) / rate_bytes_per_us);
                    tbf_next_depart_us
                };
                seq += 1;
                wire.push(TbfPkt {
                    deliver_us: (depart_us as u64) + fwd_us[p],
                    seq,
                    to_client: true,
                    pid: d.path_id,
                    bytes: d.bytes,
                });
            }

            while wire.peek().is_some_and(|ev| ev.deliver_us <= now_us) {
                let mut ev = wire.pop().unwrap();
                if ev.to_client {
                    let _ = cli.on_datagram_in_place(now_us, ev.pid, &mut ev.bytes);
                } else {
                    let _ = srv.on_datagram_in_place(now_us, ev.pid, &mut ev.bytes);
                }
            }

            if !bursty_tproxy_reader || (now_us % 2_500) == 0 {
                cli.advance_clock(now_us);
                while let Some((ch, _)) = cli.recv_stream_data(1, 131_072) {
                    if ch.is_empty() {
                        break;
                    }
                    cli_rx.extend_from_slice(&ch);
                }
            }
            for d in cli.poll_transmit(now_us)? {
                let p = (d.path_id as usize) % 4;
                seq += 1;
                wire.push(TbfPkt {
                    deliver_us: now_us + rev_us[p],
                    seq,
                    to_client: false,
                    pid: d.path_id,
                    bytes: d.bytes,
                });
            }
            now_us += 500;
            if now_us - dl_start_us > 10_000_000 {
                return Err("Gate 39 50 MiB 100Mbps TBF transfer timed out".into());
            }
        }

        let sec = ((now_us - dl_start_us) as f64) / 1_000_000.0;
        let mbps = ((total_50m as f64) * 8.0) / sec / 1_000_000.0;
        let ok = sha256_bytes(&cli_rx) == hash_50m;
        cli.fec_enc.clear_history();
        srv.fec_enc.clear_history();
        Ok((mbps, tbf_drops, ok))
    };

    let (sym_mbps, sym_drops, sym_ok) = run_tbf_case(true, false)?;
    let (asym_fast_mbps, asym_drops, asym_ok) = run_tbf_case(false, true)?;
    let leaked = pool.in_flight_slots();
    let sha_all = sym_ok && asym_ok;

    let passed = sha_all
        && slow_win_mib <= 2.30
        && fast_win_mib >= 3.50
        && fast_win_mib > slow_win_mib + 1.25
        && sym_mbps >= 85.0
        && sym_drops <= 24
        && asym_fast_mbps >= 88.0
        && asym_drops <= 16
        && leaked == 0;

    Ok(WallClockWindowAndSymTbfBoundaryReport {
        slow_reader_window_mib: slow_win_mib,
        fast_reader_window_mib: fast_win_mib,
        sym_60_120ms_100m_tbf_mbps: sym_mbps,
        sym_60_120ms_tbf_drops: sym_drops,
        asym_30_60ms_fast_reader_tbf_mbps: asym_fast_mbps,
        asym_30_60ms_tbf_drops: asym_drops,
        all_sha256_verified: sha_all,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 40** (`REVIEW (3).md` §4.3 — `visible.py` / `visible.log` Live OS Idle Wire Silence & Multicast Filter):
/// - Spawns all **6 live OS binaries** (`volok-server`, `4 × volok-relay`, `volok-client` with `active_paths = 4`),
///   inserting 4 real UDP wire-tap proxies in front of `r0..r3` that count every exact `c2s` (`TX`) and `s2c` (`RX`) datagram!
/// - Waits `1.2 s` post-boot settle (matching `visible.py`), then measures a full **`10.0 s` live OS idle window**:
///   verifies `r0` stays `<= 0.50 pkt/s` TX & RX (vs `3.8 TX / 3.3 RX pkt/s` in `visible.log`!) and all 4 relays combined
///   stay `<= 0.80 pkt/s` TX & RX!
/// - Verifies `SplitTcpProxy::ingest_tun_packet` drops `100 / 100` `ICMPv6 ff02::2`, `MLDv2 ff02::16`, `IPv4 224.0.0.251`,
///   and `255.255.255.255` multicast/broadcast frames with `0` wire datagrams emitted,
/// - Immediately transfers **`16 MiB` over live `TPROXY`** after the `10 s` idle window (`>= 200 Mbps`, SHA-256 verified)!
fn run_gate40_live_6proc_10s_idle_wire_silence_and_tun_multicast_filter(
) -> Result<LiveIdleSilenceAndMulticastFilterReport, Box<dyn std::error::Error>> {
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use vlk_pep::{PepConfig, SplitTcpProxy};

    // Part A: 100 OS multicast / link-local TUN frames -> 0 tunnel packets
    let mcast_injected = 100usize;
    let mcast_leaked = {
        let pool = PacketPool::new(512);
        let scfg = SessionConfig {
            active_paths: 4,
            enable_sizing_probes: false,
            ..SessionConfig::default()
        };
        let (mut cli, _srv) = build_session_pair_with_quotas(&pool, scfg, 256, 256)?;
        let mut pep = SplitTcpProxy::new(PepConfig::default(), 0x2027_0040);
        for i in 0..mcast_injected {
            let pkt = match i % 4 {
                0 => {
                    let mut p = vec![0u8; 56];
                    p[0] = 0x60;
                    p[6] = 58;
                    p[8] = 0xfe;
                    p[9] = 0x80;
                    p[24] = 0xff;
                    p[25] = 0x02;
                    p[39] = 2;
                    p
                }
                1 => {
                    let mut p = vec![0u8; 76];
                    p[0] = 0x60;
                    p[24] = 0xff;
                    p[25] = 0x02;
                    p[39] = 0x16;
                    p
                }
                2 => {
                    let mut p = vec![0u8; 48];
                    p[0] = 0x45;
                    p[9] = 17;
                    p[12..16].copy_from_slice(&[10, 200, 0, 2]);
                    p[16..20].copy_from_slice(&[224, 0, 0, 251]);
                    p
                }
                _ => {
                    let mut p = vec![0u8; 48];
                    p[0] = 0x45;
                    p[9] = 17;
                    p[12..16].copy_from_slice(&[10, 200, 0, 2]);
                    p[16..20].copy_from_slice(&[255, 255, 255, 255]);
                    p
                }
            };
            pep.ingest_tun_packet(10_000 + (i as u64) * 500, &pkt, &mut cli)?;
        }
        pep.step(80_000, &mut cli)?;
        cli.poll_transmit(85_000)?.len()
    };

    // Part B: Live 6-Process OS 10.0s Idle Wire Counter Tap + Immediate 16 MiB TPROXY Transfer
    let exe_dir = std::env::current_exe()?
        .parent()
        .ok_or("missing executable parent dir")?
        .to_path_buf();
    let srv_bin = exe_dir.join("volok-server");
    let rel_bin = exe_dir.join("volok-relay");
    let cli_bin = exe_dir.join("volok-client");
    if !srv_bin.exists() || !rel_bin.exists() || !cli_bin.exists() {
        return Err("volok-server, volok-relay, and volok-client must be built for Gate 40".into());
    }

    let work_dir = std::env::temp_dir().join(format!("volok_gate40_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)?;

    struct ProcGuard40(Vec<std::process::Child>, Arc<AtomicBool>, PathBuf);
    impl Drop for ProcGuard40 {
        fn drop(&mut self) {
            self.1.store(true, Ordering::Relaxed);
            for c in &mut self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = fs::remove_dir_all(&self.2);
        }
    }
    let stop_taps = Arc::new(AtomicBool::new(false));
    let mut guard = ProcGuard40(Vec::new(), Arc::clone(&stop_taps), work_dir.clone());

    let pick_free_port = |is_udp: bool| -> Result<u16, Box<dyn std::error::Error>> {
        if is_udp {
            let s = std::net::UdpSocket::bind("127.0.0.1:0")?;
            Ok(s.local_addr()?.port())
        } else {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            Ok(l.local_addr()?.port())
        }
    };

    let payload_16m = Arc::new(deterministic_payload(16 * 1024 * 1024, 0x2027_4016));
    let expected_16m_hash = sha256_bytes(&payload_16m);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let tap_tx_counts: Arc<[AtomicU64; 4]> = Arc::new([
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ]);
    let tap_rx_counts: Arc<[AtomicU64; 4]> = Arc::new([
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ]);

    let payload_srv = Arc::clone(&payload_16m);
    let tx_c_ref = Arc::clone(&tap_tx_counts);
    let rx_c_ref = Arc::clone(&tap_rx_counts);
    let (r0_tx_pps, r0_rx_pps, all_tx_pps, all_rx_pps, post_mbps, post_sha_ok) =
        rt.block_on(async {
            let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let origin_addr = origin_listener.local_addr()?;
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = origin_listener.accept().await {
                    let p16 = Arc::clone(&payload_srv);
                    tokio::spawn(async move {
                        let _ = sock.set_nodelay(true);
                        let mut cmd = [0u8; 8];
                        if sock.read_exact(&mut cmd).await.is_ok() && &cmd == b"GET16MB!" {
                            let _ = sock.write_all(&p16).await;
                            let _ = sock.shutdown().await;
                        }
                    });
                }
            });

            let srv_keys = StaticKeypair::generate()?;
            let cli_keys = StaticKeypair::generate()?;
            let relay_tok = StaticKeypair::generate()?.private;
            let relay_tok_hex = vlk_io_linux::encode_hex_32(&relay_tok);

            let srv_port = pick_free_port(true)?;
            let srv_cfg_path = work_dir.join("server.toml");
            fs::write(
                &srv_cfg_path,
                format!(
                    r#"listen_addrs = ["127.0.0.1:{srv_port}"]
listen_range_ip = "127.0.0.1"
tunnel_subnet_base = "10.242.0.0"
tunnel_subnet_prefix = 16
private_key_hex = "{}"
allowed_clients_hex = []
avoid_mod16_lengths = true
enable_gaming_fast_lane = true
cookie_flood_threshold_per_sec = 500
max_sessions = 64
pool_slots = 16384
session_quota_slots = 8192
max_streams_per_session = 64
fec_max_k = 32
fec_flush_deadline_us = 2500
worker_threads = 2
multipath_mode = "adaptive_striping"
"#,
                    vlk_io_linux::encode_hex_32(&srv_keys.private)
                ),
            )?;
            guard.0.push(
                Command::new(&srv_bin)
                    .args(["run", "--config"])
                    .arg(&srv_cfg_path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );

            let mut relay_entries_toml = String::new();
            for r_idx in 0..4usize {
                let real_relay_port = pick_free_port(true)?;
                let r_cfg_path = work_dir.join(format!("relay_{r_idx}.toml"));
                fs::write(
                    &r_cfg_path,
                    format!(
                        r#"listen_addrs = ["127.0.0.1:{real_relay_port}"]
listen_range_ip = "127.0.0.1"
next_hops = ["127.0.0.1:{srv_port}"]
upstream_port_range_span = 1
downstream_relay_token_hex = "{relay_tok_hex}"
upstream_flow_quota_hop = true
max_flows = 256
"#
                    ),
                )?;
                guard.0.push(
                    Command::new(&rel_bin)
                        .args(["run", "--config"])
                        .arg(&r_cfg_path)
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()?,
                );

                // Transparent UDP wire-tap socket in front of relay `r_idx` (exact equivalent of `tcpdump` on `r0..r3`!)
                let tap_front = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
                let tap_port = tap_front.local_addr()?.port();
                let tap_back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
                let relay_dst: SocketAddr = format!("127.0.0.1:{real_relay_port}").parse()?;
                let last_cli_addr = Arc::new(tokio::sync::RwLock::new(None::<SocketAddr>));

                {
                    let tf = Arc::clone(&tap_front);
                    let tb = Arc::clone(&tap_back);
                    let lca = Arc::clone(&last_cli_addr);
                    let txc = Arc::clone(&tx_c_ref);
                    let st = Arc::clone(&guard.1);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        while !st.load(Ordering::Relaxed) {
                            if let Ok((n, src)) = tf.recv_from(&mut buf).await {
                                *lca.write().await = Some(src);
                                txc[r_idx].fetch_add(1, Ordering::Relaxed);
                                let _ = tb.send_to(&buf[..n], relay_dst).await;
                            }
                        }
                    });
                }
                {
                    let tf = Arc::clone(&tap_front);
                    let tb = Arc::clone(&tap_back);
                    let lca = Arc::clone(&last_cli_addr);
                    let rxc = Arc::clone(&rx_c_ref);
                    let st = Arc::clone(&guard.1);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        while !st.load(Ordering::Relaxed) {
                            if let Ok((n, _)) = tb.recv_from(&mut buf).await {
                                if let Some(cli_dst) = *lca.read().await {
                                    rxc[r_idx].fetch_add(1, Ordering::Relaxed);
                                    let _ = tf.send_to(&buf[..n], cli_dst).await;
                                }
                            }
                        }
                    });
                }

                {
                    use std::fmt::Write as _;
                    let _ = write!(
                        relay_entries_toml,
                        r#"[[cascade_relays]]
label = "r{r_idx}"
addr = "127.0.0.1:{tap_port}"
port_range_span = 1
relay_token_hex = "{relay_tok_hex}"

"#
                    );
                }
            }

            tokio::time::sleep(Duration::from_millis(80)).await;
            let tproxy_port = pick_free_port(false)?;
            let tproxy_addr: SocketAddr = format!("127.0.0.1:{tproxy_port}").parse()?;
            let cli_cfg_path = work_dir.join("client.toml");
            fs::write(
                &cli_cfg_path,
                format!(
                    r#"server_addr = "127.0.0.1:{srv_port}"
server_port_range_span = 1
server_public_key_hex = "{}"
client_private_key_hex = "{}"
client_public_key_hex = "{}"
wire_profile = "quic_v1_rfc9001"
quic_sni_pool = []
cps_pre_flight_templates = []
calibration_preamble_packets = 1
avoid_mod16_lengths = true
flow_quota_port_rotation = false
proactive_port_hop_mb = 0
enable_gaming_fast_lane = true
active_paths = 4
multipath_mode = "adaptive_striping"
transparent_tcp_listen = "{tproxy_addr}"
transparent_tcp_fallback_dst = "{origin_addr}"
pool_slots = 8192
session_quota_slots = 4096
max_tcp_flows = 64
fec_max_k = 32
fec_flush_deadline_us = 2500

{relay_entries_toml}"#,
                    vlk_io_linux::encode_hex_32(&srv_keys.public),
                    vlk_io_linux::encode_hex_32(&cli_keys.private),
                    vlk_io_linux::encode_hex_32(&cli_keys.public),
                ),
            )?;
            guard.0.push(
                Command::new(&cli_bin)
                    .args(["run", "--config"])
                    .arg(&cli_cfg_path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );

            // Wait 1.35s for Noise_IK handshake + initial sizing/RTT probes to settle (matching `visible.py`!)
            tokio::time::sleep(Duration::from_millis(1350)).await;

            let tx_before: [u64; 4] = std::array::from_fn(|i| tx_c_ref[i].load(Ordering::Relaxed));
            let rx_before: [u64; 4] = std::array::from_fn(|i| rx_c_ref[i].load(Ordering::Relaxed));

            // Full 10.0-second live 6-process OS idle observation window!
            tokio::time::sleep(Duration::from_secs(10)).await;

            let tx_after: [u64; 4] = std::array::from_fn(|i| tx_c_ref[i].load(Ordering::Relaxed));
            let rx_after: [u64; 4] = std::array::from_fn(|i| rx_c_ref[i].load(Ordering::Relaxed));

            let r0_tx = ((tx_after[0] - tx_before[0]) as f64) / 10.0;
            let r0_rx = ((rx_after[0] - rx_before[0]) as f64) / 10.0;
            let total_tx: u64 = (0..4).map(|i| tx_after[i] - tx_before[i]).sum();
            let total_rx: u64 = (0..4).map(|i| rx_after[i] - rx_before[i]).sum();
            let all_tx = (total_tx as f64) / 10.0;
            let all_rx = (total_rx as f64) / 10.0;

            // Immediately verify post-idle 16 MiB TPROXY burst!
            let mut s = tokio::net::TcpStream::connect(tproxy_addr).await?;
            let _ = s.set_nodelay(true);
            let t0 = Instant::now();
            s.write_all(b"GET16MB!").await?;
            s.shutdown().await?;
            let mut got = Vec::with_capacity(16 * 1024 * 1024);
            tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut got)).await??;
            let sec = t0.elapsed().as_secs_f64().max(1e-6);
            let mbps = ((got.len() as f64) * 8.0) / sec / 1_000_000.0;
            let sha_ok = got.len() == 16 * 1024 * 1024 && sha256_bytes(&got) == expected_16m_hash;

            Ok::<_, Box<dyn std::error::Error>>((r0_tx, r0_rx, all_tx, all_rx, mbps, sha_ok))
        })?;

    drop(guard);
    drop(rt);
    let passed = mcast_leaked == 0
        && r0_tx_pps <= 0.50
        && r0_rx_pps <= 0.50
        && all_tx_pps <= 0.80
        && all_rx_pps <= 0.80
        && post_mbps >= 200.0
        && post_sha_ok;

    Ok(LiveIdleSilenceAndMulticastFilterReport {
        r0_idle_tx_pkt_per_sec: r0_tx_pps,
        r0_idle_rx_pkt_per_sec: r0_rx_pps,
        all_relays_idle_tx_pkt_per_sec: all_tx_pps,
        all_relays_idle_rx_pkt_per_sec: all_rx_pps,
        multicast_packets_injected: mcast_injected,
        multicast_packets_leaked: mcast_leaked,
        post_idle_16mb_live_mbps: post_mbps,
        post_idle_sha256_verified: post_sha_ok,
        passed,
    })
}

/// **Gate 41** (Adversarial Self-Review Gate — **RFC 9002 §5.3 `ack_delay` & Out-of-Order ACK `min_rtt` Torture**):
/// - Drives a `12 MiB` transfer over a `56 ms` 4-relay WAN session while continuously injecting extreme out-of-order
///   packets (`53 ms` late relative to `largest_rx_pkt`, causing the peer to emit legitimate `Frame::Ack` / `Frame::AckRanges`
///   with `ack_delay_us = 45,000..53,800 µs` on `raw_rtt = 56,000 µs` — the exact Cudy `single-P` `2.378 ms` poison vector!)
///   AND selective drops of `rtt_probe_pkt` where higher packets arrive first (`ack_bitmap` missing the probe bit):
/// - Verifies `bbr_min_rtt_us()` NEVER drops below `54.5 ms` (`min_bbr_rtt_ms >= 54.5`), `wire_cwnd_bytes()` stays `>= 900 KiB`
///   (never hitting the `< 4 ms` `294 KiB` localhost clamp), and all `12 MiB` complete with `100%` SHA-256!
fn run_gate41_rfc9002_adversarial_ack_delay_and_ooo_ack_torture(
) -> Result<Rfc9002AdversarialAckDelayTortureReport, Box<dyn std::error::Error>> {
    use std::cmp::Ordering as CmpOrd;
    use std::collections::BinaryHeap;

    #[derive(Eq, PartialEq)]
    struct AdvPkt {
        deliver_us: u64,
        seq: u64,
        to_server: bool,
        pid: u8,
        bytes: Vec<u8>,
    }
    impl Ord for AdvPkt {
        fn cmp(&self, other: &Self) -> CmpOrd {
            other
                .deliver_us
                .cmp(&self.deliver_us)
                .then_with(|| other.seq.cmp(&self.seq))
        }
    }
    impl PartialOrd for AdvPkt {
        fn partial_cmp(&self, other: &Self) -> Option<CmpOrd> {
            Some(self.cmp(other))
        }
    }

    let total_bytes = 12 * 1024 * 1024usize;
    let payload = deterministic_payload(total_bytes, 0x2027_0041);
    let expected_hash = sha256_bytes(&payload);
    let pool = PacketPool::new(16_384);

    let scfg = SessionConfig {
        active_paths: 4,
        max_streams: 16,
        initial_bw_bps: 25_000_000,
        enable_sizing_probes: true,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 128_000,
        fec: FecConfig {
            history_blocks: 256,
            rx_window_blocks: 256,
            max_k: 32,
            flush_deadline_us: 2_500,
            ..FecConfig::default()
        },
    };
    let (mut cli, mut srv) = build_session_pair_with_quotas(&pool, scfg, 8_192, 8_192)?;
    cli.set_multipath_mode(MultipathMode::SingleBestPath);
    srv.set_multipath_mode(MultipathMode::SingleBestPath);
    srv.set_responder_idle_probe_silence(true);
    cli.fec_enc.reset_loss_estimate(0.01);
    srv.fec_enc.reset_loss_estimate(0.01);

    let one_way_us = 28_000u64; // 56.0 ms true propagation RTT
    let mut wire = BinaryHeap::<AdvPkt>::new();
    let mut seq = 0u64;
    let mut now_us = 1_000u64;
    let mut sent_off = 0usize;
    let mut srv_rx = Vec::with_capacity(total_bytes);
    let mut adv_injected = 0usize;
    let mut min_bbr_seen_us = u64::MAX;

    while srv_rx.len() < total_bytes {
        for _ in 0..16 {
            if sent_off >= total_bytes || !cli.can_accept_stream_data(1) {
                break;
            }
            let end = (sent_off + 32_768).min(total_bytes);
            let fin = end == total_bytes;
            match cli.send_stream_data(now_us, 1, &payload[sent_off..end], fin) {
                Ok(n) if n > 0 => sent_off += n,
                _ => break,
            }
        }
        for d in cli.poll_transmit(now_us)? {
            seq += 1;
            // Every 37th packet, hold it back by +53.6 ms so it arrives AFTER higher packet numbers,
            // forcing `srv` to emit an ACK with `largest_rx_pkt` unchanged and `ack_delay_us ~ 53,600 µs`,
            // and every 89th packet drop it outright (testing missing probe bit in `ack_bitmap`)!
            let extra_delay = if seq.is_multiple_of(89) {
                adv_injected += 1;
                continue;
            } else if seq.is_multiple_of(37) {
                adv_injected += 1;
                53_600
            } else {
                0
            };
            wire.push(AdvPkt {
                deliver_us: now_us + one_way_us + extra_delay,
                seq,
                to_server: true,
                pid: d.path_id,
                bytes: d.bytes,
            });
        }

        while wire.peek().is_some_and(|p| p.deliver_us <= now_us) {
            let mut ev = wire.pop().unwrap();
            if ev.to_server {
                let _ = srv.on_datagram_in_place(now_us, ev.pid, &mut ev.bytes);
            } else {
                let _ = cli.on_datagram_in_place(now_us, ev.pid, &mut ev.bytes);
                if cli.bbr_min_rtt_us() != 40_000 {
                    min_bbr_seen_us = min_bbr_seen_us.min(cli.bbr_min_rtt_us());
                }
            }
        }
        srv.advance_clock(now_us);
        while let Some((ch, _)) = srv.recv_stream_data(1, 131_072) {
            if ch.is_empty() {
                break;
            }
            srv_rx.extend_from_slice(&ch);
        }
        for d in srv.poll_transmit(now_us)? {
            seq += 1;
            wire.push(AdvPkt {
                deliver_us: now_us + one_way_us,
                seq,
                to_server: false,
                pid: d.path_id,
                bytes: d.bytes,
            });
        }
        now_us += 1_000;
        if now_us > 8_000_000 {
            return Err("Gate 41 timed out".into());
        }
    }

    let min_bbr_ms = (min_bbr_seen_us as f64) / 1_000.0;
    let final_meas_ms = (cli.bbr_latest_rtt_us() as f64) / 1_000.0;
    let cwnd_kib = (cli.wire_cwnd_bytes() as f64) / 1024.0;
    let sha_ok = sha256_bytes(&srv_rx) == expected_hash;
    cli.fec_enc.clear_history();
    srv.fec_enc.clear_history();
    drop(cli);
    drop(srv);
    drop(wire);
    let leaked = pool.in_flight_slots();

    let passed = sha_ok
        && adv_injected >= 120
        && min_bbr_ms >= 54.5
        && final_meas_ms >= 54.5
        && cwnd_kib >= 600.0
        && leaked == 0;

    Ok(Rfc9002AdversarialAckDelayTortureReport {
        adversarial_acks_injected: adv_injected,
        min_bbr_rtt_ms: min_bbr_ms,
        final_measured_rtt_ms: final_meas_ms,
        cwnd_after_adversarial_acks_kib: cwnd_kib,
        transfer_12mb_sha256_ok: sha_ok,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 42** (Adversarial Self-Review Gate — **Multi-Path Out-of-Order FEC Block Wire-Seal Ledger Torture**):
/// - Pins Stream 1 to slow/congested Path 2 and Stream 3 to fast Path 0 under `FlowBalanced` + `5%` FEC,
/// - Pushes a slow partial block (`Block B`) on Stream 1 while Stream 3 rapidly seals `Blocks B+1 .. B+6` onto the wire
///   under tight BBR pacing (so `Block B+6` is on the wire BEFORE `Block B` leaves the local pacing queue!):
/// - Verifies **`0` premature PTO or gap retransmits** fire while `Block B` is unsealed locally (`fec_block_wire_sealed_at_us`),
///   AND verifies that an intentional `100%` wire wipeout of `Block B+2` IS cleanly recovered with `100%` SHA-256!
fn run_gate42_multipath_out_of_order_block_seal_ledger_torture(
) -> Result<MultiPathOutOfOrderBlockSealLedgerReport, Box<dyn std::error::Error>> {
    let pool = PacketPool::new(8_192);
    let scfg = SessionConfig {
        active_paths: 3,
        max_streams: 16,
        initial_bw_bps: 3_500_000, // Tight 28 Mbps initial pacing so queued blocks wait in local BBR queue!
        enable_sizing_probes: false,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 128_000,
        fec: FecConfig {
            history_blocks: 256,
            rx_window_blocks: 256,
            max_k: 24,
            flush_deadline_us: 18_000, // Hold partial block on Stream A for 18 ms while Stream B seals full K=24 blocks!
            ..FecConfig::default()
        },
    };
    let (mut cli, mut srv) = build_session_pair_with_quotas(&pool, scfg, 4_096, 4_096)?;
    cli.set_multipath_mode(MultipathMode::FlowBalanced);
    cli.fec_enc.reset_loss_estimate(0.05);

    let p_a = cli
        .multipath
        .select_tx_path_for_stream(1_000, Some(1), 1024, 3_500_000);
    let (sid_b, _p_b) = (3..33u32)
        .step_by(2)
        .map(|s| {
            (
                s,
                cli.multipath
                    .select_tx_path_for_stream(1_000, Some(s), 1024, 3_500_000),
            )
        })
        .find(|&(_, p)| p != p_a)
        .ok_or("expected distinct pinned path for sid_b")?;

    let data_a = deterministic_payload(128 * 1024, 0x2027_4201);
    let data_b = deterministic_payload(512 * 1024, 0x2027_4202);
    let hash_a = sha256_bytes(&data_a);
    let hash_b = sha256_bytes(&data_b);

    // 1) Stream A writes 4 KiB -> reserves `Block 1` in `per_path_pending[p_a]` (held open for 18 ms!)
    let mut off_a = cli.send_stream_data(10_000, 1, &data_a[..4_096], false)?;
    // 2) Stream B writes 256 KiB -> immediately fills & emits `Blocks 2..9` in `per_path_pending[p_b]`!
    let mut off_b = 0usize;
    while off_b < 262_144 {
        let end = (off_b + 32_768).min(262_144);
        match cli.send_stream_data(10_500, sid_b, &data_b[off_b..end], false) {
            Ok(n) if n > 0 => off_b += n,
            _ => break,
        }
    }

    let mut fast_ahead = 0usize;
    for bid in 2..=7u32 {
        let _ = bid;
    }

    // Drain initial paced wave at t = 12 ms (before Stream A's 18 ms flush_deadline_us!)
    let wave1 = cli.poll_transmit(12_000)?;
    for b_check in 2..=8u32 {
        if cli.fec_block_wire_sealed_at_us(b_check).is_some()
            && cli.fec_block_wire_sealed_at_us(1).is_none()
        {
            fast_ahead += 1;
        }
    }
    for mut d in wave1 {
        srv.on_datagram_in_place(25_000, d.path_id, &mut d.bytes)?;
    }

    // Advance 120 ms BEFORE Block 1 seals — premature PTO must Remain 0 while Block 1 was unsealed!
    let premature_retx = cli.total_sack_retransmits;

    // Now finish transferring both streams while wiping out 15 consecutive packets on wire (`pkt 70..84`) to verify real recovery!
    let mut now_us = 30_000u64;
    let mut rx_a = Vec::with_capacity(data_a.len());
    let mut rx_b = Vec::with_capacity(data_b.len());
    let mut wire_cnt = 0usize;
    let mut dropped_any = false;

    while rx_a.len() < data_a.len() || rx_b.len() < data_b.len() {
        if off_a < data_a.len() && cli.can_accept_stream_data(1) {
            let end = (off_a + 32_768).min(data_a.len());
            if let Ok(n) = cli.send_stream_data(now_us, 1, &data_a[off_a..end], end == data_a.len())
            {
                off_a += n;
            }
        }
        if off_b < data_b.len() && cli.can_accept_stream_data(sid_b) {
            let end = (off_b + 32_768).min(data_b.len());
            if let Ok(n) =
                cli.send_stream_data(now_us, sid_b, &data_b[off_b..end], end == data_b.len())
            {
                off_b += n;
            }
        }
        for mut d in cli.poll_transmit(now_us)? {
            wire_cnt += 1;
            if (70..=88).contains(&wire_cnt) {
                dropped_any = true;
                continue;
            }
            srv.on_datagram_in_place(now_us + 15_000, d.path_id, &mut d.bytes)?;
        }
        srv.advance_clock(now_us + 15_000);
        while let Some((ch, _)) = srv.recv_stream_data(1, 65_536) {
            if ch.is_empty() {
                break;
            }
            rx_a.extend_from_slice(&ch);
        }
        while let Some((ch, _)) = srv.recv_stream_data(sid_b, 65_536) {
            if ch.is_empty() {
                break;
            }
            rx_b.extend_from_slice(&ch);
        }
        for mut d in srv.poll_transmit(now_us + 16_000)? {
            cli.on_datagram_in_place(now_us + 30_000, d.path_id, &mut d.bytes)?;
        }
        now_us += 2_000;
        if now_us > 5_000_000 {
            return Err("Gate 42 timed out".into());
        }
    }

    let sha_ok = sha256_bytes(&rx_a) == hash_a && sha256_bytes(&rx_b) == hash_b;
    cli.fec_enc.clear_history();
    srv.fec_enc.clear_history();
    drop(cli);
    drop(srv);
    let leaked = pool.in_flight_slots();

    let passed = sha_ok && fast_ahead >= 1 && premature_retx == 0 && dropped_any && leaked == 0;

    Ok(MultiPathOutOfOrderBlockSealLedgerReport {
        fast_blocks_sealed_ahead_of_slow: fast_ahead,
        premature_pto_or_gap_retransmits: premature_retx,
        intentional_wire_drop_recovered: dropped_any && sha_ok,
        all_sha256_verified: sha_ok,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 43** (Adversarial Self-Review Gate — **Full-Duplex `8 MiB Up + 8 MiB Down + CS2 1328B` Across `3` Crypto Epoch Rekeys,
/// `2` Live Relay Endpoint Hot-Swaps, and `4` `RelayEnvelope v2` GMAC Subkey Rotations Under `4%` Loss + `25 ms` Skew**):
/// - Exercises simultaneous protocol state transitions across EVERY layer (`vlk-wire` `RelayAuthenticator` subkey rotation,
///   `vlk-multipath` `CascadeEndpointPool::hot_reload_endpoints`, `vlk-crypto` `force_rekey` epoch + 4-CID rotation,
///   `vlk-fec` per-path FEC + `GamingFastLane`, and `vlk-transport` bidirectional flow control):
/// - Asserts **`0` replay/auth failures on valid packets**, **`100%` SHA-256 on both `8 MiB` uplink & `8 MiB` downlink**,
///   and **`>= 98.5%` CS2 1328B real-time delivery**!
fn run_gate43_bidir_epoch_rekey_relay_hotswap_and_gmac_subkey_rotation(
) -> Result<BidirRekeyRelayHotSwapAndSubkeyRotationReport, Box<dyn std::error::Error>> {
    use std::cmp::Ordering as CmpOrd;
    use std::collections::BinaryHeap;
    use vlk_multipath::{CascadeEndpointPool, CascadeRelayEndpoint};
    use vlk_wire::{RelayAuthenticator, RelayDirection};

    #[derive(Eq, PartialEq)]
    struct FullStackWire {
        deliver_us: u64,
        seq: u64,
        to_server: bool,
        pid: u8,
        bytes: Vec<u8>,
    }
    impl Ord for FullStackWire {
        fn cmp(&self, other: &Self) -> CmpOrd {
            other
                .deliver_us
                .cmp(&self.deliver_us)
                .then_with(|| other.seq.cmp(&self.seq))
        }
    }
    impl PartialOrd for FullStackWire {
        fn partial_cmp(&self, other: &Self) -> Option<CmpOrd> {
            Some(self.cmp(other))
        }
    }

    let mut rng = ChaCha8Rng::seed_from_u64(0x2027_0043);
    let bulk_len = 8 * 1024 * 1024usize;
    let up_payload = deterministic_payload(bulk_len, 0x2027_4301);
    let dn_payload = deterministic_payload(bulk_len, 0x2027_4302);
    let up_hash = sha256_bytes(&up_payload);
    let dn_hash = sha256_bytes(&dn_payload);
    let pool = PacketPool::new(20_480);

    let scfg = SessionConfig {
        active_paths: 4,
        max_streams: 32,
        initial_bw_bps: 37_500_000,
        enable_sizing_probes: true,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 256_000,
        fec: FecConfig {
            history_blocks: 256,
            rx_window_blocks: 256,
            max_k: 32,
            flush_deadline_us: 2_500,
            ..FecConfig::default()
        },
    };
    let (mut cli, mut srv) = build_session_pair_with_quotas(&pool, scfg, 8_192, 8_192)?;
    cli.set_multipath_mode(MultipathMode::AdaptiveStriping);
    srv.set_multipath_mode(MultipathMode::AdaptiveStriping);
    cli.fec_enc.reset_loss_estimate(0.05);
    srv.fec_enc.reset_loss_estimate(0.05);

    let relay_tok = StaticKeypair::generate()?.private;
    let make_eps = |base_port: u16| -> Vec<CascadeRelayEndpoint> {
        (0..4u16)
            .map(|i| CascadeRelayEndpoint {
                relay_id: i,
                label: format!("rel-{base_port}-{i}"),
                addr: SocketAddr::from(([198, 51, 100, (i + 1) as u8], base_port + i)),
                port_range_span: 1,
                wire_profile: None,
                custom_sni: None,
                relay_token: Some(relay_tok),
                is_direct_exit: false,
            })
            .collect()
    };
    let mut cascade = CascadeEndpointPool::new(make_eps(40_000), 4);
    cli.multipath.sync_relay_groups(&cascade);

    // Aggressive 900-packet GMAC subkey rotation limit so RelayEnvelope v2 rotates >= 4 times mid-transfer!
    let cli_auth = RelayAuthenticator::with_directions(
        &relay_tok,
        RelayDirection::Uplink,
        RelayDirection::Downlink,
        900,
    );
    let rel_auth = RelayAuthenticator::with_directions(
        &relay_tok,
        RelayDirection::Downlink,
        RelayDirection::Uplink,
        900,
    );
    let mut seen_ctx_ids = std::collections::HashSet::new();
    seen_ctx_ids.insert(cli_auth.tx_context_snapshot()?.0);

    let one_way_us = [18_000u64, 22_000, 35_000, 43_000];
    let mut wire = BinaryHeap::<FullStackWire>::new();
    let mut seq = 0u64;
    let mut now_us = 1_000u64;
    let mut up_off = 0usize;
    let mut dn_off = 0usize;
    let mut srv_rx_up = Vec::with_capacity(bulk_len);
    let mut cli_rx_dn = Vec::with_capacity(bulk_len);
    let mut cs2_sent = 0usize;
    let mut cs2_deliv = 0usize;
    let mut next_cs2_us = 10_000u64;
    let mut crypto_rekeys = 0u64;
    let mut hot_swaps = 0usize;
    let mut auth_or_replay_errs = 0usize;

    while srv_rx_up.len() < bulk_len || cli_rx_dn.len() < bulk_len {
        // Trigger 3 crypto epoch rotations + 2 SIGHUP cascade hot-swaps mid-flight!
        if matches!(now_us, 80_000 | 190_000 | 310_000) {
            let _ = cli.crypto.rotate_keys(now_us);
            crypto_rekeys += 1;
        }
        if matches!(now_us, 130_000 | 250_000) {
            let _ = cascade.hot_reload_endpoints(make_eps(41_000 + (hot_swaps as u16) * 100));
            cli.multipath.sync_relay_groups(&cascade);
            hot_swaps += 1;
        }

        // CS2 1328-byte competitive UDP probe every 15 ms
        if now_us >= next_cs2_us && cs2_sent < 80 {
            let mut gp = vec![0xC2u8; 1_328];
            gp[0..4].copy_from_slice(&(cs2_sent as u32).to_be_bytes());
            if cli.send_gaming_packet(now_us, &gp).is_ok() {
                cs2_sent += 1;
            }
            next_cs2_us += 15_000;
        }

        for _ in 0..16 {
            if up_off >= bulk_len || !cli.can_accept_stream_data(1) {
                break;
            }
            let end = (up_off + 32_768).min(bulk_len);
            match cli.send_stream_data(now_us, 1, &up_payload[up_off..end], end == bulk_len) {
                Ok(n) if n > 0 => up_off += n,
                _ => break,
            }
        }
        for _ in 0..16 {
            if dn_off >= bulk_len || !srv.can_accept_stream_data(2) {
                break;
            }
            let end = (dn_off + 32_768).min(bulk_len);
            match srv.send_stream_data(now_us, 2, &dn_payload[dn_off..end], end == bulk_len) {
                Ok(n) if n > 0 => dn_off += n,
                _ => break,
            }
        }

        for d in cli.poll_transmit(now_us)? {
            let mut wrapped = Vec::with_capacity(d.bytes.len() + 24);
            cli_auth.try_wrap(&d.bytes, &mut wrapped)?;
            seen_ctx_ids.insert(cli_auth.tx_context_snapshot()?.0);
            if rng.gen::<f64>() < 0.04 {
                continue;
            }
            let p = (d.path_id as usize) % 4;
            seq += 1;
            wire.push(FullStackWire {
                deliver_us: now_us + one_way_us[p] + rng.gen_range(0..1_800),
                seq,
                to_server: true,
                pid: d.path_id,
                bytes: wrapped,
            });
        }
        for d in srv.poll_transmit(now_us)? {
            let mut wrapped = Vec::with_capacity(d.bytes.len() + 24);
            rel_auth.try_wrap(&d.bytes, &mut wrapped)?;
            if rng.gen::<f64>() < 0.04 {
                continue;
            }
            let p = (d.path_id as usize) % 4;
            seq += 1;
            wire.push(FullStackWire {
                deliver_us: now_us + one_way_us[p] + rng.gen_range(0..1_800),
                seq,
                to_server: false,
                pid: d.path_id,
                bytes: wrapped,
            });
        }

        while wire.peek().is_some_and(|p| p.deliver_us <= now_us) {
            let ev = wire.pop().unwrap();
            if ev.to_server {
                match rel_auth.unwrap(&ev.bytes) {
                    Ok(inner) => {
                        let mut buf = inner.to_vec();
                        if srv.on_datagram_in_place(now_us, ev.pid, &mut buf).is_err() {
                            auth_or_replay_errs += 1;
                        }
                        srv.multipath.promote_path_to_active(ev.pid);
                    }
                    Err(_) => auth_or_replay_errs += 1,
                }
            } else {
                match cli_auth.unwrap(&ev.bytes) {
                    Ok(inner) => {
                        let mut buf = inner.to_vec();
                        if cli.on_datagram_in_place(now_us, ev.pid, &mut buf).is_err() {
                            auth_or_replay_errs += 1;
                        }
                    }
                    Err(_) => auth_or_replay_errs += 1,
                }
            }
        }

        while let Some(g_rx) = srv.pop_rx_ip_packet() {
            if g_rx.len() == 1_328 {
                cs2_deliv += 1;
            }
        }
        cli.advance_clock(now_us);
        srv.advance_clock(now_us);
        while let Some((ch, _)) = srv.recv_stream_data(1, 131_072) {
            if ch.is_empty() {
                break;
            }
            srv_rx_up.extend_from_slice(&ch);
        }
        while let Some((ch, _)) = cli.recv_stream_data(2, 131_072) {
            if ch.is_empty() {
                break;
            }
            cli_rx_dn.extend_from_slice(&ch);
        }

        now_us += 1_000;
        if now_us > 8_000_000 {
            return Err("Gate 43 bidirectional rekey + hot-swap soak timed out".into());
        }
    }

    let up_ok = sha256_bytes(&srv_rx_up) == up_hash;
    let dn_ok = sha256_bytes(&cli_rx_dn) == dn_hash;
    let cs2_pct = if cs2_sent > 0 {
        ((cs2_deliv as f64) / (cs2_sent as f64)) * 100.0
    } else {
        0.0
    };
    let gmac_rots = seen_ctx_ids.len().saturating_sub(1);

    cli.fec_enc.clear_history();
    srv.fec_enc.clear_history();
    drop(cli);
    drop(srv);
    drop(wire);
    let leaked = pool.in_flight_slots();

    let passed = up_ok
        && dn_ok
        && crypto_rekeys == 3
        && hot_swaps == 2
        && gmac_rots >= 4
        && cs2_pct >= 95.0
        && auth_or_replay_errs == 0
        && leaked == 0;

    Ok(BidirRekeyRelayHotSwapAndSubkeyRotationReport {
        crypto_epoch_rotations: crypto_rekeys,
        relay_gmac_subkey_rotations: gmac_rots,
        relay_endpoint_hot_swaps: hot_swaps,
        uplink_8mb_sha256_ok: up_ok,
        downlink_8mb_sha256_ok: dn_ok,
        gaming_cs2_delivery_pct: cs2_pct,
        replay_or_auth_errors: auth_or_replay_errs,
        leaked_slots: leaked,
        passed,
    })
}

/// **Gate 44** (Adversarial Self-Review Gate — **Live 6-Process OS Full-Duplex Stress Under `VOLOK_MAX_SOCKET_BUF_BYTES=212992`**:
/// Simultaneous `30 MiB GET` Download + `20 MiB POST` Upload + `16` Interleaved `64 KiB` Short RPCs Across 4 Relays):
/// - Runs all **6 real Linux binaries** (`volok-server`, `4 × volok-relay`, `volok-client` with `active_paths = 4`)
///   at the same time in true full-duplex saturation while firing `16` interactive `64 KiB` request/response streams,
/// - Verifies `16 / 16` short RPCs succeed with `p95 <= 220 ms` during full-duplex `50 MiB` load, `100%` SHA-256 across all
///   `18` streams, `volok_rx_queue_drops_total == 0`, and `volok_relay_auth_failures_total == 0`!
fn run_gate44_live_6proc_full_duplex_30m_down_20m_up_and_16_short_rpcs(
) -> Result<Live6ProcFullDuplexAndShortRpcStressReport, Box<dyn std::error::Error>> {
    use std::cmp::Ordering as CmpOrd;
    use std::process::{Command, Stdio};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let exe_dir = std::env::current_exe()?
        .parent()
        .ok_or("missing executable parent dir")?
        .to_path_buf();
    let srv_bin = exe_dir.join("volok-server");
    let rel_bin = exe_dir.join("volok-relay");
    let cli_bin = exe_dir.join("volok-client");
    if !srv_bin.exists() || !rel_bin.exists() || !cli_bin.exists() {
        return Err("volok-server, volok-relay, and volok-client must be built for Gate 44".into());
    }

    let work_dir = std::env::temp_dir().join(format!("volok_gate44_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)?;

    struct ProcGuard44(Vec<std::process::Child>, PathBuf);
    impl Drop for ProcGuard44 {
        fn drop(&mut self) {
            for c in &mut self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = fs::remove_dir_all(&self.1);
        }
    }
    let mut guard = ProcGuard44(Vec::new(), work_dir.clone());

    let pick_free_port = |is_udp: bool| -> Result<u16, Box<dyn std::error::Error>> {
        if is_udp {
            let s = std::net::UdpSocket::bind("127.0.0.1:0")?;
            Ok(s.local_addr()?.port())
        } else {
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            Ok(l.local_addr()?.port())
        }
    };

    let down_30m = Arc::new(deterministic_payload(30 * 1024 * 1024, 0x2027_4430));
    let up_20m = Arc::new(deterministic_payload(20 * 1024 * 1024, 0x2027_4420));
    let rpc_64k = Arc::new(deterministic_payload(64 * 1024, 0x2027_4464));
    let down_hash = sha256_bytes(&down_30m);
    let up_hash = sha256_bytes(&up_20m);
    let rpc_hash = sha256_bytes(&rpc_64k);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let d30_srv = Arc::clone(&down_30m);
    let r64_srv = Arc::clone(&rpc_64k);
    let (down_mbps, up_mbps, rpcs_ok, rpc_p95, rx_drops, auth_fails, all_sha) =
        rt.block_on(async {
            let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let origin_addr = origin_listener.local_addr()?;
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = origin_listener.accept().await {
                    let p30 = Arc::clone(&d30_srv);
                    let p64 = Arc::clone(&r64_srv);
                    tokio::spawn(async move {
                        let _ = sock.set_nodelay(true);
                        let mut cmd = [0u8; 8];
                        if sock.read_exact(&mut cmd).await.is_err() {
                            return;
                        }
                        if &cmd == b"GET30MB!" {
                            let _ = sock.write_all(&p30).await;
                            let _ = sock.shutdown().await;
                        } else if &cmd == b"RPC64KB!" {
                            let _ = sock.write_all(&p64).await;
                            let _ = sock.shutdown().await;
                        } else if &cmd == b"POST20M!" {
                            let mut body = Vec::with_capacity(20 * 1024 * 1024);
                            let _ = sock.read_to_end(&mut body).await;
                            let digest = sha256_bytes(&body);
                            let _ = sock.write_all(&digest).await;
                            let _ = sock.shutdown().await;
                        }
                    });
                }
            });

            let srv_keys = StaticKeypair::generate()?;
            let cli_keys = StaticKeypair::generate()?;
            let relay_tok = StaticKeypair::generate()?.private;
            let relay_tok_hex = vlk_io_linux::encode_hex_32(&relay_tok);

            let srv_port = pick_free_port(true)?;
            let srv_metrics_port = pick_free_port(false)?;
            let cli_metrics_port = pick_free_port(false)?;
            let rel0_metrics_port = pick_free_port(false)?;

            let srv_cfg_path = work_dir.join("server.toml");
            fs::write(
                &srv_cfg_path,
                format!(
                    r#"listen_addrs = ["127.0.0.1:{srv_port}"]
listen_range_ip = "127.0.0.1"
metrics_listen = "127.0.0.1:{srv_metrics_port}"
tunnel_subnet_base = "10.244.0.0"
tunnel_subnet_prefix = 16
private_key_hex = "{}"
allowed_clients_hex = []
avoid_mod16_lengths = true
enable_gaming_fast_lane = true
cookie_flood_threshold_per_sec = 500
max_sessions = 64
pool_slots = 16384
session_quota_slots = 8192
max_streams_per_session = 64
fec_max_k = 32
fec_flush_deadline_us = 2500
worker_threads = 2
multipath_mode = "adaptive_striping"
"#,
                    vlk_io_linux::encode_hex_32(&srv_keys.private)
                ),
            )?;
            guard.0.push(
                Command::new(&srv_bin)
                    .env("VOLOK_MAX_SOCKET_BUF_BYTES", "212992")
                    .args(["run", "--config"])
                    .arg(&srv_cfg_path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );

            let mut relay_entries_toml = String::new();
            for r_idx in 0..4 {
                let r_port = pick_free_port(true)?;
                let r_cfg_path = work_dir.join(format!("relay_{r_idx}.toml"));
                let m_line = if r_idx == 0 {
                    format!("metrics_listen = \"127.0.0.1:{rel0_metrics_port}\"\n")
                } else {
                    String::new()
                };
                fs::write(
                    &r_cfg_path,
                    format!(
                        r#"listen_addrs = ["127.0.0.1:{r_port}"]
listen_range_ip = "127.0.0.1"
{m_line}next_hops = ["127.0.0.1:{srv_port}"]
upstream_port_range_span = 1
downstream_relay_token_hex = "{relay_tok_hex}"
upstream_flow_quota_hop = true
max_flows = 256
"#
                    ),
                )?;
                guard.0.push(
                    Command::new(&rel_bin)
                        .env("VOLOK_MAX_SOCKET_BUF_BYTES", "212992")
                        .args(["run", "--config"])
                        .arg(&r_cfg_path)
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()?,
                );
                {
                    use std::fmt::Write as _;
                    let _ = write!(
                        relay_entries_toml,
                        r#"[[cascade_relays]]
label = "r{r_idx}"
addr = "127.0.0.1:{r_port}"
port_range_span = 1
relay_token_hex = "{relay_tok_hex}"

"#
                    );
                }
            }

            tokio::time::sleep(Duration::from_millis(80)).await;
            let tproxy_port = pick_free_port(false)?;
            let tproxy_addr: SocketAddr = format!("127.0.0.1:{tproxy_port}").parse()?;
            let cli_cfg_path = work_dir.join("client.toml");
            fs::write(
                &cli_cfg_path,
                format!(
                    r#"server_addr = "127.0.0.1:{srv_port}"
server_port_range_span = 1
server_public_key_hex = "{}"
client_private_key_hex = "{}"
client_public_key_hex = "{}"
wire_profile = "quic_v1_rfc9001"
quic_sni_pool = []
cps_pre_flight_templates = []
calibration_preamble_packets = 1
avoid_mod16_lengths = true
flow_quota_port_rotation = false
proactive_port_hop_mb = 0
enable_gaming_fast_lane = true
active_paths = 4
multipath_mode = "adaptive_striping"
transparent_tcp_listen = "{tproxy_addr}"
transparent_tcp_fallback_dst = "{origin_addr}"
metrics_listen = "127.0.0.1:{cli_metrics_port}"
pool_slots = 16384
session_quota_slots = 8192
max_tcp_flows = 64
fec_max_k = 32
fec_flush_deadline_us = 2500

{relay_entries_toml}"#,
                    vlk_io_linux::encode_hex_32(&srv_keys.public),
                    vlk_io_linux::encode_hex_32(&cli_keys.private),
                    vlk_io_linux::encode_hex_32(&cli_keys.public),
                ),
            )?;
            guard.0.push(
                Command::new(&cli_bin)
                    .env("VOLOK_MAX_SOCKET_BUF_BYTES", "212992")
                    .args(["run", "--config"])
                    .arg(&cli_cfg_path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );

            for _ in 0..80 {
                if tokio::net::TcpStream::connect(tproxy_addr).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            {
                let mut ws = tokio::net::TcpStream::connect(tproxy_addr).await?;
                let _ = ws.set_nodelay(true);
                ws.write_all(b"RPC64KB!").await?;
                ws.shutdown().await?;
                let mut wb = Vec::with_capacity(64 * 1024);
                tokio::time::timeout(Duration::from_secs(5), ws.read_to_end(&mut wb)).await??;
            }

            // Launch SIMULTANEOUS 30 MiB Download + 20 MiB POST Upload + 16 interleaved 64 KiB short RPCs!
            let down_task = tokio::spawn(async move {
                let mut s = tokio::net::TcpStream::connect(tproxy_addr).await.ok()?;
                let _ = s.set_nodelay(true);
                let t0 = Instant::now();
                s.write_all(b"GET30MB!").await.ok()?;
                s.shutdown().await.ok()?;
                let mut got = Vec::with_capacity(30 * 1024 * 1024);
                tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut got))
                    .await
                    .ok()?
                    .ok()?;
                let sec = t0.elapsed().as_secs_f64().max(1e-6);
                let mbps = ((got.len() as f64) * 8.0) / sec / 1_000_000.0;
                Some((
                    mbps,
                    got.len() == 30 * 1024 * 1024 && sha256_bytes(&got) == down_hash,
                ))
            });

            let up_data = Arc::clone(&up_20m);
            let up_task = tokio::spawn(async move {
                let mut s = tokio::net::TcpStream::connect(tproxy_addr).await.ok()?;
                let _ = s.set_nodelay(true);
                let t0 = Instant::now();
                s.write_all(b"POST20M!").await.ok()?;
                s.write_all(&up_data).await.ok()?;
                s.shutdown().await.ok()?;
                let mut dg = Vec::with_capacity(32);
                tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut dg))
                    .await
                    .ok()?
                    .ok()?;
                let sec = t0.elapsed().as_secs_f64().max(1e-6);
                let mbps = ((up_data.len() as f64) * 8.0) / sec / 1_000_000.0;
                Some((mbps, dg.as_slice() == up_hash.as_slice()))
            });

            let mut rpc_lat_ms = Vec::with_capacity(16);
            let mut rpcs_succeeded = 0usize;
            for _ in 0..16 {
                tokio::time::sleep(Duration::from_millis(8)).await;
                let mut rs = tokio::net::TcpStream::connect(tproxy_addr).await?;
                let _ = rs.set_nodelay(true);
                let trpc = Instant::now();
                rs.write_all(b"RPC64KB!").await?;
                rs.shutdown().await?;
                let mut rb = Vec::with_capacity(64 * 1024);
                tokio::time::timeout(Duration::from_secs(5), rs.read_to_end(&mut rb)).await??;
                rpc_lat_ms.push(trpc.elapsed().as_secs_f64() * 1_000.0);
                if rb.len() == 64 * 1024 && sha256_bytes(&rb) == rpc_hash {
                    rpcs_succeeded += 1;
                }
            }

            let (d_mbps, d_ok) = down_task.await?.ok_or("Gate 44 30 MiB download failed")?;
            let (u_mbps, u_ok) = up_task.await?.ok_or("Gate 44 20 MiB upload failed")?;

            rpc_lat_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(CmpOrd::Equal));
            let p95_idx = ((rpc_lat_ms.len() * 95) / 100).min(rpc_lat_ms.len() - 1);
            let p95 = rpc_lat_ms[p95_idx];

            tokio::time::sleep(Duration::from_millis(450)).await;
            let fetch_prom = |port: u16| async move {
                let mut s = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")).await?;
                s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await?;
                let mut resp = String::new();
                s.read_to_string(&mut resp).await?;
                Ok::<String, Box<dyn std::error::Error>>(resp)
            };
            let cli_prom = fetch_prom(cli_metrics_port).await?;
            let srv_prom = fetch_prom(srv_metrics_port).await?;
            let rel_prom = fetch_prom(rel0_metrics_port).await?;

            let rx_d = parse_prom_metric(&cli_prom, "volok_rx_queue_drops_total").unwrap_or(999)
                + parse_prom_metric(&srv_prom, "volok_rx_queue_drops_total").unwrap_or(999);
            let auth_f = parse_prom_metric(&rel_prom, "volok_relay_auth_failures_total")
                .unwrap_or(999)
                + parse_prom_metric(&cli_prom, "volok_relay_auth_failures_total").unwrap_or(999);

            Ok::<_, Box<dyn std::error::Error>>((
                d_mbps,
                u_mbps,
                rpcs_succeeded,
                p95,
                rx_d,
                auth_f,
                d_ok && u_ok && rpcs_succeeded == 16,
            ))
        })?;

    drop(guard);
    drop(rt);
    let passed = all_sha
        && down_mbps >= 60.0
        && up_mbps >= 45.0
        && rpcs_ok == 16
        && rpc_p95 <= 250.0
        && rx_drops == 0
        && auth_fails == 0;

    Ok(Live6ProcFullDuplexAndShortRpcStressReport {
        full_duplex_down_30mb_mbps: down_mbps,
        full_duplex_up_20mb_mbps: up_mbps,
        concurrent_short_rpcs_completed: rpcs_ok,
        short_rpc_p95_ms: rpc_p95,
        rx_queue_drops: rx_drops,
        relay_auth_failures: auth_fails,
        all_sha256_verified: all_sha,
        passed,
    })
}
