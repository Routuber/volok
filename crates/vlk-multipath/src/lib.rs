#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Directional `N + 1` multipath scheduler with:
//! - **Dual-Stage Make-Before-Break Port & Server-Port-Range Hopping**:
//!   Defeats both the Stateful CGNAT / Middlebox **`16 KB` / `25-packet` early-flow cutoff** (rotating 5-tuples
//!   proactively at `18..21` packets / `12..14 KB` when early-cutoff rebalancing is enabled) AND steady-state
//!   byte-counter cutoffs (`14..22 MiB`), rotating both client source port and server destination port offset!
//! - **Per-Path Rotating Multi-CDN SNI Failover**: Rotates `sni_generation` automatically on early blackholing.
//! - **Dual-Path Gaming Secondary Selector**: Picks an independent healthy active/warm path for `1+1` gaming parity/clones.
//! - **Randomized Jittered middlebox Sizing Detector** (`1380 B` ceiling on clean links so **CS2 `1300 B` Valve SDR probes**
//!   pass unfragmented, clamping below `1248 B` or `928 B` in `< 1 s` when carrier GTP or middlebox drops mid-size UDP!).
//!
//! Part of **Волок (`volok`)** — engineered by [Routuber.org](https://routuber.org).

use std::collections::BTreeMap;
use vlk_wire::Frame;

pub const ANCHOR_SMALL_PROBE_BYTES: u16 = 400;
pub const REQUIRED_BRACKETED_DROPS: u8 = 4;
/// Default steady-state proactive Make-Before-Break UDP port-hop byte budget (`16 MiB` per 5-tuple).
pub const DEFAULT_PROACTIVE_HOP_BYTES: u64 = 16 * 1024 * 1024;

/// Multipath traffic-distribution discipline (`Volok v0.5`):
/// - `SingleBestPath`: Pins bulk traffic to the single lowest-RTT healthy active relay (`0` inter-relay reordering!).
/// - `FlowBalanced`: Pins each individual `stream_id` (`TCP` flow) consistently to a single healthy active relay
///   weighted by inverse RTT (`0` intra-stream reordering + multi-relay aggregate capacity across parallel flows!).
/// - `AdaptiveStriping`: Earliest-Arrival-Time (`ETT = SRTT/2 + QueuedBytes/PathBW`) scheduler — sends on the single
///   fastest relay until its queue delay exceeds the RTT gap to slower relays, spilling onto secondary relays ONLY when
///   striping provably increases single-flow throughput!
/// - `WeightedRoundRobin`: Packet-level WRR across all active paths (used for rapid 5-tuple flow-quota rotation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MultipathMode {
    SingleBestPath,
    FlowBalanced,
    #[default]
    AdaptiveStriping,
    WeightedRoundRobin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathRole {
    Active,
    Scout,
}

#[derive(Debug, Clone)]
pub struct PathState {
    pub path_id: u8,
    pub role: PathRole,
    pub is_scout: bool,
    pub srtt_us: u64,
    pub min_rtt_us: u64,
    pub has_rtt_sample: bool,
    pub loss_ewma: f64,
    pub tx_packets: u64,
    pub tx_packets_on_port: u64,
    pub tx_bytes_on_port: u64,
    pub proactive_hop_limit_bytes: u64,
    pub proactive_hop_limit_packets: u64,
    pub acked_packets: u64,
    pub lost_probes: u64,
    pub consecutive_probe_losses: u32,
    pub local_port_generation: u32,
    pub remote_port_offset: u16,
    pub relay_group_id: u16,
    pub sni_generation: u32,
    pub est_bw_bps: u64,
    bw_window_start_us: u64,
    bw_window_acked_bytes: u64,
    wrr_credit: f64,
}

impl PathState {
    pub fn new(path_id: u8, role: PathRole) -> Self {
        let stagger_mb = 14 + ((u64::from(path_id) * 3) % 9);
        Self {
            path_id,
            role,
            is_scout: role == PathRole::Scout,
            srtt_us: 40_000,
            min_rtt_us: 40_000,
            has_rtt_sample: false,
            loss_ewma: 0.01,
            tx_packets: 0,
            tx_packets_on_port: 0,
            tx_bytes_on_port: 0,
            proactive_hop_limit_bytes: stagger_mb * 1024 * 1024,
            proactive_hop_limit_packets: u64::MAX,
            acked_packets: 0,
            lost_probes: 0,
            consecutive_probe_losses: 0,
            local_port_generation: 0,
            remote_port_offset: u16::from(path_id),
            relay_group_id: u16::from(path_id),
            sni_generation: 0,
            est_bw_bps: 0,
            bw_window_start_us: 0,
            bw_window_acked_bytes: 0,
            wrr_credit: 0.0,
        }
    }

    #[inline]
    pub fn health_weight(&self) -> f64 {
        if self.consecutive_probe_losses >= 3 {
            return 1e-6 / (f64::from(self.consecutive_probe_losses));
        }
        let survival = (1.0 - self.loss_ewma).clamp(0.02, 1.0);
        let rtt_ms = ((self.srtt_us as f64) / 1000.0).clamp(2.0, 2000.0);
        let penalty = if self.loss_ewma > 0.20 { 0.03 } else { 1.0 };
        (survival * survival * survival * 100.0 * penalty) / rtt_ms
    }
}

pub struct MultipathScheduler {
    paths: Vec<PathState>,
    mode: MultipathMode,
    path_queued_bytes: Vec<u64>,
    last_queue_decay_us: u64,
    pinned_streams: BTreeMap<u32, (u8, u64)>,
    active_k: usize,
    rr_cursor: usize,
    server_port_span: u16,
    pinned_gaming_path: Option<u8>,
    pub scout_promotions: u64,
    pub proactive_port_hops: u64,
    pub sni_rotations: u64,
    pub gaming_route_switches: u64,
}

impl MultipathScheduler {
    pub fn new(active_k: usize) -> Self {
        let k = active_k.clamp(1, 8);
        let total = k + 1;
        let mut paths = Vec::with_capacity(total);
        for i in 0..total {
            let role = if i < k {
                PathRole::Active
            } else {
                PathRole::Scout
            };
            paths.push(PathState::new(i as u8, role));
        }
        let total_n = paths.len();
        Self {
            paths,
            mode: MultipathMode::AdaptiveStriping,
            path_queued_bytes: vec![0u64; total_n],
            last_queue_decay_us: 0,
            pinned_streams: BTreeMap::new(),
            active_k: k,
            rr_cursor: 0,
            server_port_span: 1,
            pinned_gaming_path: Some(0),
            scout_promotions: 0,
            proactive_port_hops: 0,
            sni_rotations: 0,
            gaming_route_switches: 0,
        }
    }

    /// Configures the server destination port range span (`listen_port .. listen_port + span`),
    /// allowing port hops to rotate BOTH client source port AND server destination port!
    pub fn set_server_port_span(&mut self, span: u16) {
        let clean = span.max(1);
        self.server_port_span = clean;
        for (i, p) in self.paths.iter_mut().enumerate() {
            p.remote_port_offset = (i as u16) % clean;
        }
    }

    /// Sets custom per-port proactive Make-Before-Break byte limit.
    /// Disables autonomous sender-initiated 5-tuple port hopping (used on `volok-server` static listeners).
    pub fn disable_proactive_port_hops(&mut self) {
        for p in &mut self.paths {
            p.proactive_hop_limit_bytes = u64::MAX;
            p.proactive_hop_limit_packets = u64::MAX;
        }
    }

    pub fn set_proactive_hop_bytes(&mut self, base_bytes: u64) {
        let clean = base_bytes.max(8_192);
        for (i, p) in self.paths.iter_mut().enumerate() {
            p.proactive_hop_limit_bytes = clean + ((i as u64) * clean / 6);
        }
    }

    /// Enables aggressive proactive CGNAT/middlebox **`16 KB` / `25-packet` connection-freeze rebalancing**:
    /// rotates every 5-tuple proactively before `max_pkts_per_5tuple` (`e.g. 18..20 pkts`) or `max_bytes_per_5tuple` (`~13 KB`)!
    pub fn set_early_cutoff_hop_limits(
        &mut self,
        max_pkts_per_5tuple: u64,
        max_bytes_per_5tuple: u64,
    ) {
        self.mode = MultipathMode::WeightedRoundRobin;
        let pkts = max_pkts_per_5tuple.max(8);
        let bytes = max_bytes_per_5tuple.max(6_144);
        for (i, p) in self.paths.iter_mut().enumerate() {
            // Stagger slightly (`pkts - 2 .. pkts`) so paths never hop simultaneously!
            p.proactive_hop_limit_packets = pkts.saturating_sub((i as u64) % 3).max(6);
            p.proactive_hop_limit_bytes = bytes + ((i as u64) * 512);
        }
    }

    #[inline]
    pub fn paths(&self) -> &[PathState] {
        &self.paths
    }

    #[inline]
    pub fn total_paths(&self) -> usize {
        self.paths.len()
    }

    /// Promotes a `Scout` path to `PathRole::Active` once live client traffic confirms a 4th distinct relay path.
    pub fn promote_path_to_active(&mut self, path_id: u8) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == path_id) {
            if p.role == PathRole::Scout {
                p.role = PathRole::Active;
                p.is_scout = false;
                self.active_k = self
                    .paths
                    .iter()
                    .filter(|ps| ps.role == PathRole::Active)
                    .count()
                    .max(1);
            }
        }
    }

    /// Returns `true` when `path_id` has failed `>= 3` consecutive health probes without any intervening ACK.
    #[inline]
    pub fn is_path_unreachable(&self, path_id: u8) -> bool {
        self.paths
            .iter()
            .any(|p| p.path_id == path_id && p.consecutive_probe_losses >= 3)
    }

    #[inline]
    fn fast_tier_min_rtt_anchor_us(&self) -> Option<u64> {
        let any_measured = self.paths.iter().any(|p| {
            p.role == PathRole::Active
                && p.has_rtt_sample
                && p.loss_ewma < 0.03
                && p.consecutive_probe_losses == 0
        });
        self.paths
            .iter()
            .filter(|p| {
                p.role == PathRole::Active
                    && (!any_measured || p.has_rtt_sample)
                    && p.loss_ewma < 0.03
                    && p.consecutive_probe_losses == 0
            })
            .map(|p| {
                if p.has_rtt_sample {
                    p.min_rtt_us
                } else {
                    p.srtt_us
                }
            })
            .min()
    }

    #[inline]
    fn is_in_fast_tier(p: &PathState, best_min_rtt: Option<u64>) -> bool {
        let Some(anchor) = best_min_rtt else {
            return true;
        };
        let prop_rtt = if p.has_rtt_sample {
            p.min_rtt_us
        } else {
            p.srtt_us
        };
        prop_rtt <= anchor.saturating_add(8_000)
    }

    /// Returns `true` when intra-stream packets are actively striped across 2 or more paths.
    #[inline]
    pub fn is_multi_path_striping_active(&self) -> bool {
        match self.mode {
            MultipathMode::SingleBestPath | MultipathMode::FlowBalanced => false,
            MultipathMode::AdaptiveStriping => {
                let anchor = self.fast_tier_min_rtt_anchor_us();
                let any_reachable = self
                    .paths
                    .iter()
                    .any(|p| p.role == PathRole::Active && p.consecutive_probe_losses < 3);
                self.paths
                    .iter()
                    .filter(|p| {
                        p.role == PathRole::Active
                            && p.loss_ewma < 0.38
                            && (!any_reachable || p.consecutive_probe_losses < 3)
                            && Self::is_in_fast_tier(p, anchor)
                    })
                    .count()
                    >= 2
            }
            MultipathMode::WeightedRoundRobin => {
                self.paths
                    .iter()
                    .filter(|p| {
                        p.role == PathRole::Active
                            && p.loss_ewma < 0.45
                            && p.consecutive_probe_losses < 3
                    })
                    .count()
                    >= 2
            }
        }
    }

    /// Returns `(max_srtt_us - min_srtt_us)` strictly across paths currently eligible to stripe
    /// intra-stream packets in the active `MultipathMode`. Prevents an idle `+30 ms` backup relay
    /// from falsely inflating SACK packet thresholds or BBR RTT when all data stays on the fast tier.
    #[inline]
    pub fn active_rtt_spread_us(&self) -> u64 {
        match self.mode {
            MultipathMode::SingleBestPath | MultipathMode::FlowBalanced => 0,
            MultipathMode::AdaptiveStriping => {
                let anchor = self.fast_tier_min_rtt_anchor_us();
                let any_reachable = self
                    .paths
                    .iter()
                    .any(|p| p.role == PathRole::Active && p.consecutive_probe_losses < 3);
                let mut min_rtt = u64::MAX;
                let mut max_rtt = 0u64;
                let mut count = 0usize;
                for p in &self.paths {
                    if p.role != PathRole::Active || p.loss_ewma >= 0.45 {
                        continue;
                    }
                    if any_reachable && p.consecutive_probe_losses >= 3 {
                        continue;
                    }
                    if !Self::is_in_fast_tier(p, anchor) {
                        continue;
                    }
                    min_rtt = min_rtt.min(p.srtt_us);
                    max_rtt = max_rtt.max(p.srtt_us);
                    count += 1;
                }
                if count <= 1 || max_rtt <= min_rtt {
                    0
                } else {
                    max_rtt - min_rtt
                }
            }
            MultipathMode::WeightedRoundRobin => {
                let mut min_rtt = u64::MAX;
                let mut max_rtt = 0u64;
                let mut count = 0usize;
                for p in &self.paths {
                    if p.role == PathRole::Active
                        && p.loss_ewma < 0.45
                        && p.consecutive_probe_losses < 3
                    {
                        min_rtt = min_rtt.min(p.srtt_us);
                        max_rtt = max_rtt.max(p.srtt_us);
                        count += 1;
                    }
                }
                if count <= 1 || max_rtt <= min_rtt {
                    0
                } else {
                    max_rtt - min_rtt
                }
            }
        }
    }

    /// Returns full RTT spread (`max_srtt - min_srtt`) across all probe-reachable active paths,
    /// used by the receiver's `AdaptiveFecDecoder::reorder_grace_us` regardless of local `MultipathMode`.
    #[inline]
    pub fn max_reachable_rtt_spread_us(&self) -> u64 {
        let mut min_rtt = u64::MAX;
        let mut max_rtt = 0u64;
        let mut count = 0usize;
        for p in &self.paths {
            if p.role == PathRole::Active && p.loss_ewma < 0.45 && p.consecutive_probe_losses < 3 {
                min_rtt = min_rtt.min(p.srtt_us);
                max_rtt = max_rtt.max(p.srtt_us);
                count += 1;
            }
        }
        if count <= 1 || max_rtt <= min_rtt {
            0
        } else {
            max_rtt - min_rtt
        }
    }

    /// Returns maximum `srtt_us` among currently eligible data-carrying active paths (`40_000` fallback).
    #[inline]
    pub fn max_active_srtt_us(&self) -> u64 {
        let anchor = if self.mode == MultipathMode::AdaptiveStriping {
            self.fast_tier_min_rtt_anchor_us()
        } else {
            None
        };
        let any_reachable = self
            .paths
            .iter()
            .any(|p| p.role == PathRole::Active && p.consecutive_probe_losses < 3);
        self.paths
            .iter()
            .filter(|p| {
                p.role == PathRole::Active
                    && (!any_reachable || p.consecutive_probe_losses < 3)
                    && (self.mode != MultipathMode::AdaptiveStriping
                        || Self::is_in_fast_tier(p, anchor))
            })
            .map(|p| p.srtt_us)
            .max()
            .or_else(|| {
                self.paths
                    .iter()
                    .filter(|p| !any_reachable || p.consecutive_probe_losses < 3)
                    .map(|p| p.srtt_us)
                    .max()
            })
            .unwrap_or(40_000)
            .max(1_000)
    }

    #[inline]
    pub fn scout_path_id(&self) -> Option<u8> {
        self.paths
            .iter()
            .find(|p| p.role == PathRole::Scout)
            .map(|p| p.path_id)
    }

    /// Returns destination server port offset (`0 .. server_port_span`) for `path_id`.
    #[inline]
    pub fn remote_port_offset(&self, path_id: u8) -> u16 {
        self.paths
            .iter()
            .find(|p| p.path_id == path_id)
            .map_or(0, |p| p.remote_port_offset)
    }

    #[inline]
    pub fn mode(&self) -> MultipathMode {
        self.mode
    }

    #[inline]
    pub fn set_mode(&mut self, mode: MultipathMode) {
        self.mode = mode;
    }

    /// Updates per-path `loss_ewma` directly from settled data-plane packet outcomes (`Acked` vs `Lost`),
    /// enabling sub-RTT failover away from degraded relays even when small 160B probes pass!
    /// Reverses a prior false `Lost` penalty when a delayed packet on a lower-bandwidth path
    /// subsequently arrives and is genuinely acknowledged (`RFC 9002 §6.2` spurious loss detection).
    #[inline]
    pub fn undo_spurious_data_loss(&mut self, path_id: u8) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == path_id) {
            p.acked_packets += 1;
            if p.consecutive_probe_losses < 3 {
                p.consecutive_probe_losses = 0;
            }
            p.loss_ewma = ((p.loss_ewma - 0.025).max(0.0) * 0.95).clamp(0.0, 0.99);
        }
    }

    pub fn record_data_packet_outcome(&mut self, path_id: u8, delivered: bool) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == path_id) {
            if delivered {
                p.acked_packets += 1;
                if p.consecutive_probe_losses < 3 {
                    p.consecutive_probe_losses = 0;
                }
                p.loss_ewma *= 0.985;
            } else {
                p.loss_ewma = (p.loss_ewma * 0.975 + 0.025).min(0.99);
            }
        }
    }

    /// Updates per-path delivery bandwidth (`est_bw_bps`) from settled acknowledged wire bytes on `path_id`,
    /// allowing `AdaptiveStriping` (`ETT`) to proportion traffic across equal-RTT relays of unequal bandwidth!
    #[inline]
    pub fn record_data_acked_bytes(&mut self, now_us: u64, path_id: u8, acked_wire_bytes: u64) {
        if acked_wire_bytes == 0 {
            return;
        }
        let q_bytes = self
            .paths
            .iter()
            .position(|p| p.path_id == path_id)
            .and_then(|idx| self.path_queued_bytes.get(idx).copied())
            .unwrap_or(0);
        if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == path_id) {
            if p.bw_window_start_us == 0 || now_us.saturating_sub(p.bw_window_start_us) > 250_000 {
                p.bw_window_start_us = now_us;
                p.bw_window_acked_bytes = acked_wire_bytes;
                return;
            }
            p.bw_window_acked_bytes = p.bw_window_acked_bytes.saturating_add(acked_wire_bytes);
            let dt = now_us.saturating_sub(p.bw_window_start_us);
            if dt >= 20_000 && p.bw_window_acked_bytes >= 4_000 {
                let sample_bps =
                    ((u128::from(p.bw_window_acked_bytes) * 1_000_000) / u128::from(dt)) as u64;
                let path_saturated =
                    q_bytes >= 3_072 || p.srtt_us > p.min_rtt_us.saturating_add(8_000);
                p.est_bw_bps = if p.est_bw_bps == 0 {
                    sample_bps
                } else if sample_bps >= p.est_bw_bps {
                    (p.est_bw_bps * 3 + sample_bps * 5) / 8
                } else if path_saturated {
                    (p.est_bw_bps * 5 + sample_bps * 3) / 8
                } else {
                    p.est_bw_bps
                };
                p.bw_window_start_us = now_us;
                p.bw_window_acked_bytes = 0;
            }
        }
    }

    #[inline]
    fn effective_path_bw_bps(&self, idx: usize, total_btl_bw_bps: u64, eligible_cnt: u64) -> u64 {
        let ceiling = total_btl_bw_bps.max(2_500_000);
        let fallback_share = (total_btl_bw_bps / eligible_cnt.max(1)).max(1_250_000);
        let raw = self.paths.get(idx).map_or(0, |p| p.est_bw_bps);
        if raw > 0 {
            raw.clamp(250_000, ceiling)
        } else {
            fallback_share
        }
    }

    /// Returns the observed EWMA packet loss `[0.0 .. 1.0]` for a specific `path_id`,
    /// allowing `TransportSession` to make per-path FEC vs direct-STREAM decisions!
    #[inline]
    pub fn path_srtt_us(&self, path_id: u8) -> u64 {
        self.paths
            .iter()
            .find(|p| p.path_id == path_id)
            .map_or(40_000, |p| p.srtt_us)
    }

    pub fn path_loss_ewma(&self, path_id: u8) -> f64 {
        self.paths
            .iter()
            .find(|p| p.path_id == path_id)
            .map_or(0.0, |p| p.loss_ewma)
    }

    /// Drains virtual per-path queued byte estimators at each path's own measured `est_bw_bps`
    /// (falling back to `total_btl_bw_bps / eligible_paths`) so `AdaptiveStriping` accurately models
    /// relays with identical latency (`SRTT`) and strongly differing bottleneck capacities.
    pub fn decay_path_queues(&mut self, now_us: u64, total_btl_bw_bps: u64) {
        if self.last_queue_decay_us == 0 {
            self.last_queue_decay_us = now_us;
            return;
        }
        let dt_us = now_us.saturating_sub(self.last_queue_decay_us);
        if dt_us == 0 {
            return;
        }
        self.last_queue_decay_us = now_us;
        let anchor = self.fast_tier_min_rtt_anchor_us();
        let eligible_cnt = self
            .paths
            .iter()
            .filter(|p| {
                p.role == PathRole::Active
                    && p.consecutive_probe_losses < 3
                    && p.loss_ewma < 0.40
                    && Self::is_in_fast_tier(p, anchor)
            })
            .count()
            .max(1) as u64;
        for idx in 0..self.path_queued_bytes.len() {
            let path_bw = self.effective_path_bw_bps(idx, total_btl_bw_bps, eligible_cnt);
            let drained = ((u128::from(path_bw) * u128::from(dt_us)) / 1_000_000) as u64;
            self.path_queued_bytes[idx] = self.path_queued_bytes[idx].saturating_sub(drained);
        }
    }

    /// Removes a closed `stream_id`'s pinned path assignment from the `FlowBalanced` table.
    #[inline]
    pub fn unpin_stream(&mut self, stream_id: u32) {
        self.pinned_streams.remove(&stream_id);
    }

    /// Invalidates all `FlowBalanced` stream bindings pointing to `path_id` (e.g. on relay re-home or path failure).
    pub fn invalidate_path_pins(&mut self, path_id: u8) {
        self.pinned_streams
            .retain(|_, &mut (pid, _)| pid != path_id);
    }

    #[inline]
    fn is_path_pin_healthy(&self, path_id: u8) -> bool {
        self.paths.iter().any(|p| {
            p.path_id == path_id
                && p.role == PathRole::Active
                && p.loss_ewma < 0.25
                && p.consecutive_probe_losses < 3
        })
    }

    /// Selects the optimal transmit path for `stream_id` (`None` = control / block packet)
    /// under the configured `MultipathMode`, accounting `est_pkt_bytes` into the chosen path's arrival-time queue.
    pub fn select_tx_path_for_stream(
        &mut self,
        now_us: u64,
        stream_id: Option<u32>,
        est_pkt_bytes: usize,
        total_btl_bw_bps: u64,
    ) -> u8 {
        self.decay_path_queues(now_us, total_btl_bw_bps);
        match self.mode {
            MultipathMode::WeightedRoundRobin => {
                let pid = self.select_tx_path_wrr();
                if let Some(q) = self.path_queued_bytes.get_mut(pid as usize) {
                    *q = q.saturating_add(est_pkt_bytes as u64);
                }
                pid
            }
            MultipathMode::SingleBestPath => {
                let pid = self.select_sticky_best_gaming_path();
                if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == pid) {
                    p.tx_packets += 1;
                }
                if let Some(q) = self.path_queued_bytes.get_mut(pid as usize) {
                    *q = q.saturating_add(est_pkt_bytes as u64);
                }
                pid
            }
            MultipathMode::FlowBalanced => {
                let Some(sid) = stream_id else {
                    let pid = self.select_sticky_best_gaming_path();
                    if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == pid) {
                        p.tx_packets += 1;
                    }
                    return pid;
                };
                // 1. Check persistent stream binding first so RTT fluctuations NEVER reshuffle live TCP flows!
                if let Some(&(existing_pid, _)) = self.pinned_streams.get(&sid) {
                    if self.is_path_pin_healthy(existing_pid) {
                        self.pinned_streams.insert(sid, (existing_pid, now_us));
                        if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == existing_pid) {
                            p.tx_packets += 1;
                        }
                        if let Some(q) = self.path_queued_bytes.get_mut(existing_pid as usize) {
                            *q = q.saturating_add(est_pkt_bytes as u64);
                        }
                        return existing_pid;
                    }
                    self.pinned_streams.remove(&sid);
                }

                // 2. Evict oldest idle bindings if table exceeds 4,096 concurrent tracked flows
                if self.pinned_streams.len() >= 4096 {
                    let cutoff = now_us.saturating_sub(60_000_000);
                    self.pinned_streams.retain(|_, &mut (_, ts)| ts >= cutoff);
                    if self.pinned_streams.len() >= 4096 {
                        if let Some(&first_k) = self.pinned_streams.keys().next() {
                            self.pinned_streams.remove(&first_k);
                        }
                    }
                }

                // 3. Assign new (or failed-over) stream weighted by current path quality (`health_weight`)
                let mut healthy: Vec<(u8, u64)> = Vec::with_capacity(self.paths.len());
                let mut total_weight = 0u64;
                for p in &self.paths {
                    if p.role == PathRole::Active
                        && p.loss_ewma < 0.25
                        && p.consecutive_probe_losses < 3
                    {
                        let w = ((1_000_000.0 * (1.0 - p.loss_ewma))
                            / (p.srtt_us.max(1_000) as f64))
                            .clamp(1.0, 10_000.0) as u64;
                        total_weight += w;
                        healthy.push((p.path_id, total_weight));
                    }
                }
                if healthy.is_empty() || total_weight == 0 {
                    return self.select_tx_path_wrr();
                }
                let hash = u64::from(sid.wrapping_mul(0x9E37_79B1)) % total_weight;
                let chosen_pid = healthy
                    .iter()
                    .find(|&&(_, cum_w)| hash < cum_w)
                    .map_or(healthy[0].0, |&(pid, _)| pid);
                self.pinned_streams.insert(sid, (chosen_pid, now_us));
                if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == chosen_pid) {
                    p.tx_packets += 1;
                }
                if let Some(q) = self.path_queued_bytes.get_mut(chosen_pid as usize) {
                    *q = q.saturating_add(est_pkt_bytes as u64);
                }
                chosen_pid
            }
            MultipathMode::AdaptiveStriping => {
                // Cold-start & shared-bottleneck safe Earliest-Arrival-Time (`ETT`) scheduler:
                // 1) Before active paths have completed their first real RTT probe (`acked_packets == 0`),
                //    pin traffic to the primary healthy path instead of spraying across unmeasured relays.
                // 2) Once RTTs are measured, balance across fast-tier paths (`srtt <= min_healthy_srtt + 8 ms`),
                //    spilling onto slower (`+15..30 ms`) relays ONLY if the fast tier degrades (`loss_ewma >= 0.03`
                //    or `consecutive_probe_losses >= 1`). This prevents single-stream packet reordering and TBF
                //    repair storms when fast and slow relays share a common downstream bottleneck!

                let fast_anchor = self.fast_tier_min_rtt_anchor_us();
                let any_reachable_active = self
                    .paths
                    .iter()
                    .any(|p| p.role == PathRole::Active && p.consecutive_probe_losses < 3);
                let any_healthy_loss = self.paths.iter().any(|p| {
                    p.role == PathRole::Active
                        && p.consecutive_probe_losses < 3
                        && p.loss_ewma < 0.38
                });
                let eligible_cnt = self
                    .paths
                    .iter()
                    .filter(|p| {
                        p.role == PathRole::Active
                            && (!any_reachable_active || p.consecutive_probe_losses < 3)
                            && (!any_healthy_loss || p.loss_ewma < 0.38)
                            && Self::is_in_fast_tier(p, fast_anchor)
                    })
                    .count()
                    .max(1) as u64;

                let mut best_idx: Option<usize> = None;
                let mut best_ett_us = u64::MAX;
                for (idx, p) in self.paths.iter().enumerate() {
                    if p.role != PathRole::Active {
                        continue;
                    }
                    if any_reachable_active && p.consecutive_probe_losses >= 3 {
                        continue;
                    }
                    if any_healthy_loss && p.loss_ewma >= 0.38 {
                        continue;
                    }
                    if !Self::is_in_fast_tier(p, fast_anchor) {
                        continue;
                    }
                    let base_rtt = if p.has_rtt_sample {
                        p.min_rtt_us
                    } else {
                        p.srtt_us
                    };
                    let owd_us =
                        (base_rtt / 2).saturating_add(p.srtt_us.saturating_sub(base_rtt) / 8);
                    let q_bytes = self.path_queued_bytes.get(idx).copied().unwrap_or(0);
                    let path_bw = self.effective_path_bw_bps(idx, total_btl_bw_bps, eligible_cnt);
                    let q_delay_us =
                        ((u128::from(q_bytes) * 1_000_000) / u128::from(path_bw)) as u64;
                    let loss_pen_us = (p.loss_ewma * 120_000.0) as u64
                        + u64::from(p.consecutive_probe_losses) * 45_000;
                    let ett_us = owd_us
                        .saturating_add(q_delay_us)
                        .saturating_add(loss_pen_us);
                    if ett_us < best_ett_us {
                        best_ett_us = ett_us;
                        best_idx = Some(idx);
                    }
                }
                if let Some(chosen) = best_idx {
                    self.paths[chosen].tx_packets += 1;
                    if let Some(q) = self.path_queued_bytes.get_mut(chosen) {
                        *q = q.saturating_add(est_pkt_bytes as u64);
                    }
                    return self.paths[chosen].path_id;
                }
                let pid = self.select_sticky_best_gaming_path();
                if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == pid) {
                    p.tx_packets += 1;
                }
                pid
            }
        }
    }

    /// Mode-aware fallback path selector for control frames and non-stream blocks:
    /// respects `SingleBestPath`, `FlowBalanced`, and `AdaptiveStriping` instead of blindly invoking WRR!
    pub fn select_tx_path(&mut self) -> u8 {
        match self.mode {
            MultipathMode::WeightedRoundRobin => self.select_tx_path_wrr(),
            MultipathMode::SingleBestPath
            | MultipathMode::FlowBalanced
            | MultipathMode::AdaptiveStriping => {
                let pid = self.select_sticky_best_gaming_path();
                if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == pid) {
                    p.tx_packets += 1;
                }
                pid
            }
        }
    }

    pub fn select_tx_path_wrr(&mut self) -> u8 {
        let mut total_w = 0.0;
        let mut best_idx: Option<usize> = None;
        let mut best_credit = f64::NEG_INFINITY;

        for (idx, p) in self.paths.iter_mut().enumerate() {
            if p.role != PathRole::Active {
                continue;
            }
            let w = p.health_weight();
            p.wrr_credit += w;
            total_w += w;
            if p.wrr_credit > best_credit {
                best_credit = p.wrr_credit;
                best_idx = Some(idx);
            }
        }

        if let Some(chosen) = best_idx {
            self.paths[chosen].wrr_credit -= total_w;
            self.paths[chosen].tx_packets += 1;
            return self.paths[chosen].path_id;
        }

        let id = (self.rr_cursor % self.paths.len()) as u8;
        self.rr_cursor = self.rr_cursor.wrapping_add(1);
        id
    }

    /// Selects a distinct healthy path (`!= primary_path`) for `GamingFastLane` `1+1` redundant dual-path cloning
    /// or trailing XOR parity striping, isolating game parity from single-path burst drops!
    /// Sets the physical intermediate relay group ID (`relay_id`) for `path_id` so `GamingFastLane`
    /// `1+1` redundant clones strictly prefer a physically disjoint intermediate relay server!
    pub fn set_path_relay_group(&mut self, path_id: u8, relay_group_id: u16) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == path_id) {
            p.relay_group_id = relay_group_id;
        }
    }

    /// Synchronizes every path's `relay_group_id` from a `CascadeEndpointPool`.
    pub fn sync_relay_groups(&mut self, pool: &CascadeEndpointPool) {
        let count = self.paths.len();
        for idx in 0..count {
            let pid = idx as u8;
            if let Some(ep) = pool.endpoint_for_path(pid) {
                self.set_path_relay_group(pid, ep.relay_id);
            }
        }
    }

    #[inline]
    fn gaming_quality_cost(p: &PathState) -> f64 {
        let unreachable_pen = if p.consecutive_probe_losses >= 3 {
            1_000_000.0 * f64::from(p.consecutive_probe_losses)
        } else {
            0.0
        };
        let survival = (1.0 - p.loss_ewma).clamp(0.05, 1.0);
        let rtt_ms = (p.srtt_us as f64 / 1000.0).clamp(1.0, 2000.0);
        let loss_penalty_ms = p.loss_ewma * 450.0 + f64::from(p.consecutive_probe_losses) * 65.0;
        unreachable_pen + (rtt_ms + loss_penalty_ms) / (survival * survival)
    }

    /// Selects a **single sticky, lowest-RTT / lowest-loss primary route** for `GamingFastLane`
    /// with anti-flap hysteresis, strictly preferring probe-reachable paths (`consecutive_probe_losses < 3`)!
    pub fn select_sticky_best_gaming_path(&mut self) -> u8 {
        let best_candidate = self
            .paths
            .iter()
            .filter(|p| p.role == PathRole::Active && p.consecutive_probe_losses < 3)
            .min_by(|a, b| Self::gaming_quality_cost(a).total_cmp(&Self::gaming_quality_cost(b)))
            .or_else(|| {
                self.paths
                    .iter()
                    .filter(|p| p.consecutive_probe_losses < 3)
                    .min_by(|a, b| {
                        Self::gaming_quality_cost(a).total_cmp(&Self::gaming_quality_cost(b))
                    })
            })
            .or_else(|| {
                self.paths
                    .iter()
                    .filter(|p| p.role == PathRole::Active)
                    .min_by(|a, b| {
                        Self::gaming_quality_cost(a).total_cmp(&Self::gaming_quality_cost(b))
                    })
            })
            .or_else(|| {
                self.paths.iter().min_by(|a, b| {
                    Self::gaming_quality_cost(a).total_cmp(&Self::gaming_quality_cost(b))
                })
            })
            .map(|p| {
                (
                    p.path_id,
                    p.srtt_us,
                    p.loss_ewma,
                    Self::gaming_quality_cost(p),
                )
            });

        let Some((best_id, best_rtt, best_loss, best_cost)) = best_candidate else {
            return 0;
        };

        if let Some(cur_id) = self.pinned_gaming_path {
            if let Some(cur) = self.paths.iter().find(|p| p.path_id == cur_id) {
                let cur_healthy = cur.role == PathRole::Active
                    && cur.loss_ewma < 0.08
                    && cur.consecutive_probe_losses < 2;
                if cur_healthy {
                    let cur_cost = Self::gaming_quality_cost(cur);
                    let materially_faster = best_id != cur_id
                        && best_loss < 0.05
                        && best_rtt.saturating_add(5_000) < cur.srtt_us
                        && best_cost < cur_cost * 0.85;
                    if !materially_faster {
                        return cur_id;
                    }
                }
            }
        }

        if self.pinned_gaming_path != Some(best_id) {
            self.pinned_gaming_path = Some(best_id);
            self.gaming_route_switches += 1;
        }
        best_id
    }

    /// Selects a reachable path for ARQ/PTO gap retransmission: uses the primary best path on the
    /// first attempt, and rotates across all surviving probe-reachable (`consecutive_probe_losses < 3`)
    /// paths on subsequent retries (`attempt >= 2`) so an unprobed blackhole never stalls tail recovery.
    pub fn select_healthy_retransmit_path_for_stream(
        &mut self,
        now_us: u64,
        stream_id: Option<u32>,
        attempt: u32,
        est_pkt_bytes: usize,
        total_btl_bw_bps: u64,
    ) -> u8 {
        if attempt <= 1
            && matches!(
                self.mode,
                MultipathMode::FlowBalanced | MultipathMode::SingleBestPath
            )
        {
            return self.select_tx_path_for_stream(
                now_us,
                stream_id,
                est_pkt_bytes,
                total_btl_bw_bps,
            );
        }
        self.select_healthy_retransmit_path(attempt)
    }

    pub fn select_healthy_retransmit_path(&mut self, attempt: u32) -> u8 {
        if attempt <= 1 {
            return self.select_tx_path();
        }
        let reachable: Vec<u8> = self
            .paths
            .iter()
            .filter(|p| p.role == PathRole::Active && p.consecutive_probe_losses < 3)
            .map(|p| p.path_id)
            .collect();
        if !reachable.is_empty() {
            let pid = reachable[(attempt as usize) % reachable.len()];
            if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == pid) {
                p.tx_packets += 1;
            }
            return pid;
        }
        let any_reach: Vec<u8> = self
            .paths
            .iter()
            .filter(|p| p.consecutive_probe_losses < 3)
            .map(|p| p.path_id)
            .collect();
        if !any_reach.is_empty() {
            let pid = any_reach[(attempt as usize) % any_reach.len()];
            if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == pid) {
                p.tx_packets += 1;
            }
            return pid;
        }
        self.select_tx_path()
    }

    /// Selects the second-best route (strictly preferring an `Active` path on a **physically distinct
    /// intermediate relay IP**) for `1+1` duplicate game-packet racing (`First-Arrival Wins`).
    /// Because `GamingFecRx` suppresses the slower duplicate via its 4096-packet ring, sending `1+1` clones
    /// on the backup route adds **0.0 ms jitter** when the primary route delivers, while providing
    /// **0-ms-wait failover** the instant a packet drops on the primary route!
    pub fn select_secondary_gaming_path(&self, primary_path: u8) -> Option<u8> {
        let pri_group = self
            .paths
            .iter()
            .find(|p| p.path_id == primary_path)
            .map(|p| p.relay_group_id);

        if let Some(pg) = pri_group {
            // 1st choice: Active path on a distinct physical intermediate relay with lowest gaming cost
            if let Some(distinct_active) = self
                .paths
                .iter()
                .filter(|p| {
                    p.role == PathRole::Active
                        && p.path_id != primary_path
                        && p.relay_group_id != pg
                        && p.loss_ewma < 0.30
                })
                .min_by(|a, b| {
                    Self::gaming_quality_cost(a).total_cmp(&Self::gaming_quality_cost(b))
                })
            {
                return Some(distinct_active.path_id);
            }
            // 2nd choice: Warm Scout path on a distinct physical intermediate relay
            if let Some(distinct_any) = self
                .paths
                .iter()
                .filter(|p| {
                    p.path_id != primary_path && p.relay_group_id != pg && p.loss_ewma < 0.30
                })
                .min_by(|a, b| {
                    Self::gaming_quality_cost(a).total_cmp(&Self::gaming_quality_cost(b))
                })
            {
                return Some(distinct_any.path_id);
            }
        }

        // 3rd choice: Best remaining Active socket first (up to 65% loss so 1+1 redundancy never shuts off under heavy radio loss!), then Scout fallback
        if let Some(active_sec) = self
            .paths
            .iter()
            .filter(|p| {
                p.role == PathRole::Active && p.path_id != primary_path && p.loss_ewma < 0.30
            })
            .min_by(|a, b| Self::gaming_quality_cost(a).total_cmp(&Self::gaming_quality_cost(b)))
        {
            return Some(active_sec.path_id);
        }
        self.paths
            .iter()
            .filter(|p| p.path_id != primary_path && p.loss_ewma < 0.30)
            .min_by(|a, b| Self::gaming_quality_cost(a).total_cmp(&Self::gaming_quality_cost(b)))
            .map(|p| p.path_id)
    }

    /// Selects a third independent route (`!= primary_path && != secondary_path`) for trailing
    /// sliding-window XOR micro-parity when 3+ paths/relays exist, so a game tick survives even
    /// a simultaneous dual-relay drop while primary ticks stay 100% pinned to the fastest route!
    pub fn select_tertiary_gaming_path(&self, primary_path: u8, secondary_path: u8) -> Option<u8> {
        self.paths
            .iter()
            .filter(|p| {
                p.role == PathRole::Active
                    && p.path_id != primary_path
                    && p.path_id != secondary_path
                    && p.loss_ewma < 0.35
            })
            .min_by(|a, b| Self::gaming_quality_cost(a).total_cmp(&Self::gaming_quality_cost(b)))
            .or_else(|| {
                self.paths
                    .iter()
                    .filter(|p| {
                        p.path_id != primary_path
                            && p.path_id != secondary_path
                            && p.loss_ewma < 0.30
                    })
                    .min_by(|a, b| {
                        Self::gaming_quality_cost(a).total_cmp(&Self::gaming_quality_cost(b))
                    })
            })
            .map(|p| p.path_id)
    }

    /// Accounts outbound wire packet & bytes on `path_id` and executes a zero-loss **Make-Before-Break Port Hop**
    /// (rotating client port, server port offset, and SNI generation) before stateful middlebox byte/packet counters freeze the 5-tuple!
    pub fn record_tx_wire_bytes(&mut self, path_id: u8, wire_bytes: usize) -> bool {
        let mut trigger_idx = None;
        if let Some((idx, p)) = self
            .paths
            .iter_mut()
            .enumerate()
            .find(|(_, p)| p.path_id == path_id)
        {
            p.tx_bytes_on_port += wire_bytes as u64;
            p.tx_packets_on_port += 1;
            if p.role == PathRole::Active
                && (p.tx_bytes_on_port >= p.proactive_hop_limit_bytes
                    || p.tx_packets_on_port >= p.proactive_hop_limit_packets)
            {
                trigger_idx = Some(idx);
            }
        }

        if let Some(old_active_idx) = trigger_idx {
            let span = self.server_port_span;
            if let Some(scout_idx) = self
                .paths
                .iter()
                .position(|p| p.role == PathRole::Scout && p.loss_ewma < 0.25)
            {
                self.paths[scout_idx].role = PathRole::Active;
                self.paths[scout_idx].is_scout = false;
                self.paths[scout_idx].wrr_credit = 0.0;

                let old = &mut self.paths[old_active_idx];
                old.role = PathRole::Scout;
                old.is_scout = true;
                old.wrr_credit = 0.0;
                old.tx_bytes_on_port = 0;
                old.tx_packets_on_port = 0;
                old.local_port_generation = old.local_port_generation.wrapping_add(1);
                old.remote_port_offset = (old.remote_port_offset.wrapping_add(1)) % span;

                self.proactive_port_hops += 1;
                return true;
            }
            // Fallback in-place 0-RTT rebind even if Scout is currently recovering
            let old = &mut self.paths[old_active_idx];
            old.tx_bytes_on_port = 0;
            old.tx_packets_on_port = 0;
            old.local_port_generation = old.local_port_generation.wrapping_add(1);
            old.remote_port_offset = (old.remote_port_offset.wrapping_add(1)) % span;
            self.proactive_port_hops += 1;
            return true;
        }
        false
    }

    pub fn record_probe_sent(&mut self, path_id: u8) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == path_id) {
            p.tx_packets += 1;
        }
    }

    pub fn on_path_probe_ack(&mut self, path_id: u8, rtt_us: u64) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == path_id) {
            let clamped_rtt = rtt_us.clamp(500, 5_000_000);
            if p.has_rtt_sample {
                p.srtt_us = ((p.srtt_us * 7) + clamped_rtt) / 8;
                p.min_rtt_us = p.min_rtt_us.min(clamped_rtt);
            } else {
                p.has_rtt_sample = true;
                p.srtt_us = clamped_rtt;
                p.min_rtt_us = clamped_rtt;
            }
            if p.consecutive_probe_losses >= 3 {
                // Path just healed from a full outage: drop loss_ewma below the 0.38 exclusion cliff
                // while retaining a cautious 0.16 ETT penalty until data ACKs confirm clean capacity!
                p.loss_ewma = p.loss_ewma.min(0.16);
            } else {
                p.loss_ewma = (p.loss_ewma * 0.86).clamp(0.0, 0.99);
            }
            p.acked_packets += 1;
            p.consecutive_probe_losses = 0;
        }
        self.evaluate_scout_promotion();
    }

    pub fn record_rtt_and_ack(&mut self, path_id: u8, rtt_us: u64, loss_hint: f64) {
        self.on_path_probe_ack(path_id, rtt_us);
        if loss_hint > 0.0 {
            self.update_directional_loss(path_id, loss_hint);
        }
    }

    pub fn on_path_probe_timeout(&mut self, path_id: u8) {
        let span = self.server_port_span;
        let mut rotated_sni = false;
        if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == path_id) {
            p.lost_probes += 1;
            p.consecutive_probe_losses = p.consecutive_probe_losses.saturating_add(1);
            // Rotate port/SNI every `threshold` lost probes WITHOUT zeroing `consecutive_probe_losses`
            // (only an actual received ACK may clear `consecutive_probe_losses`, preventing 100%-dead
            // fast relays from ever masquerading as probe-healthy after 4 timeouts!).
            let threshold = if p.acked_packets < 4 { 2 } else { 4 };
            if p.consecutive_probe_losses >= threshold
                && (p.consecutive_probe_losses - threshold).is_multiple_of(4)
            {
                p.local_port_generation = p.local_port_generation.wrapping_add(1);
                p.remote_port_offset = (p.remote_port_offset.wrapping_add(1)) % span;
                p.sni_generation = p.sni_generation.wrapping_add(1);
                p.tx_bytes_on_port = 0;
                p.tx_packets_on_port = 0;
                rotated_sni = true;
            }
            p.loss_ewma = (p.loss_ewma * 0.78 + 0.22).clamp(0.0, 0.99);
            if p.est_bw_bps > 0 {
                p.est_bw_bps = (p.est_bw_bps * 3 / 4).max(250_000);
            }
        }
        if rotated_sni {
            self.sni_rotations += 1;
        }
        self.evaluate_scout_promotion();
    }

    pub fn record_path_loss(
        &mut self,
        path_id: u8,
        is_probe_timeout: bool,
        loss_sample: Option<f64>,
    ) {
        if is_probe_timeout {
            self.on_path_probe_timeout(path_id);
        }
        if let Some(s) = loss_sample {
            self.update_directional_loss(path_id, s);
        }
    }

    pub fn update_directional_loss(&mut self, path_id: u8, loss_sample: f64) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.path_id == path_id) {
            let s = loss_sample.clamp(0.0, 0.99);
            p.loss_ewma = 0.75 * p.loss_ewma + 0.25 * s;
        }
        self.evaluate_scout_promotion();
    }

    pub fn poll_scout_promotion(&mut self, _now_us: u64) -> bool {
        let before = self.scout_promotions;
        self.evaluate_scout_promotion();
        self.scout_promotions > before
    }

    pub fn evaluate_scout_promotion(&mut self) {
        if self.paths.len() <= self.active_k {
            return;
        }
        let Some(scout_idx) = self.paths.iter().position(|p| p.role == PathRole::Scout) else {
            return;
        };
        let scout_score = self.paths[scout_idx].health_weight();
        let any_active_dead = self
            .paths
            .iter()
            .any(|p| p.role == PathRole::Active && p.consecutive_probe_losses >= 3);
        let scout_ready = self.paths[scout_idx].consecutive_probe_losses == 0
            && ((self.paths[scout_idx].acked_packets >= 2
                && self.paths[scout_idx].loss_ewma < 0.15)
                || (any_active_dead
                    && self.paths[scout_idx].acked_packets >= 1
                    && self.paths[scout_idx].loss_ewma < 0.35));
        if !scout_ready {
            return;
        }

        let mut worst_active_idx: Option<usize> = None;
        let mut worst_score = f64::INFINITY;
        for (idx, p) in self.paths.iter().enumerate() {
            if p.role == PathRole::Active {
                let s = p.health_weight();
                if s < worst_score {
                    worst_score = s;
                    worst_active_idx = Some(idx);
                }
            }
        }

        if let Some(w_idx) = worst_active_idx {
            let scout_prop_rtt = if self.paths[scout_idx].has_rtt_sample {
                self.paths[scout_idx].min_rtt_us
            } else {
                self.paths[scout_idx].srtt_us
            };
            let active_prop_rtt = if self.paths[w_idx].has_rtt_sample {
                self.paths[w_idx].min_rtt_us
            } else {
                self.paths[w_idx].srtt_us
            };
            let recovered_faster_tier = self.paths[scout_idx].acked_packets >= 4
                && self.paths[scout_idx].loss_ewma < 0.04
                && scout_prop_rtt.saturating_add(10_000) < active_prop_rtt;
            if scout_score > worst_score * 1.45
                && (self.paths[w_idx].loss_ewma > 0.12
                    || self.paths[w_idx].consecutive_probe_losses >= 3
                    || recovered_faster_tier)
            {
                self.paths[w_idx].role = PathRole::Scout;
                self.paths[w_idx].is_scout = true;
                self.paths[w_idx].wrr_credit = 0.0;
                self.paths[scout_idx].role = PathRole::Active;
                self.paths[scout_idx].is_scout = false;
                self.paths[scout_idx].wrr_credit = 0.0;
                self.scout_promotions += 1;
            }
        }
    }
}

#[derive(Debug, Clone)]
struct ProbeBurstEntry {
    candidate_size: u16,
    small_before_acked: bool,
    large_a_acked: bool,
    small_after_acked: bool,
    large_b_acked: bool,
    evaluated: bool,
}

/// CPU-immune, randomized jittered middlebox packet-sizing blackhole detector.
/// Starts with a `1380 B` safe ceiling on standard Ethernet/Wi-Fi (so **CS2 `1300 B` UDP SDR probes = `1328 B` IP**
/// pass unfragmented in 1-RTT data frames!) while clamping below `1248 B` or `928 B` in `< 1 s` on GTP/middlebox clamps.
pub struct SizingDetector {
    candidate_sizes: Vec<u16>,
    active_probe_idx: usize,
    next_pair_seq: u32,
    bursts: BTreeMap<u32, ProbeBurstEntry>,
    bracketed_drop_streaks: BTreeMap<u16, u8>,
    verified_passing_sizes: Vec<u16>,
    confirmed_blocked_sizes: Vec<u16>,
    max_safe_udp_payload: u16,
    last_probe_us: u64,
    base_probe_interval_us: u64,
    prng_state: u64,
    pub false_blackhole_triggers: u64,
}

impl Default for SizingDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl SizingDetector {
    pub fn new() -> Self {
        let candidate_sizes = vec![900, 960, 1080, 1200, 1248, 1280, 1380];
        Self {
            candidate_sizes,
            active_probe_idx: 6,
            next_pair_seq: 1,
            bursts: BTreeMap::new(),
            bracketed_drop_streaks: BTreeMap::new(),
            verified_passing_sizes: Vec::new(),
            confirmed_blocked_sizes: Vec::new(),
            max_safe_udp_payload: 1380,
            last_probe_us: 0,
            base_probe_interval_us: 85_000,
            prng_state: 0x766F_6C6F_6B5F_2027,
            false_blackhole_triggers: 0,
        }
    }

    #[inline]
    fn next_rand_u32(&mut self) -> u32 {
        let mut x = self.prng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.prng_state = x;
        (x >> 16) as u32
    }

    #[inline]
    pub fn max_safe_udp_payload(&self) -> u16 {
        self.max_safe_udp_payload
    }

    #[inline]
    pub fn confirmed_blocked_sizes(&self) -> &[u16] {
        &self.confirmed_blocked_sizes
    }

    pub fn is_converged(&self) -> bool {
        let has_suspect = self.candidate_sizes.iter().any(|c| {
            let st = self.bracketed_drop_streaks.get(c).copied().unwrap_or(0);
            st > 0 && st < REQUIRED_BRACKETED_DROPS && !self.confirmed_blocked_sizes.contains(c)
        });
        if has_suspect {
            return false;
        }
        if let Some(&lowest_blocked) = self.confirmed_blocked_sizes.first() {
            self.candidate_sizes
                .iter()
                .rev()
                .copied()
                .find(|&c| c < lowest_blocked)
                .is_none_or(|highest_below| self.verified_passing_sizes.contains(&highest_below))
        } else {
            self.verified_passing_sizes.contains(&1380)
        }
    }

    pub fn poll_interleaved_probes(&mut self, now_us: u64, path_id: u8) -> Vec<(Frame, u16)> {
        let converged = self.is_converged();
        let target_interval = if converged {
            10_000_000
        } else {
            self.base_probe_interval_us
        };

        if self.last_probe_us != 0 && now_us.saturating_sub(self.last_probe_us) < target_interval {
            return Vec::new();
        }
        let allow_retest_blocked = now_us.saturating_sub(self.last_probe_us) >= 10_000_000;

        let mut chosen = self.candidate_sizes.iter().rev().copied().find(|c| {
            let st = self.bracketed_drop_streaks.get(c).copied().unwrap_or(0);
            st > 0 && st < REQUIRED_BRACKETED_DROPS && !self.confirmed_blocked_sizes.contains(c)
        });

        if chosen.is_none() {
            if let Some(&lowest_blocked) = self.confirmed_blocked_sizes.first() {
                chosen = self.candidate_sizes.iter().rev().copied().find(|&c| {
                    c < lowest_blocked
                        && !self.bracketed_drop_streaks.contains_key(&c)
                        && !self.verified_passing_sizes.contains(&c)
                });
            }
        }

        if chosen.is_none() {
            for _ in 0..self.candidate_sizes.len() {
                let cand = self.candidate_sizes[self.active_probe_idx % self.candidate_sizes.len()];
                self.active_probe_idx = (self.active_probe_idx + 1) % self.candidate_sizes.len();
                let above_clamped =
                    !self.confirmed_blocked_sizes.is_empty() && cand >= self.max_safe_udp_payload;
                if (!self.confirmed_blocked_sizes.contains(&cand) && !above_clamped)
                    || allow_retest_blocked
                {
                    chosen = Some(cand);
                    break;
                }
            }
        }

        let Some(cand) = chosen else {
            return Vec::new();
        };
        let jitter_us = u64::from(self.next_rand_u32() % 14_000);
        self.last_probe_us = now_us.saturating_sub(jitter_us);

        let anchor_a = 340 + ((self.next_rand_u32() % 121) as u16);
        let anchor_b = 340 + ((self.next_rand_u32() % 121) as u16);

        let seq_base = self.next_pair_seq;
        self.next_pair_seq = self.next_pair_seq.wrapping_add(2);
        if self.next_pair_seq >= 0x7000_0000 {
            self.next_pair_seq = 1;
        }

        while self.bursts.len() >= 64 {
            if let Some(&oldest) = self.bursts.keys().next() {
                self.bursts.remove(&oldest);
            }
        }
        self.bursts.insert(
            seq_base,
            ProbeBurstEntry {
                candidate_size: cand,
                small_before_acked: false,
                large_a_acked: false,
                small_after_acked: false,
                large_b_acked: false,
                evaluated: false,
            },
        );

        vec![
            (
                Frame::PathProbe {
                    path_id,
                    pair_seq: seq_base,
                    is_large: false,
                    target_wire_size: anchor_a,
                    sent_ts_us: now_us,
                },
                anchor_a,
            ),
            (
                Frame::PathProbe {
                    path_id,
                    pair_seq: seq_base,
                    is_large: true,
                    target_wire_size: cand,
                    sent_ts_us: now_us,
                },
                cand,
            ),
            (
                Frame::PathProbe {
                    path_id,
                    pair_seq: seq_base + 1,
                    is_large: false,
                    target_wire_size: anchor_b,
                    sent_ts_us: now_us,
                },
                anchor_b,
            ),
            (
                Frame::PathProbe {
                    path_id,
                    pair_seq: seq_base + 1,
                    is_large: true,
                    target_wire_size: cand,
                    sent_ts_us: now_us,
                },
                cand,
            ),
        ]
    }

    pub fn on_probe_ack(&mut self, pair_seq: u32, is_large: bool) {
        if pair_seq == 0 || (pair_seq & 0x8000_0000) != 0 {
            return;
        }
        let base_seq = if (pair_seq & 1) == 1 {
            pair_seq
        } else {
            pair_seq.saturating_sub(1)
        };
        let is_second_pair = pair_seq != base_seq;

        let Some(entry) = self.bursts.get_mut(&base_seq) else {
            return;
        };
        let cand = entry.candidate_size;

        if is_large {
            if is_second_pair {
                entry.large_b_acked = true;
            } else {
                entry.large_a_acked = true;
            }
            self.bracketed_drop_streaks.insert(cand, 0);
            if !self.verified_passing_sizes.contains(&cand) {
                self.verified_passing_sizes.push(cand);
            }
            self.confirmed_blocked_sizes.retain(|&s| s != cand);
            self.recompute_safe_ceiling();
            return;
        }

        if is_second_pair {
            entry.small_after_acked = true;
        } else {
            entry.small_before_acked = true;
        }

        if entry.small_before_acked && entry.small_after_acked && !entry.evaluated {
            entry.evaluated = true;
            if !entry.large_a_acked && !entry.large_b_acked {
                self.verified_passing_sizes.retain(|&s| s != cand);
                let streak = self.bracketed_drop_streaks.entry(cand).or_insert(0);
                *streak += 2;
                if *streak >= REQUIRED_BRACKETED_DROPS
                    && !self.confirmed_blocked_sizes.contains(&cand)
                {
                    self.confirmed_blocked_sizes.push(cand);
                    self.confirmed_blocked_sizes.sort_unstable();
                    self.recompute_safe_ceiling();
                }
            }
        }
    }

    fn recompute_safe_ceiling(&mut self) {
        if let Some(&lowest_blocked) = self.confirmed_blocked_sizes.first() {
            self.max_safe_udp_payload = lowest_blocked.saturating_sub(32).max(512);
        } else {
            self.max_safe_udp_payload = 1380;
        }
    }
}

/// Descriptor for an intermediate cascade relay (`volok-relay`) or direct exit target
/// in a parallel **Multi-Relay Fan-In** topology (`N` intermediate IPs -> `1` final `volok-server`).
#[derive(Debug, Clone)]
pub struct CascadeRelayEndpoint {
    pub relay_id: u16,
    pub label: String,
    pub addr: std::net::SocketAddr,
    pub port_range_span: u16,
    pub wire_profile: Option<vlk_wire::WireProfile>,
    pub custom_sni: Option<String>,
    pub relay_token: Option<[u8; 32]>,
    pub is_direct_exit: bool,
}

#[derive(Debug, Clone)]
struct RelayHealthEntry {
    spec: CascadeRelayEndpoint,
    consecutive_failures: u32,
    healthy: bool,
    tx_packets: u64,
    rx_packets: u64,
}

/// Manages parallel binding of `path_id` (`0 .. total_paths`) across multiple physically distinct
/// intermediate relay IPs (`volok-relay`) converging into **one single final `volok-server` session**.
///
/// Key advantages over serial cold-failover (`-next` / single-IP `-paths N`):
/// 1. **Zero Multi-Socket-to-One-IP Fingerprint**: Each path socket talks to a different domestic/transit IP
///    (and optionally uses a different `WireProfile` & Multi-CDN SNI!).
/// 2. **Cross-Relay `1+1` UDP Gaming Redundancy**: `select_distinct_relay_secondary_path` guarantees
///    that `0.00 ms` `GamingFastLane` clones traverse two physically separate intermediate relay servers.
/// 3. **Automatic Dead-Relay Re-Homing**: If one intermediate relay IP is blocked or goes offline,
///    its path slot automatically re-homes onto a surviving healthy relay IP with a fresh port offset.
pub struct CascadeEndpointPool {
    relays: Vec<RelayHealthEntry>,
    path_to_relay_idx: Vec<usize>,
    pub relay_failover_rehomes: u64,
}

impl CascadeEndpointPool {
    pub fn new(endpoints: Vec<CascadeRelayEndpoint>, total_paths: usize) -> Self {
        let count = endpoints.len();
        let relays: Vec<RelayHealthEntry> = endpoints
            .into_iter()
            .map(|spec| RelayHealthEntry {
                spec,
                consecutive_failures: 0,
                healthy: true,
                tx_packets: 0,
                rx_packets: 0,
            })
            .collect();
        let mut path_to_relay_idx = Vec::with_capacity(total_paths.max(1));
        for p in 0..total_paths.max(1) {
            path_to_relay_idx.push(if count > 0 { p % count } else { 0 });
        }
        Self {
            relays,
            path_to_relay_idx,
            relay_failover_rehomes: 0,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.relays.is_empty()
    }

    #[inline]
    pub fn relay_count(&self) -> usize {
        self.relays.len()
    }

    #[inline]
    pub fn healthy_relay_count(&self) -> usize {
        self.relays.iter().filter(|r| r.healthy).count()
    }

    /// Returns the currently assigned `CascadeRelayEndpoint` for `path_id`.
    #[inline]
    pub fn endpoint_for_path(&self, path_id: u8) -> Option<&CascadeRelayEndpoint> {
        if self.relays.is_empty() {
            return None;
        }
        let idx = self
            .path_to_relay_idx
            .get(path_id as usize)
            .copied()
            .unwrap_or(0)
            % self.relays.len();
        Some(&self.relays[idx].spec)
    }

    /// Computes the concrete target `SocketAddr` (`relay_ip : base_port + (offset % span)`) for `path_id`.
    #[inline]
    pub fn target_addr_for_path(
        &self,
        path_id: u8,
        port_offset: u16,
    ) -> Option<std::net::SocketAddr> {
        let ep = self.endpoint_for_path(path_id)?;
        let span = ep.port_range_span.max(1);
        let port = ep.addr.port().saturating_add(port_offset % span);
        Some(std::net::SocketAddr::new(ep.addr.ip(), port))
    }

    pub fn record_tx_on_path(&mut self, path_id: u8) {
        if self.relays.is_empty() {
            return;
        }
        let idx = self
            .path_to_relay_idx
            .get(path_id as usize)
            .copied()
            .unwrap_or(0)
            % self.relays.len();
        self.relays[idx].tx_packets += 1;
    }

    pub fn record_rx_on_path(&mut self, path_id: u8) {
        if self.relays.is_empty() {
            return;
        }
        let idx = self
            .path_to_relay_idx
            .get(path_id as usize)
            .copied()
            .unwrap_or(0)
            % self.relays.len();
        self.relays[idx].rx_packets += 1;
        self.relays[idx].consecutive_failures = 0;
        self.relays[idx].healthy = true;
    }

    /// Records a path timeout on `path_id`; once an intermediate relay hits `max_failures` consecutive
    /// probe timeouts, marks that relay degraded and re-homes `path_id` onto the healthiest distinct relay!
    pub fn on_path_timeout_rehome(&mut self, path_id: u8, max_failures: u32) -> bool {
        if self.relays.len() <= 1 || (path_id as usize) >= self.path_to_relay_idx.len() {
            return false;
        }
        let cur_idx = self.path_to_relay_idx[path_id as usize];
        self.relays[cur_idx].consecutive_failures += 1;
        if self.relays[cur_idx].consecutive_failures < max_failures.max(1) {
            return false;
        }
        self.relays[cur_idx].healthy = false;

        // Pick healthiest alternative relay (preferring one with proven RX packets)
        let alt_idx = self
            .relays
            .iter()
            .enumerate()
            .filter(|(idx, r)| *idx != cur_idx && r.healthy)
            .max_by_key(|(_, r)| (r.rx_packets, u64::MAX - u64::from(r.consecutive_failures)))
            .map(|(idx, _)| idx);

        if let Some(new_idx) = alt_idx {
            self.path_to_relay_idx[path_id as usize] = new_idx;
            self.relay_failover_rehomes += 1;
            return true;
        }
        false
    }

    /// Detects an asymmetric half-dead intermediate relay where uplink packets are sent (`tx_packets >= min_tx`)
    /// while zero downlink packets return (`rx_packets == 0`), re-homing `path_id` onto a bidirectional relay!
    pub fn check_downlink_silence_rehome(&mut self, path_id: u8, min_tx: u64) -> bool {
        if self.relays.len() <= 1 || (path_id as usize) >= self.path_to_relay_idx.len() {
            return false;
        }
        let cur_idx = self.path_to_relay_idx[path_id as usize];
        if self.relays[cur_idx].tx_packets >= min_tx && self.relays[cur_idx].rx_packets == 0 {
            self.relays[cur_idx].consecutive_failures = 99;
            return self.on_path_timeout_rehome(path_id, 1);
        }
        false
    }

    /// Zero-Drop Live Hot-Swap of intermediate cascade relays (`SIGHUP` / dynamic control-plane update):
    /// Replaces the relay list in-place while preserving healthy existing relay health metrics and
    /// immediately re-binding paths whose old relay was removed onto the newly added relays —
    /// **zero session teardown, zero Noise_IK re-handshake, zero broken TCP/UDP flows!**
    pub fn hot_reload_endpoints(&mut self, new_endpoints: Vec<CascadeRelayEndpoint>) -> usize {
        if new_endpoints.is_empty() {
            return 0;
        }
        let mut merged: Vec<RelayHealthEntry> = Vec::with_capacity(new_endpoints.len());
        for spec in new_endpoints {
            if let Some(prev) = self.relays.iter().find(|r| r.spec.addr == spec.addr) {
                merged.push(RelayHealthEntry {
                    spec,
                    consecutive_failures: prev.consecutive_failures,
                    healthy: prev.healthy,
                    tx_packets: prev.tx_packets,
                    rx_packets: prev.rx_packets,
                });
            } else {
                merged.push(RelayHealthEntry {
                    spec,
                    consecutive_failures: 0,
                    healthy: true,
                    tx_packets: 0,
                    rx_packets: 0,
                });
            }
        }

        let mut reassigned = 0usize;
        let new_len = merged.len();
        let mut assigned_counts = vec![0usize; new_len];
        for (p_idx, slot) in self.path_to_relay_idx.iter_mut().enumerate() {
            let prev_addr = self.relays.get(*slot).map(|r| r.spec.addr);
            if let Some(addr) = prev_addr {
                if let Some(kept_idx) = merged.iter().position(|r| r.spec.addr == addr && r.healthy)
                {
                    // Keep existing healthy relay without moving, UNLESS another path already claimed it
                    // and fresh relays are available to restore full cross-relay diversity!
                    if assigned_counts[kept_idx] == 0 || p_idx >= new_len {
                        *slot = kept_idx;
                        assigned_counts[kept_idx] += 1;
                        continue;
                    }
                }
            }
            // Pick least-loaded relay in the new pool
            let target_idx = assigned_counts
                .iter()
                .enumerate()
                .min_by_key(|&(idx, &cnt)| (cnt, (idx + new_len - (p_idx % new_len)) % new_len))
                .map_or(p_idx % new_len, |(idx, _)| idx);
            *slot = target_idx;
            assigned_counts[target_idx] += 1;
            reassigned += 1;
        }
        self.relays = merged;
        self.relay_failover_rehomes += reassigned as u64;
        reassigned
    }

    /// Picks a secondary gaming path for `1+1` redundant cloning that **physically traverses a different
    /// intermediate relay IP** whenever available, falling back to `sched.select_secondary_gaming_path`.
    pub fn select_distinct_relay_secondary_path(
        &self,
        primary_path: u8,
        sched: &MultipathScheduler,
    ) -> Option<u8> {
        if self.relays.len() >= 2 && (primary_path as usize) < self.path_to_relay_idx.len() {
            let pri_relay = self.path_to_relay_idx[primary_path as usize];
            if let Some(best) = sched
                .paths()
                .iter()
                .filter(|p| {
                    p.path_id != primary_path
                        && p.loss_ewma < 0.30
                        && self
                            .path_to_relay_idx
                            .get(p.path_id as usize)
                            .is_some_and(|&r_idx| r_idx != pri_relay && self.relays[r_idx].healthy)
                })
                .max_by(|a, b| a.health_weight().total_cmp(&b.health_weight()))
            {
                return Some(best.path_id);
            }
        }
        sched.select_secondary_gaming_path(primary_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizing_detector_supports_cs2_1380_ceiling_and_clamps_under_midsize_drop() {
        let mut det = SizingDetector::new();
        assert_eq!(det.max_safe_udp_payload(), 1380);

        let mut t_us = 100_000u64;
        let mut seen_anchors = Vec::new();
        for _ in 0..16 {
            t_us += 110_000;
            let burst = det.poll_interleaved_probes(t_us, 0);
            for (frame, wire_size) in burst {
                if wire_size < 500 {
                    seen_anchors.push(wire_size);
                }
                if (950..=1400).contains(&wire_size) {
                    continue;
                }
                if let Frame::PathProbe {
                    pair_seq, is_large, ..
                } = frame
                {
                    det.on_probe_ack(pair_seq, is_large);
                }
            }
        }
        assert!(det.max_safe_udp_payload() < 950);
        assert!(det.is_converged());
        assert!(seen_anchors.windows(2).any(|w| w[0] != w[1]));
        assert_eq!(det.poll_interleaved_probes(t_us + 200_000, 0).len(), 0);
    }

    #[test]
    fn cascade_endpoint_pool_stripes_across_relays_and_rehomes_dead_relay() {
        let eps = vec![
            CascadeRelayEndpoint {
                relay_id: 1,
                label: "msk-selectel".into(),
                addr: "198.51.100.10:4430".parse().unwrap(),
                port_range_span: 8,
                wire_profile: Some(vlk_wire::WireProfile::QuicV1Rfc9001),
                custom_sni: None,
                relay_token: Some([0x11; 32]),
                is_direct_exit: false,
            },
            CascadeRelayEndpoint {
                relay_id: 2,
                label: "spb-yandex".into(),
                addr: "198.51.100.20:4430".parse().unwrap(),
                port_range_span: 8,
                wire_profile: Some(vlk_wire::WireProfile::WebRtcStunDtls),
                custom_sni: None,
                relay_token: Some([0x22; 32]),
                is_direct_exit: false,
            },
            CascadeRelayEndpoint {
                relay_id: 3,
                label: "kz-transit".into(),
                addr: "198.51.100.30:4430".parse().unwrap(),
                port_range_span: 8,
                wire_profile: Some(vlk_wire::WireProfile::UniformEntropy),
                custom_sni: None,
                relay_token: None,
                is_direct_exit: false,
            },
        ];
        let mut pool = CascadeEndpointPool::new(eps, 4);
        let sched = MultipathScheduler::new(3);
        pool.record_rx_on_path(1);
        pool.record_rx_on_path(2);

        // Primary path 0 is on Relay #1 -> secondary gaming path must pick Relay #2 or #3!
        let sec = pool
            .select_distinct_relay_secondary_path(0, &sched)
            .unwrap();
        assert_ne!(
            pool.endpoint_for_path(0).unwrap().addr,
            pool.endpoint_for_path(sec).unwrap().addr
        );

        // Simulate Relay #1 dying after 2 probe timeouts -> path 0 re-homes onto a healthy relay!
        assert!(!pool.on_path_timeout_rehome(0, 2));
        assert!(pool.on_path_timeout_rehome(0, 2));
        assert_ne!(
            pool.endpoint_for_path(0).unwrap().addr,
            "198.51.100.10:4430"
                .parse::<std::net::SocketAddr>()
                .unwrap()
        );
        assert_eq!(pool.relay_failover_rehomes, 1);
    }

    #[test]
    fn flow_quota_25pkt_rotation_switches_client_and_server_ports_and_sni() {
        let mut sched = MultipathScheduler::new(2);
        sched.set_server_port_span(8);
        sched.set_early_cutoff_hop_limits(18, 13_312);
        sched.on_path_probe_ack(2, 20_000);

        let mut hops = 0usize;
        for _ in 0..45 {
            let p = sched.select_tx_path();
            if sched.record_tx_wire_bytes(p, 700) {
                hops += 1;
            }
        }
        assert!(hops >= 2);
        assert!(sched.paths().iter().any(|p| p.remote_port_offset > 0));

        // Blocked SNI early timeout rotates SNI in just 2 failed probes!
        sched.on_path_probe_timeout(0);
        sched.on_path_probe_timeout(0);
        assert!(sched.sni_rotations >= 1);
    }

    #[test]
    fn probe_timeout_preserves_consecutive_losses_and_never_selects_blackholed_fast_relay() {
        let mut m = MultipathScheduler::new(3);
        m.record_rtt_and_ack(0, 30_000, 0.0);
        m.record_rtt_and_ack(1, 30_000, 0.0);
        m.record_rtt_and_ack(2, 90_000, 0.0);
        m.record_rtt_and_ack(3, 90_000, 0.0);

        // Simulate 12 consecutive probe timeouts on BOTH fast relays (Paths 0 & 1)
        for _ in 0..12 {
            m.on_path_probe_timeout(0);
            m.on_path_probe_timeout(1);
        }
        assert!(m.is_path_unreachable(0));
        assert!(m.is_path_unreachable(1));

        // Even if surviving slow Path 2 suffers a heavy TBF tail-drop burst (`loss_ewma -> 0.96`),
        // `select_tx_path()` and `AdaptiveStriping` MUST stay on probe-alive Paths 2/3, NEVER dead Paths 0/1!
        for _ in 0..160 {
            m.record_data_packet_outcome(2, false);
        }
        for step in 0..32u64 {
            let p_ctrl = m.select_tx_path();
            let p_data =
                m.select_tx_path_for_stream(100_000 + step * 1_000, Some(1), 1200, 12_500_000);
            assert!(
                p_ctrl == 2 || p_ctrl == 3,
                "Control/PTO selected blackholed fast relay {p_ctrl}"
            );
            assert!(
                p_data == 2 || p_data == 3,
                "Data selected blackholed fast relay {p_data}"
            );
        }

        // Once Path 0 recovers and answers health probes, it becomes reachable again
        for _ in 0..12 {
            m.on_path_probe_ack(0, 30_000);
        }
        assert!(!m.is_path_unreachable(0));
    }

    #[test]
    fn equal_rtt_heterogeneous_bandwidth_ett_proportions_traffic_by_per_path_rate() {
        let mut m = MultipathScheduler::new(2);
        m.record_rtt_and_ack(0, 30_000, 0.0);
        m.record_rtt_and_ack(1, 30_000, 0.0);

        // Calibrate Path 0 at ~10 MB/s (80 Mbps) and Path 1 at ~1.875 MB/s (15 Mbps)
        m.record_data_acked_bytes(10_000, 0, 1_400);
        m.record_data_acked_bytes(110_000, 0, 1_000_000);
        m.record_data_acked_bytes(10_000, 1, 1_400);
        m.record_data_acked_bytes(110_000, 1, 187_500);

        let mut c0 = 0usize;
        let mut c1 = 0usize;
        let mut now_us = 200_000u64;
        for _ in 0..400 {
            now_us += 100; // ~96 Mbps aggregate demand saturating 80 Mbps Path 0 and spilling onto 15 Mbps Path 1
            let pid = m.select_tx_path_for_stream(now_us, Some(1), 1200, 11_875_000);
            if pid == 0 {
                c0 += 1;
            } else if pid == 1 {
                c1 += 1;
            }
        }
        assert!(
            c0 > c1 * 3 && c1 > 15,
            "Expected ~5:1 split across 80M/15M equal-RTT paths, got c0={c0}, c1={c1}"
        );
    }

    #[test]
    fn flow_balanced_preserves_existing_stream_pins_across_rtt_drift_and_migrates_only_on_failure()
    {
        let mut m = MultipathScheduler::new(3);
        m.set_mode(MultipathMode::FlowBalanced);
        let mut previous: Option<Vec<u8>> = None;
        for tick in 0..10u64 {
            for (i, us) in [60_000 + tick * 2_000, 60_000, 65_000, 120_000]
                .into_iter()
                .enumerate()
            {
                m.record_rtt_and_ack(i as u8, us, 0.0);
            }
            let selected: Vec<u8> = (1..=31u32)
                .step_by(2)
                .map(|sid| {
                    m.select_tx_path_for_stream(120_000 * (tick + 1), Some(sid), 1200, 12_500_000)
                })
                .collect();
            if let Some(ref prev) = previous {
                let changed = prev.iter().zip(&selected).filter(|(a, b)| a != b).count();
                assert_eq!(
                    changed, 0,
                    "Healthy RTT drift on tick {tick} must move 0 existing streams, moved {changed}"
                );
            }
            previous = Some(selected);
        }

        // Now mark Path 0 degraded (3 consecutive probe losses) -> ONLY Path 0 streams migrate to surviving paths 1/2!
        let before_fail = previous.unwrap();
        for _ in 0..3 {
            m.record_path_loss(0, true, None);
        }
        let after_fail: Vec<u8> = (1..=31u32)
            .step_by(2)
            .map(|sid| m.select_tx_path_for_stream(2_000_000, Some(sid), 1200, 12_500_000))
            .collect();
        for (&old_p, &new_p) in before_fail.iter().zip(&after_fail) {
            if old_p == 0 {
                assert_ne!(new_p, 0, "Flows on failed Path 0 must migrate away");
            } else {
                assert_eq!(new_p, old_p, "Flows on healthy Paths 1/2 must stay pinned");
            }
        }
    }
}
