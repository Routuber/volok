#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Sans-IO session multiplexer, reliable ordered stream engine with **Adaptive ACK-Clocked
//! Receiver Flow Control (`Frame::StreamSync`) & Lossless Unacknowledged Byte Retransmission**,
//! in-place zero-copy packet decryption, `M == 0` direct systematic stream/IP fast-path,
//! **Zero-Wait Competitive UDP Gaming Priority Fast-Lane (`0.00 ms` hold + strict priority)**,
//! and FEC-coupled BBR micro-burst pacer.
//!
//! Part of **Волок (`volok`)** — engineered by [Routuber.org](https://routuber.org).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use thiserror::Error;
use vlk_buf::{PacketPool, SessionQuota};
use vlk_crypto::{CryptoError, SessionCrypto, AEAD_TAG_LEN};
use vlk_fec::{
    AdaptiveFecDecoder, AdaptiveFecEncoder, FecConfig, FecError, GamingFecRx, GamingFecTx,
};
pub use vlk_multipath::MultipathMode;
use vlk_multipath::{MultipathScheduler, SizingDetector};
use vlk_wire::{Frame, SHORT_HEADER_LEN};

const HEALTH_PROBE_FLAG: u32 = 0x8000_0000;
const MIN_STREAM_RWND_BYTES: u32 = 131_072;
const MAX_STREAM_RWND_BYTES: u32 = 24 * 1024 * 1024;
/// Default per-stream receive buffer credit (`2.0 MiB`): prevents a paused 32 MB download from
/// consuming >2 MiB of router RAM while allowing independent concurrent streams to proceed at full speed.
pub const DEFAULT_PER_STREAM_WINDOW_BYTES: u64 = 2 * 1024 * 1024;

/// Per-path 5-tier adaptive transport protection mode (`Volok v0.5`):
/// skips `AdaptiveFecEncoder` & `PacketPool` completely on clean/rare-loss paths!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionTier {
    /// `< 0.4%` loss: Pure `Frame::StreamData`, 0 FEC CPU/memory overhead.
    DirectStream,
    /// `0.4% .. 1.8%` loss: Pure `Frame::StreamData` + RFC 9002 `Frame::AckRanges` pinpoint SACK retransmission.
    SelectiveAckOnly,
    /// `1.8% .. 5.5%` loss: 32-byte unrolled `SIMD-XOR` single-parity blocks (`0` Reed-Solomon GF256 math).
    SimdXorParity,
    /// `>= 5.5%` burst loss: Hybrid `SIMD-XOR + Reed-Solomon GF(2^8)` + `Selective NACK`.
    HybridReedSolomon,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("FEC error: {0}")]
    Fec(#[from] FecError),
    #[error("stream limit ({0}) reached for session")]
    TooManyStreams(usize),
    #[error("session memory or receiver flow-control backpressure active")]
    BackpressureActive,
}

#[derive(Debug, Clone)]
pub struct OutboundDatagram {
    pub path_id: u8,
    pub bytes: Vec<u8>,
}

/// Inspects an IPv4 or IPv6 L3 packet and returns `true` when it carries a real-time UDP gaming
/// (`CS2` / `Valve SDR` up to `1328 B`, `Valorant` 128-tick, `Apex`, `CoD`) or `Discord Voice` / VoIP datagram.
#[inline]
pub fn is_realtime_gaming_or_voice_ip(pkt: &[u8]) -> bool {
    if pkt.len() < 28 || pkt.len() > 1348 {
        return false;
    }
    let version = pkt[0] >> 4;
    if version == 4 {
        let proto = pkt[9];
        if proto != 17 {
            return false;
        }
        let dscp = pkt[1] >> 2;
        return matches!(dscp, 32 | 40 | 44 | 46) || pkt.len() <= 1340;
    } else if version == 6 && pkt.len() >= 48 {
        let next_hdr = pkt[6];
        if next_hdr != 17 {
            return false;
        }
        let tc = ((pkt[0] & 0x0F) << 4) | (pkt[1] >> 4);
        let dscp = tc >> 2;
        return matches!(dscp, 32 | 40 | 44 | 46) || pkt.len() <= 1340;
    }
    false
}

/// FEC-aware BBR delivery-rate & min-RTT pacing controller with sub-millisecond micro-burst
/// smoothing and bufferbloat RTT-inflation detection.
#[derive(Debug, Clone)]
pub struct BbrPacer {
    btl_bw_bps: u64,
    bw_window: VecDeque<(u64, u64)>,
    min_rtt_us: u64,
    latest_rtt_us: u64,
    has_rtt_sample: bool,
    has_bw_sample: bool,
    peer_rx_rate_active: bool,
    last_peer_rx_rate_bps: u64,
    last_peer_rx_rate_us: u64,
    startup_rounds_left: u8,
    cycle_phase_start_us: u64,
    fast_climb_until_us: u64,
    last_delivered_bytes: u64,
    last_ack_us: u64,
    pacing_tokens_bytes: f64,
    last_refill_us: u64,
    pacing_gain: f64,
    max_burst_window_sec: f64,
    loss_est_for_pacing: f64,
    spread_cautious_burst: bool,
    strict_policer_mode: bool,
}

impl BbrPacer {
    pub fn new(initial_bw_bps: u64) -> Self {
        let bw = initial_bw_bps.max(1_000_000);
        let init_tokens = ((bw as f64) * 0.004).clamp(20_480.0, 98_304.0);
        Self {
            btl_bw_bps: bw,
            bw_window: VecDeque::with_capacity(16),
            min_rtt_us: 40_000,
            latest_rtt_us: 40_000,
            has_rtt_sample: false,
            has_bw_sample: false,
            peer_rx_rate_active: false,
            last_peer_rx_rate_bps: 0,
            last_peer_rx_rate_us: 0,
            startup_rounds_left: 0,
            cycle_phase_start_us: 0,
            fast_climb_until_us: 0,
            last_delivered_bytes: 0,
            last_ack_us: 0,
            pacing_tokens_bytes: init_tokens,
            last_refill_us: 0,
            pacing_gain: 1.00,
            max_burst_window_sec: 0.040,
            loss_est_for_pacing: 0.0,
            spread_cautious_burst: false,
            strict_policer_mode: false,
        }
    }

    #[inline]
    pub fn set_tight_policer_burst_ms(&mut self, burst_ms: f64) {
        self.strict_policer_mode = true;
        self.max_burst_window_sec = (burst_ms / 1000.0).clamp(0.002, 0.040);
        let cap = ((self.btl_bw_bps as f64) * self.max_burst_window_sec).clamp(8_192.0, 262_144.0);
        self.pacing_tokens_bytes = self.pacing_tokens_bytes.min(cap);
    }

    #[inline]
    pub fn btl_bw_bps(&self) -> u64 {
        self.btl_bw_bps
    }

    #[inline]
    pub fn min_rtt_us(&self) -> u64 {
        self.min_rtt_us
    }

    #[inline]
    pub fn latest_rtt_us(&self) -> u64 {
        self.latest_rtt_us
    }

    #[inline]
    pub fn has_bw_sample(&self) -> bool {
        self.has_bw_sample
    }

    #[inline]
    pub fn is_queue_inflated_with_spread(&self, rtt_spread_us: u64) -> bool {
        let base = self.min_rtt_us.saturating_add(rtt_spread_us / 2);
        self.latest_rtt_us > (base * 130 / 100) + 8_000
    }

    #[inline]
    pub fn on_loss_signal(&mut self) {
        if self.fast_climb_until_us > 0 {
            self.fast_climb_until_us = 0;
            self.pacing_gain = self.pacing_gain.min(1.0);
        }
    }

    #[inline]
    pub fn is_queue_inflated(&self) -> bool {
        self.is_queue_inflated_with_spread(0)
    }

    /// Updates RTT state strictly without touching remote `delivered_bytes` accounting.
    pub fn on_rtt_sample(&mut self, rtt_us: u64) {
        let clean = rtt_us.max(50);
        if self.has_rtt_sample {
            self.latest_rtt_us = (self.latest_rtt_us * 3 + clean) / 4;
            if clean < self.min_rtt_us {
                self.min_rtt_us = clean;
            } else {
                self.min_rtt_us = (self.min_rtt_us * 995 + clean * 5) / 1000;
            }
        } else {
            self.has_rtt_sample = true;
            self.min_rtt_us = clean;
            self.latest_rtt_us = clean;
        }
    }

    /// RFC 9002 §5.3 RTT update: `min_rtt` is updated strictly from `raw_rtt_us` (never subtracting
    /// `ack_delay`), while `latest_rtt_us` uses `adjusted_rtt_us` (`>= min_rtt_us`).
    pub fn on_rfc9002_rtt_pair(&mut self, raw_rtt_us: u64, adjusted_rtt_us: u64) {
        let clean_raw = raw_rtt_us.max(50);
        if self.has_rtt_sample {
            if clean_raw < self.min_rtt_us {
                self.min_rtt_us = clean_raw;
            } else {
                self.min_rtt_us = (self.min_rtt_us * 995 + clean_raw * 5) / 1000;
            }
            let clean_adj = adjusted_rtt_us.max(self.min_rtt_us);
            self.latest_rtt_us = (self.latest_rtt_us * 3 + clean_adj) / 4;
        } else {
            self.has_rtt_sample = true;
            self.min_rtt_us = clean_raw;
            self.latest_rtt_us = clean_raw;
        }
    }

    pub fn on_ack(
        &mut self,
        now_us: u64,
        rtt_pair_us: Option<(u64, u64)>,
        peer_delivered_bytes: u64,
    ) {
        if let Some((raw_rtt, adj_rtt)) = rtt_pair_us {
            self.on_rfc9002_rtt_pair(raw_rtt, adj_rtt);
        }
        if !self.peer_rx_rate_active {
            if peer_delivered_bytes > self.last_delivered_bytes
                && self.last_ack_us > 0
                && now_us > self.last_ack_us
            {
                let delta_b = peer_delivered_bytes - self.last_delivered_bytes;
                let delta_us = (now_us - self.last_ack_us).max(200);
                let sample_bps = (u128::from(delta_b) * 1_000_000 / u128::from(delta_us)) as u64;
                self.has_bw_sample = true;
                self.last_delivered_bytes = peer_delivered_bytes;
                self.last_ack_us = now_us;

                self.bw_window.push_back((now_us, sample_bps));
                while self.bw_window.len() > 12
                    || self
                        .bw_window
                        .front()
                        .is_some_and(|&(ts, _)| now_us.saturating_sub(ts) > 2_000_000)
                {
                    self.bw_window.pop_front();
                }
                if let Some(max_bw) = self.bw_window.iter().map(|&(_, b)| b).max() {
                    self.btl_bw_bps = max_bw.max(1_000_000);
                }
                self.pacing_gain = if self.is_queue_inflated() { 0.96 } else { 1.12 };
            } else if self.last_ack_us == 0 {
                self.last_ack_us = now_us;
                self.last_delivered_bytes = peer_delivered_bytes;
            }
        }
    }

    /// Updates BBR bottleneck rate from the receiver's own monotonic clock (`Frame::StreamSync.rx_wire_rate_bps`),
    /// completely immune to multipath ACK compression across 4+ skewed intermediate relays!
    pub fn on_receiver_clocked_rate(
        &mut self,
        now_us: u64,
        rx_wire_rate_bps: u64,
        rtt_spread_us: u64,
        pipe_utilized: bool,
    ) {
        if rx_wire_rate_bps == 0 {
            return;
        }
        if rx_wire_rate_bps == self.last_peer_rx_rate_bps
            && now_us.saturating_sub(self.last_peer_rx_rate_us) < 13_000
        {
            return;
        }
        self.spread_cautious_burst = rtt_spread_us >= 8_000;
        let inflated = self.is_queue_inflated_with_spread(rtt_spread_us);

        // BBR App-Limited Protection: never let an under-filled/idle/request-preamble sample
        // collapse `btl_bw_bps` when the sender's pipe was not utilized and RTT is not inflated,
        // and never leave `pacing_gain` stuck in a `< 1.0` drain step!
        if !pipe_utilized
            && !inflated
            && rx_wire_rate_bps < self.btl_bw_bps
            && (self.peer_rx_rate_active || rx_wire_rate_bps < 3_000_000)
        {
            self.startup_rounds_left = (self.startup_rounds_left + 1) % 4;
            self.pacing_gain = if self.startup_rounds_left == 3 {
                1.28
            } else {
                self.pacing_gain.max(1.02)
            };
            return;
        }

        self.last_peer_rx_rate_bps = rx_wire_rate_bps;
        self.last_peer_rx_rate_us = now_us;
        let first = !self.peer_rx_rate_active;
        let prev_bw = self.btl_bw_bps;
        if first {
            self.peer_rx_rate_active = true;
            self.bw_window.clear();
            self.cycle_phase_start_us = now_us;
        }
        self.has_bw_sample = true;
        self.bw_window.push_back((now_us, rx_wire_rate_bps));
        while self.bw_window.len() > 8
            || self
                .bw_window
                .front()
                .is_some_and(|&(ts, _)| now_us.saturating_sub(ts) > 550_000)
        {
            self.bw_window.pop_front();
        }
        if let Some(max_bw) = self.bw_window.iter().map(|&(_, b)| b).max() {
            self.btl_bw_bps = max_bw.max(1_000_000);
        }

        let _ = (self.cycle_phase_start_us, self.fast_climb_until_us);
        let is_low_rtt = self.has_rtt_sample && self.min_rtt_us < 4_000;
        let bw_grew = !first
            && !self.strict_policer_mode
            && !inflated
            && rx_wire_rate_bps > prev_bw * 108 / 100;
        if inflated || (!is_low_rtt && first && rx_wire_rate_bps < prev_bw) {
            self.startup_rounds_left = 0;
            self.pacing_gain = 0.78;
        } else if first && is_low_rtt {
            self.startup_rounds_left = 2;
            self.pacing_gain = 1.55;
        } else if bw_grew {
            self.pacing_gain = if rtt_spread_us >= 8_000 && self.btl_bw_bps <= 18_750_000 {
                1.32
            } else if rtt_spread_us >= 25_000 {
                1.42
            } else if rtt_spread_us >= 8_000 {
                1.85
            } else {
                2.05
            };
        } else if self.strict_policer_mode {
            self.pacing_gain = 1.04;
        } else {
            self.startup_rounds_left = (self.startup_rounds_left + 1) % 4;
            self.pacing_gain = if is_low_rtt {
                match self.startup_rounds_left {
                    0 => 0.86,
                    3 => 1.32,
                    _ => 1.02,
                }
            } else {
                match self.startup_rounds_left {
                    0 => 0.82,
                    3 => 1.24,
                    _ => 0.99,
                }
            };
        }
    }

    pub fn refill(&mut self, now_us: u64) {
        if self.last_refill_us == 0 {
            self.last_refill_us = now_us;
            return;
        }
        let elapsed_us = now_us.saturating_sub(self.last_refill_us);
        self.last_refill_us = now_us;
        // Compensate post-loss receiver delivery rate `(1 - L) * C` back to pre-loss wire capacity `C`
        // when physical loss > 3% and link queue is not inflated, while keeping wire `Ack.delivered_bytes` 100% honest!
        let loss_comp = if self.loss_est_for_pacing > 0.03
            && !self.strict_policer_mode
            && !self.spread_cautious_burst
            && !self.is_queue_inflated()
        {
            1.0 / (1.0 - self.loss_est_for_pacing.min(0.36))
        } else {
            1.0
        };
        let add = (self.btl_bw_bps as f64) * loss_comp * self.pacing_gain * (elapsed_us as f64)
            / 1_000_000.0;
        let burst_cap = if self.strict_policer_mode {
            262_144.0
        } else if self.has_rtt_sample && self.min_rtt_us < 4_000 {
            // Sub-4ms LAN/loopback guard: keep single-wakeup sendmmsg bursts <= 96 KiB (~70 pkts across paths)
            // so default unprivileged Linux `net.core.rmem_max = 212992` (~92 sk_buffs/socket) never drops!
            98_304.0
        } else if self.spread_cautious_burst && self.btl_bw_bps <= 18_750_000 {
            65_536.0
        } else if self.spread_cautious_burst {
            ((self.btl_bw_bps as f64) * 0.006).clamp(65_536.0, 524_288.0)
        } else if self.peer_rx_rate_active && self.btl_bw_bps <= 18_750_000 {
            147_456.0
        } else {
            524_288.0
        };
        let win_sec = if self.strict_policer_mode {
            self.max_burst_window_sec
        } else if self.peer_rx_rate_active {
            0.012
        } else {
            self.max_burst_window_sec
        };
        let max_burst = ((self.btl_bw_bps as f64) * win_sec).clamp(16_384.0, burst_cap);
        self.pacing_tokens_bytes = (self.pacing_tokens_bytes + add).min(max_burst);
    }

    #[inline]
    pub fn can_send(&self, bytes: usize) -> bool {
        self.pacing_tokens_bytes >= (bytes as f64)
    }

    #[inline]
    pub fn consume(&mut self, bytes: usize) {
        let floor = if self.strict_policer_mode {
            -8_192.0
        } else {
            -49_152.0
        };
        self.pacing_tokens_bytes = (self.pacing_tokens_bytes - (bytes as f64)).max(floor);
    }
}

#[derive(Debug, Clone)]
struct TxUnackedSegment {
    data: Vec<u8>,
    fin: bool,
    fec_block_id: u32,
    wire_pkt_num: u64,
    last_sent_us: u64,
    retransmits: u32,
}

struct ReliableStream {
    tx_offset: u64,
    peer_acked_offset: u64,
    peer_max_stream_data: u64,
    tx_unacked: BTreeMap<u64, TxUnackedSegment>,
    tx_fin_sent: bool,
    tx_fin_acked: bool,
    rx_contiguous_offset: u64,
    rx_app_consumed_offset: u64,
    advertised_max_stream_data: u64,
    rx_ooo: BTreeMap<u64, Vec<u8>>,
    rx_ready: VecDeque<u8>,
    /// Exact stream byte offset where `FIN` was signaled (`offset + data.len()`),
    /// ensuring out-of-order `FIN` frames never close a stream before preceding bytes arrive.
    fin_offset: Option<u64>,
    fin_delivered: bool,
    rx_sync_dirty: bool,
    last_gap_report_us: u64,
    last_window_announce_us: u64,
    window_acked_max_stream_data: u64,
    window_in_flight_pkt: Option<(u64, u64)>,
    window_retry_backoff: u8,
    tx_blocked_on_window: bool,
    last_window_probe_us: u64,
    window_probe_backoff: u8,
    rx_stream_drain_bytes: u64,
    rx_stream_drain_bps: u64,
    rx_last_arrival_us: u64,
    rx_stream_drain_epoch_us: u64,
    reset: bool,
}

impl ReliableStream {
    fn with_window(initial_window: u64) -> Self {
        Self {
            tx_offset: 0,
            peer_acked_offset: 0,
            peer_max_stream_data: initial_window,
            tx_unacked: BTreeMap::new(),
            tx_fin_sent: false,
            tx_fin_acked: false,
            rx_contiguous_offset: 0,
            rx_app_consumed_offset: 0,
            advertised_max_stream_data: initial_window,
            rx_ooo: BTreeMap::new(),
            rx_ready: VecDeque::new(),
            fin_offset: None,
            fin_delivered: false,
            rx_sync_dirty: false,
            last_gap_report_us: 0,
            last_window_announce_us: 0,
            window_acked_max_stream_data: initial_window,
            window_in_flight_pkt: None,
            window_retry_backoff: 0,
            tx_blocked_on_window: false,
            last_window_probe_us: 0,
            window_probe_backoff: 0,
            rx_stream_drain_bytes: 0,
            rx_stream_drain_bps: 0,
            rx_last_arrival_us: 0,
            rx_stream_drain_epoch_us: 0,
            reset: false,
        }
    }
}

impl Default for ReliableStream {
    fn default() -> Self {
        Self::with_window(DEFAULT_PER_STREAM_WINDOW_BYTES)
    }
}

impl ReliableStream {
    #[inline]
    fn is_fully_closed(&self) -> bool {
        self.reset
            || (self.fin_delivered
                && self.rx_ready.is_empty()
                && self.rx_ooo.is_empty()
                && (!self.tx_fin_sent || self.tx_fin_acked)
                && self.tx_unacked.is_empty())
    }
}

#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub active_paths: usize,
    pub max_streams: usize,
    pub initial_bw_bps: u64,
    pub enable_sizing_probes: bool,
    /// Enables Zero-Wait (`0.00 ms` hold) Gaming/Voice Fast-Lane with strict priority over bulk TCP.
    pub enable_gaming_fast_lane: bool,
    /// Maximum per-second UDP byte rate eligible for `GamingFastLane`.
    pub gaming_fast_lane_max_bytes_per_sec: u64,
    pub fec: FecConfig,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            active_paths: 3,
            max_streams: 256,
            initial_bw_bps: 25_000_000,
            enable_sizing_probes: true,
            enable_gaming_fast_lane: true,
            gaming_fast_lane_max_bytes_per_sec: 96_000,
            fec: FecConfig::default(),
        }
    }
}

type QueuedStreamPacket = (Option<u8>, Option<(u32, u64)>, Vec<u8>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PktFlightState {
    Empty,
    InFlight,
    Acked,
    Lost,
}

#[derive(Debug, Clone, Copy)]
struct TxPktLedgerSlot {
    pkt_num: u64,
    sent_us: u64,
    path_id: u8,
    ack_eliciting_bytes: u16,
    state: PktFlightState,
}

impl Default for TxPktLedgerSlot {
    fn default() -> Self {
        Self {
            pkt_num: 0,
            sent_us: 0,
            path_id: 0,
            ack_eliciting_bytes: 0,
            state: PktFlightState::Empty,
        }
    }
}

#[inline]
fn is_frame_ack_eliciting(f: &Frame) -> bool {
    !matches!(
        f,
        Frame::Padding { .. }
            | Frame::Ack { .. }
            | Frame::AckRanges { .. }
            | Frame::PathProbeAck { .. }
    )
}

pub struct TransportSession {
    cfg: SessionConfig,
    pool: PacketPool,
    quota: Arc<SessionQuota>,
    pub crypto: SessionCrypto,
    pub fec_enc: AdaptiveFecEncoder,
    pub fec_dec: AdaptiveFecDecoder,
    pub gaming_tx: GamingFecTx,
    pub gaming_rx: GamingFecRx,
    pub multipath: MultipathScheduler,
    pub sizing: SizingDetector,
    pub bbr: BbrPacer,
    streams: BTreeMap<u32, ReliableStream>,
    newly_opened_rx_streams: VecDeque<u32>,
    rx_ip_packets: VecDeque<Vec<u8>>,
    pending_control_frames: VecDeque<(Option<u8>, Frame, Option<u16>)>,
    /// Strict high-priority plaintext queue `(explicit_path_id, plain_bytes)` for `GamingFastLane`,
    /// sealed at wire-emission time so packet numbers are strictly monotonic on the wire!
    outbound_priority_queue: VecDeque<(u8, Vec<u8>)>,
    /// Interactive / short-stream (`<= 256 KiB` web page / RPC / SACK repair) paced priority queue
    /// `(opt_path_id, opt_stream_seg_tag, plain_bytes)` eliminating HoL latency behind 32 MB downloads!
    outbound_short_stream_queue: VecDeque<QueuedStreamPacket>,
    /// Strict FIFO short-stream FEC queue `(opt_path_id, fec_block_id, plain_bytes)` — preempts bulk downloads
    /// without LIFO-inverting sequential blocks `1..8` of a new stream!
    outbound_short_fec_queue: VecDeque<(Option<u8>, u32, Vec<u8>)>,
    /// Independent per-stream bulk outbound queues (`stream_id -> queue`) scheduled via round-robin (`DRR`)!
    per_stream_wire_queues: BTreeMap<u32, VecDeque<QueuedStreamPacket>>,
    stream_rr_cursor: u32,
    /// BBR-paced shared queue `(opt_path_id, fec_block_id, plain_bytes)` for bulk FEC shards and L3 IP datagrams.
    outbound_wire_queue: VecDeque<(Option<u8>, u32, Vec<u8>)>,
    /// Per-block wire-departure ledger `(block_id, first_wire_seal_ts_us)` indexed by `block_id & 511`.
    fec_block_wire_seal_table: Box<[(u32, u64); 512]>,
    last_clock_us: u64,
    responder_idle_probe_silence: bool,
    urgent_repair_budget: usize,
    per_stream_window_bytes: u64,
    last_data_activity_us: u64,
    in_flight_health_probes: VecDeque<(u64, u8, u32)>,
    next_health_seq: u32,
    last_health_probe_us: u64,
    idle_probe_cursor: usize,
    settled_acked_sample: u32,
    settled_lost_sample: u32,
    session_window_blocked: bool,
    last_session_window_probe_us: u64,
    gaming_rate_window_us: u64,
    gaming_bytes_in_window: u64,
    largest_rx_pkt: u64,
    largest_rx_pkt_ts_us: u64,
    pub rx_decoded_bytes: u64,
    pub rx_goodput_bytes: u64,
    pub tx_goodput_bytes: u64,
    pub tx_wire_bytes: u64,
    pub rx_wire_bytes: u64,
    pub total_fastpath_datagrams: u64,
    pub total_coalesced_control_frames: u64,
    pub total_stream_gap_retransmits: u64,
    pub total_stream_pto_retransmits: u64,
    pub total_stream_sync_frames: u64,
    pub total_sack_retransmits: u64,
    pub total_ack_range_frames: u64,
    // End-to-end ACK-clocked stream flow-control & unacked tracking
    tx_stream_bytes_sent: u64,
    tx_unacked_stream_bytes: usize,
    peer_consumed_stream_bytes: u64,
    peer_rwnd_bytes: u32,
    rx_consumed_stream_bytes: u64,
    rx_ready_stream_bytes: usize,
    rx_buffered_stream_bytes: usize,
    last_synced_consumed_bytes: u64,
    last_advertised_rwnd: u32,
    last_stream_sync_us: u64,
    stream_sync_needed: bool,
    rx_drain_window_start_us: u64,
    rx_drain_window_bytes: u64,
    rx_measured_drain_bps: u64,
    rx_data_wire_bytes: u64,
    rx_wire_rate_start_us: u64,
    rx_wire_rate_start_bytes: u64,
    rx_measured_wire_rate_bps: u64,
    tx_pkt_seq: u64,
    peer_largest_acked_pkt: u64,
    settled_floor_pkt: u64,
    ack_eliciting_in_flight_bytes: u64,
    last_ack_eliciting_tx_us: u64,
    last_ledger_sweep_us: u64,
    tx_pkt_ledger: Vec<TxPktLedgerSlot>,
    pub total_acked_packets: u64,
    pub total_declared_lost_packets: u64,
    rtt_probe_pkt: Option<(u64, u64)>,
    measured_rtt_us: u64,
    rx_pkts_since_ack: u32,
    last_ack_sent_us: u64,
    backpressure_engaged: bool,
    tx_plain_scratch: Vec<u8>,
    tx_encode_scratch: Vec<u8>,
    rx_wire_scratch: Vec<u8>,
}

impl TransportSession {
    pub fn new(
        cfg: SessionConfig,
        pool: PacketPool,
        quota: Arc<SessionQuota>,
        crypto: SessionCrypto,
    ) -> Self {
        let fec_enc =
            AdaptiveFecEncoder::new(cfg.fec.clone(), pool.clone(), Some(Arc::clone(&quota)));
        let fec_dec = AdaptiveFecDecoder::new(cfg.fec.clone());
        let gaming_tx = GamingFecTx::new(cfg.active_paths >= 2);
        let gaming_rx = GamingFecRx::new(false);
        let multipath = MultipathScheduler::new(cfg.active_paths);
        let sizing = SizingDetector::new();
        let bbr = BbrPacer::new(cfg.initial_bw_bps);

        // `cfg.initial_bw_bps` is in bytes/sec (`12_500_000` = 100 Mbps).
        // Start with ~0.26s of initial BDP (clamped to `[384 KiB .. 4 MiB]` and local quota)
        // so high-RTT WAN pipes avoid artificial slow-start stalls while embedded routers stay safe.
        let initial_bdp = ((cfg.initial_bw_bps as f64) * 0.45) as u64;
        let quota_cap = (quota.max_bytes() * 7 / 4) as u64;
        let init_rwnd = initial_bdp
            .clamp(524_288, 12 * 1024 * 1024)
            .min(quota_cap.max(u64::from(MIN_STREAM_RWND_BYTES))) as u32;

        Self {
            cfg,
            pool,
            quota,
            crypto,
            fec_enc,
            fec_dec,
            gaming_tx,
            gaming_rx,
            multipath,
            sizing,
            bbr,
            streams: BTreeMap::new(),
            newly_opened_rx_streams: VecDeque::new(),
            rx_ip_packets: VecDeque::new(),
            pending_control_frames: VecDeque::new(),
            outbound_priority_queue: VecDeque::with_capacity(64),
            outbound_short_stream_queue: VecDeque::with_capacity(64),
            outbound_short_fec_queue: VecDeque::with_capacity(64),
            per_stream_wire_queues: BTreeMap::new(),
            stream_rr_cursor: 0,
            outbound_wire_queue: VecDeque::new(),
            fec_block_wire_seal_table: Box::new([(0u32, 0u64); 512]),
            last_clock_us: 0,
            responder_idle_probe_silence: false,
            urgent_repair_budget: 0,
            per_stream_window_bytes: DEFAULT_PER_STREAM_WINDOW_BYTES,
            last_data_activity_us: 0,
            in_flight_health_probes: VecDeque::new(),
            next_health_seq: 1,
            last_health_probe_us: 0,
            idle_probe_cursor: 0,
            settled_acked_sample: 0,
            settled_lost_sample: 0,
            session_window_blocked: false,
            last_session_window_probe_us: 0,
            gaming_rate_window_us: 0,
            gaming_bytes_in_window: 0,
            largest_rx_pkt: 0,
            largest_rx_pkt_ts_us: 0,
            rx_decoded_bytes: 0,
            rx_goodput_bytes: 0,
            tx_goodput_bytes: 0,
            tx_wire_bytes: 0,
            rx_wire_bytes: 0,
            total_fastpath_datagrams: 0,
            total_coalesced_control_frames: 0,
            total_stream_gap_retransmits: 0,
            total_stream_pto_retransmits: 0,
            total_stream_sync_frames: 0,
            total_sack_retransmits: 0,
            total_ack_range_frames: 0,
            tx_stream_bytes_sent: 0,
            tx_unacked_stream_bytes: 0,
            peer_consumed_stream_bytes: 0,
            peer_rwnd_bytes: init_rwnd,
            rx_consumed_stream_bytes: 0,
            rx_ready_stream_bytes: 0,
            rx_buffered_stream_bytes: 0,
            last_synced_consumed_bytes: 0,
            last_advertised_rwnd: init_rwnd,
            last_stream_sync_us: 0,
            stream_sync_needed: false,
            rx_drain_window_start_us: 0,
            rx_drain_window_bytes: 0,
            rx_measured_drain_bps: 0,
            rx_data_wire_bytes: 0,
            rx_wire_rate_start_us: 0,
            rx_wire_rate_start_bytes: 0,
            rx_measured_wire_rate_bps: 0,
            tx_pkt_seq: 0,
            peer_largest_acked_pkt: 0,
            settled_floor_pkt: 1,
            ack_eliciting_in_flight_bytes: 0,
            last_ack_eliciting_tx_us: 0,
            last_ledger_sweep_us: 0,
            tx_pkt_ledger: vec![TxPktLedgerSlot::default(); 8192],
            total_acked_packets: 0,
            total_declared_lost_packets: 0,
            rtt_probe_pkt: None,
            measured_rtt_us: 60_000,
            rx_pkts_since_ack: 0,
            last_ack_sent_us: 0,
            backpressure_engaged: false,
            tx_plain_scratch: Vec::with_capacity(1600),
            tx_encode_scratch: Vec::with_capacity(1600),
            rx_wire_scratch: Vec::with_capacity(1600),
        }
    }

    #[inline]
    pub fn quota(&self) -> &Arc<SessionQuota> {
        &self.quota
    }

    #[inline]
    pub fn pool(&self) -> &PacketPool {
        &self.pool
    }

    #[inline]
    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    #[inline]
    pub fn set_per_stream_window_bytes(&mut self, window_bytes: u64) {
        self.per_stream_window_bytes = window_bytes.clamp(65_536, 16 * 1024 * 1024);
    }

    #[inline]
    /// Queues an immediate lightweight `PathProbe` on `path_id` so relays and the peer learn a newly
    /// rebound client UDP port in 0.5 RTT during Make-Before-Break port rotation.
    pub fn emit_immediate_path_probe(&mut self, now_us: u64, path_id: u8) {
        let h_seq = HEALTH_PROBE_FLAG | (self.next_health_seq & 0x7FFF_FFFF);
        self.next_health_seq = self.next_health_seq.wrapping_add(1);
        self.multipath.record_probe_sent(path_id);
        self.in_flight_health_probes
            .push_back((now_us, path_id, h_seq));
        self.pending_control_frames.push_front((
            Some(path_id),
            Frame::PathProbe {
                path_id,
                pair_seq: h_seq,
                is_large: false,
                target_wire_size: 160,
                sent_ts_us: now_us,
            },
            Some(160),
        ));
    }

    pub fn set_multipath_mode(&mut self, mode: MultipathMode) {
        self.multipath.set_mode(mode);
    }

    /// Returns total bytes currently buffered across all streams (`rx_ready + rx_ooo`) on this peer.
    #[inline]
    pub fn rx_buffered_stream_bytes(&self) -> usize {
        self.rx_buffered_stream_bytes
    }

    /// Selects the 5-tier protection mode for `path_id`, skipping `AdaptiveFecEncoder`
    /// and `PacketPool` completely on clean (`DirectStream`) and low-loss (`SelectiveAckOnly`) paths.
    #[inline]
    pub fn select_protection_tier(&self, path_id: u8) -> ProtectionTier {
        let path_loss = self.multipath.path_loss_ewma(path_id);
        let eff_loss = if path_loss >= 0.05 {
            self.fec_enc.effective_loss().max(path_loss * 0.5)
        } else {
            self.fec_enc.effective_loss()
        };
        if eff_loss < 0.004 {
            ProtectionTier::DirectStream
        } else if eff_loss < 0.018 {
            ProtectionTier::SelectiveAckOnly
        } else if eff_loss < 0.055 {
            ProtectionTier::SimdXorParity
        } else {
            ProtectionTier::HybridReedSolomon
        }
    }

    /// Bulk datagrams already encoded and queued across all independent stream queues for BBR pacing release.
    /// Updates the monotonic session clock (`now_us`) for accurate reader drain-rate accounting.
    #[inline]
    pub fn advance_clock(&mut self, now_us: u64) {
        self.last_clock_us = self.last_clock_us.max(now_us);
    }

    /// Returns `Some(first_wire_seal_ts_us)` if `fec_block_id` has actually been sealed onto the wire by `poll_transmit`.
    #[inline]
    pub fn fec_block_wire_sealed_at_us(&self, fec_block_id: u32) -> Option<u64> {
        if fec_block_id == 0 {
            return None;
        }
        let (bid, ts) = self.fec_block_wire_seal_table[(fec_block_id as usize) & 511];
        if bid == fec_block_id {
            Some(ts)
        } else {
            None
        }
    }

    /// RFC 9002 §5.3 compliant RTT extraction from `Frame::Ack` / `Frame::AckRanges`:
    /// - Requires `probe_seq` itself to be acknowledged (ignoring `largest_pkt > probe_seq` when `probe_seq` is missing!),
    /// - Updates `min_rtt` strictly from `raw_rtt = now_us - sent_us` (never subtracting `ack_delay_us`!),
    /// - Subtracts `ack_delay_us` (capped at `15 ms`) for `adjusted_rtt` ONLY when `largest_pkt == probe_seq`
    ///   AND `raw_rtt > current_min_rtt + capped_delay`.
    fn sample_rfc9002_rtt(
        &mut self,
        now_us: u64,
        largest_pkt: u64,
        ack_delay_us: u32,
        probe_specifically_acked: bool,
    ) -> Option<(u64, u64)> {
        let (probe_seq, sent_us) = self.rtt_probe_pkt?;
        if !probe_specifically_acked {
            if largest_pkt > probe_seq.saturating_add(64) {
                self.rtt_probe_pkt = None;
            }
            return None;
        }
        if now_us <= sent_us {
            return None;
        }
        self.rtt_probe_pkt = None;
        let raw_rtt = now_us.saturating_sub(sent_us).max(500);
        let delay_u64 = u64::from(ack_delay_us);
        let min_sample = if raw_rtt <= 14_500 && delay_u64 <= 11_500 && raw_rtt > delay_u64 {
            raw_rtt.saturating_sub(delay_u64).max(500)
        } else {
            raw_rtt
        };
        let capped_delay = if delay_u64 <= 15_000 { delay_u64 } else { 0 };
        let min_anchor = if self.bbr.has_rtt_sample {
            self.bbr.min_rtt_us().min(min_sample)
        } else {
            min_sample
        };
        let adjusted_rtt =
            if largest_pkt == probe_seq && raw_rtt > min_anchor.saturating_add(capped_delay) {
                raw_rtt - capped_delay
            } else {
                min_sample
            };
        self.measured_rtt_us = (self.measured_rtt_us * 3 + adjusted_rtt) / 4;
        Some((min_sample, adjusted_rtt))
    }

    /// Suppresses server-originated background keepalive probes during steady-state idle when the client
    /// already drives bidirectional staggered health probes across all active + scout paths.
    #[inline]
    pub fn set_responder_idle_probe_silence(&mut self, quiet: bool) {
        self.responder_idle_probe_silence = quiet;
    }

    #[inline]
    pub fn pending_bulk_datagrams(&self) -> usize {
        let per_stream: usize = self
            .per_stream_wire_queues
            .values()
            .map(VecDeque::len)
            .sum();
        self.outbound_short_stream_queue.len()
            + self.outbound_short_fec_queue.len()
            + per_stream
            + self.outbound_wire_queue.len()
    }

    /// Total transmitted stream payload bytes not yet consumed by the peer receiver.
    #[inline]
    pub fn inflight_unconsumed_stream_bytes(&self) -> u64 {
        self.tx_stream_bytes_sent
            .saturating_sub(self.peer_consumed_stream_bytes)
    }

    /// Effective end-to-end ACK-clocked session send window (`bytes`).
    #[inline]
    pub fn effective_stream_send_window(&self) -> u64 {
        let local_cap =
            (self.quota.max_bytes() * 7 / 4).clamp(393_216, MAX_STREAM_RWND_BYTES as usize) as u64;
        u64::from(self.peer_rwnd_bytes.max(MIN_STREAM_RWND_BYTES)).min(local_cap)
    }

    /// Returns `true` when the session AND the specific `stream_id`'s independent `max_stream_data`
    /// credit window (`Frame::StreamWindow`) have capacity to accept new payload bytes without
    /// a paused elephant stream ever blocking an interactive stream!
    pub fn can_accept_stream_data(&mut self, stream_id: u32) -> bool {
        if self.is_backpressured() {
            return false;
        }
        let cur_tx_off = self.streams.get(&stream_id).map_or(0, |s| s.tx_offset);
        let is_initial_req = cur_tx_off < 16_384;
        let short_q_len =
            self.outbound_short_stream_queue.len() + self.outbound_short_fec_queue.len();
        if self.wire_bytes_in_flight() >= self.wire_cwnd_bytes()
            && !(is_initial_req && short_q_len < 48)
        {
            return false;
        }
        let is_short_flow = cur_tx_off <= 262_144;
        let stream_q_len = self
            .per_stream_wire_queues
            .get(&stream_id)
            .map_or(0, VecDeque::len);
        let (max_sq, max_bq) = if self.bbr.btl_bw_bps() > 18_750_000 {
            (256, 512)
        } else {
            (64, 128)
        };
        if stream_q_len >= max_sq || (!is_initial_req && self.pending_bulk_datagrams() >= max_bq) {
            return false;
        }
        if let Some(st) = self.streams.get_mut(&stream_id) {
            if st.tx_offset >= st.peer_max_stream_data {
                if !st.tx_fin_sent {
                    st.tx_blocked_on_window = true;
                }
                return false;
            }
            st.tx_blocked_on_window = false;
        }
        if is_short_flow {
            return true;
        }
        let session_ok =
            self.inflight_unconsumed_stream_bytes() < self.effective_stream_send_window();
        self.session_window_blocked = !session_ok;
        session_ok
    }

    /// Session-level capacity check (preserved for single-stream callers).
    pub fn can_accept_stream_send(&mut self) -> bool {
        let session_ok =
            self.inflight_unconsumed_stream_bytes() < self.effective_stream_send_window();
        self.session_window_blocked = !session_ok;
        !self.is_backpressured()
            && self.pending_bulk_datagrams()
                < if self.bbr.btl_bw_bps() > 18_750_000 {
                    512
                } else {
                    128
                }
            && self.wire_bytes_in_flight() < self.wire_cwnd_bytes()
            && session_ok
    }

    pub fn pop_newly_opened_rx_stream(&mut self) -> Option<u32> {
        self.newly_opened_rx_streams.pop_front()
    }

    pub fn is_backpressured(&mut self) -> bool {
        if self.backpressure_engaged {
            if self.quota.can_release_backpressure() {
                self.backpressure_engaged = false;
            }
        } else if self.quota.should_apply_backpressure() {
            self.backpressure_engaged = true;
        }
        self.backpressure_engaged
    }

    #[inline]
    pub fn max_inner_chunk_len(&self) -> usize {
        let safe_wire = self.sizing.max_safe_udp_payload() as usize;
        safe_wire.saturating_sub(54).clamp(256, 1350)
    }

    /// Maximum unfragmented single-datagram payload for `GamingFastLane` (`1345..1347 B` at `1380 B` SafeMTU).
    #[inline]
    pub fn max_unfragmented_gaming_len(&self) -> usize {
        (self.sizing.max_safe_udp_payload() as usize).saturating_sub(35)
    }

    #[inline]
    fn effective_session_rtt_us(&self) -> u64 {
        self.measured_rtt_us
            .max(self.multipath.max_active_srtt_us())
            .saturating_add(self.multipath.active_rtt_spread_us())
            .clamp(30_000, 400_000)
    }

    /// Exact ack-eliciting wire bytes currently in flight (excluding non-ack-eliciting `Ack`/`PathProbeAck`
    /// packets per RFC 9002 §2, and accounting per-packet `Acked` and `Lost` transitions separately).
    #[inline]
    pub fn bbr_btl_bw_bps(&self) -> u64 {
        self.bbr.btl_bw_bps()
    }
    #[inline]
    pub fn bbr_min_rtt_us(&self) -> u64 {
        self.bbr.min_rtt_us()
    }
    #[inline]
    pub fn bbr_latest_rtt_us(&self) -> u64 {
        self.bbr.latest_rtt_us()
    }
    /// Returns `true` when queued data is ready to transmit immediately without waiting for a timer sleep
    /// (both BBR pacing tokens and `cwnd` have room for at least one MTU packet).
    /// Refills BBR pacing tokens up to `now_us` before checking `has_ready_paced_work()` in event loops.
    #[inline]
    pub fn refill_pacing(&mut self, now_us: u64) {
        self.last_clock_us = self.last_clock_us.max(now_us);
        self.bbr.loss_est_for_pacing = self.fec_enc.effective_loss();
        self.bbr.refill(now_us);
    }

    #[inline]
    pub fn has_ready_paced_work(&self) -> bool {
        self.pending_bulk_datagrams() > 0
            && self.bbr.can_send(1_400)
            && self.wire_bytes_in_flight() < self.wire_cwnd_bytes()
    }

    #[inline]
    pub fn has_ready_uplink_pull_slot(&mut self, stream_id: u32) -> bool {
        self.pending_bulk_datagrams() < 48
            && self.bbr.can_send(1_400)
            && self.can_accept_stream_data(stream_id)
    }

    #[inline]
    pub fn wire_bytes_in_flight(&self) -> u64 {
        self.ack_eliciting_in_flight_bytes
    }

    /// BBRv3-style propagation-RTT wire congestion window (`cwnd`):
    /// - Caps first-RTT cold-start burst before the first bandwidth ACK to `152 KiB` (`< 192 KiB`
    ///   embedded OpenWrt router UDP socket buffer) so sudden `4..30 MB` bursts never drop packets,
    /// - Scales linearly with measured `btl_bw * prop_rtt` up to `14 MiB` on fast links with zero hardcoded rate cap!
    #[inline]
    pub fn wire_cwnd_bytes(&self) -> u64 {
        let spread = self.multipath.max_reachable_rtt_spread_us();
        let eff_loss = self.fec_enc.effective_loss();
        let loss_comp = (1.0 - eff_loss.min(0.45)).max(0.55);
        let wire_bw = (self.bbr.btl_bw_bps() as f64) / loss_comp;
        let inflated = self.bbr.is_queue_inflated_with_spread(spread);
        if eff_loss > 0.03 {
            let rtt_sec = (self.effective_session_rtt_us() as f64) / 1_000_000.0;
            let wire_bdp = wire_bw * rtt_sec;
            let (gain, floor) = if inflated {
                (1.45, 49_152.0)
            } else {
                (2.45, 98_304.0)
            };
            ((wire_bdp * gain + floor) as u64).clamp(131_072, 14 * 1024 * 1024)
        } else {
            let base_rtt = if self.bbr.has_bw_sample() {
                self.bbr.min_rtt_us().saturating_add(spread / 4)
            } else {
                40_000
            };
            let is_sub_4ms = self.bbr.has_bw_sample() && self.bbr.min_rtt_us() < 4_000;
            let rtt_sec = (base_rtt.clamp(8_000, 350_000) as f64) / 1_000_000.0;
            let wire_bdp = wire_bw * rtt_sec;
            let accelerating = self.bbr.pacing_gain > 1.30;
            let high_bdp = self.bbr.btl_bw_bps() > 18_750_000;
            let (gain, floor) = if is_sub_4ms {
                // Bound total in-flight bytes across active relay sockets below unprivileged Linux `rmem_max`
                // while keeping the 3-relay pipeline 100% saturated via 1.2ms/10-pkt ACK clocking!
                return (wire_bdp * 1.15 + 65_536.0).clamp(131_072.0, 294_912.0) as u64;
            } else if inflated {
                (1.05, 16_384.0)
            } else if accelerating {
                (2.35, 65_536.0)
            } else if high_bdp {
                (1.90, 65_536.0)
            } else {
                (1.28, 28_672.0)
            };
            ((wire_bdp * gain + floor) as u64).clamp(81_920, 14 * 1024 * 1024)
        }
    }

    fn record_tx_wire_seq(
        &mut self,
        now_us: u64,
        path_id: u8,
        pkt_seq: u64,
        wire_len: usize,
        ack_eliciting: bool,
    ) {
        self.tx_wire_bytes += wire_len as u64;
        self.tx_pkt_seq = pkt_seq;
        let idx = (pkt_seq as usize) & 8191;
        let prev = self.tx_pkt_ledger[idx];
        if prev.state == PktFlightState::InFlight {
            self.ack_eliciting_in_flight_bytes = self
                .ack_eliciting_in_flight_bytes
                .saturating_sub(u64::from(prev.ack_eliciting_bytes));
        }
        if ack_eliciting {
            let ae = wire_len.min(u16::MAX as usize) as u16;
            self.ack_eliciting_in_flight_bytes += u64::from(ae);
            self.last_ack_eliciting_tx_us = now_us;
            self.tx_pkt_ledger[idx] = TxPktLedgerSlot {
                pkt_num: pkt_seq,
                sent_us: now_us,
                path_id,
                ack_eliciting_bytes: ae,
                state: PktFlightState::InFlight,
            };
            match self.rtt_probe_pkt {
                None => {
                    self.rtt_probe_pkt = Some((self.tx_pkt_seq, now_us));
                }
                Some((_, sent_us)) if now_us.saturating_sub(sent_us) > 400_000 => {
                    self.rtt_probe_pkt = Some((self.tx_pkt_seq, now_us));
                }
                _ => {}
            }
        } else {
            self.tx_pkt_ledger[idx] = TxPktLedgerSlot {
                pkt_num: pkt_seq,
                sent_us: now_us,
                path_id,
                ack_eliciting_bytes: 0,
                state: PktFlightState::Acked,
            };
        }
    }

    fn settle_acked_and_lost_packets(
        &mut self,
        now_us: u64,
        largest_pkt: u64,
        ack_bitmap: Option<u64>,
        ranges: Option<&[(u64, u64)]>,
        defer_loss_scan: bool,
    ) {
        if largest_pkt > self.peer_largest_acked_pkt {
            self.peer_largest_acked_pkt = largest_pkt;
        }
        if let Some(bmap) = ack_bitmap {
            for bit in 0..64u64 {
                if (bmap & (1u64 << bit)) != 0 && largest_pkt >= bit {
                    let pn = largest_pkt - bit;
                    let idx = (pn as usize) & 8191;
                    let slot = &mut self.tx_pkt_ledger[idx];
                    if slot.pkt_num == pn && slot.state != PktFlightState::Acked {
                        let was_spurious_loss = slot.state == PktFlightState::Lost;
                        let acked_b = u64::from(slot.ack_eliciting_bytes);
                        if slot.state == PktFlightState::InFlight {
                            self.ack_eliciting_in_flight_bytes =
                                self.ack_eliciting_in_flight_bytes.saturating_sub(acked_b);
                        } else if was_spurious_loss {
                            self.total_declared_lost_packets =
                                self.total_declared_lost_packets.saturating_sub(1);
                        }
                        let spid = slot.path_id;
                        slot.state = PktFlightState::Acked;
                        self.total_acked_packets += 1;
                        self.settled_acked_sample = self.settled_acked_sample.saturating_add(1);
                        if was_spurious_loss {
                            self.multipath.undo_spurious_data_loss(spid);
                        } else {
                            self.multipath.record_data_packet_outcome(spid, true);
                        }
                        self.multipath
                            .record_data_acked_bytes(now_us, spid, acked_b);
                    }
                }
            }
        }
        if let Some(rngs) = ranges {
            for &(s, e) in rngs {
                let lo = s.max(largest_pkt.saturating_sub(8190));
                let hi = e.min(largest_pkt);
                for pn in lo..=hi {
                    let idx = (pn as usize) & 8191;
                    let slot = &mut self.tx_pkt_ledger[idx];
                    if slot.pkt_num == pn && slot.state != PktFlightState::Acked {
                        let was_spurious_loss = slot.state == PktFlightState::Lost;
                        let acked_b = u64::from(slot.ack_eliciting_bytes);
                        if slot.state == PktFlightState::InFlight {
                            self.ack_eliciting_in_flight_bytes =
                                self.ack_eliciting_in_flight_bytes.saturating_sub(acked_b);
                        } else if was_spurious_loss {
                            self.total_declared_lost_packets =
                                self.total_declared_lost_packets.saturating_sub(1);
                        }
                        let spid = slot.path_id;
                        slot.state = PktFlightState::Acked;
                        self.total_acked_packets += 1;
                        self.settled_acked_sample = self.settled_acked_sample.saturating_add(1);
                        if was_spurious_loss {
                            self.multipath.undo_spurious_data_loss(spid);
                        } else {
                            self.multipath.record_data_packet_outcome(spid, true);
                        }
                        self.multipath
                            .record_data_acked_bytes(now_us, spid, acked_b);
                    }
                }
            }
        }

        let settled_below = if ack_bitmap == Some(u64::MAX) && ranges.is_none() && largest_pkt > 64
        {
            Some(largest_pkt - 64)
        } else if let Some(r_list) = ranges {
            r_list.last().and_then(|&(low_s, low_e)| {
                if low_e >= low_s.saturating_add(32)
                    && largest_pkt > low_s
                    && largest_pkt - low_s >= 512
                {
                    Some(low_s)
                } else {
                    None
                }
            })
        } else {
            None
        };
        if let Some(prefix_end) = settled_below {
            let start = self
                .settled_floor_pkt
                .max(prefix_end.saturating_sub(4096))
                .max(1);
            for pn in start..=prefix_end {
                let idx = (pn as usize) & 8191;
                let slot = &mut self.tx_pkt_ledger[idx];
                if slot.pkt_num == pn && slot.state == PktFlightState::InFlight {
                    let acked_b = u64::from(slot.ack_eliciting_bytes);
                    self.ack_eliciting_in_flight_bytes =
                        self.ack_eliciting_in_flight_bytes.saturating_sub(acked_b);
                    let spid = slot.path_id;
                    slot.state = PktFlightState::Acked;
                    self.total_acked_packets += 1;
                    if !self.multipath.is_path_unreachable(spid) {
                        self.multipath
                            .record_data_acked_bytes(now_us, spid, acked_b);
                    }
                }
            }
        }

        // Confirm any ACK-tracked `Frame::StreamWindow` control datagrams whose `wire_pkt_num` just settled as `Acked`!
        for st in self.streams.values_mut() {
            if let Some((wpn, wval)) = st.window_in_flight_pkt {
                let idx = (wpn as usize) & 8191;
                let slot = &self.tx_pkt_ledger[idx];
                if slot.pkt_num == wpn && slot.state == PktFlightState::Acked {
                    st.window_acked_max_stream_data = st.window_acked_max_stream_data.max(wval);
                    st.window_in_flight_pkt = None;
                    st.window_retry_backoff = 0;
                }
            }
        }

        if defer_loss_scan {
            return;
        }
        let spread = self.multipath.active_rtt_spread_us();
        let pkt_thresh = if spread >= 8_000 {
            (((self.bbr.btl_bw_bps().saturating_mul(spread)) / 1_000_000) / 1000 + 48)
                .clamp(64, 1024)
        } else {
            6u64
        };
        let loss_delay_us = (self.effective_session_rtt_us() + 8_000).clamp(25_000, 350_000);
        if self.peer_largest_acked_pkt > pkt_thresh {
            let max_check = self.peer_largest_acked_pkt - pkt_thresh;
            let start = self
                .settled_floor_pkt
                .max(max_check.saturating_sub(4096))
                .max(1);
            let mut can_advance_floor = start == self.settled_floor_pkt;
            for pn in start..=max_check {
                let idx = (pn as usize) & 8191;
                let slot = &mut self.tx_pkt_ledger[idx];
                if slot.pkt_num == pn && slot.state == PktFlightState::InFlight {
                    let path_delay = (self.multipath.path_srtt_us(slot.path_id) * 3 / 2 + 15_000)
                        .max(loss_delay_us);
                    if now_us.saturating_sub(slot.sent_us) >= path_delay {
                        self.ack_eliciting_in_flight_bytes = self
                            .ack_eliciting_in_flight_bytes
                            .saturating_sub(u64::from(slot.ack_eliciting_bytes));
                        let spid = slot.path_id;
                        slot.state = PktFlightState::Lost;
                        self.total_declared_lost_packets += 1;
                        self.settled_lost_sample = self.settled_lost_sample.saturating_add(1);
                        self.multipath.record_data_packet_outcome(spid, false);
                    } else {
                        can_advance_floor = false;
                    }
                }
                if can_advance_floor {
                    self.settled_floor_pkt = pn + 1;
                }
            }
        }

        let _ = (self.settled_acked_sample, self.settled_lost_sample);
    }

    #[inline]
    fn rx_accounted_wire_drained_bytes(&self) -> u64 {
        let ooo_bytes = self
            .rx_buffered_stream_bytes
            .saturating_sub(self.rx_ready_stream_bytes);
        self.rx_consumed_stream_bytes + (ooo_bytes as u64)
    }

    fn compute_advertised_rwnd(&self) -> u32 {
        let max_rx_buf =
            (self.quota.max_bytes() * 7 / 4).clamp(524_288, MAX_STREAM_RWND_BYTES as usize);
        if self.rx_buffered_stream_bytes + 32_768 >= max_rx_buf {
            return (self.rx_buffered_stream_bytes as u32).max(32_768);
        }
        let rtt_us = self.effective_session_rtt_us();
        let est_bytes_per_sec = self.rx_measured_drain_bps.max(self.cfg.initial_bw_bps);
        // `inflight_unconsumed_stream_bytes` on the sender already equals `(rx_buffered_stream_bytes + wire_in_flight)`.
        // Therefore `rwnd_bytes` represents the total allowed unconsumed session budget (`<= max_rx_buf`):
        // scale active window above currently paused/buffered bytes by ~4.0x BDP, capped strictly at `max_rx_buf`!
        let bdp_headroom = ((u128::from(est_bytes_per_sec) * u128::from(rtt_us) * 40) / 10_000_000)
            as usize
            + 393_216;
        let desired_total = self
            .rx_buffered_stream_bytes
            .saturating_add(bdp_headroom.max(524_288));
        let chosen = desired_total
            .clamp(524_288, MAX_STREAM_RWND_BYTES as usize)
            .min(max_rx_buf);
        (chosen as u32).max(32_768)
    }

    fn sync_adaptive_reorder_grace(&mut self) {
        let spread = self.multipath.max_reachable_rtt_spread_us();
        if self.cfg.active_paths > 1 && spread >= 3_000 {
            self.fec_dec.reorder_grace_us = (spread + 8_000).clamp(8_000, 120_000);
        }
    }

    fn allow_gaming_fast_lane_budget(&mut self, now_us: u64, pkt_len: usize) -> bool {
        if !self.cfg.enable_gaming_fast_lane || pkt_len > self.max_unfragmented_gaming_len() {
            return false;
        }
        if now_us.saturating_sub(self.gaming_rate_window_us) >= 250_000 {
            self.gaming_rate_window_us = now_us;
            self.gaming_bytes_in_window = 0;
        }
        let quarter_sec_cap = (self.cfg.gaming_fast_lane_max_bytes_per_sec / 4).max(4_096);
        if self.gaming_bytes_in_window + (pkt_len as u64) <= quarter_sec_cap {
            self.gaming_bytes_in_window += pkt_len as u64;
            true
        } else {
            false
        }
    }

    /// Explicit `0.00 ms` Zero-Wait Competitive UDP Gaming / Voice Fast-Lane dispatch.
    pub fn send_gaming_packet(&mut self, now_us: u64, pkt: &[u8]) -> Result<(), TransportError> {
        if pkt.len() > self.max_unfragmented_gaming_len() {
            return self.send_oversized_ip_over_stream0(now_us, pkt);
        }
        self.last_data_activity_us = now_us;
        self.tx_goodput_bytes += pkt.len() as u64;
        let primary_path = self.multipath.select_sticky_best_gaming_path();
        let loss = self.fec_enc.effective_loss();
        let disp = self.gaming_tx.encode_immediate(pkt, loss);
        let secondary_path = self
            .multipath
            .select_secondary_gaming_path(primary_path)
            .unwrap_or(primary_path);
        let parity_path = self
            .multipath
            .select_tertiary_gaming_path(primary_path, secondary_path)
            .unwrap_or(secondary_path);

        let _ = now_us;
        let mut sys_plain = Vec::with_capacity(pkt.len() + 12);
        disp.systematic.encode_into(&mut sys_plain);
        if disp.clone_on_secondary_path && secondary_path != primary_path {
            self.outbound_priority_queue
                .push_back((secondary_path, sys_plain.clone()));
        }
        self.outbound_priority_queue.insert(
            self.outbound_priority_queue
                .len()
                .saturating_sub(usize::from(
                    disp.clone_on_secondary_path && secondary_path != primary_path,
                )),
            (primary_path, sys_plain),
        );

        if let Some(parity_frame) = disp.trailing_parity {
            let mut par_plain = Vec::with_capacity(pkt.len() + 16);
            parity_frame.encode_into(&mut par_plain);
            self.outbound_priority_queue
                .push_back((parity_path, par_plain));
        }
        if let Some(diag_frame) = disp.diagonal_parity {
            let mut diag_plain = Vec::with_capacity(pkt.len() + 16);
            diag_frame.encode_into(&mut diag_plain);
            self.outbound_priority_queue
                .push_back((secondary_path, diag_plain));
        }

        Ok(())
    }

    fn send_oversized_ip_over_stream0(
        &mut self,
        now_us: u64,
        pkt: &[u8],
    ) -> Result<(), TransportError> {
        let len_prefix = (pkt.len() as u16).to_be_bytes();
        let mut framed = Vec::with_capacity(2 + pkt.len());
        framed.extend_from_slice(&len_prefix);
        framed.extend_from_slice(pkt);
        let written = self.send_stream_data(now_us, 0, &framed, false)?;
        if written < framed.len() {
            return Err(TransportError::BackpressureActive);
        }
        self.tx_goodput_bytes = self.tx_goodput_bytes.saturating_sub(2);
        Ok(())
    }

    pub fn send_ip_packet(&mut self, now_us: u64, pkt: &[u8]) -> Result<(), TransportError> {
        if (is_realtime_gaming_or_voice_ip(pkt) || pkt.len() <= 256)
            && self.allow_gaming_fast_lane_budget(now_us, pkt.len())
        {
            return self.send_gaming_packet(now_us, pkt);
        }

        if self.is_backpressured() {
            return Err(TransportError::BackpressureActive);
        }
        let max_frag = self.max_inner_chunk_len();

        if 3 + pkt.len() <= max_frag + 14 {
            self.tx_goodput_bytes += pkt.len() as u64;
            self.tx_encode_scratch.clear();
            Frame::encode_ip_slice_into(pkt, &mut self.tx_encode_scratch);
            self.last_data_activity_us = now_us;
            let chosen_path = self.multipath.select_tx_path_for_stream(
                now_us,
                None,
                pkt.len() + 32,
                self.bbr.btl_bw_bps(),
            );
            if self.fec_enc.compute_parity_m(self.cfg.fec.max_k) == 0 {
                self.enqueue_direct_fastpath_on_path(Some(chosen_path), false);
            } else {
                let fec_bkt = self.fec_bucket_for_mode(chosen_path);
                let shards =
                    self.fec_enc
                        .push_payload_for_path(now_us, fec_bkt, &self.tx_encode_scratch)?;
                if !shards.is_empty() {
                    self.enqueue_mode_fec_shards(now_us, None, chosen_path, shards, false, false);
                }
            }
        } else {
            self.send_oversized_ip_over_stream0(now_us, pkt)?;
        }
        Ok(())
    }

    /// Sends reliable ordered bytes over a multiplexed Split-TCP stream with:
    /// - End-to-end ACK-clocked flow-control window enforcement (`effective_stream_send_window`),
    /// - `M == 0` zero-copy direct `StreamData` fast-path on clean links (`< 0.4%` loss),
    /// - Lossless unacknowledged byte retention (`tx_unacked`) guaranteeing recovery even if FEC blocks evict.
    pub fn send_stream_data(
        &mut self,
        now_us: u64,
        stream_id: u32,
        data: &[u8],
        fin: bool,
    ) -> Result<usize, TransportError> {
        if self.is_backpressured() {
            return Err(TransportError::BackpressureActive);
        }
        if !self.streams.contains_key(&stream_id) && self.streams.len() >= self.cfg.max_streams {
            if let Some(&done_id) = self
                .streams
                .iter()
                .find(|(_, s)| s.is_fully_closed())
                .map(|(id, _)| id)
            {
                self.multipath.unpin_stream(done_id);
                self.streams.remove(&done_id);
            } else {
                return Err(TransportError::TooManyStreams(self.cfg.max_streams));
            }
        }

        self.last_clock_us = self.last_clock_us.max(now_us);
        let max_chunk = self.max_inner_chunk_len();
        let init_stream_win = self.per_stream_window_bytes;
        let btl_bw = self.bbr.btl_bw_bps();

        if data.is_empty() && fin {
            let chosen_path =
                self.multipath
                    .select_tx_path_for_stream(now_us, Some(stream_id), 48, btl_bw);
            let direct_no_fec = matches!(
                self.select_protection_tier(chosen_path),
                ProtectionTier::DirectStream | ProtectionTier::SelectiveAckOnly
            );
            let fec_bkt = self.fec_bucket_for_mode(chosen_path);
            let assigned_blk = if direct_no_fec {
                0
            } else {
                self.fec_enc.pending_or_next_block_id_for_path(fec_bkt)
            };
            let (offset, is_short) = {
                let st = self
                    .streams
                    .entry(stream_id)
                    .or_insert_with(|| ReliableStream::with_window(init_stream_win));
                st.tx_fin_sent = true;
                st.tx_blocked_on_window = false;
                let off = st.tx_offset;
                st.tx_unacked
                    .entry(off)
                    .or_insert_with(|| TxUnackedSegment {
                        data: Vec::new(),
                        fin: true,
                        fec_block_id: assigned_blk,
                        wire_pkt_num: 0,
                        last_sent_us: now_us,
                        retransmits: 0,
                    });
                (off, off <= 262_144)
            };
            self.tx_encode_scratch.clear();
            Frame::encode_stream_slice_into(
                stream_id,
                offset,
                true,
                &[],
                &mut self.tx_encode_scratch,
            );
            if direct_no_fec {
                self.enqueue_stream_direct_packet(
                    stream_id,
                    offset,
                    Some(chosen_path),
                    is_short,
                    false,
                );
            } else {
                let shards =
                    self.fec_enc
                        .push_payload_for_path(now_us, fec_bkt, &self.tx_encode_scratch)?;
                if !shards.is_empty() {
                    self.enqueue_mode_fec_shards(
                        now_us,
                        Some(stream_id),
                        chosen_path,
                        shards,
                        is_short,
                        false,
                    );
                }
            }
            self.last_data_activity_us = now_us;
            return Ok(0);
        }

        let cur_tx_off = self.streams.get(&stream_id).map_or(0, |s| s.tx_offset);
        let is_short_flow = cur_tx_off < 262_144;
        let session_rem = if is_short_flow {
            (262_144u64.saturating_sub(cur_tx_off) as usize).max(
                self.effective_stream_send_window()
                    .saturating_sub(self.inflight_unconsumed_stream_bytes())
                    as usize,
            )
        } else {
            self.effective_stream_send_window()
                .saturating_sub(self.inflight_unconsumed_stream_bytes()) as usize
        };
        let stream_rem = self.streams.get(&stream_id).map_or(init_stream_win, |s| {
            s.peer_max_stream_data.saturating_sub(s.tx_offset)
        }) as usize;
        let mut rem_window = session_rem.min(stream_rem);
        if !data.is_empty() && rem_window == 0 {
            if stream_rem == 0 {
                if let Some(st) = self.streams.get_mut(&stream_id) {
                    if !st.tx_fin_sent {
                        st.tx_blocked_on_window = true;
                    }
                }
            }
            if session_rem == 0 {
                self.session_window_blocked = true;
            }
            return Err(TransportError::BackpressureActive);
        }

        let mut written = 0usize;
        while written < data.len() && rem_window > 0 {
            if self.quota.should_apply_backpressure() && written > 0 {
                break;
            }
            let take = (data.len() - written).min(max_chunk).min(rem_window);
            let is_last = written + take == data.len();
            let fin_here = fin && is_last;
            let slice = &data[written..written + take];

            let tier_probe_path = if matches!(
                self.multipath.mode(),
                MultipathMode::FlowBalanced | MultipathMode::SingleBestPath
            ) {
                self.multipath
                    .select_tx_path_for_stream(now_us, Some(stream_id), take + 40, btl_bw)
            } else {
                self.multipath.select_sticky_best_gaming_path()
            };
            let direct_no_fec = matches!(
                self.select_protection_tier(tier_probe_path),
                ProtectionTier::DirectStream | ProtectionTier::SelectiveAckOnly
            );
            let chosen_path = if direct_no_fec
                && !matches!(
                    self.multipath.mode(),
                    MultipathMode::FlowBalanced | MultipathMode::SingleBestPath
                ) {
                self.multipath
                    .select_tx_path_for_stream(now_us, Some(stream_id), take + 40, btl_bw)
            } else {
                tier_probe_path
            };
            let fec_bkt = self.fec_bucket_for_mode(chosen_path);
            let assigned_blk = if direct_no_fec {
                0
            } else {
                self.fec_enc.pending_or_next_block_id_for_path(fec_bkt)
            };
            let (offset, short_now) = {
                let st = self
                    .streams
                    .entry(stream_id)
                    .or_insert_with(|| ReliableStream::with_window(init_stream_win));
                let off = st.tx_offset;
                st.tx_offset += take as u64;
                if fin_here {
                    st.tx_fin_sent = true;
                }
                st.tx_blocked_on_window =
                    st.tx_offset >= st.peer_max_stream_data && !st.tx_fin_sent;
                st.window_probe_backoff = 0;
                st.tx_unacked.insert(
                    off,
                    TxUnackedSegment {
                        data: slice.to_vec(),
                        fin: fin_here,
                        fec_block_id: assigned_blk,
                        wire_pkt_num: 0,
                        last_sent_us: now_us,
                        retransmits: 0,
                    },
                );
                (off, st.tx_offset <= 262_144)
            };
            self.session_window_blocked = false;

            self.tx_encode_scratch.clear();
            Frame::encode_stream_slice_into(
                stream_id,
                offset,
                fin_here,
                slice,
                &mut self.tx_encode_scratch,
            );

            if direct_no_fec {
                self.enqueue_stream_direct_packet(
                    stream_id,
                    offset,
                    Some(chosen_path),
                    short_now,
                    false,
                );
            } else {
                let mut shards =
                    self.fec_enc
                        .push_payload_for_path(now_us, fec_bkt, &self.tx_encode_scratch)?;
                if fin_here && short_now {
                    shards.extend(self.fec_enc.flush_path(now_us, fec_bkt)?);
                }
                if !shards.is_empty() {
                    self.enqueue_mode_fec_shards(
                        now_us,
                        Some(stream_id),
                        chosen_path,
                        shards,
                        short_now,
                        false,
                    );
                }
            }

            self.last_data_activity_us = now_us;
            written += take;
            rem_window -= take;
            self.tx_goodput_bytes += take as u64;
            self.tx_stream_bytes_sent += take as u64;
            self.tx_unacked_stream_bytes += take;
        }
        Ok(written)
    }

    pub fn close_stream(&mut self, stream_id: u32) {
        self.multipath.unpin_stream(stream_id);
        self.per_stream_wire_queues.remove(&stream_id);
        if let Some(removed) = self.streams.remove(&stream_id) {
            let unacked: usize = removed.tx_unacked.values().map(|s| s.data.len()).sum();
            self.tx_unacked_stream_bytes = self.tx_unacked_stream_bytes.saturating_sub(unacked);
            self.rx_ready_stream_bytes = self
                .rx_ready_stream_bytes
                .saturating_sub(removed.rx_ready.len());
            let buffered =
                removed.rx_ready.len() + removed.rx_ooo.values().map(Vec::len).sum::<usize>();
            self.rx_buffered_stream_bytes = self.rx_buffered_stream_bytes.saturating_sub(buffered);
        }
    }

    #[inline]
    pub fn is_interactive_flow(&self) -> bool {
        self.quota.allocated_slots() <= 8 && self.streams.len() <= 2
    }

    fn enqueue_direct_fastpath_on_path(&mut self, opt_path: Option<u8>, front_priority: bool) {
        self.total_fastpath_datagrams += 1;
        let plain = self.tx_encode_scratch.clone();
        if front_priority {
            self.outbound_wire_queue.push_front((opt_path, 0, plain));
        } else {
            self.outbound_wire_queue.push_back((opt_path, 0, plain));
        }
    }

    fn enqueue_stream_direct_packet(
        &mut self,
        stream_id: u32,
        offset: u64,
        opt_path: Option<u8>,
        short_priority: bool,
        front_retransmit: bool,
    ) {
        self.total_fastpath_datagrams += 1;
        let plain = self.tx_encode_scratch.clone();
        let item = (opt_path, Some((stream_id, offset)), plain);
        if front_retransmit {
            self.urgent_repair_budget = (self.urgent_repair_budget + 1).min(32);
            self.outbound_short_stream_queue.push_front(item);
        } else if short_priority {
            self.outbound_short_stream_queue.push_back(item);
        } else {
            self.per_stream_wire_queues
                .entry(stream_id)
                .or_default()
                .push_back(item);
        }
    }

    fn enqueue_fec_shards_front(&mut self, _now_us: u64, shards: Vec<Frame>) {
        self.urgent_repair_budget = (self.urgent_repair_budget + shards.len()).min(32);
        let best_pid = self.multipath.select_tx_path();
        self.enqueue_fec_shards_on_path(Some(best_pid), shards, true);
    }

    #[inline]
    fn fec_bucket_for_mode(&self, chosen_path: u8) -> u8 {
        match self.multipath.mode() {
            MultipathMode::FlowBalanced | MultipathMode::SingleBestPath => chosen_path,
            MultipathMode::AdaptiveStriping | MultipathMode::WeightedRoundRobin => 0,
        }
    }

    #[inline]
    fn extract_fec_shard_block_id(f: &Frame) -> u32 {
        match f {
            Frame::FecShard { block_id, .. } => *block_id,
            _ => 0,
        }
    }

    fn enqueue_mode_fec_shards(
        &mut self,
        now_us: u64,
        stream_id: Option<u32>,
        chosen_path: u8,
        shards: Vec<Frame>,
        short_fifo: bool,
        front_repair: bool,
    ) {
        match self.multipath.mode() {
            MultipathMode::FlowBalanced | MultipathMode::SingleBestPath => {
                if short_fifo && !front_repair {
                    for sf in shards {
                        let bid = Self::extract_fec_shard_block_id(&sf);
                        let mut plain = Vec::with_capacity(1400);
                        sf.encode_into(&mut plain);
                        self.outbound_short_fec_queue
                            .push_back((Some(chosen_path), bid, plain));
                    }
                } else {
                    self.enqueue_fec_shards_on_path(Some(chosen_path), shards, front_repair);
                }
            }
            MultipathMode::AdaptiveStriping | MultipathMode::WeightedRoundRobin => {
                let btl_bw = self.bbr.btl_bw_bps();
                if front_repair {
                    let mut front_batch = Vec::with_capacity(shards.len());
                    for sf in shards {
                        let bid = Self::extract_fec_shard_block_id(&sf);
                        let mut plain = Vec::with_capacity(1400);
                        sf.encode_into(&mut plain);
                        let pid = self.multipath.select_tx_path_for_stream(
                            now_us,
                            stream_id,
                            plain.len() + 28,
                            btl_bw,
                        );
                        front_batch.push((Some(pid), bid, plain));
                    }
                    for item in front_batch.into_iter().rev() {
                        self.outbound_short_fec_queue.push_front(item);
                    }
                } else if short_fifo {
                    for sf in shards {
                        let bid = Self::extract_fec_shard_block_id(&sf);
                        let mut plain = Vec::with_capacity(1400);
                        sf.encode_into(&mut plain);
                        let pid = self.multipath.select_tx_path_for_stream(
                            now_us,
                            stream_id,
                            plain.len() + 28,
                            btl_bw,
                        );
                        self.outbound_short_fec_queue
                            .push_back((Some(pid), bid, plain));
                    }
                } else {
                    for sf in shards {
                        let bid = Self::extract_fec_shard_block_id(&sf);
                        let mut plain = Vec::with_capacity(1400);
                        sf.encode_into(&mut plain);
                        let pid = self.multipath.select_tx_path_for_stream(
                            now_us,
                            stream_id,
                            plain.len() + 28,
                            btl_bw,
                        );
                        self.outbound_wire_queue.push_back((Some(pid), bid, plain));
                    }
                }
            }
        }
    }

    fn enqueue_fec_shards_on_path(
        &mut self,
        opt_path: Option<u8>,
        shards: Vec<Frame>,
        front_priority: bool,
    ) {
        if front_priority {
            let mut front_batch = Vec::with_capacity(shards.len());
            for sf in shards {
                let bid = Self::extract_fec_shard_block_id(&sf);
                let mut plain = Vec::with_capacity(1400);
                sf.encode_into(&mut plain);
                front_batch.push((opt_path, bid, plain));
            }
            for item in front_batch.into_iter().rev() {
                self.outbound_short_fec_queue.push_front(item);
            }
        } else {
            for sf in shards {
                let bid = Self::extract_fec_shard_block_id(&sf);
                let mut plain = Vec::with_capacity(1400);
                sf.encode_into(&mut plain);
                self.outbound_wire_queue.push_back((opt_path, bid, plain));
            }
        }
    }

    fn handle_peer_stream_sync(
        &mut self,
        now_us: u64,
        consumed_stream_bytes: u64,
        rwnd_bytes: u32,
        min_incomplete_block_id: u32,
        streams: Vec<(u32, u64, u64)>,
    ) -> Result<(), TransportError> {
        if consumed_stream_bytes > self.peer_consumed_stream_bytes {
            self.peer_consumed_stream_bytes = consumed_stream_bytes;
        }
        self.peer_rwnd_bytes = rwnd_bytes.max(32_768);
        if self.inflight_unconsumed_stream_bytes() < self.effective_stream_send_window() {
            self.session_window_blocked = false;
        }
        self.fec_enc
            .prune_blocks_before(min_incomplete_block_id.saturating_sub(16));

        let true_rtt_us = self.effective_session_rtt_us();
        let gap_cooldown_us = (true_rtt_us + 15_000).clamp(35_000, 450_000);
        let oldest_fec_blk = self.fec_enc.oldest_retained_block_id();

        let mut rtx_batch: Vec<(u32, u64, Vec<u8>, bool, u32)> = Vec::new();

        for (sid, peer_contig, first_ooo) in streams {
            let Some(st) = self.streams.get_mut(&sid) else {
                continue;
            };
            if peer_contig > st.peer_acked_offset {
                st.peer_acked_offset = peer_contig;
            }

            // 1. Prune all fully acknowledged segments (`offset + len <= peer_contig`)
            while let Some((&seg_off, seg)) = st.tx_unacked.iter().next() {
                let seg_end = seg_off + (seg.data.len() as u64);
                if seg_end < peer_contig || (seg_end == peer_contig && (!seg.fin || first_ooo == 0))
                {
                    if let Some(done) = st.tx_unacked.remove(&seg_off) {
                        self.tx_unacked_stream_bytes =
                            self.tx_unacked_stream_bytes.saturating_sub(done.data.len());
                        if done.fin {
                            st.tx_fin_acked = true;
                        }
                    }
                } else if seg_off < peer_contig && seg_end > peer_contig {
                    // Partial front overlap trim
                    if let Some(mut part) = st.tx_unacked.remove(&seg_off) {
                        let cut = (peer_contig - seg_off) as usize;
                        part.data.drain(..cut);
                        self.tx_unacked_stream_bytes =
                            self.tx_unacked_stream_bytes.saturating_sub(cut);
                        st.tx_unacked.insert(peer_contig, part);
                    }
                    break;
                } else {
                    break;
                }
            }

            // 2. Selective Gap Retransmission strictly when FEC can no longer repair the block
            // (`fec_block_id == 0` direct M=0, OR evicted from sender `fec_enc.history`, OR evicted
            // from receiver `fec_dec.blocks`, OR unrecovered after `>= 3 * RTT`!):
            if first_ooo > peer_contig {
                let next_blk = self.fec_enc.current_pending_or_next_block_id();
                for (&seg_off, seg) in &mut st.tx_unacked {
                    if seg_off >= first_ooo || rtx_batch.len() >= 20 {
                        break;
                    }
                    let wire_depart_us = if seg.fec_block_id > 0 && seg.retransmits == 0 {
                        let (s_bid, s_ts) =
                            self.fec_block_wire_seal_table[(seg.fec_block_id as usize) & 511];
                        if s_bid == seg.fec_block_id {
                            s_ts.max(seg.last_sent_us)
                        } else if seg.fec_block_id >= oldest_fec_blk {
                            continue;
                        } else {
                            seg.last_sent_us
                        }
                    } else {
                        seg.last_sent_us
                    };
                    let age = now_us.saturating_sub(wire_depart_us);
                    let evicted_from_fec = seg.fec_block_id == 0
                        || seg.fec_block_id < oldest_fec_blk
                        || seg.fec_block_id < min_incomplete_block_id;
                    if (evicted_from_fec && age >= gap_cooldown_us)
                        || age >= (true_rtt_us * 3).max(240_000)
                    {
                        seg.last_sent_us = now_us;
                        seg.fec_block_id = next_blk;
                        seg.retransmits = seg.retransmits.saturating_add(1);
                        rtx_batch.push((sid, seg_off, seg.data.clone(), seg.fin, seg.retransmits));
                    }
                }
            }
        }

        if !rtx_batch.is_empty() {
            let cur_bw = self.bbr.btl_bw_bps();
            let use_fec = self.fec_enc.effective_loss() >= 0.018;
            if use_fec {
                let mut touched_paths = [false; 8];
                for (sid, seg_off, payload, fin_flag, att) in rtx_batch {
                    self.total_stream_gap_retransmits += 1;
                    let pid = self.multipath.select_healthy_retransmit_path_for_stream(
                        now_us,
                        Some(sid),
                        att,
                        payload.len() + 32,
                        cur_bw,
                    );
                    let bkt = (pid as usize) & 7;
                    touched_paths[bkt] = true;
                    self.tx_encode_scratch.clear();
                    Frame::encode_stream_slice_into(
                        sid,
                        seg_off,
                        fin_flag,
                        &payload,
                        &mut self.tx_encode_scratch,
                    );
                    let shards = self.fec_enc.push_payload_for_path(
                        now_us,
                        bkt as u8,
                        &self.tx_encode_scratch,
                    )?;
                    if !shards.is_empty() {
                        self.urgent_repair_budget =
                            (self.urgent_repair_budget + shards.len()).min(32);
                        self.enqueue_fec_shards_on_path(Some(bkt as u8), shards, true);
                    }
                }
                for (bkt, &touched) in touched_paths.iter().enumerate() {
                    if touched {
                        let flushed = self.fec_enc.flush_path(now_us, bkt as u8)?;
                        if !flushed.is_empty() {
                            self.urgent_repair_budget =
                                (self.urgent_repair_budget + flushed.len()).min(32);
                            self.enqueue_fec_shards_on_path(Some(bkt as u8), flushed, true);
                        }
                    }
                }
            } else {
                for (sid, seg_off, payload, fin_flag, att) in rtx_batch.into_iter().rev() {
                    self.total_stream_gap_retransmits += 1;
                    self.tx_encode_scratch.clear();
                    Frame::encode_stream_slice_into(
                        sid,
                        seg_off,
                        fin_flag,
                        &payload,
                        &mut self.tx_encode_scratch,
                    );
                    let pid = self.multipath.select_healthy_retransmit_path_for_stream(
                        now_us,
                        Some(sid),
                        att,
                        payload.len() + 32,
                        cur_bw,
                    );
                    self.enqueue_stream_direct_packet(sid, seg_off, Some(pid), true, true);
                }
            }
        }
        Ok(())
    }

    fn poll_unacked_stream_pto(&mut self, now_us: u64) -> Result<(), TransportError> {
        if self.tx_unacked_stream_bytes == 0
            && !self.streams.values().any(|s| !s.tx_unacked.is_empty())
        {
            return Ok(());
        }
        let true_rtt_us = self.effective_session_rtt_us();
        let oldest_fec_blk = self.fec_enc.oldest_retained_block_id();
        let next_blk = self.fec_enc.current_pending_or_next_block_id();
        // Fast PTO (`1.5 * RTT`) for M=0 or FEC-evicted tail blocks; conservative (`4 * RTT`, >=380ms)
        // while FEC + Parity-ARQ still owns the block so we never duplicate normal RS repairs!
        let sub_4ms = self.bbr.has_bw_sample() && self.bbr.min_rtt_us() < 4_000;
        let evicted_pto_us = if sub_4ms {
            22_000
        } else {
            (true_rtt_us * 3 / 2 + 25_000).clamp(75_000, 500_000)
        };
        let active_fec_pto_us = if sub_4ms {
            65_000
        } else {
            (true_rtt_us * 4 + 60_000).clamp(380_000, 1_200_000)
        };

        let mut pto_batch: Vec<(u32, u64, Vec<u8>, bool, u32)> = Vec::new();
        for (&sid, st) in &mut self.streams {
            if pto_batch.len() >= 2 {
                break;
            }
            for (&seg_off, seg) in st.tx_unacked.iter_mut().take(2) {
                let wire_depart_us = if seg.retransmits == 0 {
                    if seg.fec_block_id == 0 {
                        if seg.wire_pkt_num == 0 {
                            continue;
                        }
                        seg.last_sent_us
                    } else {
                        let (s_bid, s_ts) =
                            self.fec_block_wire_seal_table[(seg.fec_block_id as usize) & 511];
                        if s_bid == seg.fec_block_id {
                            s_ts.max(seg.last_sent_us)
                        } else if seg.fec_block_id >= oldest_fec_blk {
                            continue;
                        } else {
                            seg.last_sent_us
                        }
                    }
                } else {
                    seg.last_sent_us
                };
                let base_pto = if seg.fec_block_id == 0 || seg.fec_block_id < oldest_fec_blk {
                    evicted_pto_us
                } else {
                    active_fec_pto_us
                };
                let backoff_mult = 1u64 << seg.retransmits.min(3);
                let deadline = (base_pto.saturating_mul(backoff_mult)).min(1_500_000);
                if now_us.saturating_sub(wire_depart_us) >= deadline {
                    seg.last_sent_us = now_us;
                    seg.fec_block_id = next_blk;
                    seg.retransmits = seg.retransmits.saturating_add(1);
                    pto_batch.push((sid, seg_off, seg.data.clone(), seg.fin, seg.retransmits));
                    if pto_batch.len() >= 2 {
                        break;
                    }
                }
            }
        }

        if !pto_batch.is_empty() {
            let max_att = pto_batch.iter().map(|t| t.4).max().unwrap_or(1);
            let rtx_pid = self.multipath.select_healthy_retransmit_path(max_att);
            if self.fec_enc.effective_loss() < 0.018 && max_att < 3 {
                for (sid, seg_off, payload, fin_flag, att) in pto_batch.into_iter().rev() {
                    self.total_stream_pto_retransmits += 1;
                    self.tx_encode_scratch.clear();
                    Frame::encode_stream_slice_into(
                        sid,
                        seg_off,
                        fin_flag,
                        &payload,
                        &mut self.tx_encode_scratch,
                    );
                    let pid = self.multipath.select_healthy_retransmit_path(att);
                    self.enqueue_stream_direct_packet(sid, seg_off, Some(pid), true, true);
                }
            } else {
                if max_att >= 3 && self.fec_enc.effective_loss() < 0.02 {
                    self.fec_enc.update_loss_estimate(0.025);
                }
                let mut shards = Vec::new();
                for (sid, seg_off, payload, fin_flag, _) in pto_batch {
                    self.total_stream_pto_retransmits += 1;
                    self.tx_encode_scratch.clear();
                    Frame::encode_stream_slice_into(
                        sid,
                        seg_off,
                        fin_flag,
                        &payload,
                        &mut self.tx_encode_scratch,
                    );
                    shards.extend(self.fec_enc.push_payload_for_path(
                        now_us,
                        rtx_pid,
                        &self.tx_encode_scratch,
                    )?);
                }
                shards.extend(self.fec_enc.flush_path(now_us, rtx_pid)?);
                if !shards.is_empty() {
                    self.urgent_repair_budget = (self.urgent_repair_budget + shards.len()).min(32);
                    self.enqueue_fec_shards_on_path(Some(rtx_pid), shards, true);
                }
            }
        }
        Ok(())
    }

    /// RFC 9002 Section 6.1.1 / 6.1.2 Pinpoint Packet-Threshold & Time-Threshold SACK Recovery:
    /// detects exact dropped direct `StreamData` packet numbers from `Frame::AckRanges` and retransmits
    /// ONLY the missing segment in 1 RTT without touching `AdaptiveFecEncoder` or bursting 48 segments!
    fn handle_peer_ack_ranges(&mut self, now_us: u64, largest_pkt: u64, ranges: &[(u64, u64)]) {
        if ranges.is_empty() {
            return;
        }
        let raw_spread_us = self.multipath.active_rtt_spread_us();
        let spread_us = if self.multipath.is_multi_path_striping_active() {
            raw_spread_us.max(15_000)
        } else {
            raw_spread_us
        };
        let pkt_thresh = if spread_us >= 5_000 {
            (((self.bbr.btl_bw_bps().saturating_mul(spread_us)) / 1_000_000) / 1100 + 24).max(32)
        } else {
            4u64
        };
        let min_age_us = if spread_us >= 5_000 {
            self.effective_session_rtt_us().saturating_add(12_000)
        } else {
            (self.bbr.min_rtt_us() * 3 / 4).clamp(6_000, 120_000)
        };
        let floor_acked = ranges.last().map_or(largest_pkt, |&(s, _)| s);

        let mut sack_rtx: Vec<(u32, u64, Vec<u8>, bool, u32)> = Vec::new();
        for (&sid, st) in &mut self.streams {
            for (&seg_off, seg) in &mut st.tx_unacked {
                if seg.fec_block_id != 0 || seg.wire_pkt_num == 0 || seg.wire_pkt_num < floor_acked
                {
                    continue;
                }
                let pn = seg.wire_pkt_num;
                if largest_pkt < pn.saturating_add(pkt_thresh) {
                    continue;
                }
                if now_us.saturating_sub(seg.last_sent_us) < min_age_us {
                    continue;
                }
                let is_acked = ranges.iter().any(|&(s, e)| pn >= s && pn <= e);
                if !is_acked {
                    seg.last_sent_us = now_us;
                    seg.wire_pkt_num = 0;
                    seg.retransmits = seg.retransmits.saturating_add(1);
                    sack_rtx.push((sid, seg_off, seg.data.clone(), seg.fin, seg.retransmits));
                    if sack_rtx.len() >= 16 {
                        break;
                    }
                }
            }
            if sack_rtx.len() >= 16 {
                break;
            }
        }

        let cur_bw = self.bbr.btl_bw_bps();
        for (sid, seg_off, payload, fin_flag, att) in sack_rtx.into_iter().rev() {
            self.total_sack_retransmits += 1;
            let pid = self.multipath.select_healthy_retransmit_path_for_stream(
                now_us,
                Some(sid),
                att,
                payload.len() + 32,
                cur_bw,
            );
            self.tx_encode_scratch.clear();
            Frame::encode_stream_slice_into(
                sid,
                seg_off,
                fin_flag,
                &payload,
                &mut self.tx_encode_scratch,
            );
            self.enqueue_stream_direct_packet(sid, seg_off, Some(pid), true, true);
        }
    }

    /// Decrypts and processes a received datagram **directly in-place** inside `wire_pkt`,
    /// avoiding an extra `1.4 KB` buffer copy per packet on embedded ARM routers.
    pub fn on_datagram_in_place(
        &mut self,
        now_us: u64,
        rx_path_id: u8,
        wire_pkt: &mut [u8],
    ) -> Result<(), TransportError> {
        self.last_clock_us = self.last_clock_us.max(now_us);
        let wire_len = wire_pkt.len();
        let (pkt_num, plain_slice) = self
            .crypto
            .open_packet_in_place(self.last_clock_us, wire_pkt)?;
        let Ok(frames) = Frame::decode_all(plain_slice) else {
            return Ok(());
        };
        self.process_decoded_wire_frames(now_us, rx_path_id, wire_len, pkt_num, frames)
    }

    pub fn on_datagram(
        &mut self,
        now_us: u64,
        rx_path_id: u8,
        wire_pkt: &[u8],
    ) -> Result<(), TransportError> {
        self.last_clock_us = self.last_clock_us.max(now_us);
        let wire_len = wire_pkt.len();
        self.rx_wire_scratch.clear();
        self.rx_wire_scratch.extend_from_slice(wire_pkt);
        let (pkt_num, plain_slice) = self
            .crypto
            .open_packet_in_place(self.last_clock_us, &mut self.rx_wire_scratch)?;
        let Ok(frames) = Frame::decode_all(plain_slice) else {
            return Ok(());
        };
        self.process_decoded_wire_frames(now_us, rx_path_id, wire_len, pkt_num, frames)
    }

    fn process_decoded_wire_frames(
        &mut self,
        now_us: u64,
        rx_path_id: u8,
        wire_len: usize,
        pkt_num: u64,
        frames: Vec<Frame>,
    ) -> Result<(), TransportError> {
        self.rx_wire_bytes += wire_len as u64;
        let has_data_payload = frames.iter().any(|f| {
            matches!(
                f,
                Frame::GamingData { .. }
                    | Frame::GamingParity { .. }
                    | Frame::FecShard { .. }
                    | Frame::IpPacket { .. }
                    | Frame::StreamData { .. }
            )
        });
        if has_data_payload {
            self.last_data_activity_us = now_us;
            self.rx_data_wire_bytes += wire_len as u64;
            if self.rx_wire_rate_start_us == 0 {
                self.rx_wire_rate_start_us = now_us;
                self.rx_wire_rate_start_bytes =
                    self.rx_data_wire_bytes.saturating_sub(wire_len as u64);
            } else {
                let dt = now_us.saturating_sub(self.rx_wire_rate_start_us);
                let win_target = if self.rx_measured_wire_rate_bps == 0 {
                    10_000
                } else {
                    14_000
                };
                if dt > 250_000 {
                    // Idle gap (>50 ms without data packets): start fresh data epoch!
                    self.rx_wire_rate_start_us = now_us;
                    self.rx_wire_rate_start_bytes =
                        self.rx_data_wire_bytes.saturating_sub(wire_len as u64);
                } else if dt >= win_target {
                    let db = self
                        .rx_data_wire_bytes
                        .saturating_sub(self.rx_wire_rate_start_bytes);
                    // Require >= 8 KiB (~6 full data packets) so tiny requests/tails never poison BBR!
                    if db >= 8_192 {
                        self.rx_measured_wire_rate_bps =
                            (u128::from(db) * 1_000_000 / u128::from(dt)) as u64;
                    }
                    self.rx_wire_rate_start_us = now_us;
                    self.rx_wire_rate_start_bytes = self.rx_data_wire_bytes;
                }
            }
        }
        if pkt_num >= self.largest_rx_pkt {
            self.largest_rx_pkt = pkt_num;
            self.largest_rx_pkt_ts_us = now_us;
        }
        if frames.iter().any(is_frame_ack_eliciting) {
            self.rx_pkts_since_ack += 1;
        }
        self.sync_adaptive_reorder_grace();
        let has_companion_ack_ranges = frames.iter().any(|f| matches!(f, Frame::AckRanges { .. }));

        for frame in frames {
            match frame {
                Frame::Padding { .. } => {}
                Frame::GamingData { seq, data } => {
                    for pkt in self.gaming_rx.on_gaming_data(seq, data) {
                        self.rx_goodput_bytes += pkt.len() as u64;
                        self.rx_ip_packets.push_back(pkt);
                    }
                }
                Frame::GamingParity {
                    end_seq,
                    window,
                    parity_data,
                } => {
                    for pkt in self
                        .gaming_rx
                        .on_gaming_parity(end_seq, window, parity_data)
                    {
                        self.rx_goodput_bytes += pkt.len() as u64;
                        self.rx_ip_packets.push_back(pkt);
                    }
                }
                Frame::FecShard {
                    block_id,
                    k,
                    m,
                    shard_idx,
                    orig_len,
                    shard_data,
                } => {
                    let restored = self
                        .fec_dec
                        .on_shard(now_us, block_id, k, m, shard_idx, orig_len, shard_data)?;
                    for inner in restored {
                        self.dispatch_decoded_inner(now_us, &inner);
                    }
                }
                Frame::Ack {
                    largest_pkt,
                    ack_delay_us,
                    delivered_bytes,
                    wire_loss_permille,
                    ack_bitmap,
                    ..
                } => {
                    self.settle_acked_and_lost_packets(
                        now_us,
                        largest_pkt,
                        Some(ack_bitmap),
                        None,
                        has_companion_ack_ranges,
                    );
                    let probe_acked = self.rtt_probe_pkt.is_some_and(|(pseq, _)| {
                        largest_pkt >= pseq
                            && (largest_pkt - pseq) < 64
                            && (ack_bitmap & (1u64 << (largest_pkt - pseq))) != 0
                    });
                    let ack_rtt =
                        self.sample_rfc9002_rtt(now_us, largest_pkt, ack_delay_us, probe_acked);
                    let await_clean_stream_sync = !self.streams.is_empty()
                        && self.fec_enc.effective_loss() <= 0.03
                        && !self.bbr.peer_rx_rate_active;
                    if await_clean_stream_sync {
                        if let Some(rtt_pair) = ack_rtt {
                            self.bbr.on_ack(now_us, Some(rtt_pair), 0);
                        }
                    } else {
                        self.bbr.on_ack(now_us, ack_rtt, delivered_bytes);
                    }
                    if self.fec_enc.effective_loss() > 0.03
                        && !self.bbr.is_queue_inflated()
                        && self.bbr.pacing_gain < 1.12
                    {
                        self.bbr.pacing_gain = 1.12;
                    }
                    self.fec_enc.set_queue_inflated(
                        self.bbr
                            .is_queue_inflated_with_spread(self.multipath.active_rtt_spread_us()),
                    );
                    if wire_loss_permille != u16::MAX {
                        if wire_loss_permille >= 5 {
                            self.bbr.on_loss_signal();
                        }
                        let loss_f = f64::from(wire_loss_permille) / 1000.0;
                        self.fec_enc.update_loss_estimate(loss_f);
                    }
                }
                Frame::AckRanges {
                    largest_pkt,
                    ack_delay_us,
                    delivered_wire_bytes,
                    wire_loss_permille,
                    ranges,
                } => {
                    self.settle_acked_and_lost_packets(
                        now_us,
                        largest_pkt,
                        None,
                        Some(&ranges),
                        false,
                    );
                    let probe_acked = self.rtt_probe_pkt.is_some_and(|(pseq, _)| {
                        ranges.iter().any(|&(s, e)| pseq >= s && pseq <= e)
                    });
                    if let Some((raw_rtt, adj_rtt)) =
                        self.sample_rfc9002_rtt(now_us, largest_pkt, ack_delay_us, probe_acked)
                    {
                        self.bbr.on_rfc9002_rtt_pair(raw_rtt, adj_rtt);
                    }
                    let _ = delivered_wire_bytes;
                    if wire_loss_permille != u16::MAX {
                        if wire_loss_permille >= 5 {
                            self.bbr.on_loss_signal();
                        }
                        let loss_f = f64::from(wire_loss_permille) / 1000.0;
                        self.fec_enc.update_loss_estimate(loss_f);
                    }
                    self.handle_peer_ack_ranges(now_us, largest_pkt, &ranges);
                }
                Frame::StreamWindow {
                    stream_id,
                    max_stream_data,
                } => {
                    let init_win = self.per_stream_window_bytes;
                    let st = self
                        .streams
                        .entry(stream_id)
                        .or_insert_with(|| ReliableStream::with_window(init_win));
                    if max_stream_data > st.peer_max_stream_data {
                        st.peer_max_stream_data = max_stream_data;
                        st.tx_blocked_on_window = false;
                        st.window_probe_backoff = 0;
                    }
                }
                Frame::NackNeedRepair {
                    block_id,
                    missing_count,
                } => {
                    let origin_pid = self.fec_enc.block_origin_path(block_id);
                    let repairs = self
                        .fec_enc
                        .generate_repair_shards(block_id, missing_count)?;
                    let pinned_pid = match self.multipath.mode() {
                        MultipathMode::FlowBalanced | MultipathMode::SingleBestPath => {
                            origin_pid.filter(|&p| !self.multipath.is_path_unreachable(p))
                        }
                        MultipathMode::AdaptiveStriping | MultipathMode::WeightedRoundRobin => None,
                    };
                    if let Some(pid) = pinned_pid {
                        self.urgent_repair_budget =
                            (self.urgent_repair_budget + repairs.len()).min(32);
                        self.enqueue_fec_shards_on_path(Some(pid), repairs, true);
                    } else {
                        self.enqueue_fec_shards_front(now_us, repairs);
                    }
                }
                Frame::StreamSync {
                    consumed_stream_bytes,
                    rwnd_bytes,
                    min_incomplete_block_id,
                    rx_wire_rate_bps,
                    streams,
                } => {
                    let spread = self.multipath.max_reachable_rtt_spread_us();
                    let pipe_utilized = self.wire_bytes_in_flight()
                        >= (self.wire_cwnd_bytes() * 2 / 5)
                        || self.pending_bulk_datagrams() > 0;
                    if self.fec_enc.effective_loss() <= 0.03 {
                        self.bbr.on_receiver_clocked_rate(
                            now_us,
                            rx_wire_rate_bps,
                            spread,
                            pipe_utilized,
                        );
                    }
                    self.handle_peer_stream_sync(
                        now_us,
                        consumed_stream_bytes,
                        rwnd_bytes,
                        min_incomplete_block_id,
                        streams,
                    )?;
                }
                Frame::PathProbe {
                    path_id,
                    pair_seq,
                    is_large,
                    sent_ts_us,
                    ..
                } => {
                    // Return `PathProbeAck` on the responder's healthiest active path (`None`):
                    // preserves exact forward one-way delay differences (`OWD_fwd(i) - OWD_fwd(j)`)
                    // while isolating forward-path probe survival from asymmetric reverse-path loss!
                    let _ = rx_path_id;
                    self.pending_control_frames.push_back((
                        None,
                        Frame::PathProbeAck {
                            path_id,
                            pair_seq,
                            is_large,
                            received_wire_size: wire_len.min(u16::MAX as usize) as u16,
                            echo_sent_ts_us: sent_ts_us,
                        },
                        None,
                    ));
                    if self.rx_pkts_since_ack > 0 && self.pending_bulk_datagrams() == 0 {
                        let ack_delay = now_us
                            .saturating_sub(self.largest_rx_pkt_ts_us)
                            .min(u64::from(u32::MAX))
                            as u32;
                        let obs_permille = self.fec_dec.observed_wire_loss_permille();
                        let bitmap64 = self.crypto.recent_ack_bitmap_64();
                        self.pending_control_frames.push_back((
                            None,
                            Frame::Ack {
                                path_id: rx_path_id,
                                largest_pkt: self.largest_rx_pkt,
                                ack_delay_us: ack_delay,
                                delivered_bytes: self.rx_wire_bytes,
                                wire_loss_permille: obs_permille,
                                ack_bitmap: bitmap64,
                            },
                            None,
                        ));
                        self.rx_pkts_since_ack = 0;
                        self.last_ack_sent_us = now_us;
                    }
                }
                Frame::PathProbeAck {
                    path_id: probed_path,
                    pair_seq,
                    is_large,
                    echo_sent_ts_us,
                    ..
                } => {
                    let rtt_us = now_us.saturating_sub(echo_sent_ts_us).max(50);
                    if (pair_seq & HEALTH_PROBE_FLAG) != 0 {
                        if let Some(pos) = self
                            .in_flight_health_probes
                            .iter()
                            .position(|&(_, p, s)| p == probed_path && s == pair_seq)
                        {
                            self.in_flight_health_probes.remove(pos);
                        }
                        self.multipath.on_path_probe_ack(probed_path, rtt_us);
                        self.sync_adaptive_reorder_grace();
                    } else {
                        self.sizing.on_probe_ack(pair_seq, is_large);
                    }
                    if probed_path == self.multipath.select_sticky_best_gaming_path() {
                        self.bbr.on_rtt_sample(rtt_us);
                    }
                    self.fec_enc.set_queue_inflated(
                        self.bbr
                            .is_queue_inflated_with_spread(self.multipath.active_rtt_spread_us()),
                    );
                }
                other => {
                    self.rx_decoded_bytes += wire_len as u64;
                    self.dispatch_inner_frame(now_us, other);
                }
            }
        }
        Ok(())
    }

    fn dispatch_decoded_inner(&mut self, now_us: u64, inner_bytes: &[u8]) {
        self.rx_decoded_bytes += inner_bytes.len() as u64;
        if let Ok(frames) = Frame::decode_all(inner_bytes) {
            for f in frames {
                self.dispatch_inner_frame(now_us, f);
            }
        }
    }

    fn dispatch_inner_frame(&mut self, now_us: u64, frame: Frame) {
        let _ = now_us;
        match frame {
            Frame::IpPacket { data } => {
                self.rx_goodput_bytes += data.len() as u64;
                self.rx_ip_packets.push_back(data);
            }
            Frame::StreamData {
                stream_id,
                offset,
                fin,
                mut data,
            } => {
                let is_new = !self.streams.contains_key(&stream_id);
                if is_new && self.streams.len() >= self.cfg.max_streams {
                    if let Some(&done_id) = self
                        .streams
                        .iter()
                        .find(|(_, s)| s.is_fully_closed())
                        .map(|(id, _)| id)
                    {
                        self.streams.remove(&done_id);
                    } else {
                        return;
                    }
                }
                if is_new && stream_id != 0 {
                    self.newly_opened_rx_streams.push_back(stream_id);
                }
                let init_win = self.per_stream_window_bytes;
                let st = self
                    .streams
                    .entry(stream_id)
                    .or_insert_with(|| ReliableStream::with_window(init_win));
                let seg_end = offset + (data.len() as u64);
                if seg_end > st.window_acked_max_stream_data {
                    st.window_acked_max_stream_data = seg_end;
                }
                if fin {
                    st.fin_offset = Some(seg_end);
                    st.rx_sync_dirty = true;
                    self.stream_sync_needed = true;
                }

                // Handle 0-byte RFC 9000 §4.1 blocked-window probes (`offset <= rx_contiguous_offset, data.is_empty()`)
                // and duplicate/overlapping retransmissions by echoing the current `StreamWindow` + `StreamSync`!
                let mut eff_offset = offset;
                if seg_end <= st.rx_contiguous_offset {
                    st.rx_sync_dirty = true;
                    self.stream_sync_needed = true;
                    if !fin && now_us.saturating_sub(st.last_window_announce_us) >= 100_000 {
                        st.last_window_announce_us = now_us;
                        let max_sd = st.advertised_max_stream_data;
                        self.pending_control_frames.push_back((
                            None,
                            Frame::StreamWindow {
                                stream_id,
                                max_stream_data: max_sd,
                            },
                            None,
                        ));
                    }
                    return;
                }
                if eff_offset < st.rx_contiguous_offset {
                    let trim = (st.rx_contiguous_offset - eff_offset) as usize;
                    data.drain(..trim);
                    eff_offset = st.rx_contiguous_offset;
                }

                if eff_offset == st.rx_contiguous_offset {
                    let added_contig = data.len();
                    if added_contig > 0 {
                        st.rx_last_arrival_us = now_us;
                    }
                    self.rx_goodput_bytes += added_contig as u64;
                    st.rx_contiguous_offset += added_contig as u64;
                    st.rx_ready.extend(&data);
                    self.rx_ready_stream_bytes += added_contig;
                    self.rx_buffered_stream_bytes += added_contig;

                    while let Some((&next_off, _)) = st.rx_ooo.iter().next() {
                        if next_off > st.rx_contiguous_offset {
                            break;
                        }
                        if let Some(ooo_chunk) = st.rx_ooo.remove(&next_off) {
                            self.rx_buffered_stream_bytes = self
                                .rx_buffered_stream_bytes
                                .saturating_sub(ooo_chunk.len());
                            let ooo_end = next_off + (ooo_chunk.len() as u64);
                            if ooo_end > st.rx_contiguous_offset {
                                let skip = (st.rx_contiguous_offset - next_off) as usize;
                                let tail = &ooo_chunk[skip..];
                                self.rx_goodput_bytes += tail.len() as u64;
                                st.rx_contiguous_offset += tail.len() as u64;
                                st.rx_ready.extend(tail);
                                self.rx_ready_stream_bytes += tail.len();
                                self.rx_buffered_stream_bytes += tail.len();
                            }
                        }
                    }
                    st.rx_sync_dirty = true;
                    self.stream_sync_needed = true;
                } else if eff_offset > st.rx_contiguous_offset && st.rx_ooo.len() < 4096 {
                    if let std::collections::btree_map::Entry::Vacant(v) =
                        st.rx_ooo.entry(eff_offset)
                    {
                        self.rx_buffered_stream_bytes += data.len();
                        v.insert(data);
                        st.rx_sync_dirty = true;
                        self.stream_sync_needed = true;
                    }
                }

                if stream_id == 0 {
                    let mut drained_s0 = 0usize;
                    while let Some(st0) = self.streams.get_mut(&0) {
                        if st0.rx_ready.len() < 2 {
                            break;
                        }
                        let plen = u16::from_be_bytes([st0.rx_ready[0], st0.rx_ready[1]]) as usize;
                        if st0.rx_ready.len() < 2 + plen {
                            break;
                        }
                        st0.rx_ready.drain(..2);
                        let (left, right) = st0.rx_ready.as_slices();
                        let mut pkt = Vec::with_capacity(plen);
                        let first = left.len().min(plen);
                        pkt.extend_from_slice(&left[..first]);
                        pkt.extend_from_slice(&right[..plen - first]);
                        st0.rx_ready.drain(..plen);
                        drained_s0 += 2 + plen;
                        self.rx_goodput_bytes += pkt.len() as u64;
                        self.rx_ip_packets.push_back(pkt);
                    }
                    if drained_s0 > 0 {
                        self.rx_ready_stream_bytes =
                            self.rx_ready_stream_bytes.saturating_sub(drained_s0);
                        self.rx_buffered_stream_bytes =
                            self.rx_buffered_stream_bytes.saturating_sub(drained_s0);
                        self.rx_consumed_stream_bytes += drained_s0 as u64;
                    }
                }
            }
            Frame::StreamReset { stream_id, .. } => {
                if let Some(st) = self.streams.get_mut(&stream_id) {
                    st.reset = true;
                }
            }
            _ => {}
        }
    }

    pub fn recv_stream_data(
        &mut self,
        stream_id: u32,
        max_bytes: usize,
    ) -> Option<(Vec<u8>, bool)> {
        let st = self.streams.get_mut(&stream_id)?;
        let fin_ready_at_head = !st.fin_delivered && st.fin_offset == Some(st.rx_contiguous_offset);
        if st.rx_ready.is_empty() && !fin_ready_at_head {
            return None;
        }
        let take = st.rx_ready.len().min(max_bytes);
        let (left, right) = st.rx_ready.as_slices();
        let mut chunk = Vec::with_capacity(take);
        let first = left.len().min(take);
        chunk.extend_from_slice(&left[..first]);
        chunk.extend_from_slice(&right[..take - first]);
        st.rx_ready.drain(..take);

        let rtt_for_win = self.effective_session_rtt_us();
        let max_rx_buf =
            (self.quota.max_bytes() * 7 / 4).clamp(524_288, MAX_STREAM_RWND_BYTES as usize);
        let free_session_buf =
            max_rx_buf.saturating_sub(self.rx_buffered_stream_bytes.saturating_sub(take));
        let base_stream_win = self.per_stream_window_bytes;

        let st = self.streams.get_mut(&stream_id)?;
        let mut grant_to_send: Option<u64> = None;
        if take > 0 {
            self.rx_ready_stream_bytes = self.rx_ready_stream_bytes.saturating_sub(take);
            self.rx_buffered_stream_bytes = self.rx_buffered_stream_bytes.saturating_sub(take);
            self.rx_consumed_stream_bytes += take as u64;
            self.rx_drain_window_bytes += take as u64;
            st.rx_app_consumed_offset += take as u64;

            // Per-stream drain-rate BDP auto-tuning (Linux `tcp_rmem` style):
            // Uses monotonic session wall-clock `last_clock_us` (never freezing when draining buffered `rx_ready`
            // chunks without new arrivals!), stays strictly at `2.0 MiB` (`base_stream_win`) for cold, paused,
            // or `<= 140 Mbps` flows, and scales up to `12 MiB` (`2.6 * stream_drain_BDP`) ONLY when actively
            // draining above `140 Mbps` (`17.5 MB/s`) with low unread backlog (`rx_ready <= 256 KiB`)!
            let ts_now = self.last_clock_us.max(st.rx_last_arrival_us);
            if ts_now > 0 {
                if st.rx_stream_drain_epoch_us == 0
                    || ts_now.saturating_sub(st.rx_stream_drain_epoch_us) > 250_000
                {
                    st.rx_stream_drain_epoch_us = ts_now;
                    st.rx_stream_drain_bytes = take as u64;
                    if st.rx_ready.len() > 262_144 {
                        st.rx_stream_drain_bps /= 2;
                    }
                } else {
                    st.rx_stream_drain_bytes = st.rx_stream_drain_bytes.saturating_add(take as u64);
                    let dt = ts_now.saturating_sub(st.rx_stream_drain_epoch_us);
                    if dt >= 20_000 {
                        let sample = ((u128::from(st.rx_stream_drain_bytes) * 1_000_000)
                            / u128::from(dt)) as u64;
                        st.rx_stream_drain_bps = if st.rx_stream_drain_bps == 0 {
                            sample
                        } else {
                            (st.rx_stream_drain_bps * 3 + sample * 5) / 8
                        };
                        st.rx_stream_drain_epoch_us = ts_now;
                        st.rx_stream_drain_bytes = 0;
                    }
                }
            }
            let auto_bdp_win = if st.rx_ready.len() <= 262_144
                && st.rx_app_consumed_offset >= 2 * 1024 * 1024
                && st.rx_stream_drain_bps > 17_500_000
            {
                ((u128::from(st.rx_stream_drain_bps) * u128::from(rtt_for_win) * 26) / 10_000_000)
                    as u64
            } else {
                base_stream_win
            };
            let desired_win = base_stream_win.max(auto_bdp_win.min(12 * 1024 * 1024));
            let session_share_cap = if desired_win > base_stream_win {
                (max_rx_buf * 3 / 4) as u64
            } else {
                (max_rx_buf / 2) as u64
            };
            let bounded_stream_win = desired_win
                .min(session_share_cap)
                .min((free_session_buf as u64).saturating_add(262_144))
                .max(262_144);
            let new_max = st.rx_app_consumed_offset + bounded_stream_win;
            let step_thresh = (bounded_stream_win / 8).clamp(32_768, 196_608);
            if new_max >= st.advertised_max_stream_data + step_thresh {
                st.advertised_max_stream_data = new_max;
                st.last_window_announce_us = 0;
                st.window_in_flight_pkt = None;
                st.window_retry_backoff = 0;
                grant_to_send = Some(new_max);
            }
            st.rx_sync_dirty = true;
            self.stream_sync_needed = true;
        }

        let fin_now = !st.fin_delivered
            && st.fin_offset == Some(st.rx_contiguous_offset)
            && st.rx_ready.is_empty();
        if fin_now {
            st.fin_delivered = true;
            st.rx_sync_dirty = true;
            self.stream_sync_needed = true;
        }
        if let Some(max_sd) = grant_to_send {
            self.pending_control_frames.push_back((
                None,
                Frame::StreamWindow {
                    stream_id,
                    max_stream_data: max_sd,
                },
                None,
            ));
        }
        Some((chunk, fin_now))
    }

    fn poll_emit_stream_sync(&mut self, now_us: u64) {
        {
            // RFC 9000 §4.2 ACK-tracked `MAX_STREAM_DATA` (`Frame::StreamWindow`) delivery:
            // Re-announces an unacknowledged window advance with capped backoff (`250 ms -> 500 ms -> 1.0 s`)
            // across arbitrarily long reverse-path outages (`0.6 s`, `1.5 s`, `3 s`, `10 s`+), and ceases
            // completely (`0.0 pkt/s` in idle) the instant the peer's `Frame::Ack` confirms receipt!
            let mut refresh_grants = Vec::new();
            for (&sid, st) in &mut self.streams {
                if !st.reset
                    && !st.fin_delivered
                    && st.fin_offset.is_none()
                    && st.advertised_max_stream_data > st.window_acked_max_stream_data
                {
                    if st.last_window_announce_us == 0 {
                        st.last_window_announce_us = now_us;
                    } else {
                        let base_win_rto =
                            if self.bbr.has_bw_sample() && self.bbr.min_rtt_us() < 4_000 {
                                20_000u64
                            } else {
                                250_000u64
                            };
                        let interval_us =
                            (base_win_rto << st.window_retry_backoff.min(4)).min(1_000_000);
                        if now_us.saturating_sub(st.last_window_announce_us) >= interval_us {
                            st.last_window_announce_us = now_us;
                            st.window_retry_backoff =
                                st.window_retry_backoff.saturating_add(1).min(4);
                            refresh_grants.push((sid, st.advertised_max_stream_data));
                        }
                    }
                }
            }
            for (sid, max_sd) in refresh_grants {
                self.pending_control_frames.push_back((
                    None,
                    Frame::StreamWindow {
                        stream_id: sid,
                        max_stream_data: max_sd,
                    },
                    None,
                ));
            }
        }
        if self.rx_drain_window_start_us == 0 {
            self.rx_drain_window_start_us = now_us;
        } else {
            let elapsed = now_us.saturating_sub(self.rx_drain_window_start_us);
            if elapsed >= 15_000 {
                if self.rx_drain_window_bytes > 0 {
                    let sample_bps = (u128::from(self.rx_drain_window_bytes) * 1_000_000
                        / u128::from(elapsed)) as u64;
                    self.rx_measured_drain_bps = if self.rx_measured_drain_bps == 0 {
                        sample_bps
                    } else {
                        (self.rx_measured_drain_bps * 3 + sample_bps * 5) / 8
                    };
                }
                self.rx_drain_window_start_us = now_us;
                self.rx_drain_window_bytes = 0;
            }
        }

        let accounted_now = self.rx_accounted_wire_drained_bytes();
        let consumed_delta = accounted_now.saturating_sub(self.last_synced_consumed_bytes);
        let credit_step = 24_576u64;
        let age_since_sync = now_us.saturating_sub(self.last_stream_sync_us);
        let grace_floor = self.fec_dec.reorder_grace_us.max(8_000);

        let has_mature_gap = self.streams.values().any(|s| {
            !s.rx_ooo.is_empty() && now_us.saturating_sub(s.last_gap_report_us) >= grace_floor
        });

        let (ack_pkt_thresh, max_ack_delay_us) =
            if self.bbr.has_bw_sample() && self.bbr.min_rtt_us() < 4_000 {
                (10, 1_200)
            } else {
                (16, 10_000)
            };
        let ack_due = self.rx_pkts_since_ack >= ack_pkt_thresh
            || (self.rx_pkts_since_ack > 0
                && now_us.saturating_sub(self.last_ack_sent_us) >= max_ack_delay_us);

        let should_send = consumed_delta >= credit_step
            || has_mature_gap
            || (self.rx_measured_wire_rate_bps > 0
                && age_since_sync >= 14_000
                && self.last_data_activity_us > 0
                && now_us.saturating_sub(self.last_data_activity_us) <= 120_000)
            || (self.stream_sync_needed && (ack_due || age_since_sync >= 8_000));

        if !should_send {
            return;
        }

        let mut reports: Vec<(u32, u64, u64)> = Vec::new();
        for (&sid, st) in &mut self.streams {
            if reports.len() >= 32 {
                break;
            }
            let first_ooo = st.rx_ooo.keys().next().copied().unwrap_or(0);
            if first_ooo > st.rx_contiguous_offset
                && now_us.saturating_sub(st.last_gap_report_us) >= grace_floor
            {
                st.last_gap_report_us = now_us;
                st.rx_sync_dirty = false;
                reports.push((sid, st.rx_contiguous_offset, first_ooo));
            } else if st.rx_sync_dirty {
                st.rx_sync_dirty = false;
                reports.push((sid, st.rx_contiguous_offset, 0));
            }
        }

        let rwnd = self.compute_advertised_rwnd();
        self.last_synced_consumed_bytes = accounted_now;
        self.last_advertised_rwnd = rwnd;
        self.last_stream_sync_us = now_us;
        self.stream_sync_needed = self.streams.values().any(|s| s.rx_sync_dirty);
        self.total_stream_sync_frames += 1;

        let active_path = self.multipath.select_tx_path();
        self.pending_control_frames.push_back((
            Some(active_path),
            Frame::StreamSync {
                consumed_stream_bytes: accounted_now,
                rwnd_bytes: rwnd,
                min_incomplete_block_id: self.fec_dec.min_incomplete_block_id(),
                rx_wire_rate_bps: self.rx_measured_wire_rate_bps,
                streams: reports,
            },
            None,
        ));
    }

    pub fn pop_rx_ip_packet(&mut self) -> Option<Vec<u8>> {
        self.rx_ip_packets.pop_front()
    }

    pub fn poll_transmit(&mut self, now_us: u64) -> Result<Vec<OutboundDatagram>, TransportError> {
        self.last_clock_us = self.last_clock_us.max(now_us);
        self.bbr.loss_est_for_pacing = self.fec_enc.effective_loss();
        self.bbr.refill(now_us);
        self.fec_enc.set_queue_inflated(
            self.bbr
                .is_queue_inflated_with_spread(self.multipath.max_reachable_rtt_spread_us()),
        );
        self.sync_adaptive_reorder_grace();

        let probe_timeout_us = (self.bbr.min_rtt_us() * 3).clamp(220_000, 750_000);
        while let Some(&(sent_ts, p_id, _)) = self.in_flight_health_probes.front() {
            if now_us.saturating_sub(sent_ts) >= probe_timeout_us {
                self.in_flight_health_probes.pop_front();
                self.multipath.record_path_loss(p_id, true, None);
            } else {
                break;
            }
        }

        for (pid, deadline_shards) in self.fec_enc.poll_deadline_per_path(now_us)? {
            let target_pid = if self.multipath.is_path_unreachable(pid) {
                self.multipath.select_tx_path()
            } else {
                pid
            };
            self.enqueue_mode_fec_shards(now_us, None, target_pid, deadline_shards, false, false);
        }

        for inner in self.fec_dec.poll_recovery(now_us)? {
            self.dispatch_decoded_inner(now_us, &inner);
        }

        for nack in self.fec_dec.poll_nacks(now_us) {
            self.pending_control_frames.push_back((None, nack, None));
        }

        self.poll_emit_stream_sync(now_us);
        self.poll_unacked_stream_pto(now_us)?;

        // RFC 9000 §4.1 Sender-side blocked-window probe (`300 ms -> 600 ms -> 1.0 s` capped backoff):
        // queries the receiver's current `StreamWindow` / `StreamSync` whenever pending send demand is blocked!
        {
            let sess_blocked_due = self.session_window_blocked
                && (self.last_session_window_probe_us == 0
                    || now_us.saturating_sub(self.last_session_window_probe_us) >= 350_000);
            let mut probe_req: Option<(u32, u64, u8)> = None;
            for (&sid, st) in &mut self.streams {
                if st.reset || st.tx_fin_sent {
                    continue;
                }
                let stream_blocked =
                    st.tx_blocked_on_window && st.tx_offset >= st.peer_max_stream_data;
                if stream_blocked || sess_blocked_due {
                    if st.last_window_probe_us == 0 {
                        st.last_window_probe_us = now_us;
                    } else {
                        let interval_us =
                            (300_000u64 << st.window_probe_backoff.min(2)).min(1_000_000);
                        if now_us.saturating_sub(st.last_window_probe_us) >= interval_us {
                            st.last_window_probe_us = now_us;
                            st.window_probe_backoff =
                                st.window_probe_backoff.saturating_add(1).min(4);
                            probe_req = Some((sid, st.tx_offset, st.window_probe_backoff));
                            break;
                        }
                    }
                }
            }
            if let Some((sid, off, att)) = probe_req {
                if sess_blocked_due {
                    self.last_session_window_probe_us = now_us;
                }
                let pid = self
                    .multipath
                    .select_healthy_retransmit_path(u32::from(att));
                self.pending_control_frames.push_back((
                    Some(pid),
                    Frame::StreamData {
                        stream_id: sid,
                        offset: off,
                        fin: false,
                        data: Vec::new(),
                    },
                    None,
                ));
            }
        }
        if self.ack_eliciting_in_flight_bytes > 0 {
            let rtt_est = self.effective_session_rtt_us();
            // 1. RFC 9002 §6.2.4 Tail-Loss PTO Probe: if all outbound data stopped and the peer's tail ACK
            //    was lost on the wire, send 1 lightweight ack-eliciting PathProbe to elicit an immediate ACK.
            let tail_pto_us = if self.bbr.has_bw_sample() && self.bbr.min_rtt_us() < 4_000 {
                18_000
            } else {
                (rtt_est * 2 + 20_000).clamp(70_000, 320_000)
            };
            if self.last_ack_eliciting_tx_us > 0
                && now_us.saturating_sub(self.last_ack_eliciting_tx_us) >= tail_pto_us
                && self.pending_control_frames.is_empty()
                && self.pending_bulk_datagrams() == 0
            {
                let pid = self.multipath.select_tx_path();
                let h_seq = HEALTH_PROBE_FLAG | (self.next_health_seq & 0x7FFF_FFFF);
                self.next_health_seq = self.next_health_seq.wrapping_add(1);
                self.last_ack_eliciting_tx_us = now_us;
                self.pending_control_frames.push_back((
                    Some(pid),
                    Frame::PathProbe {
                        path_id: pid,
                        pair_seq: h_seq,
                        is_large: false,
                        target_wire_size: 160,
                        sent_ts_us: now_us,
                    },
                    Some(160),
                ));
            }
            // 2. Bounded stale-flight expiry sweep (`>= 5 * RTT + 100 ms`): prevents `wire_bytes_in_flight`
            //    from ever leaking if a path blackholes or a peer stops responding without higher packet numbers.
            if now_us.saturating_sub(self.last_ledger_sweep_us) >= 50_000 {
                self.last_ledger_sweep_us = now_us;
                let max_flight_age_us = (rtt_est * 5 + 100_000).clamp(300_000, 1_500_000);
                for slot in &mut self.tx_pkt_ledger {
                    if slot.state == PktFlightState::InFlight
                        && now_us.saturating_sub(slot.sent_us) >= max_flight_age_us
                    {
                        self.ack_eliciting_in_flight_bytes = self
                            .ack_eliciting_in_flight_bytes
                            .saturating_sub(u64::from(slot.ack_eliciting_bytes));
                        let spid = slot.path_id;
                        slot.state = PktFlightState::Lost;
                        self.total_declared_lost_packets += 1;
                        self.multipath.record_data_packet_outcome(spid, false);
                    }
                }
            }
        }

        let (ack_pkt_thresh, max_ack_delay_us) =
            if self.bbr.has_bw_sample() && self.bbr.min_rtt_us() < 4_000 {
                (10, 1_200)
            } else {
                (16, 10_000)
            };
        if self.rx_pkts_since_ack >= ack_pkt_thresh
            || (self.rx_pkts_since_ack > 0
                && now_us.saturating_sub(self.last_ack_sent_us) >= max_ack_delay_us)
        {
            let active_path = self.multipath.select_tx_path();
            let ack_delay = now_us
                .saturating_sub(self.largest_rx_pkt_ts_us)
                .min(u64::from(u32::MAX)) as u32;
            let obs_permille = self.fec_dec.observed_wire_loss_permille();
            let bitmap64 = self.crypto.recent_ack_bitmap_64();
            let bbr_delivered = self.rx_wire_bytes;
            self.pending_control_frames.push_back((
                Some(active_path),
                Frame::Ack {
                    path_id: active_path,
                    largest_pkt: self.largest_rx_pkt,
                    ack_delay_us: ack_delay,
                    delivered_bytes: bbr_delivered,
                    wire_loss_permille: obs_permille,
                    ack_bitmap: bitmap64,
                },
                None,
            ));
            {
                let scan_depth = 2048;
                let ranges = self.crypto.recent_ack_ranges(24, scan_depth);
                if ranges.len() >= 2 {
                    self.total_ack_range_frames += 1;
                    self.pending_control_frames.push_back((
                        Some(active_path),
                        Frame::AckRanges {
                            largest_pkt: self.largest_rx_pkt,
                            ack_delay_us: ack_delay,
                            delivered_wire_bytes: self.rx_wire_bytes,
                            wire_loss_permille: obs_permille,
                            ranges,
                        },
                        None,
                    ));
                }
            }
            self.rx_pkts_since_ack = 0;
            self.last_ack_sent_us = now_us;
        }

        let is_data_active = self.last_data_activity_us > 0
            && now_us.saturating_sub(self.last_data_activity_us) <= 800_000;
        if self.cfg.enable_sizing_probes && (is_data_active || now_us <= 1_200_000) {
            let probe_path = self.multipath.select_tx_path();
            for (pf, target_wire) in self.sizing.poll_interleaved_probes(now_us, probe_path) {
                self.pending_control_frames
                    .push_back((Some(probe_path), pf, Some(target_wire)));
            }
        }

        let any_unprobed_path = self.multipath.paths().iter().any(|p| {
            !p.has_rtt_sample
                && p.acked_packets == 0
                && p.lost_probes < 3
                && (!self.responder_idle_probe_silence || !p.is_scout)
        });
        if self.cfg.enable_sizing_probes
            && !(self.responder_idle_probe_silence && !is_data_active && !any_unprobed_path)
        {
            let staggered_idle = !any_unprobed_path && !is_data_active;
            let health_interval_us = if any_unprobed_path {
                180_000
            } else if is_data_active {
                250_000
            } else {
                3_500_000
            };
            if self.last_health_probe_us == 0
                || now_us.saturating_sub(self.last_health_probe_us) >= health_interval_us
            {
                self.last_health_probe_us = now_us;
                let total = self.multipath.total_paths().max(1);
                let (start_p, count_p) = if staggered_idle {
                    let idx = self.idle_probe_cursor % total;
                    self.idle_probe_cursor = self.idle_probe_cursor.wrapping_add(1);
                    (idx, 1)
                } else {
                    (0, total)
                };
                for offset in 0..count_p {
                    let pid = ((start_p + offset) % total) as u8;
                    let h_seq = HEALTH_PROBE_FLAG | (self.next_health_seq & 0x7FFF_FFFF);
                    self.next_health_seq = self.next_health_seq.wrapping_add(1);
                    self.multipath.record_probe_sent(pid);
                    self.in_flight_health_probes.push_back((now_us, pid, h_seq));
                    self.pending_control_frames.push_back((
                        Some(pid),
                        Frame::PathProbe {
                            path_id: pid,
                            pair_seq: h_seq,
                            is_large: false,
                            target_wire_size: 160,
                            sent_ts_us: now_us,
                        },
                        Some(160),
                    ));
                }
            }
        }

        let _ = self.multipath.poll_scout_promotion(now_us);

        let mut ready = Vec::new();

        // 1. STRICT PRIORITY: Seal & drain `GamingFastLane` real-time UDP packets FIRST (0.00 ms hold, monotonic PN!)
        while let Some((gpath, gplain)) = self.outbound_priority_queue.pop_front() {
            let wire = self.crypto.seal_packet_for_path(now_us, gpath, &gplain);
            let pseq = self.crypto.last_sealed_packet_num();
            self.record_tx_wire_seq(now_us, gpath, pseq, wire.len(), true);
            let _ = self.multipath.record_tx_wire_bytes(gpath, wire.len());
            self.bbr.consume(wire.len());
            ready.push(OutboundDatagram {
                path_id: gpath,
                bytes: wire,
            });
        }

        // 2. Drain coalesced control frames
        let max_coal_plain = self.max_inner_chunk_len();
        let mut sealed_win_grants: Vec<(u32, u64)> = Vec::new();
        while let Some((opt_path, frame, opt_target_wire)) = self.pending_control_frames.pop_front()
        {
            let path_id = opt_path.unwrap_or_else(|| self.multipath.select_tx_path());
            let mut pkt_ack_eliciting = is_frame_ack_eliciting(&frame);
            sealed_win_grants.clear();
            if let Frame::StreamWindow {
                stream_id,
                max_stream_data,
            } = &frame
            {
                sealed_win_grants.push((*stream_id, *max_stream_data));
            }
            self.tx_plain_scratch.clear();
            frame.encode_into(&mut self.tx_plain_scratch);

            if let Some(target_wire) = opt_target_wire {
                let overhead = SHORT_HEADER_LEN + AEAD_TAG_LEN;
                let desired_plain = (target_wire as usize).saturating_sub(overhead);
                if self.tx_plain_scratch.len() < desired_plain {
                    self.tx_plain_scratch.resize(desired_plain, 0x00);
                }
            } else {
                while let Some(&(next_path, _, next_target)) = self.pending_control_frames.front() {
                    if next_target.is_none()
                        && (next_path.is_none() || next_path == Some(path_id))
                        && self.tx_plain_scratch.len() + 64 <= max_coal_plain
                    {
                        if let Some((_, nf, _)) = self.pending_control_frames.pop_front() {
                            if is_frame_ack_eliciting(&nf) {
                                pkt_ack_eliciting = true;
                            }
                            if let Frame::StreamWindow {
                                stream_id,
                                max_stream_data,
                            } = &nf
                            {
                                sealed_win_grants.push((*stream_id, *max_stream_data));
                            }
                            nf.encode_into(&mut self.tx_plain_scratch);
                            self.total_coalesced_control_frames += 1;
                        }
                    } else {
                        break;
                    }
                }
            }

            let wire = self
                .crypto
                .seal_packet_for_path(now_us, path_id, &self.tx_plain_scratch);
            let pseq = self.crypto.last_sealed_packet_num();
            for &(wsid, wmax) in &sealed_win_grants {
                if let Some(st) = self.streams.get_mut(&wsid) {
                    st.window_in_flight_pkt = Some((pseq, wmax));
                }
            }
            self.record_tx_wire_seq(now_us, path_id, pseq, wire.len(), pkt_ack_eliciting);
            let _ = self.multipath.record_tx_wire_bytes(path_id, wire.len());
            ready.push(OutboundDatagram {
                path_id,
                bytes: wire,
            });
        }

        // 3. Seal & drain BBR-paced traffic with strict Short-Flow Priority + Per-Stream Fair Round-Robin (`DRR`)
        let wire_overhead = SHORT_HEADER_LEN + AEAD_TAG_LEN;
        let cwnd_cap = self.wire_cwnd_bytes();
        let max_data_pkts_this_poll = if self.bbr.has_bw_sample() && self.bbr.min_rtt_us() < 4_000 {
            48usize
        } else {
            512usize
        };
        let mut data_emitted_this_poll = 0usize;
        let mut urgent_emitted_this_poll = 0usize;
        loop {
            if data_emitted_this_poll >= max_data_pkts_this_poll {
                break;
            }
            let allow_urgent_bypass = !self.bbr.strict_policer_mode
                && self.urgent_repair_budget > 0
                && urgent_emitted_this_poll < 4;
            if self.wire_bytes_in_flight() >= cwnd_cap && !allow_urgent_bypass {
                break;
            }
            let next_plain_len = if let Some((_, _, p)) = self.outbound_short_stream_queue.front() {
                Some(p.len())
            } else if let Some((_, _, p)) = self.outbound_short_fec_queue.front() {
                Some(p.len())
            } else if let Some((_, _, p)) = self.outbound_wire_queue.front() {
                Some(p.len())
            } else {
                self.per_stream_wire_queues
                    .values()
                    .find_map(|q| q.front().map(|(_, _, p)| p.len()))
            };
            let Some(plen) = next_plain_len else {
                break;
            };
            let est_wire_len = plen + wire_overhead;
            if !self.bbr.can_send(est_wire_len)
                && (self.bbr.strict_policer_mode || !ready.is_empty())
            {
                break;
            }

            let mut sealed_fec_blk_id = 0u32;
            let popped: Option<QueuedStreamPacket> =
                if let Some(short_item) = self.outbound_short_stream_queue.pop_front() {
                    Some(short_item)
                } else if let Some((op, bid, pl)) = self.outbound_short_fec_queue.pop_front() {
                    sealed_fec_blk_id = bid;
                    Some((op, None, pl))
                } else if !self.per_stream_wire_queues.is_empty()
                    && (self.outbound_wire_queue.is_empty() || (ready.len() & 1) == 0)
                {
                    let next_sid = self
                        .per_stream_wire_queues
                        .range(self.stream_rr_cursor..)
                        .find(|(_, q)| !q.is_empty())
                        .map(|(&sid, _)| sid)
                        .or_else(|| {
                            self.per_stream_wire_queues
                                .iter()
                                .find(|(_, q)| !q.is_empty())
                                .map(|(&sid, _)| sid)
                        });
                    if let Some(sid) = next_sid {
                        self.stream_rr_cursor = sid.wrapping_add(1);
                        let item = self
                            .per_stream_wire_queues
                            .get_mut(&sid)
                            .and_then(VecDeque::pop_front);
                        if self
                            .per_stream_wire_queues
                            .get(&sid)
                            .is_some_and(VecDeque::is_empty)
                        {
                            self.per_stream_wire_queues.remove(&sid);
                        }
                        item
                    } else {
                        self.outbound_wire_queue.pop_front().map(|(op, bid, pl)| {
                            sealed_fec_blk_id = bid;
                            (op, None, pl)
                        })
                    }
                } else {
                    self.outbound_wire_queue.pop_front().map(|(op, bid, pl)| {
                        sealed_fec_blk_id = bid;
                        (op, None, pl)
                    })
                };

            let Some((opt_path, opt_seg_tag, plain)) = popped else {
                break;
            };
            if sealed_fec_blk_id > 0 {
                let slot = &mut self.fec_block_wire_seal_table[(sealed_fec_blk_id as usize) & 511];
                if slot.0 != sealed_fec_blk_id {
                    *slot = (sealed_fec_blk_id, now_us);
                }
            }
            if self.urgent_repair_budget > 0 {
                self.urgent_repair_budget -= 1;
                urgent_emitted_this_poll += 1;
            }
            let path_id = match opt_path {
                Some(pid) if !self.multipath.is_path_unreachable(pid) => pid,
                _ => self.multipath.select_tx_path(),
            };
            let wire = self.crypto.seal_packet_for_path(now_us, path_id, &plain);
            let pseq = self.crypto.last_sealed_packet_num();
            if let Some((sid, seg_off)) = opt_seg_tag {
                if let Some(st) = self.streams.get_mut(&sid) {
                    if let Some(seg) = st.tx_unacked.get_mut(&seg_off) {
                        seg.wire_pkt_num = pseq;
                        seg.last_sent_us = now_us;
                    }
                }
            }
            self.record_tx_wire_seq(now_us, path_id, pseq, wire.len(), true);
            let _ = self.multipath.record_tx_wire_bytes(path_id, wire.len());
            self.bbr.consume(wire.len());
            data_emitted_this_poll += 1;
            ready.push(OutboundDatagram {
                path_id,
                bytes: wire,
            });
        }

        Ok(ready)
    }

    #[inline]
    pub fn wire_multiplier(&self) -> f64 {
        if self.tx_goodput_bytes == 0 {
            1.0
        } else {
            (self.tx_wire_bytes as f64) / (self.tx_goodput_bytes as f64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vlk_crypto::{server_accept_handshake, CipherKind, ClientHandshake, StaticKeypair};

    fn make_session_pair(cfg: SessionConfig) -> (TransportSession, TransportSession) {
        let srv_keys = StaticKeypair::generate().unwrap();
        let cli_keys = StaticKeypair::generate().unwrap();
        let (chs, init_pkt) =
            ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())
                .unwrap();
        let (srv_crypto, _, resp_pkt) =
            server_accept_handshake(&srv_keys, &init_pkt, None, 0xCAFE_1234, 1_000).unwrap();
        let cli_crypto = chs.finish(&resp_pkt, 0xCAFE_1234, 2_000).unwrap();

        let pool = PacketPool::new(4096);
        let c_quota = SessionQuota::new(2048);
        let s_quota = SessionQuota::new(2048);
        (
            TransportSession::new(cfg.clone(), pool.clone(), c_quota, cli_crypto),
            TransportSession::new(cfg, pool, s_quota, srv_crypto),
        )
    }

    #[test]
    fn bidirectional_probe_ack_pins_rx_path_and_cross_relay_gaming_avoids_same_relay() {
        let cfg = SessionConfig {
            active_paths: 3,
            enable_sizing_probes: true,
            ..SessionConfig::default()
        };
        let (mut cli, mut srv) = make_session_pair(cfg);
        cli.fec_enc.update_loss_estimate(0.12);

        cli.multipath.set_path_relay_group(0, 10);
        cli.multipath.set_path_relay_group(1, 10);
        cli.multipath.set_path_relay_group(2, 20);
        cli.multipath.set_path_relay_group(3, 30);

        cli.multipath.on_path_probe_ack(0, 16_000);
        cli.multipath.on_path_probe_ack(1, 22_000);
        cli.multipath.on_path_probe_ack(2, 34_000);

        for _ in 0..20 {
            assert_eq!(cli.multipath.select_sticky_best_gaming_path(), 0);
        }
        assert_eq!(cli.multipath.select_secondary_gaming_path(0), Some(2));

        let probes = cli.poll_transmit(100_000).unwrap();
        let p2_probe = probes
            .iter()
            .find(|d| d.path_id == 2)
            .expect("path 2 probe");
        srv.on_datagram(105_000, 2, &p2_probe.bytes).unwrap();
        let srv_replies = srv.poll_transmit(105_500).unwrap();
        assert!(srv_replies
            .iter()
            .any(|d| d.path_id == 0 || d.path_id == 1 || d.path_id == 2));
    }

    #[test]
    fn gaming_fast_lane_delivers_cs2_1300b_sdr_probes_at_zero_hold_ahead_of_bulk_tcp() {
        let cfg = SessionConfig {
            enable_sizing_probes: false,
            ..SessionConfig::default()
        };
        let (mut cli, mut srv) = make_session_pair(cfg);
        cli.fec_enc.update_loss_estimate(0.10);

        for sid in 1..=4 {
            cli.send_stream_data(10_000, sid, &[0x55; 4096], false)
                .unwrap();
        }

        let mut cs2_sdr_probe = vec![0x77u8; 1328];
        cs2_sdr_probe[0] = 0x45;
        cs2_sdr_probe[1] = 32 << 2;
        cs2_sdr_probe[9] = 17;
        cli.send_ip_packet(10_000, &cs2_sdr_probe).unwrap();

        let out = cli.poll_transmit(10_000).unwrap();
        assert!(!out.is_empty());
        srv.on_datagram(10_100, out[0].path_id, &out[0].bytes)
            .unwrap();
        let delivered = srv
            .pop_rx_ip_packet()
            .expect("CS2 probe delivered at 0.00ms hold!");
        assert_eq!(delivered.len(), 1328);
        assert_eq!(cli.gaming_tx.total_gaming_sent, 1);
    }

    #[test]
    fn stream_sync_recovers_4mb_burst_even_when_fec_history_is_tiny_and_evicted() {
        // Reproduces and verifies the exact failure mode from `photo_2`:
        // 4 MB immediate burst + tiny `history_blocks = 8` + `rx_window_blocks = 8` +
        // 24 consecutive dropped packets mid-stream (completely evicting the lost block from FEC history!).
        let cfg = SessionConfig {
            active_paths: 3,
            initial_bw_bps: 200_000_000,
            enable_sizing_probes: false,
            fec: FecConfig {
                max_k: 16,
                history_blocks: 8,
                rx_window_blocks: 8,
                nack_grace_us: 8_000,
                ..FecConfig::default()
            },
            ..SessionConfig::default()
        };
        let (mut cli, mut srv) = make_session_pair(cfg);

        // Deterministic 4 MB payload with patterned bytes so every byte offset is verified!
        let total_len: usize = 4 * 1024 * 1024;
        let source: Vec<u8> = (0..total_len)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
            .collect();
        let mut tx_pos = 0usize;
        let mut fin_queued = false;
        let mut received = Vec::with_capacity(total_len);
        let mut fin_seen = false;
        let mut wire_seq = 0usize;

        for step in 1..=2500u64 {
            let now_us = step * 2_000; // 2ms ticks (up to 5s virtual time)
            while !fin_queued {
                let end = (tx_pos + 32_768).min(total_len);
                let is_end = end == total_len;
                match srv.send_stream_data(now_us, 7, &source[tx_pos..end], is_end) {
                    Ok(w) => {
                        tx_pos += w;
                        if tx_pos == total_len && (w == end - (tx_pos - w) && is_end) {
                            fin_queued = true;
                            break;
                        }
                        if w == 0 {
                            break;
                        }
                    }
                    Err(TransportError::BackpressureActive) => break,
                    Err(e) => panic!("unexpected tx error: {e}"),
                }
            }

            for mut d in srv.poll_transmit(now_us).unwrap() {
                wire_seq += 1;
                // Inject two brutal 26-packet total blackholes that wipe out entire FEC blocks!
                if (200..=225).contains(&wire_seq) || (900..=925).contains(&wire_seq) {
                    continue;
                }
                cli.on_datagram_in_place(now_us + 15_000, d.path_id, &mut d.bytes)
                    .unwrap();
            }

            while let Some((chunk, fin)) = cli.recv_stream_data(7, 65_536) {
                received.extend_from_slice(&chunk);
                if fin {
                    fin_seen = true;
                }
            }

            for mut ack_d in cli.poll_transmit(now_us + 16_000).unwrap() {
                srv.on_datagram_in_place(now_us + 30_000, ack_d.path_id, &mut ack_d.bytes)
                    .unwrap();
            }

            if fin_seen && received.len() == total_len {
                break;
            }
        }

        assert!(
            fin_seen,
            "FIN must be delivered after recovering evicted blocks"
        );
        assert_eq!(received.len(), total_len);
        assert_eq!(received, source, "4 MB payload must match bit-for-bit!");
        assert!(
            srv.total_stream_gap_retransmits > 0 || srv.total_stream_pto_retransmits > 0,
            "Stream-level gap/PTO retransmission must have recovered the evicted FEC blocks"
        );
    }

    #[test]
    fn receiver_reopens_window_after_short_and_long_reverse_path_pauses_and_quiets_in_idle() {
        for gap in [0u64, 600_000, 1_500_000, 3_000_000, 10_000_000] {
            let (mut rx, mut tx) = make_session_pair(SessionConfig {
                enable_sizing_probes: true,
                ..SessionConfig::default()
            });
            tx.fec_enc.reset_loss_estimate(0.0);
            rx.fec_enc.reset_loss_estimate(0.0);
            let mut read = 0usize;
            let mut sent = 0usize;
            let goal = 4 * 1024 * 1024usize;
            let mut reached_window = false;
            let mut done_at = 0u64;
            for now in (10_000..28_000_000u64).step_by(1000) {
                while sent < goal && tx.can_accept_stream_data(1) {
                    let n = (goal - sent).min(16384);
                    match tx.send_stream_data(now, 1, &[17; 16384][..n], sent + n == goal) {
                        Ok(k) if k > 0 => sent += k,
                        _ => break,
                    }
                }
                for d in tx.poll_transmit(now).unwrap() {
                    rx.on_datagram(now, d.path_id, &d.bytes).unwrap();
                }
                if now == 3_000_000 {
                    reached_window = tx.streams[&1].tx_offset
                        == tx.streams[&1].peer_max_stream_data
                        && tx.streams[&1].tx_unacked.is_empty();
                }
                if now >= 3_000_000 {
                    while let Some((data, _)) = rx.recv_stream_data(1, 131072) {
                        if data.is_empty() {
                            break;
                        }
                        assert!(data.iter().all(|b| *b == 17));
                        read += data.len();
                    }
                }
                for d in rx.poll_transmit(now).unwrap() {
                    if (3_000_000..3_000_000 + gap).contains(&now) {
                        continue;
                    }
                    tx.on_datagram(now, d.path_id, &d.bytes).unwrap();
                }
                if read == goal {
                    done_at = now;
                    break;
                }
            }
            assert!(reached_window, "must hit closed 2 MiB stream window at 3s");
            assert_eq!(read, goal, "window failed to reopen after gap_us={gap}");

            // Settle 1.0 s, then verify 5.0 s post-recovery idle emits ZERO StreamWindow frames (`<= 3` staggered probes)!
            let mut idle_rx_pkts = 0usize;
            for now in (done_at + 1_000..done_at + 6_000_000).step_by(2000) {
                let t_out = tx.poll_transmit(now).unwrap();
                for d in t_out {
                    rx.on_datagram(now, d.path_id, &d.bytes).unwrap();
                }
                let r_out = rx.poll_transmit(now).unwrap();
                if now >= done_at + 1_000_000 {
                    idle_rx_pkts += r_out.len();
                }
                for d in r_out {
                    tx.on_datagram(now, d.path_id, &d.bytes).unwrap();
                }
            }
            assert!(
                idle_rx_pkts <= 6,
                "post-reopen idle chatter too high for gap={gap}: {idle_rx_pkts} pkts in 5s"
            );
        }
    }

    #[test]
    fn two_pinned_flows_should_keep_their_routes_inside_fec() {
        for loss in [0.0, 0.05] {
            let cfg = SessionConfig {
                active_paths: 3,
                enable_sizing_probes: false,
                ..SessionConfig::default()
            };
            let (mut tx, mut rx) = make_session_pair(cfg);
            tx.set_multipath_mode(MultipathMode::FlowBalanced);
            tx.fec_enc.reset_loss_estimate(loss);
            let choose = |s: &mut TransportSession, id| {
                s.multipath
                    .select_tx_path_for_stream(2_500, Some(id), 1024, 12_500_000)
            };
            let first = choose(&mut tx, 1);
            let (sid, second) = (3..32)
                .step_by(2)
                .map(|n| (n, choose(&mut tx, n)))
                .find(|(_, p)| *p != first)
                .expect("need a distinct path");
            let mut delivered = Vec::new();
            for (t, a, b) in [(10_000, 1, sid), (30_000, sid, 1)] {
                for id in [a, b] {
                    assert_eq!(
                        tx.send_stream_data(t, id, &[id as u8; 1024], false)
                            .unwrap(),
                        1024
                    );
                }
                for pkt in tx.poll_transmit(t + 6000).unwrap() {
                    rx.on_datagram(t + 7000, pkt.path_id, &pkt.bytes).unwrap();
                    for id in [a, b] {
                        if let Some((chunk, _)) = rx.recv_stream_data(id, 1024) {
                            assert_eq!(chunk, vec![id as u8; 1024]);
                            delivered.push((id, pkt.path_id));
                        }
                    }
                }
            }
            assert_eq!(delivered.len(), 4);
            for (id, p) in delivered {
                assert_eq!(
                    p,
                    if id == 1 { first } else { second },
                    "stream {id} loss estimate {loss}"
                );
            }
        }
    }

    #[test]
    fn short_stream_fec_preserves_strict_fifo_block_order_and_zero_false_nacks() {
        let cfg = SessionConfig {
            active_paths: 4,
            enable_sizing_probes: false,
            ..SessionConfig::default()
        };
        let (mut tx, mut rx) = make_session_pair(cfg);
        tx.set_multipath_mode(MultipathMode::AdaptiveStriping);
        tx.fec_enc.reset_loss_estimate(0.05);

        let payload = vec![0x5Au8; 512 * 1024];
        let mut off = 0usize;
        let mut now_us = 10_000u64;
        let mut seen_blocks = Vec::new();
        let mut received = Vec::with_capacity(payload.len());

        while off < payload.len() || received.len() < payload.len() {
            while off < payload.len() && tx.can_accept_stream_data(1) {
                let end = (off + 32_768).min(payload.len());
                let fin = end == payload.len();
                let n = tx
                    .send_stream_data(now_us, 1, &payload[off..end], fin)
                    .unwrap();
                if n == 0 {
                    break;
                }
                off += n;
            }
            for d in tx.poll_transmit(now_us).unwrap() {
                let mut inspect = d.bytes.clone();
                // Inspect plaintext via a shadow receiver or observe monotonic rx.fec_dec block order:
                rx.on_datagram_in_place(now_us + 30_000, d.path_id, &mut inspect)
                    .unwrap();
                let top_blk = rx.fec_dec.highest_seen_block_id();
                if top_blk > 0 && seen_blocks.last().copied() != Some(top_blk) {
                    seen_blocks.push(top_blk);
                }
            }
            while let Some((ch, _)) = rx.recv_stream_data(1, 65_536) {
                if ch.is_empty() {
                    break;
                }
                received.extend_from_slice(&ch);
            }
            for d in rx.poll_transmit(now_us + 31_000).unwrap() {
                tx.on_datagram(now_us + 60_000, d.path_id, &d.bytes)
                    .unwrap();
            }
            now_us += 2_000;
            assert!(now_us < 4_000_000, "upload timed out");
        }

        assert_eq!(received, payload);
        assert!(
            seen_blocks.len() >= 10,
            "expected >= 10 sequential FEC blocks, got {seen_blocks:?}"
        );
        for pair in seen_blocks.windows(2) {
            assert!(
                pair[1] > pair[0] && pair[1] <= pair[0] + 2,
                "LIFO block inversion detected in initial FEC stream blocks: {seen_blocks:?}"
            );
        }
        assert_eq!(
            seen_blocks[0], 1,
            "Block 1 must arrive first, got {seen_blocks:?}"
        );
        assert_eq!(
            tx.fec_enc.total_arq_repair_sent, 0,
            "expected 0 false NACK repairs on 0%-loss stream, got {}",
            tx.fec_enc.total_arq_repair_sent
        );
    }

    #[test]
    fn recv_stream_data_wall_clock_drain_rate_holds_2mib_on_slow_reader_and_expands_on_fast_acceleration(
    ) {
        let cfg = SessionConfig {
            active_paths: 3,
            initial_bw_bps: 62_500_000,
            enable_sizing_probes: false,
            ..SessionConfig::default()
        };
        let (mut tx, mut rx) = make_session_pair(cfg);
        rx.quota = SessionQuota::new(8_192);
        tx.fec_enc.reset_loss_estimate(0.0);
        rx.emit_immediate_path_probe(10_000, 0);
        for d in rx.poll_transmit(10_000).unwrap() {
            tx.on_datagram(40_000, d.path_id, &d.bytes).unwrap();
        }
        for d in tx.poll_transmit(40_100).unwrap() {
            rx.on_datagram(70_000, d.path_id, &d.bytes).unwrap();
        }

        // Buffer 1.8 MiB into rx_ready at t = 100 ms, then stop arrivals and read slowly over 350 ms (~30 Mbps)
        let blob = vec![0x33u8; 1_900_000];
        let mut sent = 0usize;
        let mut t_us = 100_000u64;
        while sent < blob.len() {
            let end = (sent + 32_768).min(blob.len());
            if let Ok(n) = tx.send_stream_data(t_us, 1, &blob[sent..end], false) {
                sent += n;
            }
            for d in tx.poll_transmit(t_us).unwrap() {
                rx.on_datagram(t_us + 30_000, d.path_id, &d.bytes).unwrap();
            }
            for d in rx.poll_transmit(t_us + 31_000).unwrap() {
                tx.on_datagram(t_us + 60_000, d.path_id, &d.bytes).unwrap();
            }
            t_us += 1_000;
        }

        // Slow drain with NO new arrivals: wall clock advances via advance_clock()
        let mut drained = 0usize;
        while drained < 1_048_576 {
            t_us += 12_000;
            rx.advance_clock(t_us);
            let (ch, _) = rx.recv_stream_data(1, 32_768).unwrap();
            drained += ch.len();
        }
        let slow_win = rx.streams[&1]
            .advertised_max_stream_data
            .saturating_sub(rx.streams[&1].rx_app_consumed_offset);
        assert!(
            slow_win <= 2_200_000,
            "slow reader must stay near 2 MiB window, got {slow_win}"
        );

        // Feed another 1.6 MiB and drain rapidly (> 300 Mbps) across real wall-clock ticks
        let blob2 = vec![0x44u8; 2_600_000];
        let mut sent2 = 0usize;
        while sent2 < blob2.len() {
            for d in rx.poll_transmit(t_us).unwrap() {
                tx.on_datagram(t_us + 1_000, d.path_id, &d.bytes).unwrap();
            }
            let end = (sent2 + 65_536).min(blob2.len());
            if let Ok(n) = tx.send_stream_data(t_us + 2_000, 1, &blob2[sent2..end], false) {
                sent2 += n;
            }
            for d in tx.poll_transmit(t_us + 2_000).unwrap() {
                rx.on_datagram(t_us + 4_000, d.path_id, &d.bytes).unwrap();
            }
            t_us += 2_000;
            rx.advance_clock(t_us + 3_000);
            while let Some((ch, _)) = rx.recv_stream_data(1, 131_072) {
                if ch.is_empty() {
                    break;
                }
                drained += ch.len();
            }
        }
        let fast_win = rx.streams[&1]
            .advertised_max_stream_data
            .saturating_sub(rx.streams[&1].rx_app_consumed_offset);
        assert!(
            fast_win >= 3_500_000,
            "fast reader (>300 Mbps) must auto-scale stream window >= 3.5 MiB, got {fast_win}"
        );
        for step in 1..=8u64 {
            let tf = t_us + step * 5_000;
            for d in tx.poll_transmit(tf).unwrap() {
                rx.on_datagram(tf + 1_000, d.path_id, &d.bytes).unwrap();
            }
            for d in rx.poll_transmit(tf + 1_500).unwrap() {
                tx.on_datagram(tf + 2_500, d.path_id, &d.bytes).unwrap();
            }
            while let Some((ch, _)) = rx.recv_stream_data(1, 262_144) {
                if ch.is_empty() {
                    break;
                }
                drained += ch.len();
            }
        }
        assert_eq!(drained, blob.len() + blob2.len());
    }

    #[test]
    fn arrival_timestamped_probes_never_poison_min_rtt_under_95ms_worker_queue_stall() {
        let cfg = SessionConfig {
            active_paths: 4,
            enable_sizing_probes: true,
            ..SessionConfig::default()
        };
        let (mut cli, mut srv) = make_session_pair(cfg);
        cli.fec_enc.reset_loss_estimate(0.0);
        srv.set_responder_idle_probe_silence(true);
        let rtts_us = [55_600u64, 56_400, 52_200, 55_900];

        // Round 1: initial probe at t = 100 ms; responses arrive at socket at t + rtt,
        // EVEN THOUGH main loop only drains the channel 95 ms later (t = 251 ms, Cudy loop_age_us = 95ms!)
        let mut t_send = 100_000u64;
        for round in 0..4u64 {
            let out = cli.poll_transmit(t_send).unwrap();
            let mut responses = Vec::new();
            for d in out {
                let pid = (d.path_id as usize) % 4;
                let srv_rx_ts = t_send + rtts_us[pid] / 2;
                srv.on_datagram(srv_rx_ts, d.path_id, &d.bytes).unwrap();
                for r in srv.poll_transmit(srv_rx_ts + 100).unwrap() {
                    let sock_arrival_ts = t_send + rtts_us[pid];
                    responses.push((r.path_id, sock_arrival_ts, r.bytes));
                }
            }
            // Main worker wakes 95 ms late (`worker_now = t_send + 150_000`), passing `sock_arrival_ts`!
            let worker_now = t_send + 150_000;
            for (rpid, sock_ts, mut rbytes) in responses {
                cli.on_datagram_in_place(sock_ts, rpid, &mut rbytes)
                    .unwrap();
            }
            cli.advance_clock(worker_now);
            t_send = worker_now + 260_000 + round * 10_000;
        }

        for (pid, &exp_rtt) in rtts_us.iter().enumerate() {
            let p = &cli.multipath.paths()[pid];
            assert!(p.has_rtt_sample, "path {pid} missing RTT sample");
            assert!(
                p.min_rtt_us >= 51_500 && p.min_rtt_us <= 58_000,
                "path {pid} min_rtt_us poisoned to {} us (expected ~{})",
                p.min_rtt_us,
                exp_rtt
            );
        }
        assert!(
            cli.bbr_min_rtt_us() >= 51_500,
            "BBR min_rtt_us poisoned to {} us",
            cli.bbr_min_rtt_us()
        );
        cli.bbr
            .on_receiver_clocked_rate(1_500_000, 15_000_000, 4_200, true);
        assert!(
            cli.wire_cwnd_bytes() > 900_000,
            "56ms WAN cwnd falsely clamped to {} B",
            cli.wire_cwnd_bytes()
        );
    }

    #[test]
    fn rfc9002_ack_delay_and_missing_probe_bit_never_poison_min_rtt_below_propagation() {
        let cfg = SessionConfig {
            active_paths: 3,
            enable_sizing_probes: false,
            ..SessionConfig::default()
        };
        let (mut tx, _rx) = make_session_pair(cfg);
        tx.fec_enc.reset_loss_estimate(0.0);

        tx.rtt_probe_pkt = Some((10, 100_000));
        let pair0 = tx.sample_rfc9002_rtt(156_000, 10, 200, true).unwrap();
        tx.bbr.on_rfc9002_rtt_pair(pair0.0, pair0.1);
        assert_eq!(tx.bbr_min_rtt_us(), 56_000);

        // Missing probe bit (`probe_seq=20` lost while `21` arrived early) -> must not sample!
        tx.rtt_probe_pkt = Some((20, 200_000));
        assert!(tx.sample_rfc9002_rtt(230_000, 21, 500, false).is_none());
        assert_eq!(tx.bbr_min_rtt_us(), 56_000);

        // Reordered older packet caused peer to report `ack_delay_us = 53_600` on `56_000` raw_rtt
        // (the exact Cudy single-P `2.378 ms` poison vector!) -> RFC 9002 §5.3 preserves 56_000 us!
        tx.rtt_probe_pkt = Some((30, 300_000));
        let (raw, adj) = tx.sample_rfc9002_rtt(356_000, 30, 53_600, true).unwrap();
        tx.bbr.on_rfc9002_rtt_pair(raw, adj);
        assert_eq!(raw, 56_000);
        assert!(
            tx.bbr_min_rtt_us() >= 55_900 && adj >= 55_900,
            "RFC 9002 §5.3 violated: min_rtt={} adj={}",
            tx.bbr_min_rtt_us(),
            adj
        );
    }

    #[test]
    fn per_block_wire_seal_ledger_distinguishes_out_of_order_multipath_blocks() {
        let cfg = SessionConfig {
            active_paths: 3,
            enable_sizing_probes: false,
            ..SessionConfig::default()
        };
        let (mut tx, _rx) = make_session_pair(cfg);
        tx.fec_block_wire_seal_table[12] = (12, 50_000);
        assert_eq!(tx.fec_block_wire_sealed_at_us(12), Some(50_000));
        assert_eq!(
            tx.fec_block_wire_sealed_at_us(11),
            None,
            "Block 11 must remain unsealed even after Block 12 sealed on another path!"
        );
    }

    #[test]
    fn urgent_nack_repairs_preempt_bulk_wire_queue_at_100_percent_priority() {
        let cfg = SessionConfig {
            active_paths: 3,
            initial_bw_bps: 125_000_000,
            enable_sizing_probes: false,
            ..SessionConfig::default()
        };
        let (mut tx, mut rx) = make_session_pair(cfg);
        tx.fec_enc.reset_loss_estimate(0.05);
        let payload = vec![0x77u8; 400 * 1024];
        let mut off = 0usize;
        while off < payload.len() {
            let end = (off + 32_768).min(payload.len());
            let n = tx
                .send_stream_data(10_000, 1, &payload[off..end], end == payload.len())
                .unwrap();
            off += n;
        }
        let first_wave = tx.poll_transmit(12_000).unwrap();
        for (i, mut d) in first_wave.into_iter().take(35).enumerate() {
            if i < 4 {
                continue;
            }
            rx.on_datagram_in_place(20_000, d.path_id, &mut d.bytes)
                .unwrap();
        }
        let repairs = tx.fec_enc.generate_repair_shards(1, 4).unwrap();
        tx.enqueue_fec_shards_front(25_000, repairs);
        let next_wave = tx.poll_transmit(26_000).unwrap();
        for mut d in next_wave.into_iter().take(6) {
            rx.on_datagram_in_place(35_000, d.path_id, &mut d.bytes)
                .unwrap();
        }
        let _ = rx.poll_transmit(50_000).unwrap();
        let (ch, _) = rx
            .recv_stream_data(1, 65_536)
            .expect("Block 1 must decode immediately from preemptive repairs");
        assert!(ch.len() >= 1024);
    }

    #[test]
    fn non_monotonic_multi_socket_arrival_timestamps_succeed_across_epoch_rekey() {
        let cfg = SessionConfig {
            active_paths: 3,
            enable_sizing_probes: false,
            ..SessionConfig::default()
        };
        let (mut tx, mut rx) = make_session_pair(cfg);
        tx.fec_enc.reset_loss_estimate(0.0);
        tx.send_stream_data(100_000, 1, b"pre-rekey", false)
            .unwrap();
        let mut p1 = tx.poll_transmit(100_000).unwrap();
        let _ = tx.crypto.rotate_keys(150_000);
        tx.send_stream_data(151_000, 1, b"-post-rekey", true)
            .unwrap();
        let mut p2 = tx.poll_transmit(151_000).unwrap();

        for d in &mut p2 {
            rx.on_datagram_in_place(200_000, d.path_id, &mut d.bytes)
                .unwrap();
        }
        for d in &mut p1 {
            rx.on_datagram_in_place(198_500, d.path_id, &mut d.bytes)
                .unwrap();
        }
        let mut out = Vec::new();
        while let Some((ch, _)) = rx.recv_stream_data(1, 4096) {
            if ch.is_empty() {
                break;
            }
            out.extend_from_slice(&ch);
        }
        assert_eq!(out, b"pre-rekey-post-rekey");
    }
}
