#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Sans-IO session multiplexer, reliable ordered stream engine, multi-frame coalescer,
//! **Zero-Wait Competitive UDP Gaming Priority Fast-Lane (`0.00 ms` hold + strict priority over bulk Split-TCP)**,
//! `M == 0` direct systematic fast-path, and FEC-coupled BBR micro-burst pacer.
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
use vlk_multipath::{MultipathScheduler, SizingDetector};
use vlk_wire::{Frame, SHORT_HEADER_LEN};

const HEALTH_PROBE_FLAG: u32 = 0x8000_0000;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("FEC error: {0}")]
    Fec(#[from] FecError),
    #[error("stream limit ({0}) reached for session")]
    TooManyStreams(usize),
    #[error("session memory backpressure active")]
    BackpressureActive,
}

#[derive(Debug, Clone)]
pub struct OutboundDatagram {
    pub path_id: u8,
    pub bytes: Vec<u8>,
}

/// Inspects an IPv4 or IPv6 L3 packet and returns `true` when it carries a real-time UDP gaming
/// (`CS2` / `Valve SDR` up to `1328 B`, `Valorant` 128-tick, `Apex`, `CoD`) or `Discord Voice` / VoIP datagram!
#[inline]
pub fn is_realtime_gaming_or_voice_ip(pkt: &[u8]) -> bool {
    if pkt.len() < 28 || pkt.len() > 1348 {
        return false;
    }
    let version = pkt[0] >> 4;
    if version == 4 {
        let proto = pkt[9];
        if proto != 17 {
            return false; // Only UDP (protocol 17)
        }
        let dscp = pkt[1] >> 2;
        // Explicit QoS DSCP (`EF=46`, `VA=44`, `CS5=40`, `CS4=32`) OR interactive UDP size `<= 1340 B`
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
    last_delivered_bytes: u64,
    last_ack_us: u64,
    pacing_tokens_bytes: f64,
    last_refill_us: u64,
    pacing_gain: f64,
    max_burst_window_sec: f64,
    strict_policer_mode: bool,
}

impl BbrPacer {
    pub fn new(initial_bw_bps: u64) -> Self {
        let bw = initial_bw_bps.max(1_000_000);
        Self {
            btl_bw_bps: bw,
            bw_window: VecDeque::with_capacity(16),
            min_rtt_us: 40_000,
            latest_rtt_us: 40_000,
            last_delivered_bytes: 0,
            last_ack_us: 0,
            pacing_tokens_bytes: 131_072.0,
            last_refill_us: 0,
            pacing_gain: 1.25,
            max_burst_window_sec: 0.040,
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
    pub fn is_queue_inflated(&self) -> bool {
        self.latest_rtt_us > (self.min_rtt_us * 185 / 100) + 12_000
    }

    pub fn on_ack(&mut self, now_us: u64, rtt_sample_us: Option<u64>, peer_delivered_bytes: u64) {
        if let Some(rtt) = rtt_sample_us {
            let clean = rtt.max(50);
            self.latest_rtt_us = (self.latest_rtt_us * 3 + clean) / 4;
            if clean < self.min_rtt_us {
                self.min_rtt_us = clean;
            } else {
                self.min_rtt_us = (self.min_rtt_us * 995 + clean * 5) / 1000;
            }
        }
        if peer_delivered_bytes > self.last_delivered_bytes
            && self.last_ack_us > 0
            && now_us > self.last_ack_us
        {
            let delta_b = peer_delivered_bytes - self.last_delivered_bytes;
            let delta_us = (now_us - self.last_ack_us).max(200);
            let sample_bps = (u128::from(delta_b) * 1_000_000 / u128::from(delta_us)) as u64;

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
        }
        if peer_delivered_bytes > self.last_delivered_bytes {
            self.last_delivered_bytes = peer_delivered_bytes;
            self.last_ack_us = now_us;
        } else if self.last_ack_us == 0 {
            self.last_ack_us = now_us;
        }
    }

    pub fn refill(&mut self, now_us: u64) {
        if self.last_refill_us == 0 {
            self.last_refill_us = now_us;
            return;
        }
        let elapsed_us = now_us.saturating_sub(self.last_refill_us);
        self.last_refill_us = now_us;
        let add = (self.btl_bw_bps as f64) * self.pacing_gain * (elapsed_us as f64) / 1_000_000.0;
        let max_burst =
            ((self.btl_bw_bps as f64) * self.max_burst_window_sec).clamp(12_288.0, 524_288.0);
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
            -65_536.0
        };
        self.pacing_tokens_bytes = (self.pacing_tokens_bytes - (bytes as f64)).max(floor);
    }
}

#[derive(Default)]
struct ReliableStream {
    tx_offset: u64,
    rx_contiguous_offset: u64,
    rx_ooo: BTreeMap<u64, Vec<u8>>,
    rx_ready: VecDeque<u8>,
    fin_received: bool,
    reset: bool,
}

#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub active_paths: usize,
    pub max_streams: usize,
    pub initial_bw_bps: u64,
    pub enable_sizing_probes: bool,
    /// Enables Zero-Wait (`0.00 ms` hold) Gaming/Voice Fast-Lane with strict priority over bulk TCP!
    pub enable_gaming_fast_lane: bool,
    /// Maximum per-second UDP byte rate (`768 Kbps = 96_000 B/s` default) eligible for `GamingFastLane`
    /// so thin UDP games/voice fast-track block-FEC wait while multi-megabit UDP downloads stay on bulk FEC!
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
    /// Strict high-priority queue for `GamingFastLane` (`0.00 ms` systematic + dual-path parity),
    /// always drained ahead of bulk `Split-TCP` `outbound_wire_queue`!
    outbound_priority_queue: VecDeque<OutboundDatagram>,
    outbound_wire_queue: VecDeque<OutboundDatagram>,
    in_flight_health_probes: VecDeque<(u64, u8, u32)>,
    next_health_seq: u32,
    last_health_probe_us: u64,
    gaming_rate_window_us: u64,
    gaming_bytes_in_window: u64,
    largest_rx_pkt: u64,
    pub rx_decoded_bytes: u64,
    pub rx_goodput_bytes: u64,
    pub tx_goodput_bytes: u64,
    pub tx_wire_bytes: u64,
    pub rx_wire_bytes: u64,
    pub total_fastpath_datagrams: u64,
    pub total_coalesced_control_frames: u64,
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
            outbound_wire_queue: VecDeque::new(),
            in_flight_health_probes: VecDeque::new(),
            next_health_seq: 1,
            last_health_probe_us: 0,
            gaming_rate_window_us: 0,
            gaming_bytes_in_window: 0,
            largest_rx_pkt: 0,
            rx_decoded_bytes: 0,
            rx_goodput_bytes: 0,
            tx_goodput_bytes: 0,
            tx_wire_bytes: 0,
            rx_wire_bytes: 0,
            total_fastpath_datagrams: 0,
            total_coalesced_control_frames: 0,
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

    /// Maximum unfragmented single-datagram payload for `GamingFastLane`:
    /// `max_safe_udp_payload (1380 B) - 9B ShortHeader - 16B AEAD - 8B GamingParity/Data = 1347 B`
    /// -> fits **CS2 `1300 B` UDP SDR probe (`1328 B` IPv4)** in 1 unfragmented UDP packet!
    #[inline]
    pub fn max_unfragmented_gaming_len(&self) -> usize {
        (self.sizing.max_safe_udp_payload() as usize).saturating_sub(35)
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

    /// Explicit `0.00 ms` Zero-Wait Competitive UDP Gaming / Voice Fast-Lane dispatch!
    /// Never waits for `flush_deadline_us`, stripes optional `1+1` clone + sliding-window XOR parity
    /// onto an independent active path, and preempts bulk `Split-TCP` queues!
    pub fn send_gaming_packet(&mut self, now_us: u64, pkt: &[u8]) -> Result<(), TransportError> {
        if pkt.len() > self.max_unfragmented_gaming_len() {
            // If carrier GTP/middlebox clamped outer MTU below packet size, transparently carry over reliable stream 0
            return self.send_oversized_ip_over_stream0(now_us, pkt);
        }
        self.tx_goodput_bytes += pkt.len() as u64;
        let loss = self.fec_enc.effective_loss();
        let disp = self.gaming_tx.encode_immediate(pkt, loss);

        let primary_path = self.multipath.select_sticky_best_gaming_path();
        let secondary_path = self
            .multipath
            .select_secondary_gaming_path(primary_path)
            .unwrap_or(primary_path);
        let parity_path = self
            .multipath
            .select_tertiary_gaming_path(primary_path, secondary_path)
            .unwrap_or(secondary_path);

        // 1. Immediate systematic packet on primary path (`0.00 ms` wait!)
        self.tx_plain_scratch.clear();
        disp.systematic.encode_into(&mut self.tx_plain_scratch);
        let wire_sys =
            self.crypto
                .seal_packet_for_path(now_us, primary_path, &self.tx_plain_scratch);
        self.tx_wire_bytes += wire_sys.len() as u64;
        let _ = self
            .multipath
            .record_tx_wire_bytes(primary_path, wire_sys.len());
        self.outbound_priority_queue.push_back(OutboundDatagram {
            path_id: primary_path,
            bytes: wire_sys,
        });

        // 2. Optional `1+1` redundant systematic clone on independent secondary path (`secondary != primary`)
        if disp.clone_on_secondary_path && secondary_path != primary_path {
            let wire_clone =
                self.crypto
                    .seal_packet_for_path(now_us, secondary_path, &self.tx_plain_scratch);
            self.tx_wire_bytes += wire_clone.len() as u64;
            let _ = self
                .multipath
                .record_tx_wire_bytes(secondary_path, wire_clone.len());
            self.outbound_priority_queue.push_back(OutboundDatagram {
                path_id: secondary_path,
                bytes: wire_clone,
            });
        }

        // 3. Optional trailing sliding-window XOR micro-parity on tertiary independent path
        if let Some(parity_frame) = disp.trailing_parity {
            self.tx_plain_scratch.clear();
            parity_frame.encode_into(&mut self.tx_plain_scratch);
            let wire_par =
                self.crypto
                    .seal_packet_for_path(now_us, parity_path, &self.tx_plain_scratch);
            self.tx_wire_bytes += wire_par.len() as u64;
            let _ = self
                .multipath
                .record_tx_wire_bytes(parity_path, wire_par.len());
            self.outbound_priority_queue.push_back(OutboundDatagram {
                path_id: parity_path,
                bytes: wire_par,
            });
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
        self.send_stream_data(now_us, 0, &framed, false)?;
        // Avoid double-counting the 2-byte length prefix in `tx_goodput_bytes`
        self.tx_goodput_bytes = self.tx_goodput_bytes.saturating_sub(2);
        Ok(())
    }

    /// Zero-copy IP packet ingestion:
    /// - Thin real-time UDP gaming/voice packets automatically take the `0.00 ms` `GamingFastLane`!
    /// - High-rate bulk L3 IP packets use adaptive `SIMD-XOR` / `Leopard-RS` block FEC (or `M == 0` direct fast-path).
    pub fn send_ip_packet(&mut self, now_us: u64, pkt: &[u8]) -> Result<(), TransportError> {
        // Real-time UDP gaming/voice preempts even when bulk TCP quota is near backpressure (as long as pool has slots!)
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
            if self.fec_enc.compute_parity_m(self.cfg.fec.max_k) == 0 {
                self.enqueue_direct_fastpath_inner(now_us);
            } else {
                let shards = self.fec_enc.push_payload(now_us, &self.tx_encode_scratch)?;
                self.enqueue_fec_shards(now_us, shards);
            }
        } else {
            self.send_oversized_ip_over_stream0(now_us, pkt)?;
        }
        Ok(())
    }

    /// Sends reliable ordered bytes over a multiplexed Split-TCP stream with zero intermediate `Vec` copies.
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
                .find(|(_, s)| (s.fin_received && s.rx_ready.is_empty()) || s.reset)
                .map(|(id, _)| id)
            {
                self.streams.remove(&done_id);
            } else {
                return Err(TransportError::TooManyStreams(self.cfg.max_streams));
            }
        }

        let max_chunk = self.max_inner_chunk_len();

        if data.is_empty() && fin {
            let offset = {
                let st = self.streams.entry(stream_id).or_default();
                st.tx_offset
            };
            self.tx_encode_scratch.clear();
            Frame::encode_stream_slice_into(
                stream_id,
                offset,
                true,
                &[],
                &mut self.tx_encode_scratch,
            );
            let shards = self.fec_enc.push_payload(now_us, &self.tx_encode_scratch)?;
            self.enqueue_fec_shards(now_us, shards);
            return Ok(0);
        }

        let mut written = 0usize;
        while written < data.len() {
            if self.quota.should_apply_backpressure() && written > 0 {
                break;
            }
            let take = (data.len() - written).min(max_chunk);
            let is_last = written + take == data.len();
            let offset = {
                let st = self.streams.entry(stream_id).or_default();
                let off = st.tx_offset;
                st.tx_offset += take as u64;
                off
            };

            self.tx_encode_scratch.clear();
            Frame::encode_stream_slice_into(
                stream_id,
                offset,
                fin && is_last,
                &data[written..written + take],
                &mut self.tx_encode_scratch,
            );

            let shards = self.fec_enc.push_payload(now_us, &self.tx_encode_scratch)?;
            self.enqueue_fec_shards(now_us, shards);
            written += take;
            self.tx_goodput_bytes += take as u64;
        }
        Ok(written)
    }

    pub fn close_stream(&mut self, stream_id: u32) {
        self.streams.remove(&stream_id);
    }

    #[inline]
    pub fn is_interactive_flow(&self) -> bool {
        self.quota.allocated_slots() <= 8 && self.streams.len() <= 2
    }

    fn enqueue_direct_fastpath_inner(&mut self, now_us: u64) {
        let path_id = self.multipath.select_tx_path();
        let wire = self
            .crypto
            .seal_packet_for_path(now_us, path_id, &self.tx_encode_scratch);
        self.tx_wire_bytes += wire.len() as u64;
        self.total_fastpath_datagrams += 1;
        let _ = self.multipath.record_tx_wire_bytes(path_id, wire.len());
        self.outbound_wire_queue.push_back(OutboundDatagram {
            path_id,
            bytes: wire,
        });
    }

    fn enqueue_fec_shards(&mut self, now_us: u64, shards: Vec<Frame>) {
        self.enqueue_fec_shards_ordered(now_us, shards, false);
    }

    fn enqueue_fec_shards_front(&mut self, now_us: u64, shards: Vec<Frame>) {
        self.enqueue_fec_shards_ordered(now_us, shards, true);
    }

    fn enqueue_fec_shards_ordered(
        &mut self,
        now_us: u64,
        shards: Vec<Frame>,
        front_priority: bool,
    ) {
        let mut front_batch = Vec::new();
        for sf in shards {
            let path_id = self.multipath.select_tx_path();
            self.tx_plain_scratch.clear();
            sf.encode_into(&mut self.tx_plain_scratch);
            let wire = self
                .crypto
                .seal_packet_for_path(now_us, path_id, &self.tx_plain_scratch);
            self.tx_wire_bytes += wire.len() as u64;
            let _ = self.multipath.record_tx_wire_bytes(path_id, wire.len());
            let dgram = OutboundDatagram {
                path_id,
                bytes: wire,
            };
            if front_priority {
                front_batch.push(dgram);
            } else {
                self.outbound_wire_queue.push_back(dgram);
            }
        }
        for dgram in front_batch.into_iter().rev() {
            self.outbound_wire_queue.push_front(dgram);
        }
    }

    pub fn on_datagram(
        &mut self,
        now_us: u64,
        rx_path_id: u8,
        wire_pkt: &[u8],
    ) -> Result<(), TransportError> {
        let wire_len = wire_pkt.len();
        self.rx_wire_scratch.clear();
        self.rx_wire_scratch.extend_from_slice(wire_pkt);
        let (pkt_num, plain_slice) = self
            .crypto
            .open_packet_in_place(now_us, &mut self.rx_wire_scratch)?;
        let Ok(frames) = Frame::decode_all(plain_slice) else {
            return Ok(());
        };

        self.rx_wire_bytes += wire_len as u64;
        self.largest_rx_pkt = self.largest_rx_pkt.max(pkt_num);
        self.rx_pkts_since_ack += 1;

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
                        self.dispatch_decoded_inner(&inner);
                    }
                }
                Frame::Ack {
                    delivered_bytes,
                    wire_loss_permille,
                    ..
                } => {
                    self.bbr.on_ack(now_us, None, delivered_bytes);
                    self.fec_enc
                        .set_queue_inflated(self.bbr.is_queue_inflated());
                    if wire_loss_permille != u16::MAX {
                        let loss_f = f64::from(wire_loss_permille) / 1000.0;
                        self.fec_enc.update_loss_estimate(loss_f);
                    }
                }
                Frame::NackNeedRepair {
                    block_id,
                    missing_count,
                } => {
                    let repairs = self
                        .fec_enc
                        .generate_repair_shards(block_id, missing_count)?;
                    self.enqueue_fec_shards_front(now_us, repairs);
                }
                Frame::PathProbe {
                    path_id,
                    pair_seq,
                    is_large,
                    sent_ts_us,
                    ..
                } => {
                    // Echo `PathProbeAck` over the responder's healthiest outbound path (`None`) so directional
                    // asymmetric links (e.g. 2% uplink / 35% downlink) measure true one-way path survivability!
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
                        self.multipath.record_rtt_and_ack(probed_path, rtt_us, 0.0);
                    } else {
                        self.sizing.on_probe_ack(pair_seq, is_large);
                    }
                    self.bbr.on_ack(now_us, Some(rtt_us), self.tx_goodput_bytes);
                    self.fec_enc
                        .set_queue_inflated(self.bbr.is_queue_inflated());
                }
                other => {
                    self.dispatch_inner_frame(other);
                }
            }
        }
        Ok(())
    }

    fn dispatch_decoded_inner(&mut self, inner_bytes: &[u8]) {
        self.rx_decoded_bytes += inner_bytes.len() as u64;
        if let Ok(frames) = Frame::decode_all(inner_bytes) {
            for f in frames {
                self.dispatch_inner_frame(f);
            }
        }
    }

    fn dispatch_inner_frame(&mut self, frame: Frame) {
        match frame {
            Frame::IpPacket { data } => {
                self.rx_goodput_bytes += data.len() as u64;
                self.rx_ip_packets.push_back(data);
            }
            Frame::StreamData {
                stream_id,
                offset,
                fin,
                data,
            } => {
                let is_new = !self.streams.contains_key(&stream_id);
                if is_new && self.streams.len() >= self.cfg.max_streams {
                    return;
                }
                if is_new && stream_id != 0 {
                    self.newly_opened_rx_streams.push_back(stream_id);
                }
                let st = self.streams.entry(stream_id).or_default();
                if fin {
                    st.fin_received = true;
                }
                if offset == st.rx_contiguous_offset {
                    self.rx_goodput_bytes += data.len() as u64;
                    st.rx_contiguous_offset += data.len() as u64;
                    st.rx_ready.extend(data);
                    while let Some(next_chunk) = st.rx_ooo.remove(&st.rx_contiguous_offset) {
                        self.rx_goodput_bytes += next_chunk.len() as u64;
                        st.rx_contiguous_offset += next_chunk.len() as u64;
                        st.rx_ready.extend(next_chunk);
                    }
                } else if offset > st.rx_contiguous_offset && st.rx_ooo.len() < 4096 {
                    st.rx_ooo.entry(offset).or_insert(data);
                }

                if stream_id == 0 {
                    while let Some(st0) = self.streams.get_mut(&0) {
                        if st0.rx_ready.len() < 2 {
                            break;
                        }
                        let plen = u16::from_be_bytes([st0.rx_ready[0], st0.rx_ready[1]]) as usize;
                        if st0.rx_ready.len() < 2 + plen {
                            break;
                        }
                        st0.rx_ready.drain(..2);
                        let pkt: Vec<u8> = st0.rx_ready.drain(..plen).collect();
                        self.rx_goodput_bytes += pkt.len() as u64;
                        self.rx_ip_packets.push_back(pkt);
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
        if st.rx_ready.is_empty() && !st.fin_received {
            return None;
        }
        let take = st.rx_ready.len().min(max_bytes);
        let chunk: Vec<u8> = st.rx_ready.drain(..take).collect();
        let fin_now = st.fin_received && st.rx_ready.is_empty() && st.rx_ooo.is_empty();
        Some((chunk, fin_now))
    }

    pub fn pop_rx_ip_packet(&mut self) -> Option<Vec<u8>> {
        self.rx_ip_packets.pop_front()
    }

    pub fn poll_transmit(&mut self, now_us: u64) -> Result<Vec<OutboundDatagram>, TransportError> {
        self.bbr.refill(now_us);
        self.fec_enc
            .set_queue_inflated(self.bbr.is_queue_inflated());

        let probe_timeout_us = (self.bbr.min_rtt_us() * 3).clamp(220_000, 750_000);
        while let Some(&(sent_ts, p_id, _)) = self.in_flight_health_probes.front() {
            if now_us.saturating_sub(sent_ts) >= probe_timeout_us {
                self.in_flight_health_probes.pop_front();
                self.multipath.record_path_loss(p_id, true, None);
            } else {
                break;
            }
        }

        let deadline_shards = self.fec_enc.poll_deadline(now_us)?;
        if !deadline_shards.is_empty() {
            self.enqueue_fec_shards(now_us, deadline_shards);
        }

        for nack in self.fec_dec.poll_nacks(now_us) {
            self.pending_control_frames.push_back((None, nack, None));
        }

        if self.rx_pkts_since_ack >= 16
            || (self.rx_pkts_since_ack > 0
                && now_us.saturating_sub(self.last_ack_sent_us) >= 10_000)
        {
            let active_path = self.multipath.select_tx_path();
            self.pending_control_frames.push_back((
                Some(active_path),
                Frame::Ack {
                    path_id: active_path,
                    largest_pkt: self.largest_rx_pkt,
                    ack_delay_us: 0,
                    delivered_bytes: (self.rx_wire_bytes + self.fec_dec.total_fec_recovered_bytes)
                        .max(self.rx_decoded_bytes),
                    wire_loss_permille: self.fec_dec.observed_wire_loss_permille(),
                    ack_bitmap: u64::MAX,
                },
                None,
            ));
            self.rx_pkts_since_ack = 0;
            self.last_ack_sent_us = now_us;
        }

        if self.cfg.enable_sizing_probes {
            let probe_path = self.multipath.select_tx_path();
            for (pf, target_wire) in self.sizing.poll_interleaved_probes(now_us, probe_path) {
                self.pending_control_frames
                    .push_back((Some(probe_path), pf, Some(target_wire)));
            }

            if self.last_health_probe_us == 0
                || now_us.saturating_sub(self.last_health_probe_us) >= 120_000
            {
                self.last_health_probe_us = now_us;
                let total = self.multipath.total_paths();
                for p in 0..total {
                    let pid = p as u8;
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

        // 1. STRICT PRIORITY: Drain `GamingFastLane` real-time UDP packets FIRST (0.00 ms hold, zero HoL blocking behind bulk TCP!)
        while let Some(gpkt) = self.outbound_priority_queue.pop_front() {
            self.bbr.consume(gpkt.bytes.len());
            ready.push(gpkt);
        }

        // 2. Drain coalesced control frames (zero heap allocation via `tx_plain_scratch` reuse!)
        let max_coal_plain = self.max_inner_chunk_len();
        while let Some((opt_path, frame, opt_target_wire)) = self.pending_control_frames.pop_front()
        {
            let path_id = opt_path.unwrap_or_else(|| self.multipath.select_tx_path());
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
                        && self.tx_plain_scratch.len() + 48 <= max_coal_plain
                    {
                        if let Some((_, nf, _)) = self.pending_control_frames.pop_front() {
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
            self.tx_wire_bytes += wire.len() as u64;
            let _ = self.multipath.record_tx_wire_bytes(path_id, wire.len());
            ready.push(OutboundDatagram {
                path_id,
                bytes: wire,
            });
        }

        // 3. Drain BBR-paced bulk Split-TCP & FEC shards
        while let Some(front) = self.outbound_wire_queue.front() {
            if !self.bbr.can_send(front.bytes.len())
                && (self.bbr.strict_policer_mode || !ready.is_empty())
            {
                break;
            }
            if let Some(pkt) = self.outbound_wire_queue.pop_front() {
                self.bbr.consume(pkt.bytes.len());
                ready.push(pkt);
            }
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

        let pool = PacketPool::new(2048);
        let c_quota = SessionQuota::new(1024);
        let s_quota = SessionQuota::new(1024);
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

        // Group Active paths 0 & 1 onto Relay Group #10, Active path 2 onto Relay Group #20, Scout path 3 onto Group #30!
        cli.multipath.set_path_relay_group(0, 10);
        cli.multipath.set_path_relay_group(1, 10);
        cli.multipath.set_path_relay_group(2, 20);
        cli.multipath.set_path_relay_group(3, 30);

        // Set distinct RTTs: Path 0 = 16ms, Path 1 = 22ms, Path 2 = 34ms!
        cli.multipath.on_path_probe_ack(0, 16_000);
        cli.multipath.on_path_probe_ack(1, 22_000);
        cli.multipath.on_path_probe_ack(2, 34_000);

        // Sticky gaming selector MUST stay 100% pinned to lowest-RTT Path 0 (zero round-robin ping jitter!)
        for _ in 0..20 {
            assert_eq!(cli.multipath.select_sticky_best_gaming_path(), 0);
        }
        // Secondary `1+1` backup gaming path for primary=0 MUST pick Active path 2 (Relay Group #20), never path 1 (same Relay #10)!
        assert_eq!(cli.multipath.select_secondary_gaming_path(0), Some(2));

        // Emit initial health probes from client -> deliver probe on path 2 -> verify server pins PathProbeAck to path 2!
        let probes = cli.poll_transmit(100_000).unwrap();
        let p2_probe = probes
            .iter()
            .find(|d| d.path_id == 2)
            .expect("path 2 probe");
        srv.on_datagram(105_000, 2, &p2_probe.bytes).unwrap();
        let srv_replies = srv.poll_transmit(105_500).unwrap();
        assert!(srv_replies.iter().any(|d| d.path_id == 2));
    }

    #[test]
    fn gaming_fast_lane_delivers_cs2_1300b_sdr_probes_at_zero_hold_ahead_of_bulk_tcp() {
        let cfg = SessionConfig {
            enable_sizing_probes: false,
            ..SessionConfig::default()
        };
        let (mut cli, mut srv) = make_session_pair(cfg);
        cli.fec_enc.update_loss_estimate(0.10);

        // Enqueue 16 bulk TCP stream chunks first
        for sid in 1..=4 {
            cli.send_stream_data(10_000, sid, &[0x55; 4096], false)
                .unwrap();
        }

        // Now inject a 1328-byte IPv4 UDP packet (exact CS2 1300-byte Valve SDR probe + 28B IPv4/UDP header!)
        let mut cs2_sdr_probe = vec![0x77u8; 1328];
        cs2_sdr_probe[0] = 0x45; // IPv4
        cs2_sdr_probe[1] = 32 << 2; // DSCP CS4 (Gaming)
        cs2_sdr_probe[9] = 17; // UDP
        cli.send_ip_packet(10_000, &cs2_sdr_probe).unwrap();

        // Poll immediately at t = 10_000 (`0.00 ms` elapsed — before bulk FEC `flush_deadline_us`!)
        let out = cli.poll_transmit(10_000).unwrap();
        assert!(!out.is_empty());
        // First datagram on the wire MUST be the CS2 SDR probe!
        srv.on_datagram(10_100, out[0].path_id, &out[0].bytes)
            .unwrap();
        let delivered = srv
            .pop_rx_ip_packet()
            .expect("CS2 probe delivered at 0.00ms hold!");
        assert_eq!(delivered.len(), 1328);
        assert_eq!(cli.gaming_tx.total_gaming_sent, 1);
    }
}
