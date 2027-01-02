#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Deterministic discrete-event network, Carrier Middlebox & CGNAT, Competitive UDP Gaming,
//! `AFK-in-RL/tsubasa` Apples-to-Apples `lossbench`, and Mobile Cellular Radio simulator (`vlk-sim`).
//!
//! Engineered by [Routuber.org](https://routuber.org) under Apache-2.0.

use rand::prelude::*;
use rand_chacha::ChaCha8Rng;
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use vlk_buf::{PacketPool, SessionQuota};
use vlk_crypto::{server_accept_handshake, CipherKind, ClientHandshake, StaticKeypair};
use vlk_fec::FecConfig;
use vlk_transport::{SessionConfig, TransportSession};
use vlk_wire::{select_rotating_sni, HandshakeEnvelope, WireProfile};

#[derive(Debug, Clone)]
pub struct GilbertElliottChannel {
    p_good_to_bad: f64,
    p_bad_to_good: f64,
    in_bad_state: bool,
}

impl GilbertElliottChannel {
    pub fn calibrated(mean_loss: f64, mean_burst_len: f64) -> Self {
        if mean_loss <= 0.0001 {
            return Self {
                p_good_to_bad: 0.0,
                p_bad_to_good: 1.0,
                in_bad_state: false,
            };
        }
        let p_bg = (1.0 / mean_burst_len.max(1.0)).clamp(0.02, 1.0);
        let clamped_loss = mean_loss.clamp(0.0, 0.85);
        let p_gb = ((clamped_loss / (1.0 - clamped_loss)) * p_bg).clamp(0.0, 1.0);
        Self {
            p_good_to_bad: p_gb,
            p_bad_to_good: p_bg,
            in_bad_state: false,
        }
    }

    pub fn should_drop(&mut self, rng: &mut ChaCha8Rng) -> bool {
        if self.in_bad_state {
            if rng.gen::<f64>() < self.p_bad_to_good {
                self.in_bad_state = false;
            }
        } else if rng.gen::<f64>() < self.p_good_to_bad {
            self.in_bad_state = true;
        }
        self.in_bad_state
    }
}

#[derive(Clone, Eq, PartialEq)]
struct InFlightPacket {
    deliver_at_us: u64,
    seq_tiebreak: u64,
    to_server: bool,
    path_id: u8,
    bytes: Vec<u8>,
}

impl Ord for InFlightPacket {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .deliver_at_us
            .cmp(&self.deliver_at_us)
            .then_with(|| other.seq_tiebreak.cmp(&self.seq_tiebreak))
    }
}

impl PartialOrd for InFlightPacket {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BurstSimReport {
    pub goodput_mbps: f64,
    pub wire_multiplier: f64,
    pub fec_recovered_packets: u64,
    pub arq_repair_shards: u64,
    pub leaked_slots: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MidsizeDropReport {
    pub detection_time_ms: f64,
    pub converged_max_udp_payload: u16,
    pub delivered_bytes: usize,
    pub broken_streams: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AsymmetricReport {
    pub convergence_time_ms: f64,
    pub client_healthy_tx_share: f64,
    pub server_healthy_tx_share: f64,
    pub scout_promotions_server: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VoipSimReport {
    pub sent_packets: usize,
    pub delivered_packets: usize,
    pub delivery_ratio: f64,
    pub added_fec_p50_ms: f64,
    pub added_fec_p99_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MobileLteHandoverReport {
    pub downlink_capacity_mbps: f64,
    pub goodput_mbps: f64,
    pub wire_multiplier: f64,
    pub handovers_survived: usize,
    pub cgnat_port_rebinds: usize,
    pub handover_stall_max_ms: f64,
    pub interactive_delivery_pct: f64,
    pub interactive_p95_one_way_ms: f64,
    pub fec_recovered_packets: u64,
    pub broken_streams: usize,
    pub leaked_slots: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MobileSubwayFadingReport {
    pub carrier_gtp_mtu_limit: u16,
    pub converged_safe_udp_payload: u16,
    pub delivered_bytes: usize,
    pub expected_bytes: usize,
    pub peak_fading_loss_est_pct: f64,
    pub post_tunnel_loss_est_pct: f64,
    pub fec_recovered_packets: u64,
    pub arq_repair_shards: u64,
    pub broken_streams: usize,
    pub leaked_slots: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Loss5Pct100MbpsReport {
    pub stream_mode_goodput_mbps: f64,
    pub stream_mode_wire_multiplier: f64,
    pub l3_packet_mode_goodput_mbps: f64,
    pub l3_packet_mode_delivery_pct: f64,
    pub leaked_slots: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FullStackSplitTcpReport {
    pub ipv4_echoed_bytes: usize,
    pub ipv6_echoed_bytes: usize,
    pub fec_recovered_packets: u64,
    pub broken_flows: usize,
    pub leaked_slots: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct IspPolicerReport {
    pub policer_rate_mbps: f64,
    pub policer_burst_kb: usize,
    pub goodput_mbps: f64,
    pub wire_multiplier: f64,
    pub policer_dropped_packets: u64,
    pub fec_recovered_packets: u64,
    pub leaked_slots: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiToLteFailoverReport {
    pub failover_time_ms: f64,
    pub proactive_port_hops: u64,
    pub delivered_bytes: usize,
    pub expected_bytes: usize,
    pub broken_streams: usize,
    pub leaked_slots: usize,
}

/// Gate 16: Stateful CGNAT / Middlebox `16 KB / 25-Packet` 5-Tuple Freeze + Blocked-SNI Rotation Survival!
#[derive(Debug, Clone, Serialize)]
pub struct FlowQuota16KbReport {
    pub blacklisted_snis_tested: usize,
    pub sni_failover_attempts: u32,
    pub selected_cdn_sni: String,
    pub total_requests_sent: usize,
    pub total_requests_answered: usize,
    pub proactive_5tuple_hops: u64,
    pub distinct_server_ports_used: usize,
    pub quota_aged_drops: u64,
    pub leaked_slots: usize,
}

/// Gate 17: Competitive UDP Gaming (`Valorant 128-tick` + `CS2 1300B SDR Probes` + `Discord DAVE Voice`)
/// simultaneously competing against `32` saturating Bulk Split-TCP Streams under `12%` Burst Loss!
#[derive(Debug, Clone, Serialize)]
pub struct UdpGamingArenaReport {
    pub valorant_128hz_sent: usize,
    pub valorant_128hz_delivered: usize,
    pub cs2_1300b_sdr_probes_sent: usize,
    pub cs2_1300b_sdr_probes_delivered: usize,
    pub discord_voice_50hz_sent: usize,
    pub discord_voice_50hz_delivered: usize,
    pub overall_delivery_pct: f64,
    pub added_delay_p50_ms: f64,
    pub added_delay_p95_ms: f64,
    pub duplicates_leaked_to_game: usize,
    pub duplicates_suppressed: u64,
    pub sliding_xor_recovered: u64,
    pub concurrent_bulk_tcp_delivered_kb: usize,
    pub leaked_slots: usize,
}

/// Single row of the `AFK-in-RL/tsubasa` `lossbench` apples-to-apples curve (`100 Mbps`, `120 ms` RTT, bilateral loss).
#[derive(Debug, Clone, Serialize)]
pub struct LossbenchPoint {
    pub bilateral_loss_pct: u8,
    /// Strict physical pre-drop outer wire ceiling (`goodput * wire_mult <= 100.0 Mbps`).
    pub volok_goodput_mbps: f64,
    /// Exact Linux `tc netem rate 100mbit loss X%` topology (`sch_netem.c` drops before shaping surviving packets).
    pub volok_netem_goodput_mbps: f64,
    pub volok_wire_mult: f64,
    pub tsubasa_published_mbps: f64,
    pub tsubasa_published_wire_mult: f64,
}

/// Gate 18: Direct Apples-to-Apples `AFK-in-RL/tsubasa` Benchmark Parity Suite.
#[derive(Debug, Clone, Serialize)]
pub struct TsubasaParityReport {
    pub lossbench_100m_120ms: Vec<LossbenchPoint>,
    pub link_40m_7_5pct_bilateral_mbps: f64,
    pub link_40m_7_5pct_netem_mbps: f64,
    pub tsubasa_ref_40m_7_5pct_mbps: f64,
    pub leaked_slots: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tier2SuiteSummary {
    pub burst_15: BurstSimReport,
    pub midsize_drop: MidsizeDropReport,
    pub asymmetric: AsymmetricReport,
    pub voip: VoipSimReport,
    pub mobile_lte_handover: MobileLteHandoverReport,
    pub mobile_subway_fading: MobileSubwayFadingReport,
    pub ref_loss5_100mbps: Loss5Pct100MbpsReport,
    pub fullstack_split_tcp: FullStackSplitTcpReport,
    pub isp_policer: IspPolicerReport,
    pub wifi_to_lte: WifiToLteFailoverReport,
    pub flow_quota_16kb: FlowQuota16KbReport,
    pub udp_gaming_arena: UdpGamingArenaReport,
    pub tsubasa_parity: TsubasaParityReport,
}

fn build_sim_pair(
    cfg: SessionConfig,
    pool_slots: usize,
    quota_slots: usize,
) -> (PacketPool, TransportSession, TransportSession) {
    let Ok(srv_keys) = StaticKeypair::generate() else {
        unreachable!("CSPRNG keygen");
    };
    let Ok(cli_keys) = StaticKeypair::generate() else {
        unreachable!("CSPRNG keygen");
    };
    let Ok((chs, init_pkt)) =
        ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())
    else {
        unreachable!("Noise_IK init");
    };
    let Ok((srv_crypto, _, resp_pkt)) =
        server_accept_handshake(&srv_keys, &init_pkt, None, 0x2027_0101, 1_000)
    else {
        unreachable!("Noise_IK accept");
    };
    let Ok(cli_crypto) = chs.finish(&resp_pkt, 0x2027_0101, 2_000) else {
        unreachable!("Noise_IK finish");
    };

    let pool = PacketPool::new(pool_slots);
    let c_quota = SessionQuota::new(quota_slots);
    let s_quota = SessionQuota::new(quota_slots);
    let client = TransportSession::new(cfg.clone(), pool.clone(), c_quota, cli_crypto);
    let server = TransportSession::new(cfg, pool.clone(), s_quota, srv_crypto);
    (pool, client, server)
}

pub fn run_gilbert_elliott_burst_15(seed: u64) -> BurstSimReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut ge_up = GilbertElliottChannel::calibrated(0.15, 6.0);
    let mut ge_down = GilbertElliottChannel::calibrated(0.05, 3.0);

    let cfg = SessionConfig {
        active_paths: 3,
        max_streams: 64,
        initial_bw_bps: 11_800_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 96_000,
        fec: FecConfig {
            max_k: 48,
            flush_deadline_us: 3_000,
            loss_safety_alpha: 1.12,
            burst_beta: 0.5,
            max_redundancy_ratio: 0.25,
            history_blocks: 400,
            rx_window_blocks: 512,
            nack_grace_us: 8_000,
        },
    };

    let (pool, mut client, mut server) = build_sim_pair(cfg, 32_768, 16_384);
    client.fec_enc.update_loss_estimate(0.15);

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let one_way_us = 60_000u64;
    let link_rate_bytes_per_us = 12.5f64;
    let mut next_free_tx_us = 0.0f64;

    let sim_duration_us = 2_400_000u64;
    let step_us = 2_000u64;
    let chunk = vec![0x6Bu8; 1280];
    let chunks_per_tick = 14usize;
    let mut total_rx_bytes = 0usize;

    let total_horizon_us = sim_duration_us + 480_000;
    for now_us in (step_us..=total_horizon_us).step_by(step_us as usize) {
        if now_us <= sim_duration_us {
            for s in 0..chunks_per_tick {
                let sid = ((s % 8) + 1) as u32;
                let _ = client.send_stream_data(now_us, sid, &chunk, false);
            }
        } else if now_us == sim_duration_us + step_us {
            for sid in 1..=8u32 {
                let _ = client.send_stream_data(now_us, sid, &[], true);
            }
        }

        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                let ser_us = (d.bytes.len() as f64) / link_rate_bytes_per_us;
                let depart_us = next_free_tx_us.max(now_us as f64) + ser_us;
                if depart_us - (now_us as f64) > 240_000.0 {
                    continue;
                }
                next_free_tx_us = depart_us;
                if ge_up.should_drop(&mut rng) {
                    continue;
                }
                let jitter_us = rng.gen_range(0..1_500);
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: (depart_us as u64) + one_way_us + jitter_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                if ge_down.should_drop(&mut rng) {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us + rng.gen_range(0..1_000),
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        for sid in 1..=8u32 {
            while let Some((data, _)) = server.recv_stream_data(sid, 32_768) {
                if data.is_empty() {
                    break;
                }
                total_rx_bytes += data.len();
            }
        }
    }

    let goodput_mbps = (total_rx_bytes as f64 * 8.0) / (sim_duration_us as f64);
    let wire_mult = client.wire_multiplier();
    let fec_rec = server.fec_dec.total_fec_recovered;
    let arq_rep = client.fec_enc.total_arq_repair_sent;

    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);
    drop(wire);

    BurstSimReport {
        goodput_mbps,
        wire_multiplier: wire_mult,
        fec_recovered_packets: fec_rec,
        arq_repair_shards: arq_rep,
        leaked_slots: pool.in_flight_slots(),
    }
}

pub fn run_middlebox_midsize_drop(seed: u64) -> MidsizeDropReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let cfg = SessionConfig::default();
    let (_pool, mut client, mut server) = build_sim_pair(cfg, 4096, 2048);
    client.fec_enc.update_loss_estimate(0.08);

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let one_way_us = 25_000u64;
    let mut detected_at_us: Option<u64> = None;

    let num_streams = 8u32;
    let per_stream_target = 32_768usize;
    let mut stream_sent = vec![0usize; num_streams as usize];
    let mut stream_rx = vec![Vec::<u8>::new(); num_streams as usize];

    for now_us in (5_000u64..=3_200_000).step_by(5_000) {
        if detected_at_us.is_some() {
            for (sid_idx, sent_cnt) in stream_sent.iter_mut().enumerate() {
                if *sent_cnt < per_stream_target {
                    let rem = (per_stream_target - *sent_cnt).min(2048);
                    let chunk = vec![(sid_idx as u8) + 1; rem];
                    let fin = *sent_cnt + rem == per_stream_target;
                    if let Ok(w) =
                        client.send_stream_data(now_us, (sid_idx + 1) as u32, &chunk, fin)
                    {
                        *sent_cnt += w;
                    }
                }
            }
        }

        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                if (950..=1400).contains(&d.bytes.len()) || rng.gen::<f64>() < 0.05 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                if (950..=1400).contains(&d.bytes.len()) || rng.gen::<f64>() < 0.05 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        if detected_at_us.is_none() && client.sizing.max_safe_udp_payload() < 950 {
            detected_at_us = Some(now_us);
        }

        for (sid_idx, rx_buf) in stream_rx.iter_mut().enumerate() {
            while let Some((chunk, _)) = server.recv_stream_data((sid_idx + 1) as u32, 8192) {
                if chunk.is_empty() {
                    break;
                }
                rx_buf.extend_from_slice(&chunk);
            }
        }
    }

    let mut broken_streams = 0usize;
    let mut delivered_bytes = 0usize;
    for (idx, buf) in stream_rx.iter().enumerate() {
        delivered_bytes += buf.len();
        if buf.len() != per_stream_target || buf.iter().any(|&b| b != (idx as u8) + 1) {
            broken_streams += 1;
        }
    }

    MidsizeDropReport {
        detection_time_ms: (detected_at_us.unwrap_or(9_999_999) as f64) / 1000.0,
        converged_max_udp_payload: client.sizing.max_safe_udp_payload(),
        delivered_bytes,
        broken_streams,
    }
}

pub fn run_asymmetric_multipath_failover(seed: u64) -> AsymmetricReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let cfg = SessionConfig {
        active_paths: 2,
        ..SessionConfig::default()
    };
    let (_pool, mut client, mut server) = build_sim_pair(cfg, 2048, 1024);

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let one_way_us = 30_000u64;
    let mut converged_at_us: Option<u64> = None;

    let mut client_post_healthy = 0u64;
    let mut client_post_total = 0u64;
    let mut server_post_healthy = 0u64;
    let mut server_post_total = 0u64;

    for now_us in (10_000u64..=3_500_000).step_by(10_000) {
        let _ = client.send_stream_data(now_us, 1, &[0x11; 600], false);
        let _ = server.send_stream_data(now_us, 2, &[0x22; 600], false);

        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                if now_us >= 2_200_000 && d.bytes.len() > 250 {
                    client_post_total += 1;
                    if d.path_id == 0 || d.path_id == 1 {
                        client_post_healthy += 1;
                    }
                }
                let drop_p = if d.path_id == 2 { 0.35 } else { 0.02 };
                if rng.gen::<f64>() < drop_p {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                if now_us >= 2_200_000 && d.bytes.len() > 250 {
                    server_post_total += 1;
                    if d.path_id == 2 {
                        server_post_healthy += 1;
                    }
                }
                let drop_p = if d.path_id == 2 { 0.02 } else { 0.35 };
                if rng.gen::<f64>() < drop_p {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        let _ = server.recv_stream_data(1, 16_384);
        let _ = client.recv_stream_data(2, 16_384);

        if converged_at_us.is_none()
            && server.multipath.scout_promotions >= 1
            && server.multipath.select_tx_path() == 2
        {
            converged_at_us = Some(now_us);
        }
    }

    AsymmetricReport {
        convergence_time_ms: (converged_at_us.unwrap_or(9_999_999) as f64) / 1000.0,
        client_healthy_tx_share: (client_post_healthy as f64) / (client_post_total.max(1) as f64),
        server_healthy_tx_share: (server_post_healthy as f64) / (server_post_total.max(1) as f64),
        scout_promotions_server: server.multipath.scout_promotions,
    }
}

/// Scenario 4: VoIP / Gaming Real-Time Stream (`64 Kbps`, `120 B` every `20 ms`, `10%` loss)
/// Now powered by `GamingFastLane` (`0.00 ms` immediate systematic TX + dual-path + trailing XOR!).
pub fn run_voip_gaming_jitter(seed: u64) -> VoipSimReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let cfg = SessionConfig {
        enable_sizing_probes: false,
        enable_gaming_fast_lane: true,
        ..SessionConfig::default()
    };
    let (_pool, mut client, mut server) = build_sim_pair(cfg, 1024, 512);
    client.fec_enc.update_loss_estimate(0.10);

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let base_one_way_us = 20_000u64;

    let total_voip_packets = 600usize;
    let mut next_voip_idx = 0usize;
    let mut added_latencies_us = Vec::with_capacity(total_voip_packets);

    for now_us in (500u64..=12_500_000).step_by(500) {
        if next_voip_idx < total_voip_packets && now_us >= (next_voip_idx as u64 + 1) * 20_000 {
            let sent_ts = now_us;
            let mut pkt = vec![0x7Fu8; 120];
            pkt[0] = 0x45;
            pkt[1] = 46 << 2; // DSCP EF (Voice)
            pkt[9] = 17; // UDP
            pkt[28..36].copy_from_slice(&sent_ts.to_be_bytes());
            pkt[36..40].copy_from_slice(&(next_voip_idx as u32).to_be_bytes());
            let _ = client.send_ip_packet(now_us, &pkt);
            next_voip_idx += 1;
        }

        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                if rng.gen::<f64>() < 0.10 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + base_one_way_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                if rng.gen::<f64>() < 0.10 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + base_one_way_us,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        while let Some(voip_pkt) = server.pop_rx_ip_packet() {
            if voip_pkt.len() >= 40 {
                let mut ts_b = [0u8; 8];
                ts_b.copy_from_slice(&voip_pkt[28..36]);
                let sent_ts = u64::from_be_bytes(ts_b);
                let one_way_total = now_us.saturating_sub(sent_ts);
                let added_fec_us = one_way_total.saturating_sub(base_one_way_us);
                added_latencies_us.push(added_fec_us);
            }
        }
    }

    added_latencies_us.sort_unstable();
    let delivered = added_latencies_us.len();
    let p50_us = added_latencies_us.get(delivered / 2).copied().unwrap_or(0);
    let p99_idx = ((delivered as f64) * 0.99).floor() as usize;
    let p99_us = added_latencies_us
        .get(p99_idx.min(delivered.saturating_sub(1)))
        .copied()
        .unwrap_or(0);

    VoipSimReport {
        sent_packets: total_voip_packets,
        delivered_packets: delivered,
        delivery_ratio: (delivered as f64) / (total_voip_packets as f64),
        added_fec_p50_ms: (p50_us as f64) / 1000.0,
        added_fec_p99_ms: (p99_us as f64) / 1000.0,
    }
}

pub fn run_mobile_lte_handover(seed: u64) -> MobileLteHandoverReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut ge_dl = GilbertElliottChannel::calibrated(0.06, 4.0);
    let mut ge_ul = GilbertElliottChannel::calibrated(0.05, 3.0);

    let cfg = SessionConfig {
        active_paths: 3,
        max_streams: 32,
        initial_bw_bps: 5_625_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 96_000,
        fec: FecConfig {
            max_k: 32,
            flush_deadline_us: 3_000,
            loss_safety_alpha: 1.25,
            burst_beta: 1.0,
            max_redundancy_ratio: 0.22,
            history_blocks: 512,
            rx_window_blocks: 640,
            nack_grace_us: 24_000,
        },
    };

    let (pool, mut client, mut server) = build_sim_pair(cfg, 24_576, 12_288);
    server.fec_enc.update_loss_estimate(0.07);
    client.fec_enc.update_loss_estimate(0.06);

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let base_one_way_us = 24_000u64;
    let dl_bytes_per_us = 5.625f64;
    let ul_bytes_per_us = 1.875f64;
    let mut next_free_dl_us = 0.0f64;
    let mut next_free_ul_us = 0.0f64;

    let handover_windows: [(u64, u64); 3] = [
        (850_000, 1_070_000),
        (1_850_000, 2_070_000),
        (2_850_000, 3_070_000),
    ];
    let mut cgnat_path_offset = 0u8;
    let mut cgnat_rebinds = 0usize;

    let sim_duration_us = 3_600_000u64;
    let drain_horizon_us = sim_duration_us + 1_100_000;
    let step_us = 2_000u64;

    let chunk = vec![0x4Cu8; 1150];
    let chunks_per_tick = 6usize;
    let mut stream_sent = [0usize; 6];
    let mut stream_rx = [0usize; 6];
    let mut last_rx_us = 0u64;
    let mut max_stall_us = 0u64;

    let mut sent_probes = 0usize;
    let mut next_probe_us = 20_000u64;
    let mut probe_one_way_ms = Vec::with_capacity(200);

    for now_us in (step_us..=drain_horizon_us).step_by(step_us as usize) {
        for &(ho_start, _) in &handover_windows {
            if now_us == ho_start + step_us {
                cgnat_path_offset = cgnat_path_offset.wrapping_add(1) % 3;
                cgnat_rebinds += 1;
            }
        }
        let active_handover_end = handover_windows
            .iter()
            .find(|&&(s, e)| now_us >= s && now_us <= e)
            .map(|&(_, e)| e);

        if now_us <= sim_duration_us {
            for i in 0..chunks_per_tick {
                let s_idx = i % 6;
                let sid = (s_idx as u32) * 2 + 2;
                if let Ok(w) = server.send_stream_data(now_us, sid, &chunk, false) {
                    stream_sent[s_idx] += w;
                }
            }
            if now_us >= next_probe_us {
                let mut p = [0xA5u8; 96];
                p[0] = 0x45;
                p[9] = 17;
                p[28..36].copy_from_slice(&now_us.to_be_bytes());
                let _ = client.send_ip_packet(now_us, &p);
                sent_probes += 1;
                next_probe_us += 20_000;
            }
        } else if now_us == sim_duration_us + step_us {
            for s_idx in 0..6 {
                let sid = (s_idx as u32) * 2 + 2;
                let _ = server.send_stream_data(now_us, sid, &[], true);
            }
        }

        if active_handover_end.is_none() && rng.gen::<f64>() < 0.004 {
            next_free_dl_us =
                next_free_dl_us.max(now_us as f64) + rng.gen_range(15_000.0..32_000.0);
        }
        let pdcp_jitter = |r: &mut ChaCha8Rng| -> u64 { r.gen_range(0..4_500) };

        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                let ser_us = (d.bytes.len() as f64) / ul_bytes_per_us;
                let depart_us = next_free_ul_us.max(now_us as f64) + ser_us;
                if depart_us - (now_us as f64) > 650_000.0 {
                    continue;
                }
                next_free_ul_us = depart_us;

                if let Some(ho_end) = active_handover_end {
                    if rng.gen::<f64>() < 0.45 {
                        continue;
                    }
                    tie += 1;
                    wire.push(InFlightPacket {
                        deliver_at_us: ho_end + base_one_way_us + rng.gen_range(2_000..18_000),
                        seq_tiebreak: tie,
                        to_server: true,
                        path_id: (d.path_id + cgnat_path_offset) % 3,
                        bytes: d.bytes,
                    });
                    continue;
                }
                if ge_ul.should_drop(&mut rng) {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: (depart_us as u64) + base_one_way_us + pdcp_jitter(&mut rng),
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: (d.path_id + cgnat_path_offset) % 3,
                    bytes: d.bytes,
                });
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                let ser_us = (d.bytes.len() as f64) / dl_bytes_per_us;
                let depart_us = next_free_dl_us.max(now_us as f64) + ser_us;
                if depart_us - (now_us as f64) > 650_000.0 {
                    continue;
                }
                next_free_dl_us = depart_us;

                if let Some(ho_end) = active_handover_end {
                    if rng.gen::<f64>() < 0.45 {
                        continue;
                    }
                    tie += 1;
                    wire.push(InFlightPacket {
                        deliver_at_us: ho_end + base_one_way_us + rng.gen_range(2_000..20_000),
                        seq_tiebreak: tie,
                        to_server: false,
                        path_id: (d.path_id + cgnat_path_offset) % 3,
                        bytes: d.bytes,
                    });
                    continue;
                }
                if ge_dl.should_drop(&mut rng) {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: (depart_us as u64) + base_one_way_us + pdcp_jitter(&mut rng),
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: (d.path_id + cgnat_path_offset) % 3,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        let mut got_dl_this_tick = false;
        for (s_idx, rx_count) in stream_rx.iter_mut().enumerate() {
            let sid = (s_idx as u32) * 2 + 2;
            while let Some((data, _)) = client.recv_stream_data(sid, 32_768) {
                if data.is_empty() {
                    break;
                }
                *rx_count += data.len();
                got_dl_this_tick = true;
            }
        }
        if got_dl_this_tick {
            if last_rx_us > 0 && now_us <= sim_duration_us + 150_000 {
                max_stall_us = max_stall_us.max(now_us.saturating_sub(last_rx_us));
            }
            last_rx_us = now_us;
        }

        while let Some(probe) = server.pop_rx_ip_packet() {
            if probe.len() >= 36 {
                let mut ts_b = [0u8; 8];
                ts_b.copy_from_slice(&probe[28..36]);
                let ts = u64::from_be_bytes(ts_b);
                probe_one_way_ms.push((now_us.saturating_sub(ts) as f64) / 1000.0);
            }
        }
    }

    let total_rx: usize = stream_rx.iter().sum();
    let broken_streams = (0..6).filter(|&i| stream_rx[i] != stream_sent[i]).count();
    let goodput_mbps = (total_rx as f64 * 8.0) / (sim_duration_us as f64);
    let wire_mult = server.wire_multiplier();
    let fec_rec = client.fec_dec.total_fec_recovered + server.fec_dec.total_fec_recovered;

    probe_one_way_ms.sort_by(f64::total_cmp);
    let p95_idx = ((probe_one_way_ms.len() as f64) * 0.95).floor() as usize;
    let p95_ms = probe_one_way_ms
        .get(p95_idx.min(probe_one_way_ms.len().saturating_sub(1)))
        .copied()
        .unwrap_or(0.0);
    let probe_deliv_pct = (probe_one_way_ms.len() as f64 / sent_probes.max(1) as f64) * 100.0;

    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);
    drop(wire);

    MobileLteHandoverReport {
        downlink_capacity_mbps: 45.0,
        goodput_mbps,
        wire_multiplier: wire_mult,
        handovers_survived: handover_windows.len(),
        cgnat_port_rebinds: cgnat_rebinds,
        handover_stall_max_ms: (max_stall_us as f64) / 1000.0,
        interactive_delivery_pct: probe_deliv_pct,
        interactive_p95_one_way_ms: p95_ms,
        fec_recovered_packets: fec_rec,
        broken_streams,
        leaked_slots: pool.in_flight_slots(),
    }
}

pub fn run_mobile_subway_fading(seed: u64) -> MobileSubwayFadingReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut ge_surface = GilbertElliottChannel::calibrated(0.03, 2.0);
    let mut ge_edge = GilbertElliottChannel::calibrated(0.18, 5.0);
    let mut ge_tunnel = GilbertElliottChannel::calibrated(0.35, 6.0);

    let cfg = SessionConfig {
        enable_sizing_probes: true,
        fec: FecConfig {
            max_k: 24,
            max_redundancy_ratio: 0.42,
            loss_safety_alpha: 1.35,
            burst_beta: 1.5,
            history_blocks: 384,
            rx_window_blocks: 512,
            nack_grace_us: 52_000,
            ..FecConfig::default()
        },
        ..SessionConfig::default()
    };

    let (pool, mut client, mut server) = build_sim_pair(cfg, 16_384, 8_192);
    let carrier_gtp_limit = 1260usize;

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;

    let num_streams = 6usize;
    let per_stream_target = 65_536usize;
    let mut stream_sent = vec![0usize; num_streams];
    let mut stream_rx = vec![Vec::<u8>::new(); num_streams];
    let mut peak_loss_est = 0.0f64;

    for now_us in (4_000u64..=5_400_000).step_by(4_000) {
        let (phase_loss, one_way_us, jitter_max_us, in_dead_zone) = if now_us < 1_200_000 {
            (0.03, 22_500u64, 3_000u64, false)
        } else if now_us < 2_400_000 {
            (0.18, 40_000u64, 35_000u64, false)
        } else if now_us < 3_500_000 {
            let blackout = (2_750_000..=3_010_000).contains(&now_us);
            (0.35, 60_000u64, 45_000u64, blackout)
        } else {
            (0.03, 22_500u64, 3_000u64, false)
        };

        client.fec_enc.update_loss_estimate(phase_loss);
        peak_loss_est = peak_loss_est.max(client.fec_enc.effective_loss());

        if client.sizing.max_safe_udp_payload() <= (carrier_gtp_limit as u16) && now_us <= 4_300_000
        {
            for (s_idx, sent_cnt) in stream_sent.iter_mut().enumerate() {
                if *sent_cnt < per_stream_target {
                    let rem = (per_stream_target - *sent_cnt).min(1024);
                    let pattern_byte = (s_idx as u8).wrapping_add(0x31);
                    let buf = vec![pattern_byte; rem];
                    let fin = *sent_cnt + rem == per_stream_target;
                    if let Ok(w) =
                        client.send_stream_data(now_us, (s_idx as u32) * 2 + 1, &buf, fin)
                    {
                        *sent_cnt += w;
                    }
                }
            }
        }

        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                if d.bytes.len() > carrier_gtp_limit || in_dead_zone {
                    continue;
                }
                let drop = if !(1_200_000..3_500_000).contains(&now_us) {
                    ge_surface.should_drop(&mut rng)
                } else if now_us < 2_400_000 {
                    ge_edge.should_drop(&mut rng)
                } else {
                    ge_tunnel.should_drop(&mut rng)
                };
                if drop {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us + rng.gen_range(0..=jitter_max_us),
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                if d.bytes.len() > carrier_gtp_limit || in_dead_zone {
                    continue;
                }
                let back_loss = (phase_loss * 0.4).max(0.02);
                if rng.gen::<f64>() < back_loss {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us + rng.gen_range(0..=(jitter_max_us / 2)),
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        for (s_idx, rx_buf) in stream_rx.iter_mut().enumerate() {
            let sid = (s_idx as u32) * 2 + 1;
            while let Some((chunk, _)) = server.recv_stream_data(sid, 16_384) {
                if chunk.is_empty() {
                    break;
                }
                rx_buf.extend_from_slice(&chunk);
            }
        }
    }

    let post_tunnel_loss = client.fec_enc.effective_loss();
    let safe_mtu = client.sizing.max_safe_udp_payload();
    let fec_rec = server.fec_dec.total_fec_recovered;
    let arq_rep = client.fec_enc.total_arq_repair_sent;

    let mut delivered_bytes = 0usize;
    let mut broken_streams = 0usize;
    for (s_idx, rx) in stream_rx.iter().enumerate() {
        delivered_bytes += rx.len();
        let expected_byte = (s_idx as u8).wrapping_add(0x31);
        if rx.len() != per_stream_target || rx.iter().any(|&b| b != expected_byte) {
            broken_streams += 1;
        }
    }

    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);
    drop(wire);

    MobileSubwayFadingReport {
        carrier_gtp_mtu_limit: carrier_gtp_limit as u16,
        converged_safe_udp_payload: safe_mtu,
        delivered_bytes,
        expected_bytes: num_streams * per_stream_target,
        peak_fading_loss_est_pct: peak_loss_est * 100.0,
        post_tunnel_loss_est_pct: post_tunnel_loss * 100.0,
        fec_recovered_packets: fec_rec,
        arq_repair_shards: arq_rep,
        broken_streams,
        leaked_slots: pool.in_flight_slots(),
    }
}

pub fn run_loss_5pct_100mbps_comparison(seed: u64) -> Loss5Pct100MbpsReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let link_rate_bytes_per_us = 12.5f64;
    let one_way_us = 25_000u64;
    let sim_duration_us = 2_000_000u64;
    let step_us = 2_000u64;

    let cfg_stream = SessionConfig {
        active_paths: 3,
        max_streams: 32,
        initial_bw_bps: 12_500_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 96_000,
        fec: FecConfig {
            max_k: 48,
            flush_deadline_us: 3_000,
            loss_safety_alpha: 1.05,
            burst_beta: 0.5,
            max_redundancy_ratio: 0.085,
            history_blocks: 400,
            rx_window_blocks: 512,
            nack_grace_us: 16_000,
        },
    };
    let (pool, mut cli_s, mut srv_s) = build_sim_pair(cfg_stream, 24_576, 12_288);
    cli_s.fec_enc.update_loss_estimate(0.05);

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let mut next_free_tx_us = 0.0f64;
    let chunk = vec![0x55u8; 1296];
    let mut stream_rx_bytes = 0usize;

    for now_us in (step_us..=sim_duration_us + 400_000).step_by(step_us as usize) {
        if now_us <= sim_duration_us {
            for i in 0..17 {
                let sid = ((i % 8) + 1) as u32;
                let _ = cli_s.send_stream_data(now_us, sid, &chunk, false);
            }
        } else if now_us == sim_duration_us + step_us {
            for sid in 1..=8u32 {
                let _ = cli_s.send_stream_data(now_us, sid, &[], true);
            }
        }
        if let Ok(out) = cli_s.poll_transmit(now_us) {
            for d in out {
                let ser_us = (d.bytes.len() as f64) / link_rate_bytes_per_us;
                let depart_us = next_free_tx_us.max(now_us as f64) + ser_us;
                if depart_us - (now_us as f64) > 350_000.0 {
                    continue;
                }
                next_free_tx_us = depart_us;
                if rng.gen::<f64>() < 0.05 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: (depart_us as u64) + one_way_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }
        if let Ok(out) = srv_s.poll_transmit(now_us) {
            for d in out {
                if rng.gen::<f64>() < 0.05 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }
        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = srv_s.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = cli_s.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }
        for sid in 1..=8u32 {
            while let Some((data, _)) = srv_s.recv_stream_data(sid, 32_768) {
                if data.is_empty() {
                    break;
                }
                stream_rx_bytes += data.len();
            }
        }
    }
    let stream_goodput_mbps = (stream_rx_bytes as f64 * 8.0) / (sim_duration_us as f64);
    let stream_wire_mult = cli_s.wire_multiplier();
    cli_s.fec_enc.clear_history();
    srv_s.fec_enc.clear_history();
    drop(cli_s);
    drop(srv_s);
    wire.clear();

    let cfg_l3 = SessionConfig {
        active_paths: 3,
        max_streams: 8,
        initial_bw_bps: 12_200_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 96_000,
        fec: FecConfig {
            max_k: 32,
            flush_deadline_us: 2_500,
            loss_safety_alpha: 1.35,
            burst_beta: 2.0,
            max_redundancy_ratio: 0.16,
            history_blocks: 300,
            rx_window_blocks: 400,
            nack_grace_us: 6_000,
        },
    };
    let (_, mut cli_p, mut srv_p) = build_sim_pair(cfg_l3, 24_576, 12_288);
    cli_p.fec_enc.update_loss_estimate(0.05);

    next_free_tx_us = 0.0;
    let l3_pkt = vec![0x45u8; 1240];
    let mut l3_sent_pkts = 0usize;
    let mut l3_rx_pkts = 0usize;
    let mut l3_rx_bytes = 0usize;

    for now_us in (step_us..=sim_duration_us + 250_000).step_by(step_us as usize) {
        if now_us <= sim_duration_us {
            for _ in 0..17 {
                if cli_p.send_ip_packet(now_us, &l3_pkt).is_ok() {
                    l3_sent_pkts += 1;
                }
            }
        }
        if let Ok(out) = cli_p.poll_transmit(now_us) {
            for d in out {
                let ser_us = (d.bytes.len() as f64) / link_rate_bytes_per_us;
                let depart_us = next_free_tx_us.max(now_us as f64) + ser_us;
                if depart_us - (now_us as f64) > 350_000.0 {
                    continue;
                }
                next_free_tx_us = depart_us;
                if rng.gen::<f64>() < 0.05 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: (depart_us as u64) + one_way_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }
        if let Ok(out) = srv_p.poll_transmit(now_us) {
            for d in out {
                if rng.gen::<f64>() < 0.05 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }
        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = srv_p.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = cli_p.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }
        while let Some(ip) = srv_p.pop_rx_ip_packet() {
            l3_rx_pkts += 1;
            l3_rx_bytes += ip.len();
        }
    }
    let l3_goodput_mbps = (l3_rx_bytes as f64 * 8.0) / (sim_duration_us as f64);
    let l3_delivery_pct = (l3_rx_pkts as f64 / l3_sent_pkts.max(1) as f64) * 100.0;

    cli_p.fec_enc.clear_history();
    srv_p.fec_enc.clear_history();
    drop(cli_p);
    drop(srv_p);
    drop(wire);

    Loss5Pct100MbpsReport {
        stream_mode_goodput_mbps: stream_goodput_mbps,
        stream_mode_wire_multiplier: stream_wire_mult,
        l3_packet_mode_goodput_mbps: l3_goodput_mbps,
        l3_packet_mode_delivery_pct: l3_delivery_pct,
        leaked_slots: pool.in_flight_slots(),
    }
}

pub fn run_fullstack_dualstack_split_tcp_e2e(seed: u64) -> FullStackSplitTcpReport {
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::socket::tcp::{self, SocketBuffer};
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
    use vlk_pep::{parse_stream_preamble, IpQueueDevice, PepConfig, SplitTcpProxy};

    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut ge_up = GilbertElliottChannel::calibrated(0.12, 4.0);
    let mut ge_down = GilbertElliottChannel::calibrated(0.08, 3.0);

    let scfg = SessionConfig {
        enable_sizing_probes: false,
        fec: FecConfig {
            max_k: 16,
            max_redundancy_ratio: 0.38,
            loss_safety_alpha: 1.35,
            burst_beta: 1.5,
            ..FecConfig::default()
        },
        ..SessionConfig::default()
    };

    let (pool, mut cli_sess, mut srv_sess) = build_sim_pair(scfg, 8192, 4096);
    cli_sess.fec_enc.update_loss_estimate(0.12);
    srv_sess.fec_enc.update_loss_estimate(0.08);

    let mut pep = SplitTcpProxy::new(
        PepConfig {
            mtu: 1500,
            max_tcp_flows: 16,
            socket_rx_window_bytes: 65_536,
            socket_tx_window_bytes: 65_536,
        },
        0x2027_1212,
    );

    let mut lan_dev = IpQueueDevice::new(1500);
    let mut lan_icfg = Config::new(HardwareAddress::Ip);
    lan_icfg.random_seed = 0x5151;
    let mut lan_iface = Interface::new(lan_icfg, &mut lan_dev, SmolInstant::from_micros(0));
    let lan_v4 = Ipv4Address::new(10, 254, 0, 42);
    let gw_v4 = Ipv4Address::new(10, 254, 0, 1);
    let lan_v6 = Ipv6Address::new(0xfd00, 0x766c, 0x006b, 0, 0, 0, 0, 0x42);
    let gw_v6 = Ipv6Address::new(0xfd00, 0x766c, 0x006b, 0, 0, 0, 0, 1);
    lan_iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(lan_v4), 24));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(lan_v6), 64));
    });
    let _ = lan_iface.routes_mut().add_default_ipv4_route(gw_v4);
    let _ = lan_iface.routes_mut().add_default_ipv6_route(gw_v6);

    let mut lan_socks = SocketSet::new(Vec::new());
    let h_v4 = lan_socks.add(tcp::Socket::new(
        SocketBuffer::new(vec![0u8; 65_536]),
        SocketBuffer::new(vec![0u8; 65_536]),
    ));
    let h_v6 = lan_socks.add(tcp::Socket::new(
        SocketBuffer::new(vec![0u8; 65_536]),
        SocketBuffer::new(vec![0u8; 65_536]),
    ));

    {
        let cx = lan_iface.context();
        let _ = lan_socks.get_mut::<tcp::Socket<'_>>(h_v4).connect(
            cx,
            IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(1, 1, 1, 1)), 443),
            51004,
        );
    }
    {
        let cx = lan_iface.context();
        let _ = lan_socks.get_mut::<tcp::Socket<'_>>(h_v6).connect(
            cx,
            IpEndpoint::new(
                IpAddress::Ipv6(Ipv6Address::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                443,
            ),
            51006,
        );
    }

    let target_per_stack = 32_768usize;
    let body_v4 = vec![0x44u8; target_per_stack];
    let body_v6 = vec![0x66u8; target_per_stack];
    let mut v4_tx = 0usize;
    let mut v6_tx = 0usize;
    let mut v4_echo_rx = Vec::with_capacity(target_per_stack);
    let mut v6_echo_rx = Vec::with_capacity(target_per_stack);

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let one_way_us = 25_000u64;
    let mut srv_preambles: BTreeMap<u32, (bool, Vec<u8>)> = BTreeMap::new();

    for now_us in (2_000u64..=2_800_000).step_by(2_000) {
        {
            let s4 = lan_socks.get_mut::<tcp::Socket<'_>>(h_v4);
            if s4.can_send() && v4_tx < body_v4.len() {
                if let Ok(n) = s4.send_slice(&body_v4[v4_tx..]) {
                    v4_tx += n;
                }
            }
            while s4.can_recv() {
                let _ = s4.recv(|b| {
                    v4_echo_rx.extend_from_slice(b);
                    (b.len(), ())
                });
            }
        }
        {
            let s6 = lan_socks.get_mut::<tcp::Socket<'_>>(h_v6);
            if s6.can_send() && v6_tx < body_v6.len() {
                if let Ok(n) = s6.send_slice(&body_v6[v6_tx..]) {
                    v6_tx += n;
                }
            }
            while s6.can_recv() {
                let _ = s6.recv(|b| {
                    v6_echo_rx.extend_from_slice(b);
                    (b.len(), ())
                });
            }
        }

        let _ = lan_iface.poll(
            SmolInstant::from_micros(now_us as i64),
            &mut lan_dev,
            &mut lan_socks,
        );
        while let Some(pkt) = lan_dev.tx_to_tun.pop_front() {
            let _ = pep.ingest_tun_packet(now_us, &pkt, &mut cli_sess);
        }
        let _ = pep.step(now_us, &mut cli_sess);
        for reply in pep.drain_tun_outbound() {
            lan_dev.rx_from_tun.push_back(reply);
        }

        if let Ok(out) = cli_sess.poll_transmit(now_us) {
            for d in out {
                if ge_up.should_drop(&mut rng) {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while let Some(new_sid) = srv_sess.pop_newly_opened_rx_stream() {
            srv_preambles.entry(new_sid).or_insert((false, Vec::new()));
        }
        let sids: Vec<u32> = srv_preambles.keys().copied().collect();
        for sid in sids {
            while let Some((chunk, fin)) = srv_sess.recv_stream_data(sid, 16_384) {
                if chunk.is_empty() && !fin {
                    break;
                }
                if let Some(entry) = srv_preambles.get_mut(&sid) {
                    if !entry.0 {
                        entry.1.extend_from_slice(&chunk);
                        if let Some((_addr, pre_len)) = parse_stream_preamble(&entry.1) {
                            let tail = entry.1[pre_len..].to_vec();
                            entry.1.clear();
                            entry.0 = true;
                            if !tail.is_empty() {
                                let _ = srv_sess.send_stream_data(now_us, sid, &tail, fin);
                            }
                        }
                    } else if !chunk.is_empty() || fin {
                        let _ = srv_sess.send_stream_data(now_us, sid, &chunk, fin);
                    }
                }
                if fin {
                    break;
                }
            }
        }

        if let Ok(out) = srv_sess.poll_transmit(now_us) {
            for d in out {
                if ge_down.should_drop(&mut rng) {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = srv_sess.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = cli_sess.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        if v4_echo_rx.len() == target_per_stack && v6_echo_rx.len() == target_per_stack {
            break;
        }
    }

    let mut broken = 0usize;
    if v4_echo_rx != body_v4 {
        broken += 1;
    }
    if v6_echo_rx != body_v6 {
        broken += 1;
    }
    let fec_rec = cli_sess.fec_dec.total_fec_recovered + srv_sess.fec_dec.total_fec_recovered;

    cli_sess.fec_enc.clear_history();
    srv_sess.fec_enc.clear_history();
    drop(pep);
    drop(cli_sess);
    drop(srv_sess);
    drop(wire);

    FullStackSplitTcpReport {
        ipv4_echoed_bytes: v4_echo_rx.len(),
        ipv6_echoed_bytes: v6_echo_rx.len(),
        fec_recovered_packets: fec_rec,
        broken_flows: broken,
        leaked_slots: pool.in_flight_slots(),
    }
}

pub fn run_isp_token_bucket_policer(seed: u64) -> IspPolicerReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let cfg = SessionConfig {
        active_paths: 3,
        max_streams: 16,
        initial_bw_bps: 5_900_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 96_000,
        fec: FecConfig {
            max_k: 32,
            flush_deadline_us: 2_500,
            loss_safety_alpha: 1.20,
            burst_beta: 1.0,
            max_redundancy_ratio: 0.14,
            history_blocks: 256,
            rx_window_blocks: 384,
            nack_grace_us: 10_000,
        },
    };
    let (pool, mut client, mut server) = build_sim_pair(cfg, 16_384, 8_192);
    client.bbr.set_tight_policer_burst_ms(2.5);
    client.fec_enc.update_loss_estimate(0.05);

    let policer_rate_bytes_per_us = 6.25f64;
    let policer_bucket_max = 24_576.0f64;
    let mut policer_tokens = policer_bucket_max;
    let mut last_policer_us = 0u64;
    let mut policer_drops = 0u64;

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let one_way_us = 20_000u64;
    let sim_duration_us = 2_000_000u64;
    let step_us = 500u64;
    let chunk = vec![0x73u8; 1260];
    let mut rx_bytes = 0usize;

    for now_us in (step_us..=sim_duration_us + 300_000).step_by(step_us as usize) {
        let dt = now_us.saturating_sub(last_policer_us);
        last_policer_us = now_us;
        policer_tokens =
            (policer_tokens + (dt as f64) * policer_rate_bytes_per_us).min(policer_bucket_max);

        if now_us <= sim_duration_us && now_us.is_multiple_of(1_000) {
            for s in 0..4 {
                let _ = client.send_stream_data(now_us, (s + 1) as u32, &chunk, false);
            }
        } else if now_us == sim_duration_us + step_us {
            for s in 1..=4u32 {
                let _ = client.send_stream_data(now_us, s, &[], true);
            }
        }

        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                let plen = d.bytes.len() as f64;
                if policer_tokens < plen {
                    policer_drops += 1;
                    continue;
                }
                policer_tokens -= plen;
                if rng.gen::<f64>() < 0.05 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                if rng.gen::<f64>() < 0.03 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        for s in 1..=4u32 {
            while let Some((c, _)) = server.recv_stream_data(s, 32_768) {
                if c.is_empty() {
                    break;
                }
                rx_bytes += c.len();
            }
        }
    }

    let goodput_mbps = (rx_bytes as f64 * 8.0) / (sim_duration_us as f64);
    let wire_mult = client.wire_multiplier();
    let fec_rec = server.fec_dec.total_fec_recovered;

    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);
    drop(wire);

    IspPolicerReport {
        policer_rate_mbps: 50.0,
        policer_burst_kb: 24,
        goodput_mbps,
        wire_multiplier: wire_mult,
        policer_dropped_packets: policer_drops,
        fec_recovered_packets: fec_rec,
        leaked_slots: pool.in_flight_slots(),
    }
}

pub fn run_wifi_to_lte_failover(seed: u64) -> WifiToLteFailoverReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let cfg = SessionConfig {
        active_paths: 2,
        max_streams: 16,
        initial_bw_bps: 12_500_000,
        enable_sizing_probes: true,
        fec: FecConfig {
            max_k: 16,
            flush_deadline_us: 2_500,
            loss_safety_alpha: 1.30,
            burst_beta: 1.5,
            max_redundancy_ratio: 0.35,
            history_blocks: 256,
            rx_window_blocks: 384,
            nack_grace_us: 8_000,
        },
        ..SessionConfig::default()
    };
    let (pool, mut client, mut server) = build_sim_pair(cfg, 16_384, 8_192);
    client.multipath.set_proactive_hop_bytes(48 * 1024);
    client.fec_enc.update_loss_estimate(0.06);

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let target_bytes = 262_144usize;
    let mut sent_bytes = 0usize;
    let mut rx_bytes = 0usize;
    let wifi_death_us = 240_000u64;
    let mut first_post_death_rx_us: Option<u64> = None;

    for now_us in (2_000u64..=3_200_000).step_by(2_000) {
        if sent_bytes < target_bytes {
            let take = (target_bytes - sent_bytes).min(1024);
            let fin = sent_bytes + take == target_bytes;
            if let Ok(w) = client.send_stream_data(now_us, 1, &vec![0xE7u8; take], fin) {
                sent_bytes += w;
            }
        }

        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                // Path #0 = Wi-Fi (dies completely at 700ms!), Path #1/#2 = 4G/LTE (4% radio loss)
                if d.path_id == 0 && now_us >= wifi_death_us {
                    continue;
                }
                let one_way = if d.path_id == 0 { 8_000 } else { 24_000 };
                let loss_p = if d.path_id == 0 { 0.01 } else { 0.04 };
                if rng.gen::<f64>() < loss_p {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                if rng.gen::<f64>() < 0.02 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + 18_000,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        while let Some((chunk, _)) = server.recv_stream_data(1, 32_768) {
            if chunk.is_empty() {
                break;
            }
            rx_bytes += chunk.len();
            if now_us > wifi_death_us && first_post_death_rx_us.is_none() {
                first_post_death_rx_us = Some(now_us - wifi_death_us);
            }
        }
    }

    let hops = client.multipath.proactive_port_hops;
    let broken = usize::from(rx_bytes != target_bytes);
    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);
    drop(wire);

    WifiToLteFailoverReport {
        failover_time_ms: (first_post_death_rx_us.unwrap_or(999_999) as f64) / 1000.0,
        proactive_port_hops: hops,
        delivered_bytes: rx_bytes,
        expected_bytes: target_bytes,
        broken_streams: broken,
        leaked_slots: pool.in_flight_slots(),
    }
}

/// Gate 16: Stateful CGNAT / Middlebox `16 KB / 24-Packet` 5-Tuple Freeze + Blacklisted-SNI Rotation Survival!
/// Mirrors the `399`-request firewall test from `tsubasa v313.90` + `short-flow NAT quota studies` / `carrier flow-table aging profiles`:
/// - stateful middlebox blackholes the first 3 SNIs in the pool on QUIC v1 Initial (`100%` drop!).
/// - stateful middlebox permanently freezes ANY `(path_id, local_port_gen, server_port_offset)` 5-tuple once it exceeds
///   `24` packets OR `16_384` bytes (`16 KB`)!
/// - Verifies that Volok rotates to a passing Multi-CDN SNI automatically and completes **`399 / 399` requests**
///   via early Make-Before-Break port-range hopping (`18 pkts / 13 KB` threshold across 8 server ports)!
pub fn run_flow_quota_16kb_24pkt_and_sni_rotation(seed: u64) -> FlowQuota16KbReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let Ok(srv_keys) = StaticKeypair::generate() else {
        unreachable!("keygen");
    };
    let Ok(cli_keys) = StaticKeypair::generate() else {
        unreachable!("keygen");
    };
    let Ok((chs, m1)) =
        ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())
    else {
        unreachable!("hs start");
    };

    // Blacklist the first 3 SNIs that attempt 0, 1, 2 select!
    let blocked_snis: Vec<&str> = (0..3u32)
        .map(|att| select_rotating_sni(0, att, &[]))
        .collect();

    let mut chosen_sni = String::new();
    let mut sni_attempts = 0u32;
    let mut srv_crypto_opt = None;
    let mut resp_noise_opt = None;

    for attempt in 0..8u32 {
        sni_attempts = attempt + 1;
        let cand_sni = select_rotating_sni(0, attempt, &[]);
        let init_wire = HandshakeEnvelope::ClientInitial {
            dcid: [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0],
            scid: [0x0F, 0xED, 0xCB, 0xA9, 0x87, 0x65, 0x43, 0x21],
            sni: cand_sni.to_string(),
            retry_cookie: None,
            noise_payload: m1.clone(),
        }
        .encode_with_profile(WireProfile::QuicV1Rfc9001, Some(&srv_keys.public), 0)
        .unwrap_or_default();

        // Simulated stateful middlebox decrypts QUIC Initial and drops blacklisted SNIs!
        if blocked_snis.contains(&cand_sni) {
            continue;
        }
        if let Ok(HandshakeEnvelope::ClientInitial {
            sni, noise_payload, ..
        }) = HandshakeEnvelope::decode_with_key(&init_wire, Some(&srv_keys.public))
        {
            if let Ok((sc, _, r_noise)) =
                server_accept_handshake(&srv_keys, &noise_payload, None, 0x1616_2027, 1_000)
            {
                chosen_sni = sni;
                srv_crypto_opt = Some(sc);
                resp_noise_opt = Some(r_noise);
                break;
            }
        }
    }

    let (Some(mut srv_crypto), Some(resp_noise)) = (srv_crypto_opt, resp_noise_opt) else {
        unreachable!("Multi-CDN SNI pool rotation must find an unblocked SNI");
    };
    let Ok(mut cli_crypto) = chs.finish(&resp_noise, 0x1616_2027, 2_000) else {
        unreachable!("hs finish");
    };
    cli_crypto.set_avoid_mod16_lengths(true);
    srv_crypto.set_avoid_mod16_lengths(true);

    let cfg = SessionConfig {
        active_paths: 3,
        max_streams: 32,
        initial_bw_bps: 25_000_000,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 96_000,
        fec: FecConfig {
            max_k: 12,
            flush_deadline_us: 2_000,
            loss_safety_alpha: 1.25,
            burst_beta: 1.0,
            max_redundancy_ratio: 0.30,
            history_blocks: 256,
            rx_window_blocks: 384,
            nack_grace_us: 10_000,
        },
    };
    let pool = PacketPool::new(8192);
    let mut client = TransportSession::new(
        cfg.clone(),
        pool.clone(),
        SessionQuota::new(4096),
        cli_crypto,
    );
    let mut server = TransportSession::new(cfg, pool.clone(), SessionQuota::new(4096), srv_crypto);

    // Enable 8-port server port range + aggressive 16-packet / 12 KB early-cutoff Make-Before-Break hopping!
    client.multipath.set_server_port_span(8);
    client.multipath.set_early_cutoff_hop_limits(16, 12_288);
    // Warm up Scout path #3
    client.multipath.on_path_probe_ack(3, 20_000);

    // Stateful stateful middlebox 5-tuple tracker: `(path_id, local_port_gen, remote_port_offset) -> (pkts, bytes)`
    let mut middlebox_5tuple_table: HashMap<(u8, u32, u16), (u64, u64)> = HashMap::new();
    let mut server_ports_seen = std::collections::BTreeSet::new();
    let mut quota_aged_drops = 0u64;

    let total_requests = 399usize;
    let req_size = 512usize; // 399 * 512 B = ~200 KB across dozens of 16KB-capped 5-tuples!
    let mut sent_reqs = 0usize;
    let mut server_rx_buf = Vec::with_capacity(total_requests * req_size);
    let mut client_rx_answers = 0usize;
    let mut server_answered_reqs = 0usize;

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let one_way_us = 18_000u64;

    for now_us in (2_000u64..=3_200_000).step_by(2_000) {
        if sent_reqs < total_requests {
            let batch = (total_requests - sent_reqs).min(2);
            for _ in 0..batch {
                let mut req = vec![0x52u8; req_size];
                req[0..4].copy_from_slice(&(sent_reqs as u32).to_be_bytes());
                let fin = sent_reqs + 1 == total_requests;
                if client.send_stream_data(now_us, 1, &req, fin).is_ok() {
                    sent_reqs += 1;
                }
            }
        }

        // Snapshot per-path generations before `poll_transmit`
        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                let p_meta = &client.multipath.paths()[d.path_id as usize];
                let tuple_key = (
                    d.path_id,
                    p_meta.local_port_generation,
                    p_meta.remote_port_offset,
                );
                server_ports_seen.insert(4430 + p_meta.remote_port_offset);
                let entry = middlebox_5tuple_table.entry(tuple_key).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += d.bytes.len() as u64;

                // Hard stateful middlebox freeze at 24 packets OR 16,384 bytes on any single 5-tuple, plus 3% random loss!
                if entry.0 > 24 || entry.1 > 16_384 {
                    quota_aged_drops += 1;
                    continue;
                }
                if rng.gen::<f64>() < 0.03 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while let Some((chunk, _)) = server.recv_stream_data(1, 16_384) {
            if chunk.is_empty() {
                break;
            }
            server_rx_buf.extend_from_slice(&chunk);
            while server_answered_reqs * req_size + req_size <= server_rx_buf.len() {
                let ans = (server_answered_reqs as u32).to_be_bytes();
                let is_last = server_answered_reqs + 1 == total_requests;
                let _ = server.send_stream_data(now_us, 1, &ans, is_last);
                server_answered_reqs += 1;
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                if rng.gen::<f64>() < 0.02 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        let mut ans_acc = Vec::new();
        while let Some((chunk, _)) = client.recv_stream_data(1, 16_384) {
            if chunk.is_empty() {
                break;
            }
            ans_acc.extend_from_slice(&chunk);
        }
        client_rx_answers += ans_acc.len() / 4;
        if client_rx_answers >= total_requests {
            break;
        }
    }

    let hops = client.multipath.proactive_port_hops;
    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);
    drop(wire);

    FlowQuota16KbReport {
        blacklisted_snis_tested: blocked_snis.len(),
        sni_failover_attempts: sni_attempts,
        selected_cdn_sni: chosen_sni,
        total_requests_sent: total_requests,
        total_requests_answered: client_rx_answers.min(server_answered_reqs),
        proactive_5tuple_hops: hops,
        distinct_server_ports_used: server_ports_seen.len(),
        quota_aged_drops,
        leaked_slots: pool.in_flight_slots(),
    }
}

/// Gate 17: Competitive UDP Gaming Stress Arena (`Valorant 128-tick` + `CS2 1300B Valve SDR Probes`
/// + `Discord DAVE Voice 50 Hz`) competing against `32` saturating Bulk Split-TCP Streams under `12%` Burst Loss!
pub fn run_competitive_udp_gaming_under_bulk_tcp(seed: u64) -> UdpGamingArenaReport {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut p0_ge = GilbertElliottChannel::calibrated(0.12, 3.0);
    let mut p1_ge = GilbertElliottChannel::calibrated(0.12, 3.0);
    let mut p2_ge = GilbertElliottChannel::calibrated(0.10, 2.5);

    let cfg = SessionConfig {
        active_paths: 3,
        max_streams: 64,
        initial_bw_bps: 7_500_000, // 60 Mbps link
        enable_sizing_probes: false,
        enable_gaming_fast_lane: true,
        gaming_fast_lane_max_bytes_per_sec: 160_000,
        fec: FecConfig {
            max_k: 24,
            flush_deadline_us: 3_000,
            loss_safety_alpha: 1.30,
            burst_beta: 1.2,
            max_redundancy_ratio: 0.32,
            history_blocks: 256,
            rx_window_blocks: 384,
            nack_grace_us: 10_000,
        },
    };
    let (pool, mut client, mut server) = build_sim_pair(cfg, 16_384, 8_192);
    client.fec_enc.update_loss_estimate(0.12);

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let base_one_way_us = 20_000u64; // 40 ms base gaming ping

    let sim_duration_us = 2_000_000u64;
    let step_us = 500u64; // 0.5 ms high-resolution gaming tick

    let mut val_sent = 0usize;
    let mut val_rx = 0usize;
    let mut next_val_us = 7_812u64; // 128 Hz Valorant (7.8125 ms)

    let mut cs2_sent = 0usize;
    let mut cs2_rx = 0usize;
    let mut next_cs2_us = 31_250u64; // CS2 1300-byte UDP SDR probes (`1328 B` IPv4!)

    let mut disc_sent = 0usize;
    let mut disc_rx = 0usize;
    let mut next_disc_us = 20_000u64; // 50 Hz Discord DAVE Opus Voice (20.0 ms)

    let mut seen_game_ids = std::collections::HashSet::new();
    let mut duplicates_leaked = 0usize;
    let mut added_delays_us = Vec::with_capacity(600);
    let mut bulk_tcp_rx_bytes = 0usize;
    let bulk_chunk = [0x42u8; 1024];

    for now_us in (step_us..=sim_duration_us + 150_000).step_by(step_us as usize) {
        if now_us <= sim_duration_us {
            // 1. Saturate session with 32 concurrent bulk Split-TCP streams every 2ms (~49 Mbps bulk load!)
            if now_us.is_multiple_of(2_000) {
                for sid_idx in 0..12u32 {
                    let sid = ((now_us / 2_000) as u32 + sid_idx) % 32 + 1;
                    let _ = client.send_stream_data(now_us, sid, &bulk_chunk, false);
                }
            }

            // 2. Inject Valorant 128-tick UDP packet (140 B IPv4, DSCP CS4 = 32, tag = 0x01)
            if now_us >= next_val_us {
                let mut pkt = vec![0u8; 140];
                pkt[0] = 0x45;
                pkt[1] = 32 << 2;
                pkt[9] = 17;
                pkt[28] = 0x01; // Game kind = Valorant
                let gid = 0x1000_0000u32 + (val_sent as u32);
                pkt[29..33].copy_from_slice(&gid.to_be_bytes());
                pkt[33..41].copy_from_slice(&now_us.to_be_bytes());
                if client.send_ip_packet(now_us, &pkt).is_ok() {
                    val_sent += 1;
                }
                next_val_us += 7_812;
            }

            // 3. Inject CS2 Valve SDR 1300-byte UDP Probe (`1328 B` IPv4, DSCP CS4 = 32, tag = 0x02)
            if now_us >= next_cs2_us {
                let mut pkt = vec![0xC2u8; 1328];
                pkt[0] = 0x45;
                pkt[1] = 32 << 2;
                pkt[9] = 17;
                pkt[28] = 0x02; // Game kind = CS2 1300B SDR Probe
                let gid = 0x2000_0000u32 + (cs2_sent as u32);
                pkt[29..33].copy_from_slice(&gid.to_be_bytes());
                pkt[33..41].copy_from_slice(&now_us.to_be_bytes());
                if client.send_ip_packet(now_us, &pkt).is_ok() {
                    cs2_sent += 1;
                }
                next_cs2_us += 31_250;
            }

            // 4. Inject Discord DAVE E2EE Opus Voice RTP packet (92 B IPv4, DSCP EF = 46, tag = 0x03)
            if now_us >= next_disc_us {
                let mut pkt = vec![0xD5u8; 92];
                pkt[0] = 0x45;
                pkt[1] = 46 << 2;
                pkt[9] = 17;
                pkt[28] = 0x03; // Game kind = Discord Voice
                let gid = 0x3000_0000u32 + (disc_sent as u32);
                pkt[29..33].copy_from_slice(&gid.to_be_bytes());
                pkt[33..41].copy_from_slice(&now_us.to_be_bytes());
                if client.send_ip_packet(now_us, &pkt).is_ok() {
                    disc_sent += 1;
                }
                next_disc_us += 20_000;
            }
        }

        // Independent per-path Markov channels (so `1+1` dual-path gaming clones & parities traverse decorrelated paths!)
        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                let drop = match d.path_id % 3 {
                    0 => p0_ge.should_drop(&mut rng),
                    1 => p1_ge.should_drop(&mut rng),
                    _ => p2_ge.should_drop(&mut rng),
                };
                if drop {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + base_one_way_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                if rng.gen::<f64>() < 0.05 {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + base_one_way_us,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        while let Some(gpkt) = server.pop_rx_ip_packet() {
            if gpkt.len() >= 41 {
                let kind = gpkt[28];
                let mut id_b = [0u8; 4];
                id_b.copy_from_slice(&gpkt[29..33]);
                let gid = u32::from_be_bytes(id_b);
                if !seen_game_ids.insert(gid) {
                    duplicates_leaked += 1;
                }
                let mut ts_b = [0u8; 8];
                ts_b.copy_from_slice(&gpkt[33..41]);
                let sent_ts = u64::from_be_bytes(ts_b);
                let added_us = now_us.saturating_sub(sent_ts + base_one_way_us);
                added_delays_us.push(added_us);
                match kind {
                    0x01 => val_rx += 1,
                    0x02 if gpkt.len() == 1328 => cs2_rx += 1,
                    0x03 => disc_rx += 1,
                    _ => {}
                }
            }
        }

        for sid in 1..=32u32 {
            while let Some((chunk, _)) = server.recv_stream_data(sid, 16_384) {
                if chunk.is_empty() {
                    break;
                }
                bulk_tcp_rx_bytes += chunk.len();
            }
        }
    }

    added_delays_us.sort_unstable();
    let n = added_delays_us.len();
    let p50_ms = (added_delays_us.get(n / 2).copied().unwrap_or(0) as f64) / 1000.0;
    let p95_idx = ((n as f64) * 0.95).floor() as usize;
    let p95_ms = (added_delays_us
        .get(p95_idx.min(n.saturating_sub(1)))
        .copied()
        .unwrap_or(0) as f64)
        / 1000.0;

    let total_sent = val_sent + cs2_sent + disc_sent;
    let total_rx = val_rx + cs2_rx + disc_rx;
    let dups_suppressed = server.gaming_rx.total_duplicates_suppressed;
    let xor_rec = server.gaming_rx.total_parity_recovered;

    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);
    drop(wire);

    UdpGamingArenaReport {
        valorant_128hz_sent: val_sent,
        valorant_128hz_delivered: val_rx,
        cs2_1300b_sdr_probes_sent: cs2_sent,
        cs2_1300b_sdr_probes_delivered: cs2_rx,
        discord_voice_50hz_sent: disc_sent,
        discord_voice_50hz_delivered: disc_rx,
        overall_delivery_pct: (total_rx as f64 / total_sent.max(1) as f64) * 100.0,
        added_delay_p50_ms: p50_ms,
        added_delay_p95_ms: p95_ms,
        duplicates_leaked_to_game: duplicates_leaked,
        duplicates_suppressed: dups_suppressed,
        sliding_xor_recovered: xor_rec,
        concurrent_bulk_tcp_delivered_kb: bulk_tcp_rx_bytes / 1024,
        leaked_slots: pool.in_flight_slots(),
    }
}

fn measure_bilateral_link(
    seed: u64,
    link_mbps: f64,
    rtt_ms: u64,
    bilateral_loss: f64,
    netem_loss_before_shaper: bool,
) -> (f64, f64, usize) {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let link_bytes_per_us = link_mbps / 8.0;
    let one_way_us = (rtt_ms * 1_000) / 2;
    let sim_duration_us = 1_600_000u64;
    let step_us = 2_000u64;

    let max_red = if bilateral_loss < 0.001 {
        0.0
    } else {
        (bilateral_loss * 2.15 + 0.06).min(0.95)
    };
    let (alpha, beta) = if bilateral_loss >= 0.25 {
        (1.36, 2.75)
    } else if bilateral_loss >= 0.10 {
        (1.26, 2.10)
    } else {
        (1.22, 0.85)
    };
    let offered_wire_factor = if netem_loss_before_shaper {
        // In Linux `sch_netem.c`, `loss` runs on enqueue BEFORE `rate`, so surviving `(1 - p)` traffic fills `link_mbps`.
        ((1.05 + bilateral_loss * 2.10) * (1.0 - bilateral_loss)).max(1.03)
    } else {
        1.05 + (bilateral_loss * 2.10)
    };
    let cfg = SessionConfig {
        active_paths: 3,
        max_streams: 32,
        initial_bw_bps: ((link_mbps * 1_000_000.0 / 8.0) * 1.48) as u64,
        enable_sizing_probes: false,
        enable_gaming_fast_lane: false,
        gaming_fast_lane_max_bytes_per_sec: 96_000,
        fec: FecConfig {
            max_k: 32,
            flush_deadline_us: 2_500,
            loss_safety_alpha: alpha,
            burst_beta: beta,
            max_redundancy_ratio: max_red,
            history_blocks: 640,
            rx_window_blocks: 768,
            nack_grace_us: 10_000,
        },
    };
    let (pool, mut client, mut server) = build_sim_pair(cfg, 32_768, 16_384);
    client.fec_enc.update_loss_estimate(bilateral_loss);

    let mut wire = BinaryHeap::<InFlightPacket>::new();
    let mut tie = 0u64;
    let mut next_free_tx_us = 0.0f64;

    let target_goodput_bytes_per_tick =
        ((link_bytes_per_us * (step_us as f64)) / offered_wire_factor) as usize;
    let chunk_size = 1300usize;
    let chunks_per_tick = (target_goodput_bytes_per_tick / chunk_size).max(1);
    let chunk = vec![0x7Au8; chunk_size];
    let mut rx_bytes = 0usize;

    for now_us in (step_us..=sim_duration_us + 720_000).step_by(step_us as usize) {
        if now_us <= sim_duration_us {
            for i in 0..chunks_per_tick {
                let sid = ((i % 8) + 1) as u32;
                let _ = client.send_stream_data(now_us, sid, &chunk, false);
            }
        } else if now_us == sim_duration_us + step_us {
            for sid in 1..=8u32 {
                let _ = client.send_stream_data(now_us, sid, &[], true);
            }
        }

        if let Ok(out) = client.poll_transmit(now_us) {
            for d in out {
                if netem_loss_before_shaper
                    && bilateral_loss > 0.0
                    && rng.gen::<f64>() < bilateral_loss
                {
                    continue;
                }
                let ser_us = (d.bytes.len() as f64) / link_bytes_per_us;
                let depart_us = next_free_tx_us.max(now_us as f64) + ser_us;
                if depart_us - (now_us as f64) > 480_000.0 {
                    continue;
                }
                next_free_tx_us = depart_us;
                if !netem_loss_before_shaper
                    && bilateral_loss > 0.0
                    && rng.gen::<f64>() < bilateral_loss
                {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: (depart_us as u64) + one_way_us,
                    seq_tiebreak: tie,
                    to_server: true,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        if let Ok(out) = server.poll_transmit(now_us) {
            for d in out {
                if bilateral_loss > 0.0 && rng.gen::<f64>() < bilateral_loss {
                    continue;
                }
                tie += 1;
                wire.push(InFlightPacket {
                    deliver_at_us: now_us + one_way_us,
                    seq_tiebreak: tie,
                    to_server: false,
                    path_id: d.path_id,
                    bytes: d.bytes,
                });
            }
        }

        while wire.peek().is_some_and(|p| p.deliver_at_us <= now_us) {
            if let Some(pkt) = wire.pop() {
                if pkt.to_server {
                    let _ = server.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                } else {
                    let _ = client.on_datagram(now_us, pkt.path_id, &pkt.bytes);
                }
            }
        }

        for sid in 1..=8u32 {
            while let Some((data, _)) = server.recv_stream_data(sid, 32_768) {
                if data.is_empty() {
                    break;
                }
                rx_bytes += data.len();
            }
        }
    }

    let goodput_mbps = (rx_bytes as f64 * 8.0) / (sim_duration_us as f64);
    let wire_mult = client.wire_multiplier();
    client.fec_enc.clear_history();
    server.fec_enc.clear_history();
    drop(client);
    drop(server);
    drop(wire);

    (goodput_mbps, wire_mult, pool.in_flight_slots())
}

/// Gate 18: Exact `AFK-in-RL/tsubasa` README `lossbench` (`100 Mbps, 120 ms RTT, 0/5/10/20/30% bilateral loss`)
/// + `40 Mbps @ 7.5% bilateral loss` parity matrix (both strict pre-drop physical pipe AND Linux `tc netem` topology)!
pub fn run_tsubasa_apples_to_apples_lossbench_matrix(seed: u64) -> TsubasaParityReport {
    let ref_points: &[(u8, f64, f64)] = &[
        (0, 89.8, 1.05),
        (5, 87.8, 1.15),
        (10, 86.8, 1.26),
        (20, 84.7, 1.48),
        (30, 82.4, 1.70),
    ];

    let mut curve = Vec::with_capacity(ref_points.len());
    let mut leaked_total = 0usize;
    for &(loss_pct, ts_mbps, ts_wire) in ref_points {
        let loss_f = f64::from(loss_pct) / 100.0;
        let (gp_strict, wm, leaked_s) =
            measure_bilateral_link(seed ^ u64::from(loss_pct), 100.0, 120, loss_f, false);
        let (gp_netem, _, leaked_n) = measure_bilateral_link(
            (seed ^ 0x9900) ^ u64::from(loss_pct),
            100.0,
            120,
            loss_f,
            true,
        );
        leaked_total += leaked_s + leaked_n;
        curve.push(LossbenchPoint {
            bilateral_loss_pct: loss_pct,
            volok_goodput_mbps: gp_strict,
            volok_netem_goodput_mbps: gp_netem,
            volok_wire_mult: wm,
            tsubasa_published_mbps: ts_mbps,
            tsubasa_published_wire_mult: ts_wire,
        });
    }

    let (gp_40m_strict, _, leaked_40s) =
        measure_bilateral_link(seed ^ 0x4075, 40.0, 80, 0.075, false);
    let (gp_40m_netem, _, leaked_40n) =
        measure_bilateral_link(seed ^ 0x4076, 40.0, 80, 0.075, true);
    leaked_total += leaked_40s + leaked_40n;

    TsubasaParityReport {
        lossbench_100m_120ms: curve,
        link_40m_7_5pct_bilateral_mbps: gp_40m_strict,
        link_40m_7_5pct_netem_mbps: gp_40m_netem,
        tsubasa_ref_40m_7_5pct_mbps: 32.0,
        leaked_slots: leaked_total,
    }
}

pub fn run_tier2_matrix() -> Tier2SuiteSummary {
    Tier2SuiteSummary {
        burst_15: run_gilbert_elliott_burst_15(0x2027_0001),
        midsize_drop: run_middlebox_midsize_drop(0x2027_0002),
        asymmetric: run_asymmetric_multipath_failover(0x2027_0003),
        voip: run_voip_gaming_jitter(0x2027_0004),
        mobile_lte_handover: run_mobile_lte_handover(0x2027_0009),
        mobile_subway_fading: run_mobile_subway_fading(0x2027_0010),
        ref_loss5_100mbps: run_loss_5pct_100mbps_comparison(0x2027_0011),
        fullstack_split_tcp: run_fullstack_dualstack_split_tcp_e2e(0x2027_0012),
        isp_policer: run_isp_token_bucket_policer(0x2027_0013),
        wifi_to_lte: run_wifi_to_lte_failover(0x2027_0014),
        flow_quota_16kb: run_flow_quota_16kb_24pkt_and_sni_rotation(0x2027_0016),
        udp_gaming_arena: run_competitive_udp_gaming_under_bulk_tcp(0x2027_0017),
        tsubasa_parity: run_tsubasa_apples_to_apples_lossbench_matrix(0x2027_0018),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_quota_16kb_and_udp_gaming_arena_smoke() {
        let g16 = run_flow_quota_16kb_24pkt_and_sni_rotation(0x1616);
        assert_eq!(g16.total_requests_answered, 399);
        assert!(g16.proactive_5tuple_hops >= 8);
        assert!(g16.distinct_server_ports_used >= 4);
        assert_eq!(g16.leaked_slots, 0);

        let g17 = run_competitive_udp_gaming_under_bulk_tcp(0x1717);
        assert_eq!(g17.duplicates_leaked_to_game, 0);
        assert_eq!(g17.added_delay_p50_ms, 0.0);
        assert!(g17.overall_delivery_pct >= 99.0);
        assert_eq!(
            g17.cs2_1300b_sdr_probes_delivered,
            g17.cs2_1300b_sdr_probes_sent
        );
        assert_eq!(g17.leaked_slots, 0);
    }
}
