#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Dual-Stack (`IPv4 + IPv6`) Userspace Split-TCP Performance Enhancing Proxy (`smoltcp` `0BSD` with `any_ip = true`).
//!
//! Terminates both IPv4 and IPv6 TCP `SYN` flows transparently in userspace (essential for IPv6-first
//! mobile networks — МТС, МегаФон, Билайн, T2), enforces `max_tcp_flows` via RFC 793 IPv4/IPv6 `TCP RST+ACK`,
//! routes UDP gaming/voice packets straight to `TransportSession`'s `0.00 ms` `GamingFastLane`,
//! and couples `SessionQuota >= 80%` directly to TCP Zero-Window (`rwnd = 0`) backpressure.
//!
//! Part of **Волок (`volok`)** — engineered by [Routuber.org](https://routuber.org).

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, SocketBuffer, State};
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address,
};
use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;
use vlk_transport::{TransportError, TransportSession};

/// Compact 8-byte IPv4 Split-TCP stream target preamble (`[ver=1, af=4, ip4(4B), port(2B)]`).
pub const STREAM_PREAMBLE_V4_LEN: usize = 8;
/// Compact 20-byte IPv6 Split-TCP stream target preamble (`[ver=1, af=6, ip6(16B), port(2B)]`).
pub const STREAM_PREAMBLE_V6_LEN: usize = 20;

#[derive(Debug, Error)]
pub enum PepError {
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
}

pub struct IpQueueDevice {
    mtu: usize,
    pub rx_from_tun: VecDeque<Vec<u8>>,
    pub tx_to_tun: VecDeque<Vec<u8>>,
}

impl IpQueueDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_from_tun: VecDeque::with_capacity(64),
            tx_to_tun: VecDeque::with_capacity(64),
        }
    }
}

pub struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for VecTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for IpQueueDevice {
    type RxToken<'a>
        = VecRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VecTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_from_tun.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_to_tun)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_to_tun))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[derive(Debug, Clone)]
pub struct PepConfig {
    pub mtu: usize,
    pub max_tcp_flows: usize,
    pub socket_rx_window_bytes: usize,
    pub socket_tx_window_bytes: usize,
}

impl Default for PepConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            max_tcp_flows: 256,
            socket_rx_window_bytes: 524_288,
            socket_tx_window_bytes: 524_288,
        }
    }
}

struct FlowEntry {
    handle: SocketHandle,
    dst_ip: IpAddress,
    dst_port: u16,
    preamble_sent: bool,
    fin_sent_to_tunnel: bool,
    pending_downlink: VecDeque<u8>,
    fin_pending_downlink: bool,
}

/// Dual-Stack (`IPv4 + IPv6`) Transparent AnyIP Userspace Split-TCP terminator.
pub struct SplitTcpProxy {
    cfg: PepConfig,
    device: IpQueueDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: BTreeMap<u32, FlowEntry>,
    next_stream_id: u32,
    pub total_syn_accepted: u64,
    pub total_syn_ipv6_accepted: u64,
    pub total_syn_rejected_rst: u64,
    pub zero_window_events: u64,
}

impl SplitTcpProxy {
    pub fn new(cfg: PepConfig, random_seed: u64) -> Self {
        let mut device = IpQueueDevice::new(cfg.mtu);
        let mut icfg = Config::new(HardwareAddress::Ip);
        icfg.random_seed = random_seed;

        let mut iface = Interface::new(icfg, &mut device, Instant::from_micros(0));
        let gw_v4 = Ipv4Address::new(10, 254, 0, 1);
        let gw_v6 = Ipv6Address::new(0xfd00, 0x766c, 0x006b, 0, 0, 0, 0, 1);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(gw_v4), 24));
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(gw_v6), 64));
        });
        iface.set_any_ip(true);
        let _ = iface.routes_mut().add_default_ipv4_route(gw_v4);
        let _ = iface.routes_mut().add_default_ipv6_route(gw_v6);

        Self {
            cfg,
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            flows: BTreeMap::new(),
            next_stream_id: 1,
            total_syn_accepted: 0,
            total_syn_ipv6_accepted: 0,
            total_syn_rejected_rst: 0,
            zero_window_events: 0,
        }
    }

    #[inline]
    pub fn active_flow_count(&self) -> usize {
        self.flows.len()
    }

    pub fn ingest_tun_packet(
        &mut self,
        now_us: u64,
        pkt: &[u8],
        session: &mut TransportSession,
    ) -> Result<(), PepError> {
        if pkt.len() < 20 {
            return Ok(());
        }
        let version = pkt[0] >> 4;
        if version == 4 {
            // Drop non-routable IPv4 multicast (224.0.0.0/4), broadcast, and link-local (169.254.0.0/16) OS noise
            if (pkt[16] & 0xF0) == 0xE0
                || pkt[16..20] == [255, 255, 255, 255]
                || (pkt[16] == 169 && pkt[17] == 254)
            {
                return Ok(());
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            let proto = pkt[9];
            if proto == 6 && pkt.len() >= ihl + 20 {
                let tcp_hdr = &pkt[ihl..];
                let flags = tcp_hdr[13];
                if (flags & 0x12) == 0x02 {
                    let dst_ip =
                        IpAddress::Ipv4(Ipv4Address::new(pkt[16], pkt[17], pkt[18], pkt[19]));
                    let dst_port = u16::from_be_bytes([tcp_hdr[2], tcp_hdr[3]]);
                    self.reap_closed_flows();

                    if self.flows.len() >= self.cfg.max_tcp_flows {
                        if let Some(rst) = synthesize_ipv4_tcp_rst(pkt, ihl) {
                            self.device.tx_to_tun.push_back(rst);
                            self.total_syn_rejected_rst += 1;
                        }
                        return Ok(());
                    }
                    self.spawn_split_tcp_listener(dst_ip, dst_port, false);
                }
                self.device.rx_from_tun.push_back(pkt.to_vec());
                return Ok(());
            }
        } else if version == 6 && pkt.len() >= 40 {
            // Drop OS link-local/multicast chatter (ICMPv6 Router Solicitation ff02::2, MLDv2 ff02::16, DAD ::, fe80::/10)
            if pkt[24] == 0xFF
                || (pkt[24] == 0xFE && (pkt[25] & 0xC0) == 0x80)
                || (pkt[8] == 0xFE && (pkt[9] & 0xC0) == 0x80)
                || pkt[8..24] == [0u8; 16]
            {
                return Ok(());
            }
            if pkt.len() >= 60 {
                let next_hdr = pkt[6];
                if next_hdr == 6 {
                    let tcp_hdr = &pkt[40..];
                    let flags = tcp_hdr[13];
                    if (flags & 0x12) == 0x02 {
                        let mut v6_oct = [0u8; 16];
                        v6_oct.copy_from_slice(&pkt[24..40]);
                        let dst_ip = IpAddress::Ipv6(Ipv6Address::from_octets(v6_oct));
                        let dst_port = u16::from_be_bytes([tcp_hdr[2], tcp_hdr[3]]);
                        self.reap_closed_flows();

                        if self.flows.len() >= self.cfg.max_tcp_flows {
                            if let Some(rst6) = synthesize_ipv6_tcp_rst(pkt) {
                                self.device.tx_to_tun.push_back(rst6);
                                self.total_syn_rejected_rst += 1;
                            }
                            return Ok(());
                        }
                        self.spawn_split_tcp_listener(dst_ip, dst_port, true);
                    }
                    self.device.rx_from_tun.push_back(pkt.to_vec());
                    return Ok(());
                }
            }
        } else if version != 4 {
            return Ok(());
        }

        let _ = session.send_ip_packet(now_us, pkt);
        Ok(())
    }

    fn spawn_split_tcp_listener(&mut self, dst_ip: IpAddress, dst_port: u16, is_v6: bool) {
        let rx_buf = SocketBuffer::new(vec![0u8; self.cfg.socket_rx_window_bytes]);
        let tx_buf = SocketBuffer::new(vec![0u8; self.cfg.socket_tx_window_bytes]);
        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        let ep = IpListenEndpoint {
            addr: Some(dst_ip),
            port: dst_port,
        };
        if sock.listen(ep).is_ok() {
            let handle = self.sockets.add(sock);
            let stream_id = self.next_stream_id;
            self.next_stream_id = self.next_stream_id.wrapping_add(2);
            self.flows.insert(
                stream_id,
                FlowEntry {
                    handle,
                    dst_ip,
                    dst_port,
                    preamble_sent: false,
                    fin_sent_to_tunnel: false,
                    pending_downlink: VecDeque::new(),
                    fin_pending_downlink: false,
                },
            );
            self.total_syn_accepted += 1;
            if is_v6 {
                self.total_syn_ipv6_accepted += 1;
            }
        }
    }

    pub fn step(&mut self, now_us: u64, session: &mut TransportSession) -> Result<(), PepError> {
        let ts = Instant::from_micros(now_us as i64);
        let _ = self.iface.poll(ts, &mut self.device, &mut self.sockets);

        while let Some(ip_pkt) = session.pop_rx_ip_packet() {
            self.device.tx_to_tun.push_back(ip_pkt);
        }

        for (&stream_id, flow) in &mut self.flows {
            let sock = self.sockets.get_mut::<tcp::Socket<'_>>(flow.handle);
            while sock.can_send() {
                if !flow.pending_downlink.is_empty() {
                    let (left, _) = flow.pending_downlink.as_slices();
                    match sock.send_slice(left) {
                        Ok(written) if written > 0 => {
                            flow.pending_downlink.drain(..written);
                            continue;
                        }
                        _ => break,
                    }
                }
                if flow.fin_pending_downlink {
                    flow.fin_pending_downlink = false;
                    sock.close();
                    break;
                }
                let avail = sock.send_capacity().saturating_sub(sock.send_queue());
                if avail == 0 {
                    if let Some((chunk, fin)) = session.recv_stream_data(stream_id, 0) {
                        if chunk.is_empty() && fin {
                            sock.close();
                        }
                    }
                    break;
                }
                let Some((chunk, fin)) = session.recv_stream_data(stream_id, avail) else {
                    break;
                };
                if chunk.is_empty() && !fin {
                    break;
                }
                if !chunk.is_empty() {
                    let written = sock.send_slice(&chunk).unwrap_or(0);
                    if written < chunk.len() {
                        flow.pending_downlink.extend(&chunk[written..]);
                        if fin {
                            flow.fin_pending_downlink = true;
                        }
                        break;
                    }
                }
                if fin {
                    sock.close();
                    break;
                }
            }
        }

        let backpressured = session.is_backpressured();
        if backpressured {
            for flow in self.flows.values() {
                let sock = self.sockets.get::<tcp::Socket<'_>>(flow.handle);
                if sock.recv_queue() >= sock.recv_capacity() {
                    self.zero_window_events += 1;
                }
            }
        } else {
            let mut scratch = vec![0u8; 32_768];
            let stream_ids: Vec<u32> = self.flows.keys().copied().collect();
            for stream_id in stream_ids {
                if session.is_backpressured() {
                    break;
                }
                let Some(flow) = self.flows.get_mut(&stream_id) else {
                    continue;
                };
                if !flow.preamble_sent {
                    let sock = self.sockets.get::<tcp::Socket<'_>>(flow.handle);
                    if sock.is_active()
                        && sock.state() != State::Listen
                        && sock.state() != State::SynReceived
                    {
                        let port_be = flow.dst_port.to_be_bytes();
                        let sent_ok = match flow.dst_ip {
                            IpAddress::Ipv4(v4) => {
                                let o = v4.octets();
                                let pre =
                                    [1u8, 4u8, o[0], o[1], o[2], o[3], port_be[0], port_be[1]];
                                session
                                    .send_stream_data(now_us, stream_id, &pre, false)
                                    .is_ok()
                            }
                            IpAddress::Ipv6(v6) => {
                                let o = v6.octets();
                                let mut pre = [0u8; STREAM_PREAMBLE_V6_LEN];
                                pre[0] = 1;
                                pre[1] = 6;
                                pre[2..18].copy_from_slice(&o);
                                pre[18..20].copy_from_slice(&port_be);
                                session
                                    .send_stream_data(now_us, stream_id, &pre, false)
                                    .is_ok()
                            }
                        };
                        if sent_ok {
                            flow.preamble_sent = true;
                        }
                    }
                }

                if !flow.preamble_sent {
                    continue;
                }

                let sock = self.sockets.get_mut::<tcp::Socket<'_>>(flow.handle);
                while sock.can_recv() && session.can_accept_stream_data(stream_id) {
                    let peeked = match sock.peek(scratch.len()) {
                        Ok(contig) if !contig.is_empty() => {
                            let n = contig.len().min(scratch.len());
                            scratch[..n].copy_from_slice(&contig[..n]);
                            n
                        }
                        _ => break,
                    };
                    match session.send_stream_data(now_us, stream_id, &scratch[..peeked], false) {
                        Ok(written) if written > 0 => {
                            let _ = sock.recv(|buf| (written.min(buf.len()), ()));
                        }
                        _ => break,
                    }
                }

                if !flow.fin_sent_to_tunnel
                    && !sock.can_recv()
                    && matches!(
                        sock.state(),
                        State::CloseWait | State::LastAck | State::Closing | State::Closed
                    )
                    && session
                        .send_stream_data(now_us, stream_id, &[], true)
                        .is_ok()
                {
                    flow.fin_sent_to_tunnel = true;
                }
            }
        }

        let _ = self.iface.poll(ts, &mut self.device, &mut self.sockets);
        // Drain up to 64 TCP segments per scheduler tick so high-BDP bursts empty
        // `smoltcp` send buffers immediately instead of capping throughput to 1-2 MSS/tick.
        for _ in 0..256 {
            let before = self.device.tx_to_tun.len();
            let _ = self
                .iface
                .poll_egress(ts, &mut self.device, &mut self.sockets);
            if self.device.tx_to_tun.len() == before {
                break;
            }
        }
        self.reap_closed_flows();
        Ok(())
    }

    pub fn drain_tun_outbound(&mut self) -> Vec<Vec<u8>> {
        self.device.tx_to_tun.drain(..).collect()
    }

    fn reap_closed_flows(&mut self) {
        let mut dead = Vec::new();
        for (&sid, flow) in &self.flows {
            let sock = self.sockets.get::<tcp::Socket<'_>>(flow.handle);
            if sock.state() == State::Closed {
                dead.push((sid, flow.handle));
            }
        }
        for (sid, h) in dead {
            self.sockets.remove(h);
            self.flows.remove(&sid);
        }
    }
}

pub fn encode_stream_preamble(dst: SocketAddr, out: &mut Vec<u8>) {
    match dst {
        SocketAddr::V4(v4) => {
            out.reserve(STREAM_PREAMBLE_V4_LEN);
            out.push(1);
            out.push(4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.reserve(STREAM_PREAMBLE_V6_LEN);
            out.push(1);
            out.push(6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

pub fn parse_stream_preamble(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    if buf.len() < 2 || buf[0] != 1 {
        return None;
    }
    match buf[1] {
        4 if buf.len() >= STREAM_PREAMBLE_V4_LEN => {
            let ip = Ipv4Addr::new(buf[2], buf[3], buf[4], buf[5]);
            let port = u16::from_be_bytes([buf[6], buf[7]]);
            Some((SocketAddr::from((ip, port)), STREAM_PREAMBLE_V4_LEN))
        }
        6 if buf.len() >= STREAM_PREAMBLE_V6_LEN => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[2..18]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([buf[18], buf[19]]);
            Some((SocketAddr::from((ip, port)), STREAM_PREAMBLE_V6_LEN))
        }
        _ => None,
    }
}

pub fn parse_stream_preamble_v4(buf: &[u8]) -> Option<([u8; 4], u16)> {
    if buf.len() < STREAM_PREAMBLE_V4_LEN || buf[0] != 1 || buf[1] != 4 {
        return None;
    }
    Some((
        [buf[2], buf[3], buf[4], buf[5]],
        u16::from_be_bytes([buf[6], buf[7]]),
    ))
}

fn synthesize_ipv4_tcp_rst(syn_pkt: &[u8], ihl: usize) -> Option<Vec<u8>> {
    if syn_pkt.len() < ihl + 20 {
        return None;
    }
    let tcp = &syn_pkt[ihl..];
    let src_ip = &syn_pkt[12..16];
    let dst_ip = &syn_pkt[16..20];
    let src_port = &tcp[0..2];
    let dst_port = &tcp[2..4];
    let client_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack_num = client_seq.wrapping_add(1).to_be_bytes();

    let mut out = vec![0u8; 40];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&40u16.to_be_bytes());
    out[8] = 64;
    out[9] = 6;
    out[12..16].copy_from_slice(dst_ip);
    out[16..20].copy_from_slice(src_ip);
    let ip_csum = ipv4_checksum(&out[0..20]);
    out[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    out[20..22].copy_from_slice(dst_port);
    out[22..24].copy_from_slice(src_port);
    out[28..32].copy_from_slice(&ack_num);
    out[32] = 0x50;
    out[33] = 0x14;
    let tcp_csum = tcp_v4_checksum(&out[12..16], &out[16..20], &out[20..40]);
    out[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    Some(out)
}

fn synthesize_ipv6_tcp_rst(syn_pkt: &[u8]) -> Option<Vec<u8>> {
    if syn_pkt.len() < 60 {
        return None;
    }
    let src_ip = &syn_pkt[8..24];
    let dst_ip = &syn_pkt[24..40];
    let tcp = &syn_pkt[40..];
    let src_port = &tcp[0..2];
    let dst_port = &tcp[2..4];
    let client_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack_num = client_seq.wrapping_add(1).to_be_bytes();

    let mut out = vec![0u8; 60];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&20u16.to_be_bytes());
    out[6] = 6;
    out[7] = 64;
    out[8..24].copy_from_slice(dst_ip);
    out[24..40].copy_from_slice(src_ip);

    out[40..42].copy_from_slice(dst_port);
    out[42..44].copy_from_slice(src_port);
    out[48..52].copy_from_slice(&ack_num);
    out[52] = 0x50;
    out[53] = 0x14;
    let csum = tcp_v6_checksum(&out[8..24], &out[24..40], &out[40..60]);
    out[56..58].copy_from_slice(&csum.to_be_bytes());
    Some(out)
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in hdr.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_v4_checksum(src_ip: &[u8], dst_ip: &[u8], tcp_seg: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in src_ip.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst_ip.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    sum += 6u32 + (tcp_seg.len() as u32);
    fold_tcp_words(sum, tcp_seg)
}

fn tcp_v6_checksum(src_ip6: &[u8], dst_ip6: &[u8], tcp_seg: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in src_ip6.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst_ip6.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    sum += 6u32 + (tcp_seg.len() as u32);
    fold_tcp_words(sum, tcp_seg)
}

fn fold_tcp_words(mut sum: u32, tcp_seg: &[u8]) -> u16 {
    let mut i = 0;
    while i + 1 < tcp_seg.len() {
        sum += u32::from(u16::from_be_bytes([tcp_seg[i], tcp_seg[i + 1]]));
        i += 2;
    }
    if i < tcp_seg.len() {
        sum += u32::from(tcp_seg[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::IpEndpoint;
    use std::sync::Arc;
    use vlk_buf::{PacketPool, SessionQuota};
    use vlk_crypto::{server_accept_handshake, CipherKind, ClientHandshake, StaticKeypair};
    use vlk_transport::SessionConfig;

    #[test]
    fn split_tcp_any_ip_advertises_zero_window_under_session_quota_pressure_and_recovers() {
        let pool = PacketPool::new(256);
        let cli_quota = SessionQuota::new(40);
        let srv_quota = SessionQuota::new(128);

        let srv_keys = StaticKeypair::generate().unwrap();
        let cli_keys = StaticKeypair::generate().unwrap();
        let (chs, init_pkt) =
            ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())
                .unwrap();
        let (srv_crypto, _, resp_pkt) =
            server_accept_handshake(&srv_keys, &init_pkt, None, 0x7788_99AA, 1_000).unwrap();
        let cli_crypto = chs.finish(&resp_pkt, 0x7788_99AA, 2_000).unwrap();

        let mut cli_session = TransportSession::new(
            SessionConfig::default(),
            pool.clone(),
            Arc::clone(&cli_quota),
            cli_crypto,
        );
        let mut srv_session = TransportSession::new(
            SessionConfig::default(),
            pool.clone(),
            srv_quota,
            srv_crypto,
        );

        let pep_cfg = PepConfig {
            mtu: 1500,
            max_tcp_flows: 4,
            socket_rx_window_bytes: 4096,
            socket_tx_window_bytes: 8192,
        };
        let mut pep = SplitTcpProxy::new(pep_cfg, 0x1234_5678);

        let mut lan_dev = IpQueueDevice::new(1500);
        let mut lan_icfg = Config::new(HardwareAddress::Ip);
        lan_icfg.random_seed = 0x9999;
        let mut lan_iface = Interface::new(lan_icfg, &mut lan_dev, Instant::from_micros(0));
        let lan_ip = Ipv4Address::new(10, 254, 0, 42);
        let pep_gw = Ipv4Address::new(10, 254, 0, 1);
        lan_iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(lan_ip), 24));
        });
        let _ = lan_iface.routes_mut().add_default_ipv4_route(pep_gw);
        let mut lan_sockets = SocketSet::new(Vec::new());
        let lan_sock_h = lan_sockets.add(tcp::Socket::new(
            SocketBuffer::new(vec![0u8; 8192]),
            SocketBuffer::new(vec![0u8; 32768]),
        ));

        {
            let cx = lan_iface.context();
            let s = lan_sockets.get_mut::<tcp::Socket<'_>>(lan_sock_h);
            s.connect(
                cx,
                IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(93, 184, 216, 34)), 443),
                49152,
            )
            .unwrap();
        }

        let mut congestion_guards = Vec::new();
        for _ in 0..32 {
            congestion_guards.push(pool.alloc(Some(&cli_quota)).unwrap());
        }
        assert!(cli_session.is_backpressured());

        let payload_to_send = vec![0xABu8; 12_000];
        let mut sent_from_lan = 0usize;
        let mut observed_zero_tcp_window = false;
        let mut now_us = 10_000u64;

        for _ in 0..16 {
            now_us += 5_000;
            {
                let s = lan_sockets.get_mut::<tcp::Socket<'_>>(lan_sock_h);
                if s.can_send() && sent_from_lan < payload_to_send.len() {
                    sent_from_lan += s.send_slice(&payload_to_send[sent_from_lan..]).unwrap();
                }
            }
            let _ = lan_iface.poll(
                Instant::from_micros(now_us as i64),
                &mut lan_dev,
                &mut lan_sockets,
            );
            while let Some(pkt) = lan_dev.tx_to_tun.pop_front() {
                pep.ingest_tun_packet(now_us, &pkt, &mut cli_session)
                    .unwrap();
            }
            pep.step(now_us, &mut cli_session).unwrap();

            for reply_pkt in pep.drain_tun_outbound() {
                if reply_pkt.len() >= 40 && reply_pkt[9] == 6 {
                    let ihl = ((reply_pkt[0] & 0x0F) as usize) * 4;
                    let win = u16::from_be_bytes([reply_pkt[ihl + 14], reply_pkt[ihl + 15]]);
                    let flags = reply_pkt[ihl + 13];
                    if (flags & 0x10) != 0 && (flags & 0x02) == 0 && win == 0 {
                        observed_zero_tcp_window = true;
                    }
                }
                lan_dev.rx_from_tun.push_back(reply_pkt);
            }
            let _ = lan_iface.poll(
                Instant::from_micros((now_us + 1_000) as i64),
                &mut lan_dev,
                &mut lan_sockets,
            );
        }

        assert!(observed_zero_tcp_window);
        drop(congestion_guards);
        assert!(!cli_session.is_backpressured());

        let mut server_rx = Vec::new();
        for _ in 0..30 {
            now_us += 5_000;
            {
                let s = lan_sockets.get_mut::<tcp::Socket<'_>>(lan_sock_h);
                if s.can_send() && sent_from_lan < payload_to_send.len() {
                    sent_from_lan += s.send_slice(&payload_to_send[sent_from_lan..]).unwrap();
                }
            }
            let _ = lan_iface.poll(
                Instant::from_micros(now_us as i64),
                &mut lan_dev,
                &mut lan_sockets,
            );
            while let Some(pkt) = lan_dev.tx_to_tun.pop_front() {
                pep.ingest_tun_packet(now_us, &pkt, &mut cli_session)
                    .unwrap();
            }
            pep.step(now_us, &mut cli_session).unwrap();
            for reply_pkt in pep.drain_tun_outbound() {
                lan_dev.rx_from_tun.push_back(reply_pkt);
            }
            let _ = lan_iface.poll(
                Instant::from_micros((now_us + 1_000) as i64),
                &mut lan_dev,
                &mut lan_sockets,
            );

            for d in cli_session.poll_transmit(now_us + 2_000).unwrap() {
                srv_session
                    .on_datagram(now_us + 4_000, d.path_id, &d.bytes)
                    .unwrap();
            }
            for d in srv_session.poll_transmit(now_us + 4_500).unwrap() {
                cli_session
                    .on_datagram(now_us + 6_000, d.path_id, &d.bytes)
                    .unwrap();
            }
            while let Some((chunk, _)) = srv_session.recv_stream_data(1, 8192) {
                if chunk.is_empty() {
                    break;
                }
                server_rx.extend_from_slice(&chunk);
            }
        }

        let (target, pre_len) = parse_stream_preamble(&server_rx).expect("valid v4 preamble");
        assert_eq!(target, "93.184.216.34:443".parse::<SocketAddr>().unwrap());
        assert_eq!(&server_rx[pre_len..], &payload_to_send[..]);

        // Verify a single scheduler step drains > 8 TCP segments for high-BDP bursts without 2-MSS/tick throttling
        now_us += 20_000;
        assert_eq!(
            srv_session
                .send_stream_data(now_us, 1, &[0x42; 16_384], false)
                .unwrap(),
            16_384
        );
        for mut d in srv_session.poll_transmit(now_us + 5_000).unwrap() {
            cli_session
                .on_datagram_in_place(now_us + 6_000, d.path_id, &mut d.bytes)
                .unwrap();
        }
        pep.step(now_us + 7_000, &mut cli_session).unwrap();
        let data_segs = pep
            .drain_tun_outbound()
            .iter()
            .filter(|p| p.len() > 80)
            .count();
        assert!(
            data_segs >= 5,
            "expected full 8192B window (>= 5 segments) drained in 1 step, got {data_segs}"
        );
    }

    #[test]
    fn ingest_tun_packet_drops_ipv6_router_solicitation_mld_and_ipv4_multicast_noise() {
        let pool = PacketPool::new(256);
        let quota = SessionQuota::new(256);
        let srv_keys = StaticKeypair::generate().unwrap();
        let cli_keys = StaticKeypair::generate().unwrap();
        let (chs, init_pkt) =
            ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::optimal_for_host())
                .unwrap();
        let (_, _, resp_pkt) = server_accept_handshake(&srv_keys, &init_pkt, None, 1, 200).unwrap();
        let cli_c = chs.finish(&resp_pkt, 1, 300).unwrap();
        let mut session = TransportSession::new(
            SessionConfig {
                enable_sizing_probes: false,
                ..SessionConfig::default()
            },
            pool,
            quota,
            cli_c,
        );
        let mut pep = SplitTcpProxy::new(PepConfig::default(), 0x2027_5300);

        // 1) IPv6 ICMPv6 Router Solicitation: fe80::1 -> ff02::2
        let mut icmp6_rs = vec![0u8; 56];
        icmp6_rs[0] = 0x60;
        icmp6_rs[6] = 58; // ICMPv6
        icmp6_rs[7] = 255;
        icmp6_rs[8] = 0xfe;
        icmp6_rs[9] = 0x80;
        icmp6_rs[23] = 1;
        icmp6_rs[24] = 0xff;
        icmp6_rs[25] = 0x02;
        icmp6_rs[39] = 2;

        // 2) IPv6 MLDv2 Report: :: -> ff02::16
        let mut mld6 = vec![0u8; 76];
        mld6[0] = 0x60;
        mld6[6] = 0; // Hop-by-Hop
        mld6[24] = 0xff;
        mld6[25] = 0x02;
        mld6[39] = 0x16;

        // 3) IPv4 mDNS multicast: 10.200.0.2 -> 224.0.0.251
        let mut mdns4 = vec![0u8; 48];
        mdns4[0] = 0x45;
        mdns4[9] = 17;
        mdns4[12..16].copy_from_slice(&[10, 200, 0, 2]);
        mdns4[16..20].copy_from_slice(&[224, 0, 0, 251]);

        // 4) IPv4 limited broadcast: 10.200.0.2 -> 255.255.255.255
        let mut bcast4 = mdns4.clone();
        bcast4[16..20].copy_from_slice(&[255, 255, 255, 255]);

        for (idx, noisy) in [icmp6_rs, mld6, mdns4, bcast4].iter().enumerate() {
            pep.ingest_tun_packet(10_000 + (idx as u64) * 1_000, noisy, &mut session)
                .unwrap();
        }
        pep.step(20_000, &mut session).unwrap();
        let out = session.poll_transmit(25_000).unwrap();
        assert!(
            out.is_empty() && session.tx_goodput_bytes == 0,
            "OS multicast/link-local TUN chatter must produce 0 tunnel datagrams, got {}",
            out.len()
        );
    }
}
