#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Linux I/O runtime & security hardening layer for **Волок (`volok v0.5.1`)** ([Routuber.org](https://routuber.org)):
//! - Zero-overhead `recvmmsg` / `sendmmsg` batch UDP sockets (`up to 64 datagrams / syscall`, including zero-alloc `recv_batch_in_place`)
//! - Linux `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`) adapter
//! - Dual-Stack (`IPv4 + IPv6`) Multi-tenant L3 isolator (`CVE-2021-3773` cross-client hijack &
//!   `CVE-2019-14899` packet-size side-channel defense)
//! - `TunnelVisionGuard` (`CVE-2024-3661` DHCP Option 121 classless-static-route hijack mitigation
//!   preserving server endpoint pin without self-route deletion)
//! - Per-IP token-bucket handshake DoS rate limiter
//! - Prometheus / OpenMetrics `/metrics` exporter (including Gaming Fast-Lane & Wire-Framing counters)

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use vlk_transport::TransportSession;

/// Maximum UDP batch size per `recvmmsg` / `sendmmsg` syscall.
pub const MAX_UDP_BATCH: usize = 64;
/// Maximum datagram buffer size in batch I/O vectors.
pub const MAX_WIRE_DGRAM: usize = 1600;

#[derive(Debug, Error)]
pub enum IoLinuxError {
    #[error("OS I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid 32-byte hex key: {0}")]
    HexKey(String),
    #[error("TUN interface name too long: {0}")]
    TunNameTooLong(String),
    #[error("tunnel IP pool exhausted")]
    IpPoolExhausted,
}

/// Encodes a 32-byte X25519 key as 64 lowercase hex characters.
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decodes a 64-character hex string into a 32-byte X25519 key.
pub fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], IoLinuxError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(IoLinuxError::HexKey(format!(
            "expected 64 hex chars, got {}",
            trimmed.len()
        )));
    }
    let mut out = [0u8; 32];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])
            .ok_or_else(|| IoLinuxError::HexKey("invalid hex character".into()))?;
        let lo = hex_nibble(chunk[1])
            .ok_or_else(|| IoLinuxError::HexKey("invalid hex character".into()))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Per-IP token-bucket handshake rate limiter protecting X25519 `Noise_IK` CPU budget from floods.
pub struct HandshakeRateLimiter {
    buckets: HashMap<IpAddr, (f64, u64)>,
    burst_capacity: f64,
    refill_per_sec: f64,
    max_tracked_ips: usize,
}

impl HandshakeRateLimiter {
    pub fn new(refill_per_sec: f64, burst_capacity: f64) -> Self {
        Self {
            buckets: HashMap::with_capacity(1024),
            burst_capacity: burst_capacity.max(1.0),
            refill_per_sec: refill_per_sec.max(0.5),
            max_tracked_ips: 16_384,
        }
    }

    pub fn allow(&mut self, src_ip: IpAddr, now_us: u64) -> bool {
        if self.buckets.len() >= self.max_tracked_ips && !self.buckets.contains_key(&src_ip) {
            self.buckets
                .retain(|_, &mut (_, last_us)| now_us.saturating_sub(last_us) < 30_000_000);
            if self.buckets.len() >= self.max_tracked_ips {
                return false;
            }
        }

        let (tokens, last_us) = self
            .buckets
            .entry(src_ip)
            .or_insert((self.burst_capacity, now_us));
        let elapsed_s = (now_us.saturating_sub(*last_us) as f64) / 1_000_000.0;
        *tokens = (*tokens + elapsed_s * self.refill_per_sec).min(self.burst_capacity);
        *last_us = now_us;

        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Dual-Stack (`IPv4 + IPv6`) Multi-tenant L3 isolator enforcing:
/// - `CVE-2021-3773`: strict client-to-client isolation across IPv4 and IPv6 ULA tunnel subnets
/// - `CVE-2019-14899`: exact IP header length vs L3 packet buffer verification & source-IP anti-spoofing
pub struct TenantIsolator {
    subnet_base_u32: u32,
    subnet_mask_u32: u32,
    gateway_ip: Ipv4Addr,
    v6_ula_prefix64: u64,
    gateway_ip6: Ipv6Addr,
    next_host_offset: u32,
    session_to_ip: HashMap<u32, Ipv4Addr>,
    ip_to_session: HashMap<Ipv4Addr, u32>,
    session_to_ip6: HashMap<u32, Ipv6Addr>,
    pub dropped_client_to_client_packets: u64,
    pub dropped_spoofed_packets: u64,
    pub dropped_malformed_len_packets: u64,
}

impl TenantIsolator {
    pub fn new(base_ip: Ipv4Addr, prefix_len: u8) -> Self {
        let clamped_prefix = prefix_len.clamp(8, 28);
        let mask = u32::MAX << (32 - clamped_prefix);
        let net_base = u32::from(base_ip) & mask;
        let gateway = Ipv4Addr::from(net_base + 1);
        let v6_ula_prefix64 = 0xfd00_766c_006b_0000u64;
        let gateway_ip6 = Ipv6Addr::from((u128::from(v6_ula_prefix64) << 64) | 1);
        Self {
            subnet_base_u32: net_base,
            subnet_mask_u32: mask,
            gateway_ip: gateway,
            v6_ula_prefix64,
            gateway_ip6,
            next_host_offset: 2,
            session_to_ip: HashMap::new(),
            ip_to_session: HashMap::new(),
            session_to_ip6: HashMap::new(),
            dropped_client_to_client_packets: 0,
            dropped_spoofed_packets: 0,
            dropped_malformed_len_packets: 0,
        }
    }

    #[inline]
    pub fn gateway_ip(&self) -> Ipv4Addr {
        self.gateway_ip
    }

    #[inline]
    pub fn gateway_ip6(&self) -> Ipv6Addr {
        self.gateway_ip6
    }

    pub fn assign_session_ip(&mut self, session_id: u32) -> Result<Ipv4Addr, IoLinuxError> {
        if let Some(&existing) = self.session_to_ip.get(&session_id) {
            return Ok(existing);
        }
        let max_hosts = (!self.subnet_mask_u32).saturating_sub(1);
        for _ in 0..max_hosts {
            let offset = self.next_host_offset;
            self.next_host_offset += 1;
            if self.next_host_offset > max_hosts {
                self.next_host_offset = 2;
            }
            let cand = Ipv4Addr::from(self.subnet_base_u32 + offset);
            if !self.ip_to_session.contains_key(&cand) {
                let ip6 =
                    Ipv6Addr::from((u128::from(self.v6_ula_prefix64) << 64) | u128::from(offset));
                self.session_to_ip.insert(session_id, cand);
                self.ip_to_session.insert(cand, session_id);
                self.session_to_ip6.insert(session_id, ip6);
                return Ok(cand);
            }
        }
        Err(IoLinuxError::IpPoolExhausted)
    }

    pub fn release_session(&mut self, session_id: u32) {
        if let Some(ip) = self.session_to_ip.remove(&session_id) {
            self.ip_to_session.remove(&ip);
        }
        self.session_to_ip6.remove(&session_id);
    }

    pub fn lookup_session_by_dst_ip(&self, dst_ip: Ipv4Addr) -> Option<u32> {
        self.ip_to_session.get(&dst_ip).copied()
    }

    /// Validates an uplink IPv4 packet arriving from `session_id` (anti-spoofing, CVE-2021-3773, CVE-2019-14899).
    pub fn validate_uplink_ipv4(&mut self, session_id: u32, pkt: &[u8]) -> bool {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || total_len < ihl || total_len != pkt.len() {
            self.dropped_malformed_len_packets += 1;
            return false;
        }
        let Some(&expected_src) = self.session_to_ip.get(&session_id) else {
            return false;
        };
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

        if src_ip != expected_src {
            self.dropped_spoofed_packets += 1;
            return false;
        }
        let dst_u32 = u32::from(dst_ip);
        let in_tunnel_subnet = (dst_u32 & self.subnet_mask_u32) == self.subnet_base_u32;
        if in_tunnel_subnet && dst_ip != self.gateway_ip {
            self.dropped_client_to_client_packets += 1;
            return false;
        }
        true
    }

    /// Validates an uplink IPv6 packet arriving from `session_id`.
    pub fn validate_uplink_ipv6(&mut self, session_id: u32, pkt: &[u8]) -> bool {
        if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
            return false;
        }
        let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        if 40 + payload_len != pkt.len() {
            self.dropped_malformed_len_packets += 1;
            return false;
        }
        let Some(&expected_src6) = self.session_to_ip6.get(&session_id) else {
            return false;
        };
        let mut src_oct = [0u8; 16];
        let mut dst_oct = [0u8; 16];
        src_oct.copy_from_slice(&pkt[8..24]);
        dst_oct.copy_from_slice(&pkt[24..40]);
        let src6 = Ipv6Addr::from(src_oct);
        let dst6 = Ipv6Addr::from(dst_oct);

        if src6 != expected_src6 {
            self.dropped_spoofed_packets += 1;
            return false;
        }
        let dst_prefix64 = (u128::from(dst6) >> 64) as u64;
        if dst_prefix64 == self.v6_ula_prefix64 && dst6 != self.gateway_ip6 {
            self.dropped_client_to_client_packets += 1;
            return false;
        }
        true
    }
}

/// `CVE-2024-3661` ("TunnelVision" DHCP Option 121 route-hijack) mitigation policy builder.
/// Uses dedicated `fwmark` policy routing (`ip rule`) so rogue LAN DHCP `/1`..`/32` routes in `main`
/// can never leak traffic outside `tun-volok0`, while preserving the server's explicit endpoint route!
#[derive(Debug, Clone)]
pub struct TunnelVisionGuard {
    pub tun_if: String,
    pub server_ip: IpAddr,
    pub route_table_id: u32,
    pub fwmark: u32,
}

impl TunnelVisionGuard {
    pub fn new(tun_if: impl Into<String>, server_ip: IpAddr) -> Self {
        Self {
            tun_if: tun_if.into(),
            server_ip,
            route_table_id: 51820,
            fwmark: 0x564C_4B01,
        }
    }

    /// Generates atomic Linux `ip rule` + `ip route` commands defeating DHCP Option 121 (`CVE-2024-3661`)
    /// without deleting the user's intentional static route to `self.server_ip`.
    pub fn render_linux_policy_rules(&self) -> Vec<String> {
        let fam = if self.server_ip.is_ipv4() { "-4" } else { "-6" };
        let default_cidr = if self.server_ip.is_ipv4() {
            "0.0.0.0/0"
        } else {
            "::/0"
        };
        let host_prefix = if self.server_ip.is_ipv4() { 32 } else { 128 };
        vec![
            // 1. Place default tunnel route in isolated table `51820` (precedes `main` table DHCP Option 121 routes!)
            format!(
                "ip {fam} route replace {default_cidr} dev {} table {}",
                self.tun_if, self.route_table_id
            ),
            // 2. Always exempt `fwmark`-tagged outer Volok UDP/TCP sockets AND explicit server `/32` (`/128`) pin!
            format!(
                "ip {fam} rule add priority 100 to {}/{host_prefix} lookup main",
                self.server_ip
            ),
            format!(
                "ip {fam} rule add priority 110 not fwmark 0x{:x} table {}",
                self.fwmark, self.route_table_id
            ),
            format!("ip {fam} rule add priority 120 table main suppress_prefixlength 0"),
        ]
    }
}

/// Cross-thread zero-allocation UDP receive buffer pool (`2048 B` pre-sized `Vec<u8>` slabs)
/// shared between dedicated `recvmmsg` ingress threads (`volok-udp-rx`, `volok-srv-rx`) and
/// session worker threads using amortized batched lock acquisitions (`take_batch` / `recycle_batch`).
#[derive(Clone)]
pub struct RxScratchPool {
    free: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    max_retained: usize,
}

impl RxScratchPool {
    pub fn new(initial_prewarm: usize, max_retained: usize) -> Self {
        let cap = max_retained.max(initial_prewarm).max(16);
        let mut bufs = Vec::with_capacity(cap);
        for _ in 0..initial_prewarm.min(cap) {
            bufs.push(Vec::with_capacity(MAX_WIRE_DGRAM));
        }
        Self {
            free: Arc::new(std::sync::Mutex::new(bufs)),
            max_retained: cap,
        }
    }

    /// Moves up to `want` recycled `Vec<u8>` buffers into `local_stash` under a single mutex lock.
    pub fn take_batch(&self, local_stash: &mut Vec<Vec<u8>>, want: usize) {
        if let Ok(mut guard) = self.free.lock() {
            let take = guard.len().min(want);
            if take > 0 {
                let split_at = guard.len() - take;
                local_stash.extend(guard.drain(split_at..));
            }
        }
    }

    /// Pops a pre-allocated buffer from `local_stash` (refilling from the shared pool in a batch of 64 if empty)
    /// and copies `payload` into it without per-packet heap allocation.
    #[inline]
    pub fn copy_with_local_stash(&self, local_stash: &mut Vec<Vec<u8>>, payload: &[u8]) -> Vec<u8> {
        if local_stash.is_empty() {
            self.take_batch(local_stash, 64);
        }
        let mut buf = local_stash
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(MAX_WIRE_DGRAM.max(payload.len())));
        buf.clear();
        buf.extend_from_slice(payload);
        buf
    }

    /// Returns a batch of consumed datagram buffers to the shared pool under a single mutex lock.
    pub fn recycle_batch(&self, consumed: &mut Vec<Vec<u8>>) {
        if consumed.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.free.lock() {
            for mut b in consumed.drain(..) {
                if guard.len() < self.max_retained && b.capacity() >= 512 && b.capacity() <= 4096 {
                    b.clear();
                    guard.push(b);
                }
            }
        } else {
            consumed.clear();
        }
    }

    #[inline]
    pub fn available_buffers(&self) -> usize {
        self.free.lock().map_or(0, |g| g.len())
    }
}

#[cfg(target_os = "linux")]
thread_local! {
    static RX_ARENA: std::cell::RefCell<Vec<[u8; MAX_WIRE_DGRAM]>> =
        std::cell::RefCell::new(vec![[0u8; MAX_WIRE_DGRAM]; MAX_UDP_BATCH]);
}

/// High-throughput non-blocking Linux UDP socket supporting `recvmmsg` and `sendmmsg` batching.
pub struct BatchUdpSocket {
    inner: UdpSocket,
}

impl BatchUdpSocket {
    pub fn bind(addr: SocketAddr, socket_buf_bytes: usize) -> Result<Self, IoLinuxError> {
        let sock = UdpSocket::bind(addr)?;
        sock.set_nonblocking(true)?;
        let s = Self { inner: sock };
        s.configure_socket_buffers(socket_buf_bytes);
        Ok(s)
    }

    /// Requests full `socket_buf_bytes` headroom via `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` when
    /// `CAP_NET_ADMIN` is present (e.g. OpenWrt routers with tight default `rmem_max = 212 KB`),
    /// falling back gracefully to standard `SO_RCVBUF` / `SO_SNDBUF` when unprivileged.
    pub fn configure_socket_buffers(&self, socket_buf_bytes: usize) {
        let fd = self.inner.as_raw_fd();
        let forced_cap = std::env::var("VOLOK_MAX_SOCKET_BUF_BYTES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok());
        if let Some(cap) = forced_cap {
            // Emulate `/proc/sys/net/core/rmem_max = cap` (`setsockopt(SO_RCVBUF, cap)` -> kernel `sk_rcvbuf = 2 * cap`,
            // intentionally bypassing `SO_RCVBUFFORCE` even on privileged/7.5MB-rmem_max hosts!).
            let req = cap.clamp(32_768, 8_388_608) as libc::c_int;
            // SAFETY: `fd` is a valid live UDP descriptor owned by `self.inner`, and `req` is an aligned `c_int`.
            unsafe {
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const req).cast::<libc::c_void>(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const req).cast::<libc::c_void>(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            return;
        }
        let requested = socket_buf_bytes.clamp(262_144, 16_777_216) as libc::c_int;
        // SAFETY: `fd` is a valid live UDP descriptor owned by `self.inner`, and `requested`
        // points to a properly aligned stack `c_int` of size `sizeof::<c_int>()`.
        unsafe {
            #[cfg(target_os = "linux")]
            let rcv_forced = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                (&raw const requested).cast::<libc::c_void>(),
                size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0;
            #[cfg(not(target_os = "linux"))]
            let rcv_forced = false;

            if !rcv_forced {
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const requested).cast::<libc::c_void>(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
            }

            #[cfg(target_os = "linux")]
            let snd_forced = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUFFORCE,
                (&raw const requested).cast::<libc::c_void>(),
                size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0;
            #[cfg(not(target_os = "linux"))]
            let snd_forced = false;

            if !snd_forced {
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const requested).cast::<libc::c_void>(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }

    /// Queries the effective kernel `SO_RCVBUF` size granted on this UDP socket.
    pub fn effective_rcvbuf_bytes(&self) -> io::Result<usize> {
        let mut actual: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `self.inner` owns a live socket fd; `actual` and `len` are valid stack pointers.
        let rc = unsafe {
            libc::getsockopt(
                self.inner.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw mut actual).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(actual.max(0) as usize)
    }

    pub fn try_clone_batch(&self) -> io::Result<Self> {
        Ok(Self {
            inner: self.inner.try_clone()?,
        })
    }

    /// Blocks efficiently inside the OS kernel (`libc::poll`) until at least one socket in `sockets`
    /// becomes readable or `timeout_ms` elapses — eliminating 1000 Hz empty-socket polling CPU waste
    /// while waking in microseconds when bursts arrive.
    #[cfg(target_os = "linux")]
    pub fn wait_readable_any(sockets: &[Self], timeout_ms: i32) -> io::Result<bool> {
        if sockets.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(timeout_ms.max(1) as u64));
            return Ok(false);
        }
        let mut pfds = Vec::with_capacity(sockets.len());
        for s in sockets {
            pfds.push(libc::pollfd {
                fd: s.inner.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        // SAFETY: `pfds` is a contiguous live slice of valid `pollfd` descriptors owned by `sockets`
        // for the duration of this synchronous `libc::poll` syscall.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(err);
        }
        Ok(rc > 0)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    pub fn try_clone_std(&self) -> io::Result<UdpSocket> {
        self.inner.try_clone()
    }

    /// Sends up to `MAX_UDP_BATCH` UDP datagrams in a single `sendmmsg` syscall on Linux.
    #[cfg(target_os = "linux")]
    pub fn send_batch(&self, packets: &[(SocketAddr, &[u8])]) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        let mut total_sent = 0usize;
        let fd = self.inner.as_raw_fd();

        for batch in packets.chunks(MAX_UDP_BATCH) {
            let n = batch.len();
            // SAFETY: POD C structs zero-initialized prior to populating active fields.
            let mut addrs: [libc::sockaddr_storage; MAX_UDP_BATCH] = unsafe { std::mem::zeroed() };
            // SAFETY: POD `iovec` array zero-initialized prior to populating `0..n`.
            let mut iovecs: [libc::iovec; MAX_UDP_BATCH] = unsafe { std::mem::zeroed() };
            // SAFETY: POD `mmsghdr` array zero-initialized prior to populating `0..n`.
            let mut hdrs: [libc::mmsghdr; MAX_UDP_BATCH] = unsafe { std::mem::zeroed() };

            for (i, (dst, payload)) in batch.iter().enumerate() {
                let addr_len = socket_addr_to_storage(*dst, &mut addrs[i]);
                iovecs[i].iov_base = payload.as_ptr().cast_mut().cast::<libc::c_void>();
                iovecs[i].iov_len = payload.len();
                hdrs[i].msg_hdr.msg_name = (&raw mut addrs[i]).cast::<libc::c_void>();
                hdrs[i].msg_hdr.msg_namelen = addr_len;
                hdrs[i].msg_hdr.msg_iov = &raw mut iovecs[i];
                hdrs[i].msg_hdr.msg_iovlen = 1;
            }

            // SAFETY: `fd` is a valid non-blocking UDP socket; `hdrs[0..n]` points to live
            // stack-pinned `addrs`, `iovecs`, and caller `payload` slices for the duration of the call.
            let rc = unsafe {
                libc::sendmmsg(
                    fd,
                    hdrs.as_mut_ptr(),
                    n as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                return Err(err);
            }
            total_sent += rc as usize;
            if (rc as usize) < n {
                break;
            }
        }
        Ok(total_sent)
    }

    /// Receives up to `max_pkts` (`<= MAX_UDP_BATCH`) datagrams in a single `recvmmsg` syscall on Linux,
    /// invoking `on_pkt(src_addr, &mut datagram_slice)` directly on the per-thread `RX_ARENA` buffers
    /// without allocating a `Vec<u8>` per packet.
    #[cfg(target_os = "linux")]
    pub fn recv_batch_in_place<F>(&self, max_pkts: usize, mut on_pkt: F) -> io::Result<usize>
    where
        F: FnMut(SocketAddr, &mut [u8]),
    {
        let count = max_pkts.clamp(1, MAX_UDP_BATCH);
        RX_ARENA.with_borrow_mut(|bufs| self.recv_into_in_place(&mut bufs[..count], &mut on_pkt))
    }

    /// Receives up to `max_pkts` (`<= MAX_UDP_BATCH`) datagrams in a single `recvmmsg` syscall on Linux.
    /// Reuses a per-thread receive arena so non-blocking polls (`EAGAIN`/`WouldBlock`) perform zero heap allocations.
    #[cfg(target_os = "linux")]
    pub fn recv_batch(&self, max_pkts: usize) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
        let mut out = Vec::new();
        self.recv_batch_in_place(max_pkts, |src, slice| {
            out.push((src, slice.to_vec()));
        })?;
        Ok(out)
    }

    #[cfg(target_os = "linux")]
    fn recv_into_in_place<F>(
        &self,
        bufs: &mut [[u8; MAX_WIRE_DGRAM]],
        on_pkt: &mut F,
    ) -> io::Result<usize>
    where
        F: FnMut(SocketAddr, &mut [u8]),
    {
        let count = bufs.len();
        let fd = self.inner.as_raw_fd();
        // SAFETY: POD C structs zero-initialized before populating valid pointers for `0..count`.
        let mut addrs: [libc::sockaddr_storage; MAX_UDP_BATCH] = unsafe { std::mem::zeroed() };
        // SAFETY: POD `iovec` array zero-initialized prior to populating `0..count`.
        let mut iovecs: [libc::iovec; MAX_UDP_BATCH] = unsafe { std::mem::zeroed() };
        // SAFETY: POD `mmsghdr` array zero-initialized prior to populating `0..count`.
        let mut hdrs: [libc::mmsghdr; MAX_UDP_BATCH] = unsafe { std::mem::zeroed() };

        for i in 0..count {
            iovecs[i].iov_base = bufs[i].as_mut_ptr().cast::<libc::c_void>();
            iovecs[i].iov_len = MAX_WIRE_DGRAM;
            hdrs[i].msg_hdr.msg_name = (&raw mut addrs[i]).cast::<libc::c_void>();
            hdrs[i].msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdrs[i].msg_hdr.msg_iov = &raw mut iovecs[i];
            hdrs[i].msg_hdr.msg_iovlen = 1;
        }

        // SAFETY: `hdrs[0..count]` references live mutable buffers in `bufs` and `addrs`;
        // `MSG_DONTWAIT` guarantees non-blocking return with null timeout pointer.
        let rc = unsafe {
            libc::recvmmsg(
                fd,
                hdrs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(0);
            }
            return Err(err);
        }

        let got = rc as usize;
        let mut delivered = 0usize;
        for i in 0..got {
            let len = (hdrs[i].msg_len as usize).min(MAX_WIRE_DGRAM);
            if let Some(src) = storage_to_socket_addr(&addrs[i]) {
                on_pkt(src, &mut bufs[i][..len]);
                delivered += 1;
            }
        }
        Ok(delivered)
    }
}

#[cfg(target_os = "linux")]
fn socket_addr_to_storage(
    addr: SocketAddr,
    storage: &mut libc::sockaddr_storage,
) -> libc::socklen_t {
    match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: `sockaddr_in` fits strictly inside `sockaddr_storage` and has compatible alignment.
            let sin = unsafe { &mut *(&raw mut *storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            // SAFETY: `sockaddr_in6` fits strictly inside `sockaddr_storage` and has compatible alignment.
            let sin6 = unsafe { &mut *(&raw mut *storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_scope_id = v6.scope_id();
            size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

#[cfg(target_os = "linux")]
fn storage_to_socket_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match libc::c_int::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: `ss_family == AF_INET` confirms kernel wrote a valid `sockaddr_in`.
            let sin = unsafe { &*(&raw const *storage).cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::from((ip, port)))
        }
        libc::AF_INET6 => {
            // SAFETY: `ss_family == AF_INET6` confirms kernel wrote a valid `sockaddr_in6`.
            let sin6 = unsafe { &*(&raw const *storage).cast::<libc::sockaddr_in6>() };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::from((ip, port)))
        }
        _ => None,
    }
}

/// Linux `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`) non-blocking L3 packet adapter.
#[cfg(target_os = "linux")]
pub struct LinuxTunDevice {
    fd: libc::c_int,
    if_name: String,
}

#[cfg(target_os = "linux")]
impl LinuxTunDevice {
    pub fn open(name: &str) -> Result<Self, IoLinuxError> {
        if name.len() >= libc::IFNAMSIZ {
            return Err(IoLinuxError::TunNameTooLong(name.to_string()));
        }
        let c_path = b"/dev/net/tun\0";
        // SAFETY: `c_path` is a NUL-terminated static string; `O_RDWR | O_NONBLOCK | O_CLOEXEC` are standard flags.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr().cast::<libc::c_char>(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(IoLinuxError::Io(io::Error::last_os_error()));
        }

        #[repr(C)]
        struct IfReqTun {
            ifr_name: [libc::c_char; libc::IFNAMSIZ],
            ifr_flags: libc::c_short,
            _pad: [u8; 24],
        }
        let mut ifr = IfReqTun {
            ifr_name: [0; libc::IFNAMSIZ],
            ifr_flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
            _pad: [0; 24],
        };
        for (i, &b) in name.as_bytes().iter().enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        // SAFETY: `fd` is an open `/dev/net/tun` descriptor and `ifr` matches Linux `struct ifreq` layout.
        let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &raw mut ifr) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: Closing freshly opened `fd` on error cleanup.
            unsafe {
                libc::close(fd);
            }
            return Err(IoLinuxError::Io(err));
        }

        Ok(Self {
            fd,
            if_name: name.to_string(),
        })
    }

    #[inline]
    pub fn if_name(&self) -> &str {
        &self.if_name
    }

    pub fn read_packet(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        // SAFETY: `self.fd` is a valid non-blocking TUN fd and `buf` is a live mutable byte slice.
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        Ok(Some(n as usize))
    }

    pub fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        // SAFETY: `self.fd` is a valid TUN fd and `pkt` is a live immutable byte slice.
        let n = unsafe { libc::write(self.fd, pkt.as_ptr().cast::<libc::c_void>(), pkt.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(n as usize)
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxTunDevice {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is owned exclusively by `LinuxTunDevice` and closed exactly once on drop.
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// Snapshot of session & pool telemetry exported to OpenMetrics / Prometheus.
#[derive(Debug, Clone, Default)]
pub struct TelemetrySnapshot {
    pub goodput_bytes_total: u64,
    pub wire_bytes_total: u64,
    pub fec_current_k: usize,
    pub fec_current_m: usize,
    pub fec_recovered_packets_total: u64,
    pub gaming_fastlane_recovered_total: u64,
    pub gaming_duplicates_suppressed_total: u64,
    pub proactive_port_hops_total: u64,
    pub sni_rotations_total: u64,
    pub arq_nack_repairs_total: u64,
    pub path_rtts_us: Vec<(u8, bool, u64)>,
    pub sizing_max_safe_bytes: u16,
    pub buf_pool_used_slots: usize,
    pub buf_leaked_slots: usize,
    pub rx_queue_drops_total: u64,
    pub tx_drop_packets_total: u64,
    pub relay_auth_failures_total: u64,
}

impl TelemetrySnapshot {
    pub fn from_session(session: &TransportSession, current_k: usize) -> Self {
        let current_m = session.fec_enc.compute_parity_m(current_k);
        let path_rtts_us = session
            .multipath
            .paths()
            .iter()
            .map(|p| (p.path_id, p.is_scout, p.min_rtt_us))
            .collect();
        Self {
            goodput_bytes_total: session.tx_goodput_bytes + session.rx_goodput_bytes,
            wire_bytes_total: session.tx_wire_bytes + session.rx_wire_bytes,
            fec_current_k: current_k,
            fec_current_m: current_m,
            fec_recovered_packets_total: session.fec_dec.total_fec_recovered,
            gaming_fastlane_recovered_total: session.gaming_rx.total_parity_recovered,
            gaming_duplicates_suppressed_total: session.gaming_rx.total_duplicates_suppressed,
            proactive_port_hops_total: session.multipath.proactive_port_hops,
            sni_rotations_total: session.multipath.sni_rotations,
            arq_nack_repairs_total: session.fec_enc.total_arq_repair_sent,
            path_rtts_us,
            sizing_max_safe_bytes: session.sizing.max_safe_udp_payload(),
            buf_pool_used_slots: session.pool().in_flight_slots(),
            buf_leaked_slots: 0,
            rx_queue_drops_total: 0,
            tx_drop_packets_total: 0,
            relay_auth_failures_total: 0,
        }
    }
}

/// Renders all mandatory Volok OpenMetrics / Prometheus gauges and counters.
pub fn render_prometheus_metrics(snap: &TelemetrySnapshot) -> String {
    let mut out = String::with_capacity(1536);
    let _ = writeln!(
        out,
        "# HELP volok_session_goodput_bytes_total Application goodput bytes delivered by Volok (Routuber.org)\n\
         # TYPE volok_session_goodput_bytes_total counter\n\
         volok_session_goodput_bytes_total {}",
        snap.goodput_bytes_total
    );
    let _ = writeln!(
        out,
        "# HELP vlk_wire_bytes_total Encrypted UDP wire bytes including FEC parity and ARQ repairs\n\
         # TYPE vlk_wire_bytes_total counter\n\
         vlk_wire_bytes_total {}",
        snap.wire_bytes_total
    );
    let _ = writeln!(
        out,
        "# HELP vlk_fec_current_k Current systematic data shards K per FEC block\n\
         # TYPE vlk_fec_current_k gauge\n\
         vlk_fec_current_k {}",
        snap.fec_current_k
    );
    let _ = writeln!(
        out,
        "# HELP vlk_fec_current_m Current adaptive parity shards M per FEC block\n\
         # TYPE vlk_fec_current_m gauge\n\
         vlk_fec_current_m {}",
        snap.fec_current_m
    );
    let _ = writeln!(
        out,
        "# HELP vlk_fec_recovered_packets_total Lost packets reconstructed in 0-RTT or Parity-ARQ without TCP stall\n\
         # TYPE vlk_fec_recovered_packets_total counter\n\
         vlk_fec_recovered_packets_total {}",
        snap.fec_recovered_packets_total
    );
    let _ = writeln!(
        out,
        "# HELP volok_gaming_fastlane_recovered_total Zero-wait UDP gaming/voice packets reconstructed via sliding-window XOR\n\
         # TYPE volok_gaming_fastlane_recovered_total counter\n\
         volok_gaming_fastlane_recovered_total {}",
        snap.gaming_fastlane_recovered_total
    );
    let _ = writeln!(
        out,
        "# HELP volok_gaming_duplicates_suppressed_total Duplicate 1+1 multipath gaming packets filtered before TUN\n\
         # TYPE volok_gaming_duplicates_suppressed_total counter\n\
         volok_gaming_duplicates_suppressed_total {}",
        snap.gaming_duplicates_suppressed_total
    );
    let _ = writeln!(
        out,
        "# HELP volok_proactive_port_hops_total Zero-loss Make-Before-Break UDP 5-tuple rotations defeating stateful middlebox byte/packet cutoffs\n\
         # TYPE volok_proactive_port_hops_total counter\n\
         volok_proactive_port_hops_total {}",
        snap.proactive_port_hops_total
    );
    let _ = writeln!(
        out,
        "# HELP volok_sni_rotations_total Automatic Multi-CDN SNI rotations triggered by middlebox blackholing\n\
         # TYPE volok_sni_rotations_total counter\n\
         volok_sni_rotations_total {}",
        snap.sni_rotations_total
    );
    let _ = writeln!(
        out,
        "# HELP volok_arq_nack_repairs_total Additional parity shards transmitted on NACK_NEED_REPAIR\n\
         # TYPE volok_arq_nack_repairs_total counter\n\
         volok_arq_nack_repairs_total {}",
        snap.arq_nack_repairs_total
    );

    out.push_str("# HELP volok_path_rtt_microseconds Per-path minimum RTT in microseconds across active and scout sockets\n");
    out.push_str("# TYPE volok_path_rtt_microseconds gauge\n");
    for &(pid, is_scout, rtt_us) in &snap.path_rtts_us {
        let role = if is_scout { "scout" } else { "active" };
        let _ = writeln!(
            out,
            "volok_path_rtt_microseconds{{path_id=\"{pid}\",role=\"{role}\"}} {rtt_us}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP volok_sizing_max_safe_bytes Maximum safe UDP payload ceiling detected by interleaved sizing probes\n\
         # TYPE volok_sizing_max_safe_bytes gauge\n\
         volok_sizing_max_safe_bytes {}",
        snap.sizing_max_safe_bytes
    );
    let _ = writeln!(
        out,
        "# HELP vlk_buf_pool_used_slots Active 2048-byte zero-alloc slab slots currently in flight\n\
         # TYPE vlk_buf_pool_used_slots gauge\n\
         vlk_buf_pool_used_slots {}",
        snap.buf_pool_used_slots
    );
    let _ = writeln!(
        out,
        "# HELP vlk_buf_leaked_slots Leaked slab slots detected after session teardown (must equal 0)\n\
         # TYPE vlk_buf_leaked_slots gauge\n\
         vlk_buf_leaked_slots {}",
        snap.buf_leaked_slots
    );
    let _ = writeln!(
        out,
        "# HELP volok_rx_queue_drops_total Datagrams dropped due to full internal ingress-to-worker queue\n\
         # TYPE volok_rx_queue_drops_total counter\n\
         volok_rx_queue_drops_total {}",
        snap.rx_queue_drops_total
    );
    let _ = writeln!(
        out,
        "# HELP volok_tx_drop_packets_total Outbound UDP datagrams dropped on partial sendmmsg or socket EAGAIN\n\
         # TYPE volok_tx_drop_packets_total counter\n\
         volok_tx_drop_packets_total {}",
        snap.tx_drop_packets_total
    );
    let _ = writeln!(
        out,
        "# HELP volok_relay_auth_failures_total Packets rejected by RelayEnvelope v2 GMAC authentication or anti-replay\n\
         # TYPE volok_relay_auth_failures_total counter\n\
         volok_relay_auth_failures_total {}",
        snap.relay_auth_failures_total
    );
    out
}

/// Serves `/metrics` over a lightweight Tokio TCP listener without heavy HTTP framework dependencies.
pub async fn serve_metrics_http(
    bind_addr: SocketAddr,
    shared: Arc<RwLock<TelemetrySnapshot>>,
) -> io::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        let shared_ref = Arc::clone(&shared);
        tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let _ = stream.read(&mut req_buf).await;
            let body = {
                let guard = shared_ref.read().await;
                render_prometheus_metrics(&guard)
            };
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
        });
    }
}

/// Configuration for a Zero-Knowledge Intermediate Cascade Relay (`volok-relay`).
/// Holds **zero** session/exit private keys: forwards end-to-end encrypted `Noise_IK` + `ShortHeader`
/// packets across 1-hop or multi-hop chains (`Client -> Relay_1 -> Relay_2 -> Final Exit`),
/// enforcing optional `RelayEnvelope v2` `AES-128-GMAC-64` verification (`0` upstream packets leaked on unauthorized probes),
/// autonomous upstream `16 KB / 24-pkt` Make-Before-Break port hopping, and zero-drop multi-upstream failover!
#[derive(Debug, Clone)]
pub struct CascadeRelayConfig {
    pub next_hops: Vec<SocketAddr>,
    pub upstream_port_range_span: u16,
    pub downstream_relay_token: Option<[u8; 32]>,
    pub upstream_relay_token: Option<[u8; 32]>,
    pub upstream_flow_quota_hop: bool,
    pub upstream_hop_packet_limit: u64,
    pub upstream_hop_byte_limit: u64,
    pub upstream_silence_failover_us: u64,
    pub flow_idle_timeout_us: u64,
    pub max_flows: usize,
}

impl Default for CascadeRelayConfig {
    fn default() -> Self {
        Self {
            next_hops: vec![SocketAddr::from(([203, 0, 113, 10], 4430))],
            upstream_port_range_span: 8,
            downstream_relay_token: None,
            upstream_relay_token: None,
            upstream_flow_quota_hop: true,
            upstream_hop_packet_limit: 16_384,
            upstream_hop_byte_limit: 16 * 1024 * 1024,
            upstream_silence_failover_us: 450_000,
            flow_idle_timeout_us: 90_000_000,
            max_flows: 8_192,
        }
    }
}

struct LiveUpstreamFlow {
    client_addr: SocketAddr,
    downstream_sock_idx: usize,
    active_sock: BatchUdpSocket,
    retiring_sock: Option<(BatchUdpSocket, u64)>,
    next_hop_idx: usize,
    upstream_port_offset: u16,
    pkts_on_upstream_tuple: u64,
    bytes_on_upstream_tuple: u64,
    tx_since_last_upstream_rx: u32,
    last_upstream_rx_us: u64,
    last_seen_us: u64,
}

/// Live OS-socket Zero-Knowledge Cascade Relay Engine (`BatchUdpSocket` `recvmmsg`/`sendmmsg`)
/// powering `volok-relay`.
pub struct LiveCascadeRelay {
    cfg: CascadeRelayConfig,
    downstream_auth: Option<vlk_wire::RelayAuthenticator>,
    upstream_auth: Option<vlk_wire::RelayAuthenticator>,
    flows: HashMap<SocketAddr, LiveUpstreamFlow>,
    limiter: HandshakeRateLimiter,
    rr_next_hop: usize,
    tx_scratch: Vec<u8>,
    pub forwarded_uplink_packets: u64,
    pub forwarded_downlink_packets: u64,
    pub blocked_unauthorized_probes: u64,
    pub upstream_port_hops: u64,
    pub upstream_next_hop_failovers: u64,
    pub tx_drop_packets: u64,
}

impl LiveCascadeRelay {
    pub fn new(cfg: CascadeRelayConfig) -> Self {
        let downstream_auth = cfg
            .downstream_relay_token
            .as_ref()
            .map(vlk_wire::RelayAuthenticator::new_relay_side);
        let upstream_auth = cfg
            .upstream_relay_token
            .as_ref()
            .map(vlk_wire::RelayAuthenticator::new_client_side);
        Self {
            cfg,
            downstream_auth,
            upstream_auth,
            flows: HashMap::with_capacity(256),
            limiter: HandshakeRateLimiter::new(120.0, 250.0),
            rr_next_hop: 0,
            tx_scratch: Vec::with_capacity(MAX_WIRE_DGRAM),
            forwarded_uplink_packets: 0,
            forwarded_downlink_packets: 0,
            blocked_unauthorized_probes: 0,
            upstream_port_hops: 0,
            upstream_next_hop_failovers: 0,
            tx_drop_packets: 0,
        }
    }

    pub fn hot_reload_next_hops(&mut self, new_hops: Vec<SocketAddr>) {
        if !new_hops.is_empty() {
            self.cfg.next_hops = new_hops;
            for f in self.flows.values_mut() {
                f.next_hop_idx %= self.cfg.next_hops.len();
            }
        }
    }

    #[inline]
    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Blocks inside kernel `libc::poll` across all downstream listener sockets AND all active/retiring
    /// upstream flow sockets simultaneously, waking in microseconds on either uplink or downlink bursts!
    #[cfg(target_os = "linux")]
    pub fn wait_any_readable(
        &self,
        downstream_sockets: &[BatchUdpSocket],
        timeout_ms: i32,
    ) -> io::Result<bool> {
        let cap = downstream_sockets.len() + self.flows.len() * 2;
        if cap == 0 {
            std::thread::sleep(std::time::Duration::from_millis(timeout_ms.max(1) as u64));
            return Ok(false);
        }
        let mut pfds = Vec::with_capacity(cap);
        for s in downstream_sockets {
            pfds.push(libc::pollfd {
                fd: s.inner.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        for f in self.flows.values() {
            pfds.push(libc::pollfd {
                fd: f.active_sock.inner.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            if let Some((ref rs, _)) = f.retiring_sock {
                pfds.push(libc::pollfd {
                    fd: rs.inner.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
        }
        // SAFETY: `pfds` is a live contiguous `pollfd` array referencing valid open UDP descriptors
        // owned by `downstream_sockets` and `self.flows` for the duration of this synchronous `poll` call.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(err);
        }
        Ok(rc > 0)
    }

    fn bind_upstream_for(hop: SocketAddr) -> Result<BatchUdpSocket, IoLinuxError> {
        let bind_any: SocketAddr = if hop.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        BatchUdpSocket::bind(bind_any, 4 * 1024 * 1024)
    }

    fn target_upstream_addr(&self, hop_idx: usize, port_offset: u16) -> SocketAddr {
        let base = self.cfg.next_hops[hop_idx % self.cfg.next_hops.len()];
        let span = self.cfg.upstream_port_range_span.max(1);
        SocketAddr::new(base.ip(), base.port().saturating_add(port_offset % span))
    }

    /// Processes an inbound datagram from `client_addr` on `downstream_sock_idx`:
    /// 1) Verifies optional `downstream_relay_token` (`Uplink` direction + per-context anti-replay, `0` upstream leakage on unauthorized probes),
    /// 2) Allocates or rotates the flow's dedicated upstream UDP socket (Make-Before-Break port hopping + multi-hop failover),
    /// 3) Wraps optional `upstream_relay_token` (`Uplink` CSPRNG context subkey) into `tx_scratch` with zero heap allocations and dispatches upstream.
    pub fn handle_client_datagram(
        &mut self,
        now_us: u64,
        downstream_sock_idx: usize,
        client_addr: SocketAddr,
        wire_pkt: &[u8],
    ) -> Result<bool, IoLinuxError> {
        if self.cfg.next_hops.is_empty() || wire_pkt.len() < 25 || wire_pkt.len() > MAX_WIRE_DGRAM {
            self.blocked_unauthorized_probes += 1;
            return Ok(false);
        }

        let inner_payload: &[u8] = if let Some(ref d_auth) = self.downstream_auth {
            let Ok(unwrapped) = d_auth.unwrap(wire_pkt) else {
                self.blocked_unauthorized_probes += 1;
                return Ok(false);
            };
            unwrapped
        } else {
            wire_pkt
        };

        if !self.flows.contains_key(&client_addr) {
            if !self.limiter.allow(client_addr.ip(), now_us) {
                return Ok(false);
            }
            if self.flows.len() >= self.cfg.max_flows {
                let cutoff = now_us.saturating_sub(self.cfg.flow_idle_timeout_us / 2);
                self.flows.retain(|_, f| f.last_seen_us >= cutoff);
                if self.flows.len() >= self.cfg.max_flows {
                    return Ok(false);
                }
            }
            let hop_idx = self.rr_next_hop % self.cfg.next_hops.len();
            self.rr_next_hop = self.rr_next_hop.wrapping_add(1);
            let sock = Self::bind_upstream_for(self.cfg.next_hops[hop_idx])?;
            self.flows.insert(
                client_addr,
                LiveUpstreamFlow {
                    client_addr,
                    downstream_sock_idx,
                    active_sock: sock,
                    retiring_sock: None,
                    next_hop_idx: hop_idx,
                    upstream_port_offset: (hop_idx as u16)
                        % self.cfg.upstream_port_range_span.max(1),
                    pkts_on_upstream_tuple: 0,
                    bytes_on_upstream_tuple: 0,
                    tx_since_last_upstream_rx: 0,
                    last_upstream_rx_us: now_us,
                    last_seen_us: now_us,
                },
            );
        }

        let out_slice: &[u8] = if let Some(ref u_auth) = self.upstream_auth {
            if u_auth
                .try_wrap(inner_payload, &mut self.tx_scratch)
                .is_err()
            {
                return Ok(false);
            }
            self.tx_scratch.as_slice()
        } else {
            inner_payload
        };

        let mut hopped = false;
        let mut failed_over = false;
        let hop_count = self.cfg.next_hops.len();
        let span = self.cfg.upstream_port_range_span.max(1);
        let early_hop = self.cfg.upstream_flow_quota_hop;
        let pkt_lim = self.cfg.upstream_hop_packet_limit;
        let byte_lim = self.cfg.upstream_hop_byte_limit;
        let silence_us = self.cfg.upstream_silence_failover_us;

        if let Some(flow) = self.flows.get_mut(&client_addr) {
            flow.downstream_sock_idx = downstream_sock_idx;
            flow.last_seen_us = now_us;

            // 1. Automatic Zero-Drop Mid-Chain Next-Hop Failover if current next_hop went silent!
            if hop_count > 1
                && flow.tx_since_last_upstream_rx >= 6
                && now_us.saturating_sub(flow.last_upstream_rx_us) >= silence_us
            {
                let next_idx = (flow.next_hop_idx + 1) % hop_count;
                if let Ok(new_sock) = Self::bind_upstream_for(self.cfg.next_hops[next_idx]) {
                    let old_sock = std::mem::replace(&mut flow.active_sock, new_sock);
                    flow.retiring_sock = Some((old_sock, now_us + 2_500_000));
                    flow.next_hop_idx = next_idx;
                    flow.pkts_on_upstream_tuple = 0;
                    flow.bytes_on_upstream_tuple = 0;
                    flow.tx_since_last_upstream_rx = 0;
                    flow.last_upstream_rx_us = now_us;
                    failed_over = true;
                }
            }

            // 2. Proactive Make-Before-Break Upstream Port-Range Hop before stateful middlebox `16 KB / 24-pkt` freeze!
            if early_hop
                && (flow.pkts_on_upstream_tuple >= pkt_lim
                    || flow.bytes_on_upstream_tuple + (out_slice.len() as u64) >= byte_lim)
            {
                if let Ok(new_sock) = Self::bind_upstream_for(self.cfg.next_hops[flow.next_hop_idx])
                {
                    let old_sock = std::mem::replace(&mut flow.active_sock, new_sock);
                    flow.retiring_sock = Some((old_sock, now_us + 2_500_000));
                    flow.upstream_port_offset = (flow.upstream_port_offset.wrapping_add(1)) % span;
                    flow.pkts_on_upstream_tuple = 0;
                    flow.bytes_on_upstream_tuple = 0;
                    hopped = true;
                }
            }

            let base_hop = self.cfg.next_hops[flow.next_hop_idx % hop_count];
            let dst = SocketAddr::new(
                base_hop.ip(),
                base_hop
                    .port()
                    .saturating_add(flow.upstream_port_offset % span),
            );
            match flow.active_sock.send_batch(&[(dst, out_slice)]) {
                Ok(1) => {}
                Ok(_) => {
                    self.tx_drop_packets += 1;
                }
                Err(e) => {
                    self.tx_drop_packets += 1;
                    return Err(IoLinuxError::Io(e));
                }
            }
            flow.pkts_on_upstream_tuple += 1;
            flow.bytes_on_upstream_tuple += out_slice.len() as u64;
            flow.tx_since_last_upstream_rx = flow.tx_since_last_upstream_rx.saturating_add(1);
        }

        if hopped {
            self.upstream_port_hops += 1;
        }
        if failed_over {
            self.upstream_next_hop_failovers += 1;
        }
        self.forwarded_uplink_packets += 1;
        let _ = self.target_upstream_addr(0, 0);
        Ok(true)
    }

    /// Polls both active and gracefully-retiring upstream sockets across all tracked flows via `recv_batch_in_place`,
    /// unwrapping optional `upstream_relay_token` (`Downlink`) and fail-closed wrapping optional `downstream_relay_token` (`Downlink`)
    /// for return delivery `(downstream_sock_idx, client_addr, bytes)`.
    pub fn poll_downlink_batches(&mut self, now_us: u64) -> Vec<(usize, SocketAddr, Vec<u8>)> {
        let idle_lim = self.cfg.flow_idle_timeout_us;
        self.flows
            .retain(|_, f| now_us.saturating_sub(f.last_seen_us) < idle_lim);

        let u_auth_ref = self.upstream_auth.as_ref();
        let d_auth_ref = self.downstream_auth.as_ref();
        let mut forwarded_down = 0u64;
        let mut replies = Vec::new();

        for flow in self.flows.values_mut() {
            if flow
                .retiring_sock
                .as_ref()
                .is_some_and(|(_, exp)| now_us >= *exp)
            {
                flow.retiring_sock = None;
            }

            let mut saw_upstream_rx = false;
            let ds_idx = flow.downstream_sock_idx;
            let cli_addr = flow.client_addr;

            let mut down_auth_fails = 0u64;
            let mut process_up_pkt = |up_pkt: &mut [u8]| {
                saw_upstream_rx = true;
                let inner: &[u8] = if let Some(u_auth) = u_auth_ref {
                    let Ok(unwrapped) = u_auth.unwrap(up_pkt) else {
                        down_auth_fails += 1;
                        return;
                    };
                    unwrapped
                } else {
                    up_pkt
                };

                let out_pkt = if let Some(d_auth) = d_auth_ref {
                    let mut w = Vec::with_capacity(inner.len() + vlk_wire::RELAY_ENVELOPE_OVERHEAD);
                    if d_auth.try_wrap(inner, &mut w).is_err() {
                        return;
                    }
                    w
                } else {
                    inner.to_vec()
                };

                forwarded_down += 1;
                replies.push((ds_idx, cli_addr, out_pkt));
            };

            for _ in 0..8 {
                let Ok(got) = flow
                    .active_sock
                    .recv_batch_in_place(64, |_, pkt| process_up_pkt(pkt))
                else {
                    break;
                };
                if got < 64 {
                    break;
                }
            }
            if let Some((ref ret_s, _)) = flow.retiring_sock {
                for _ in 0..4 {
                    let Ok(got) = ret_s.recv_batch_in_place(32, |_, pkt| process_up_pkt(pkt))
                    else {
                        break;
                    };
                    if got < 32 {
                        break;
                    }
                }
            }

            self.blocked_unauthorized_probes += down_auth_fails;
            if saw_upstream_rx {
                flow.last_upstream_rx_us = now_us;
                flow.last_seen_us = now_us;
                flow.tx_since_last_upstream_rx = 0;
            }
        }
        self.forwarded_downlink_packets += forwarded_down;
        replies
    }
}

/// Native Linux / OpenWrt Kernel TCP Transparent Listener (`TPROXY` / `REDIRECT` mode for `Volok v0.5.2`).
/// Terminates LAN TCP connections directly in the Linux kernel TCP stack (`IP_TRANSPARENT` / `SO_ORIGINAL_DST`)
/// and streams payload bytes straight into multiplexed `TransportSession` streams without virtual L3 packetization.
pub struct KernelTcpProxy {
    listener: TcpListener,
    ip_transparent_active: bool,
}

impl KernelTcpProxy {
    /// Binds a non-blocking Tokio `TcpListener` on `bind_addr`, enabling `SO_REUSEADDR` and attempting
    /// `IP_TRANSPARENT` / `IPV6_TRANSPARENT` when `CAP_NET_ADMIN` is available (gracefully degrading to
    /// `nftables redirect` / explicit local TCP listener mode when unprivileged).
    pub fn bind(bind_addr: SocketAddr) -> Result<Self, IoLinuxError> {
        let std_listener = std::net::TcpListener::bind(bind_addr)?;
        std_listener.set_nonblocking(true)?;
        let fd = std_listener.as_raw_fd();
        let one: libc::c_int = 1;
        let mut transparent_ok = false;
        // SAFETY: `fd` is a valid live TCP listener owned by `std_listener`; `one` is an aligned `c_int`.
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&raw const one).cast::<libc::c_void>(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
            #[cfg(target_os = "linux")]
            {
                let (lvl, opt) = if bind_addr.is_ipv4() {
                    (libc::SOL_IP, libc::IP_TRANSPARENT)
                } else {
                    (libc::SOL_IPV6, 75) // IPV6_TRANSPARENT = 75 on Linux
                };
                if libc::setsockopt(
                    fd,
                    lvl,
                    opt,
                    (&raw const one).cast::<libc::c_void>(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                ) == 0
                {
                    transparent_ok = true;
                }
            }
        }
        let listener = TcpListener::from_std(std_listener)?;
        Ok(Self {
            listener,
            ip_transparent_active: transparent_ok,
        })
    }

    #[inline]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    #[inline]
    pub fn is_ip_transparent(&self) -> bool {
        self.ip_transparent_active
    }

    /// Accepts an incoming kernel TCP stream, configures `TCP_NODELAY`, and recovers the original
    /// destination `(IpAddr, u16)` via `SO_ORIGINAL_DST` (for `REDIRECT`) or `stream.local_addr()` (for `TPROXY`).
    pub async fn accept_transparent(
        &self,
    ) -> io::Result<(tokio::net::TcpStream, SocketAddr, SocketAddr)> {
        let (stream, peer_addr) = self.listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let orig_dst = Self::resolve_original_dst(&stream)?;
        Ok((stream, peer_addr, orig_dst))
    }

    /// Queries Linux netfilter `SO_ORIGINAL_DST` (`80`), falling back to `stream.local_addr()`
    /// (which under `nftables tproxy` already equals the true intercepted WAN destination!).
    pub fn resolve_original_dst(stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
        let local = stream.local_addr()?;
        #[cfg(target_os = "linux")]
        {
            const SO_ORIGINAL_DST: libc::c_int = 80;
            let fd = stream.as_raw_fd();
            if local.is_ipv4() {
                // SAFETY: `sockaddr_in` is a POD struct zero-initialized prior to `getsockopt`.
                let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
                // SAFETY: `fd` is a valid TCP socket and `sin` / `len` are valid stack pointers.
                let rc = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_IP,
                        SO_ORIGINAL_DST,
                        (&raw mut sin).cast::<libc::c_void>(),
                        &raw mut len,
                    )
                };
                if rc == 0 && libc::c_int::from(sin.sin_family) == libc::AF_INET {
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    let cand = SocketAddr::from((ip, port));
                    if cand != local {
                        return Ok(cand);
                    }
                }
            } else {
                // SAFETY: `sockaddr_in6` is a POD struct zero-initialized prior to `getsockopt`.
                let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                // SAFETY: `fd` is a valid IPv6 TCP socket and `sin6` / `len` are valid stack pointers.
                let rc = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_IPV6,
                        SO_ORIGINAL_DST,
                        (&raw mut sin6).cast::<libc::c_void>(),
                        &raw mut len,
                    )
                };
                if rc == 0 && libc::c_int::from(sin6.sin6_family) == libc::AF_INET6 {
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    let cand = SocketAddr::from((ip, port));
                    if cand != local {
                        return Ok(cand);
                    }
                }
            }
        }
        Ok(local)
    }

    /// Renders ready-to-apply OpenWrt / Linux `nftables` `TPROXY` rules (`fw4` compatible)
    /// steering LAN TCP traffic directly into `volok-client`'s kernel TCP socket while keeping
    /// `tun-volok0` available for universal L3 and low-latency UDP traffic.
    pub fn render_openwrt_tproxy_nftables(
        listen_port: u16,
        lan_if: &str,
        tproxy_fwmark: u32,
        tproxy_table: u32,
    ) -> String {
        format!(
            "# OpenWrt fw4 / Linux nftables Kernel TCP TPROXY configuration for Volok v0.5.2 (Routuber.org)\n             ip rule add fwmark 0x{tproxy_fwmark:x} lookup {tproxy_table} priority 95\n             ip route replace local 0.0.0.0/0 dev lo table {tproxy_table}\n             nft add table inet volok_tproxy\n             nft 'add chain inet volok_tproxy prerouting {{ type filter hook prerouting priority mangle; policy accept; }}'\n             nft 'add rule inet volok_tproxy prerouting iifname \"{lan_if}\" ip daddr {{ 10.0.0.0/8, 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} return'\n             nft 'add rule inet volok_tproxy prerouting iifname \"{lan_if}\" meta l4proto tcp tproxy to :{listen_port} meta mark set 0x{tproxy_fwmark:x} accept'"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_isolator_dual_stack_and_tunnelvision_cve_guards() {
        let mut iso = TenantIsolator::new(Ipv4Addr::new(10, 240, 0, 0), 16);
        let ip_a = iso.assign_session_ip(101).unwrap();
        let ip_b = iso.assign_session_ip(102).unwrap();
        assert_eq!(ip_a, Ipv4Addr::new(10, 240, 0, 2));
        assert_eq!(ip_b, Ipv4Addr::new(10, 240, 0, 3));

        // 1. Valid IPv4 WAN packet with exact total_length = 24 -> ALLOWED
        let mut pkt = [0u8; 24];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&24u16.to_be_bytes());
        pkt[12..16].copy_from_slice(&ip_a.octets());
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        assert!(iso.validate_uplink_ipv4(101, &pkt));

        // 2. CVE-2021-3773 cross-client hijack (`10.240.0.2 -> 10.240.0.3`) -> DROPPED!
        pkt[16..20].copy_from_slice(&ip_b.octets());
        assert!(!iso.validate_uplink_ipv4(101, &pkt));
        assert_eq!(iso.dropped_client_to_client_packets, 1);

        // 3. CVE-2019-14899 mismatched IPv4 total_length -> DROPPED!
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        assert!(!iso.validate_uplink_ipv4(101, &pkt));
        assert_eq!(iso.dropped_malformed_len_packets, 1);

        // 4. CVE-2024-3661 TunnelVision policy routing preserves server `/32` route!
        let tv = TunnelVisionGuard::new("tun-volok0", IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
        let rules = tv.render_linux_policy_rules();
        assert_eq!(rules.len(), 4);
        assert!(rules[1].contains("203.0.113.10/32 lookup main"));
        assert!(rules[3].contains("suppress_prefixlength 0"));
    }

    #[test]
    fn live_cascade_relay_zero_knowledge_chain_probe_shield_and_upstream_failover() {
        let exit_sock = BatchUdpSocket::bind("127.0.0.1:0".parse().unwrap(), 524_288).unwrap();
        let exit_addr = exit_sock.local_addr().unwrap();
        let dead_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();

        let tok_hop1 = [0xA1u8; 32];
        let tok_hop2 = [0xB2u8; 32];

        // Hop 2 Relay (e.g. Kazakhstan transit) -> Final Exit
        let mut relay2 = LiveCascadeRelay::new(CascadeRelayConfig {
            next_hops: vec![exit_addr],
            upstream_port_range_span: 1,
            downstream_relay_token: Some(tok_hop2),
            upstream_relay_token: None,
            upstream_flow_quota_hop: true,
            upstream_hop_packet_limit: 4,
            upstream_hop_byte_limit: 8192,
            ..CascadeRelayConfig::default()
        });
        let r2_sock = BatchUdpSocket::bind("127.0.0.1:0".parse().unwrap(), 524_288).unwrap();
        let r2_addr = r2_sock.local_addr().unwrap();

        // Hop 1 Relay (e.g. Moscow entry) -> starts on dead_addr, fails over to r2_addr!
        let mut relay1 = LiveCascadeRelay::new(CascadeRelayConfig {
            next_hops: vec![dead_addr, r2_addr],
            upstream_port_range_span: 1,
            downstream_relay_token: Some(tok_hop1),
            upstream_relay_token: Some(tok_hop2),
            upstream_silence_failover_us: 100_000,
            ..CascadeRelayConfig::default()
        });

        let cli_addr: SocketAddr = "198.51.100.77:54321".parse().unwrap();
        let client_auth = vlk_wire::RelayAuthenticator::new_client_side(&tok_hop1);

        // 1. Unauthorized scanner probe -> blocked silently with 0 packets leaked to relay2/exit!
        let accepted = relay1
            .handle_client_datagram(10_000, 0, cli_addr, &[0xCC; 64])
            .unwrap();
        assert!(!accepted);
        assert_eq!(relay1.blocked_unauthorized_probes, 1);
        assert_eq!(r2_sock.recv_batch(8).unwrap().len(), 0);

        // 2. Send 6 valid directional packets while primary next_hop is dead -> triggers zero-drop failover to r2_addr!
        let secret_e2e_payload = [0x5Au8; 64];
        let mut wrapped = Vec::new();
        for i in 0..6u64 {
            client_auth
                .try_wrap(&secret_e2e_payload, &mut wrapped)
                .unwrap();
            assert!(relay1
                .handle_client_datagram(20_000 + i * 5_000, 0, cli_addr, &wrapped)
                .unwrap());
        }
        // Replay of the exact last packet must be rejected by per-context anti-replay!
        assert!(!relay1
            .handle_client_datagram(55_000, 0, cli_addr, &wrapped)
            .unwrap());

        // Trigger silence failover at t = 200_000 us
        for i in 0..6u64 {
            client_auth
                .try_wrap(&secret_e2e_payload, &mut wrapped)
                .unwrap();
            assert!(relay1
                .handle_client_datagram(200_000 + i * 1_000, 0, cli_addr, &wrapped)
                .unwrap());
        }
        assert_eq!(relay1.upstream_next_hop_failovers, 1);

        // Pump Relay 2 -> Final Exit (verifying Relay 2 also performs autonomous upstream port hops!)
        for (r1_ephem, pkt) in r2_sock.recv_batch(16).unwrap() {
            assert!(relay2
                .handle_client_datagram(210_000, 0, r1_ephem, &pkt)
                .unwrap());
        }
        assert!(relay2.upstream_port_hops >= 1);

        let arrived_at_exit = exit_sock.recv_batch(16).unwrap();
        assert_ne!(arrived_at_exit.len(), 0);
        for (r2_ephem, payload) in &arrived_at_exit {
            assert_eq!(payload.as_slice(), &secret_e2e_payload);
            // Echo downlink reply from Exit -> Relay 2 -> Relay 1 -> Client!
            exit_sock
                .send_batch(&[(*r2_ephem, b"encrypted-downlink-ack-payload-1234")])
                .unwrap();
        }

        for (_, r1_ephem, d_pkt) in relay2.poll_downlink_batches(220_000) {
            r2_sock.send_batch(&[(r1_ephem, d_pkt.as_slice())]).unwrap();
        }
        let to_client = relay1.poll_downlink_batches(225_000);
        assert_ne!(to_client.len(), 0);
        // Reflecting a Downlink envelope back onto Relay 1's Uplink port must be rejected!
        assert!(!relay1
            .handle_client_datagram(226_000, 0, cli_addr, &to_client[0].2)
            .unwrap());
        let unwrapped_down = client_auth.unwrap(&to_client[0].2).unwrap();
        assert_eq!(unwrapped_down, b"encrypted-downlink-ack-payload-1234");
    }

    #[test]
    fn batch_udp_sendmmsg_and_recvmmsg_roundtrip_and_metrics_format() {
        let rx_sock = BatchUdpSocket::bind("127.0.0.1:0".parse().unwrap(), 1_048_576).unwrap();
        let tx_sock = BatchUdpSocket::bind("127.0.0.1:0".parse().unwrap(), 1_048_576).unwrap();
        let dst = rx_sock.local_addr().unwrap();

        let payloads: Vec<Vec<u8>> = (0..16u8)
            .map(|i| vec![0xA0 + i; 300 + (i as usize) * 10])
            .collect();
        let refs: Vec<(SocketAddr, &[u8])> = payloads.iter().map(|p| (dst, p.as_slice())).collect();

        let sent = tx_sock.send_batch(&refs).unwrap();
        assert_eq!(sent, 16);

        let mut in_place_count = 0usize;
        let got_n = rx_sock
            .recv_batch_in_place(32, |_, slice| {
                assert_eq!(slice, payloads[in_place_count].as_slice());
                in_place_count += 1;
            })
            .unwrap();
        assert_eq!(got_n, 16);
        assert_eq!(in_place_count, 16);

        let snap = TelemetrySnapshot {
            goodput_bytes_total: 10_000_000,
            wire_bytes_total: 13_400_000,
            fec_current_k: 48,
            fec_current_m: 11,
            fec_recovered_packets_total: 420,
            gaming_fastlane_recovered_total: 37,
            gaming_duplicates_suppressed_total: 118,
            proactive_port_hops_total: 9,
            sni_rotations_total: 2,
            arq_nack_repairs_total: 19,
            path_rtts_us: vec![(0, false, 42_000), (1, true, 48_000)],
            sizing_max_safe_bytes: 1380,
            buf_pool_used_slots: 12,
            buf_leaked_slots: 0,
            rx_queue_drops_total: 3,
            tx_drop_packets_total: 1,
            relay_auth_failures_total: 7,
        };
        let prom = render_prometheus_metrics(&snap);
        assert!(prom.contains("volok_gaming_fastlane_recovered_total 37"));
        assert!(prom.contains("volok_proactive_port_hops_total 9"));
        assert!(prom.contains("vlk_buf_leaked_slots 0"));
        assert!(prom.contains("volok_rx_queue_drops_total 3"));
        assert!(prom.contains("volok_tx_drop_packets_total 1"));
        assert!(prom.contains("volok_relay_auth_failures_total 7"));

        let scratch_pool = RxScratchPool::new(16, 64);
        let mut stash = Vec::new();
        let mut used = Vec::new();
        for i in 0..24u8 {
            let b = scratch_pool.copy_with_local_stash(&mut stash, &[i; 512]);
            assert_eq!(b.len(), 512);
            used.push(b);
        }
        scratch_pool.recycle_batch(&mut used);
        assert!(scratch_pool.available_buffers() >= 24);
    }
}
