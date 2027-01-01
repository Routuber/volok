#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! C-ABI / JNI embeddable interface (`vlk-ffi`) for **Волок (`volok`)** — engineered by [Routuber.org](https://routuber.org).
//! Enables zero-daemon in-process embedding inside Android `VpnService` (`ParcelFileDescriptor` TUN),
//! iOS `NEPacketTunnelProvider`, and C/C++ router management daemons.

use std::collections::VecDeque;
use std::panic::catch_unwind;
use std::slice;
use thiserror::Error;
use vlk_buf::{PacketPool, SessionQuota};
use vlk_crypto::{SessionCrypto, StaticKeypair};
use vlk_pep::{PepConfig, PepError, SplitTcpProxy};
use vlk_transport::{OutboundDatagram, SessionConfig, TransportError, TransportSession};

#[derive(Debug, Error)]
pub enum FfiEngineError {
    #[error("Split-TCP PEP error: {0}")]
    Pep(#[from] PepError),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
}

pub struct VolokFfiEngine {
    session: TransportSession,
    pep: SplitTcpProxy,
    udp_tx_queue: VecDeque<OutboundDatagram>,
    tun_rx_queue: VecDeque<Vec<u8>>,
}

impl VolokFfiEngine {
    pub fn new_authenticated(
        crypto: SessionCrypto,
        pool_slots: usize,
        max_tcp_flows: usize,
    ) -> Self {
        let pool = PacketPool::new(pool_slots.max(256));
        let quota = SessionQuota::new((pool_slots / 2).max(128));
        let session = TransportSession::new(SessionConfig::default(), pool, quota, crypto);
        let pep = SplitTcpProxy::new(
            PepConfig {
                mtu: 1500,
                max_tcp_flows: max_tcp_flows.max(16),
                ..PepConfig::default()
            },
            0x2027_766C_6B01,
        );
        Self {
            session,
            pep,
            udp_tx_queue: VecDeque::with_capacity(64),
            tun_rx_queue: VecDeque::with_capacity(64),
        }
    }

    pub fn step_all(&mut self, now_us: u64) -> Result<(), FfiEngineError> {
        self.pep.step(now_us, &mut self.session)?;
        for pkt in self.pep.drain_tun_outbound() {
            self.tun_rx_queue.push_back(pkt);
        }
        for d in self.session.poll_transmit(now_us)? {
            self.udp_tx_queue.push_back(d);
        }
        Ok(())
    }
}

/// Generates a 32-byte X25519 private/public keypair into caller-provided C buffers (`0` on success, `-1` on error).
///
/// # Safety
/// `out_priv32` and `out_pub32` must be valid non-null writable pointers to at least 32 bytes each.
#[no_mangle]
pub unsafe extern "C" fn volok_keygen_x25519(out_priv32: *mut u8, out_pub32: *mut u8) -> i32 {
    if out_priv32.is_null() || out_pub32.is_null() {
        return -1;
    }
    let res = catch_unwind(|| match StaticKeypair::generate() {
        Ok(kp) => {
            // SAFETY: Caller guarantees non-null 32-byte writable buffers.
            unsafe {
                slice::from_raw_parts_mut(out_priv32, 32).copy_from_slice(&kp.private);
                slice::from_raw_parts_mut(out_pub32, 32).copy_from_slice(&kp.public);
            }
            0
        }
        Err(_) => -1,
    });
    res.unwrap_or(-1)
}

/// Ingests an IPv4/IPv6 packet read from Android `VpnService` / TUN fd into Volok's Split-TCP + FEC pipeline.
///
/// # Safety
/// `engine` must be a live pointer returned by Volok FFI, and `pkt_ptr` must reference `pkt_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn volok_ffi_ingest_tun(
    engine: *mut VolokFfiEngine,
    now_us: u64,
    pkt_ptr: *const u8,
    pkt_len: usize,
) -> i32 {
    if engine.is_null() || (pkt_ptr.is_null() && pkt_len > 0) {
        return -1;
    }
    // SAFETY: Caller upholds pointer validity for duration of FFI call.
    let eng = unsafe { &mut *engine };
    let pkt = if pkt_len == 0 {
        &[]
    } else {
        // SAFETY: `pkt_ptr` is non-null and valid for `pkt_len` bytes.
        unsafe { slice::from_raw_parts(pkt_ptr, pkt_len) }
    };
    if eng
        .pep
        .ingest_tun_packet(now_us, pkt, &mut eng.session)
        .is_err()
    {
        return -2;
    }
    if eng.step_all(now_us).is_err() {
        return -3;
    }
    0
}

/// Frees a `VolokFfiEngine` instance cleanly.
///
/// # Safety
/// `engine` must be either null or a unique pointer previously boxed by Volok FFI.
#[no_mangle]
pub unsafe extern "C" fn volok_ffi_destroy(engine: *mut VolokFfiEngine) {
    if !engine.is_null() {
        // SAFETY: Takes ownership of Box once and drops cleanly.
        unsafe {
            drop(Box::from_raw(engine));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vlk_crypto::{server_accept_handshake, CipherKind, ClientHandshake};

    #[test]
    fn c_abi_keygen_and_engine_lifecycle_smoke() {
        let mut priv_k = [0u8; 32];
        let mut pub_k = [0u8; 32];
        // SAFETY: Stack arrays are 32-byte writable buffers.
        let rc = unsafe { volok_keygen_x25519(priv_k.as_mut_ptr(), pub_k.as_mut_ptr()) };
        assert_eq!(rc, 0);
        assert_eq!(StaticKeypair::from_private_bytes(priv_k).public, pub_k);

        let srv_kp = StaticKeypair::generate().unwrap();
        let cli_kp = StaticKeypair {
            private: priv_k,
            public: pub_k,
        };
        let (chs, m1) =
            ClientHandshake::start(&cli_kp, &srv_kp.public, CipherKind::optimal_for_host())
                .unwrap();
        let (_, _, m2) = server_accept_handshake(&srv_kp, &m1, None, 77, 1_000).unwrap();
        let ccry = chs.finish(&m2, 77, 2_000).unwrap();

        let boxed = Box::into_raw(Box::new(VolokFfiEngine::new_authenticated(ccry, 512, 32)));
        let dummy_udp_ip = [0x45u8; 40];
        // SAFETY: `boxed` and `dummy_udp_ip` are valid live pointers.
        unsafe {
            assert_eq!(
                volok_ffi_ingest_tun(boxed, 5_000, dummy_udp_ip.as_ptr(), dummy_udp_ip.len()),
                0
            );
            volok_ffi_destroy(boxed);
        }
    }
}
