#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Clean-room `Noise_IK` 1-RTT mutual authentication (`snow`), exact `X25519` public-key derivation,
//! hardware-accelerated AEAD (`AES-256-GCM` / `ChaCha20-Poly1305`), `AES-128-ECB` ShortHeader protection,
//! per-path rotating `path_cid` decorrelation, non-block-aligned modulo-16 length de-correlation,
//! zero-drop epoch key rotation, and stateless `BLAKE2s` retry-cookie DDoS protection.
//!
//! Part of **Волок (`volok`)** — engineered by [Routuber.org](https://routuber.org).

use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, Nonce as AesNonce, Tag as AesTag};
use blake2::{Blake2s256, Digest};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce, Tag as ChaTag};
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use std::net::SocketAddr;
use thiserror::Error;
use vlk_wire::{reconstruct_packet_num, ReplayWindow8192, ShortHeader, SHORT_HEADER_LEN};

pub const AEAD_TAG_LEN: usize = 16;
pub const DEFAULT_REKEY_INTERVAL_US: u64 = 120_000_000; // 2 minutes
pub const DEFAULT_REKEY_PACKETS: u64 = 1 << 24; // 16,777,216 packets
const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Noise handshake failed: {0}")]
    Handshake(String),
    #[error("unauthorized client static public key")]
    UnauthorizedPeer,
    #[error("replay or stale packet rejected (seq={0})")]
    ReplayRejected(u64),
    #[error("AEAD or header-protection authentication failed")]
    AeadAuthFailed,
    #[error("packet too short for header + AEAD tag")]
    PacketTooShort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherKind {
    /// Hardware-accelerated via AES-NI / VAES on x86_64 and ARMv8 Crypto on modern routers.
    Aes256Gcm,
    /// Constant-time SIMD software cipher ideal for MIPS / ARM routers without AES instructions.
    ChaCha20Poly1305,
}

impl CipherKind {
    /// Automatically selects hardware `AES-256-GCM` on `x86_64` (`AES-NI + PCLMULQDQ`) and
    /// `aarch64` (`ARMv8 AES + PMULL` detected at runtime via `AT_HWCAP` or compile-time features),
    /// falling back safely to `ChaCha20-Poly1305` on CPUs without hardware AES.
    pub fn optimal_for_host() -> Self {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            if std::arch::is_x86_feature_detected!("aes")
                && std::arch::is_x86_feature_detected!("pclmulqdq")
            {
                return Self::Aes256Gcm;
            }
        }
        #[cfg(all(target_arch = "aarch64", aes_armv8, polyval_armv8))]
        {
            if cfg!(target_feature = "aes")
                || (std::arch::is_aarch64_feature_detected!("aes")
                    && std::arch::is_aarch64_feature_detected!("pmull"))
            {
                return Self::Aes256Gcm;
            }
        }
        #[cfg(all(
            target_arch = "aarch64",
            not(all(aes_armv8, polyval_armv8)),
            target_feature = "aes"
        ))]
        {
            Self::Aes256Gcm
        }
        #[cfg(not(all(
            target_arch = "aarch64",
            not(all(aes_armv8, polyval_armv8)),
            target_feature = "aes"
        )))]
        {
            Self::ChaCha20Poly1305
        }
    }
}

/// Static X25519 identity keypair for `Noise_IK`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticKeypair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl StaticKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let builder = snow::Builder::new(
            NOISE_PATTERN
                .parse()
                .map_err(|e| CryptoError::Handshake(format!("{e}")))?,
        );
        let kp = builder
            .generate_keypair()
            .map_err(|e| CryptoError::Handshake(format!("{e}")))?;
        let mut private = [0u8; 32];
        let mut public = [0u8; 32];
        private.copy_from_slice(&kp.private);
        public.copy_from_slice(&kp.public);
        Ok(Self { private, public })
    }

    /// Deterministically derives the exact RFC 7748 `X25519` public key from a 32-byte private key.
    pub fn from_private_bytes(private: [u8; 32]) -> Self {
        let public = MontgomeryPoint::mul_base_clamped(private).to_bytes();
        Self { private, public }
    }
}

/// Stateless `BLAKE2s256` Retry-Cookie DDoS shield protecting `X25519` `Noise_IK` handshakes
/// from spoofed-IP UDP floods with `0` per-attempt memory and `< 0.08x` anti-amplification.
pub struct StatelessCookieGuard {
    cur_secret: [u8; 32],
    prev_secret: [u8; 32],
    last_rotate_us: u64,
    window_start_us: u64,
    handshakes_in_window: u32,
    flood_threshold_per_sec: u32,
    pub cookies_issued: u64,
    pub cookies_verified: u64,
    pub flood_drops_saved_dh: u64,
}

impl StatelessCookieGuard {
    pub fn new(flood_threshold_per_sec: u32) -> Self {
        let mut cur_secret = [0u8; 32];
        let mut prev_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut cur_secret);
        rand::thread_rng().fill_bytes(&mut prev_secret);
        Self {
            cur_secret,
            prev_secret,
            last_rotate_us: 0,
            window_start_us: 0,
            handshakes_in_window: 0,
            flood_threshold_per_sec: flood_threshold_per_sec.max(1),
            cookies_issued: 0,
            cookies_verified: 0,
            flood_drops_saved_dh: 0,
        }
    }

    fn compute_mac(secret: &[u8; 32], peer: SocketAddr, dcid: [u8; 8]) -> [u8; 16] {
        let mut h = Blake2s256::new();
        h.update(b"volok-stateless-retry-v1");
        h.update(secret);
        match peer {
            SocketAddr::V4(v4) => {
                h.update([4u8]);
                h.update(v4.ip().octets());
                h.update(v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                h.update([6u8]);
                h.update(v6.ip().octets());
                h.update(v6.port().to_be_bytes());
            }
        }
        h.update(dcid);
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        out
    }

    /// Evaluates an incoming `ClientInitial` BEFORE any `X25519` Diffie-Hellman work.
    pub fn check_or_issue_cookie(
        &mut self,
        now_us: u64,
        peer: SocketAddr,
        dcid: &[u8; 8],
        provided_cookie: Option<&[u8; 16]>,
    ) -> Result<(), [u8; 16]> {
        if now_us.saturating_sub(self.last_rotate_us) >= 120_000_000 {
            self.prev_secret = self.cur_secret;
            rand::thread_rng().fill_bytes(&mut self.cur_secret);
            self.last_rotate_us = now_us;
        }
        if now_us.saturating_sub(self.window_start_us) >= 1_000_000 {
            self.window_start_us = now_us;
            self.handshakes_in_window = 0;
        }
        self.handshakes_in_window = self.handshakes_in_window.saturating_add(1);

        if let Some(c) = provided_cookie {
            let cur = Self::compute_mac(&self.cur_secret, peer, *dcid);
            let prev = Self::compute_mac(&self.prev_secret, peer, *dcid);
            if constant_time_eq_16(c, &cur) || constant_time_eq_16(c, &prev) {
                self.cookies_verified += 1;
                return Ok(());
            }
        }

        if self.handshakes_in_window <= self.flood_threshold_per_sec && provided_cookie.is_none() {
            return Ok(());
        }

        self.cookies_issued += 1;
        self.flood_drops_saved_dh += 1;
        Err(Self::compute_mac(&self.cur_secret, peer, *dcid))
    }
}

#[inline]
fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

enum DirectionalCipher {
    Aes {
        cipher: Box<Aes256Gcm>,
        iv_salt: [u8; 4],
    },
    ChaCha {
        cipher: Box<ChaCha20Poly1305>,
        iv_salt: [u8; 4],
    },
}

impl DirectionalCipher {
    fn from_secret(kind: CipherKind, secret: &[u8; 32], label: &[u8]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"volok-routuber-aead-v1"), secret);
        let mut okm = [0u8; 36];
        let _ = hk.expand(label, &mut okm);
        let mut key = [0u8; 32];
        let mut iv_salt = [0u8; 4];
        key.copy_from_slice(&okm[..32]);
        iv_salt.copy_from_slice(&okm[32..36]);

        match kind {
            CipherKind::Aes256Gcm => Self::Aes {
                cipher: Box::new(Aes256Gcm::new((&key).into())),
                iv_salt,
            },
            CipherKind::ChaCha20Poly1305 => Self::ChaCha {
                cipher: Box::new(ChaCha20Poly1305::new((&key).into())),
                iv_salt,
            },
        }
    }

    #[inline]
    fn make_nonce(iv_salt: [u8; 4], packet_num: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&iv_salt);
        nonce[4..12].copy_from_slice(&packet_num.to_be_bytes());
        nonce
    }

    fn encrypt_in_place(&self, packet_num: u64, aad: &[u8], buf: &mut [u8]) -> [u8; AEAD_TAG_LEN] {
        let mut out = [0u8; AEAD_TAG_LEN];
        match self {
            Self::Aes { cipher, iv_salt } => {
                let n = Self::make_nonce(*iv_salt, packet_num);
                if let Ok(tag) =
                    cipher.encrypt_in_place_detached(AesNonce::from_slice(&n), aad, buf)
                {
                    out.copy_from_slice(&tag);
                }
            }
            Self::ChaCha { cipher, iv_salt } => {
                let n = Self::make_nonce(*iv_salt, packet_num);
                if let Ok(tag) =
                    cipher.encrypt_in_place_detached(ChaNonce::from_slice(&n), aad, buf)
                {
                    out.copy_from_slice(&tag);
                }
            }
        }
        out
    }

    fn decrypt_in_place(
        &self,
        packet_num: u64,
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), CryptoError> {
        match self {
            Self::Aes { cipher, iv_salt } => {
                let n = Self::make_nonce(*iv_salt, packet_num);
                cipher
                    .decrypt_in_place_detached(
                        AesNonce::from_slice(&n),
                        aad,
                        buf,
                        AesTag::from_slice(tag),
                    )
                    .map_err(|_| CryptoError::AeadAuthFailed)
            }
            Self::ChaCha { cipher, iv_salt } => {
                let n = Self::make_nonce(*iv_salt, packet_num);
                cipher
                    .decrypt_in_place_detached(
                        ChaNonce::from_slice(&n),
                        aad,
                        buf,
                        ChaTag::from_slice(tag),
                    )
                    .map_err(|_| CryptoError::AeadAuthFailed)
            }
        }
    }
}

fn build_noise_prologue(pq_psk: Option<&[u8; 32]>) -> Vec<u8> {
    if let Some(psk) = pq_psk {
        let mut hasher = Blake2s256::new();
        hasher.update(b"volok-pq-hndl-prologue-v04");
        hasher.update(psk);
        let commit = hasher.finalize();
        let mut out = Vec::with_capacity(17 + 32);
        out.extend_from_slice(b"volok-routuber-v2");
        out.extend_from_slice(&commit);
        out
    } else {
        b"volok-routuber-v2".to_vec()
    }
}

fn derive_master_secret_with_optional_pq_psk(
    handshake_hash: &[u8],
    pq_psk: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut master = [0u8; 32];
    if let Some(psk) = pq_psk {
        let mut ikm = Vec::with_capacity(handshake_hash.len() + 32);
        ikm.extend_from_slice(handshake_hash);
        ikm.extend_from_slice(psk);
        let hk = Hkdf::<Sha256>::new(Some(b"volok-noise-ik-pq-hndl-v04"), &ikm);
        let _ = hk.expand(b"master-secret", &mut master);
    } else {
        let hk = Hkdf::<Sha256>::new(Some(b"volok-noise-ik-split"), handshake_hash);
        let _ = hk.expand(b"master-secret", &mut master);
    }
    master
}

/// Client-side 1-RTT `Noise_IK` handshake initiator with optional 256-bit Post-Quantum Pre-Shared Key
/// (`PQ-PSK`) Harvest-Now-Decrypt-Later resistance (`0` extra wire bytes!).
pub struct ClientHandshake {
    state: snow::HandshakeState,
    cipher_kind: CipherKind,
    pq_psk: Option<[u8; 32]>,
}

impl ClientHandshake {
    pub fn start(
        client_keys: &StaticKeypair,
        server_pub: &[u8; 32],
        cipher_kind: CipherKind,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        Self::start_with_psk(client_keys, server_pub, cipher_kind, None)
    }

    /// Initiates a 1-RTT `Noise_IK` handshake bound to an optional 256-bit `pq_psk`.
    pub fn start_with_psk(
        client_keys: &StaticKeypair,
        server_pub: &[u8; 32],
        cipher_kind: CipherKind,
        pq_psk: Option<[u8; 32]>,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let prologue = build_noise_prologue(pq_psk.as_ref());
        let builder = snow::Builder::new(
            NOISE_PATTERN
                .parse()
                .map_err(|e| CryptoError::Handshake(format!("{e}")))?,
        );
        let mut state = builder
            .local_private_key(&client_keys.private)
            .remote_public_key(server_pub)
            .prologue(&prologue)
            .build_initiator()
            .map_err(|e| CryptoError::Handshake(format!("{e}")))?;

        let mut msg1 = vec![0u8; 256];
        let payload = [match cipher_kind {
            CipherKind::Aes256Gcm => 1u8,
            CipherKind::ChaCha20Poly1305 => 2u8,
        }];
        let len = state
            .write_message(&payload, &mut msg1)
            .map_err(|e| CryptoError::Handshake(format!("{e}")))?;
        msg1.truncate(len);
        Ok((
            Self {
                state,
                cipher_kind,
                pq_psk,
            },
            msg1,
        ))
    }

    pub fn finish(
        mut self,
        server_msg: &[u8],
        session_id: u32,
        now_us: u64,
    ) -> Result<SessionCrypto, CryptoError> {
        let mut payload = [0u8; 64];
        let _ = self
            .state
            .read_message(server_msg, &mut payload)
            .map_err(|e| CryptoError::Handshake(format!("{e}")))?;
        let h = self.state.get_handshake_hash();
        let master = derive_master_secret_with_optional_pq_psk(h, self.pq_psk.as_ref());

        Ok(SessionCrypto::new(
            session_id,
            true,
            self.cipher_kind,
            master,
            now_us,
        ))
    }
}

/// Server-side 1-RTT `Noise_IK` responder.
pub fn server_accept_handshake(
    server_keys: &StaticKeypair,
    client_msg: &[u8],
    allowed_clients: Option<&[[u8; 32]]>,
    assigned_session_id: u32,
    now_us: u64,
) -> Result<(SessionCrypto, [u8; 32], Vec<u8>), CryptoError> {
    server_accept_handshake_with_psk(
        server_keys,
        client_msg,
        allowed_clients,
        None,
        assigned_session_id,
        now_us,
    )
}

/// Server-side 1-RTT `Noise_IK` responder with optional 256-bit Post-Quantum `pq_psk` binding.
pub fn server_accept_handshake_with_psk(
    server_keys: &StaticKeypair,
    client_msg: &[u8],
    allowed_clients: Option<&[[u8; 32]]>,
    pq_psk: Option<&[u8; 32]>,
    assigned_session_id: u32,
    now_us: u64,
) -> Result<(SessionCrypto, [u8; 32], Vec<u8>), CryptoError> {
    let prologue = build_noise_prologue(pq_psk);
    let builder = snow::Builder::new(
        NOISE_PATTERN
            .parse()
            .map_err(|e| CryptoError::Handshake(format!("{e}")))?,
    );
    let mut state = builder
        .local_private_key(&server_keys.private)
        .prologue(&prologue)
        .build_responder()
        .map_err(|e| CryptoError::Handshake(format!("{e}")))?;

    let mut req_payload = [0u8; 64];
    let plen = state
        .read_message(client_msg, &mut req_payload)
        .map_err(|e| CryptoError::Handshake(format!("{e}")))?;

    let remote_raw = state
        .get_remote_static()
        .ok_or_else(|| CryptoError::Handshake("missing client static key".into()))?;
    let mut client_pub = [0u8; 32];
    client_pub.copy_from_slice(remote_raw);

    if let Some(allow) = allowed_clients {
        if !allow.contains(&client_pub) {
            return Err(CryptoError::UnauthorizedPeer);
        }
    }

    let cipher_kind = if plen >= 1 && req_payload[0] == 1 {
        CipherKind::Aes256Gcm
    } else {
        CipherKind::ChaCha20Poly1305
    };

    let mut resp = vec![0u8; 256];
    let rlen = state
        .write_message(&assigned_session_id.to_be_bytes(), &mut resp)
        .map_err(|e| CryptoError::Handshake(format!("{e}")))?;
    resp.truncate(rlen);

    let h = state.get_handshake_hash();
    let master = derive_master_secret_with_optional_pq_psk(h, pq_psk);

    let session = SessionCrypto::new(assigned_session_id, false, cipher_kind, master, now_us);
    Ok((session, client_pub, resp))
}

/// Active AEAD session with `AES-128-ECB` ShortHeader protection, per-path decorrelated `path_cids`,
/// optional non-block-aligned modulo-16 length de-correlation, and zero-drop epoch key rotation.
pub struct SessionCrypto {
    session_id: u32,
    is_initiator: bool,
    cipher_kind: CipherKind,
    epoch: u32,
    epoch_secret: [u8; 32],
    tx_cipher: DirectionalCipher,
    rx_cipher: DirectionalCipher,
    tx_hp: Aes128,
    rx_hp: Aes128,
    path_cids: [u32; 8],
    prev_path_cids: [u32; 8],
    prev_rx_cipher: Option<(u8, DirectionalCipher)>,
    next_rx_cipher: Option<(u8, DirectionalCipher, [u8; 32], u32)>,
    next_packet_num: u64,
    epoch_packets_sent: u64,
    epoch_started_us: u64,
    rekey_interval_us: u64,
    rekey_packets_limit: u64,
    rekey_count: u64,
    avoid_mod16_lengths: bool,
    replay: ReplayWindow8192,
}

impl SessionCrypto {
    pub fn new(
        session_id: u32,
        is_initiator: bool,
        cipher_kind: CipherKind,
        initial_secret: [u8; 32],
        now_us: u64,
    ) -> Self {
        let (tx_label, rx_label) = Self::labels(is_initiator);
        let (tx_hp_label, rx_hp_label) = if is_initiator {
            (b"c2s-hp".as_slice(), b"s2c-hp".as_slice())
        } else {
            (b"s2c-hp".as_slice(), b"c2s-hp".as_slice())
        };

        let hk = Hkdf::<Sha256>::new(Some(b"volok-hp-v2"), &initial_secret);
        let mut tx_hp_k = [0u8; 16];
        let mut rx_hp_k = [0u8; 16];
        let _ = hk.expand(tx_hp_label, &mut tx_hp_k);
        let _ = hk.expand(rx_hp_label, &mut rx_hp_k);

        let tx_cipher = DirectionalCipher::from_secret(cipher_kind, &initial_secret, tx_label);
        let rx_cipher = DirectionalCipher::from_secret(cipher_kind, &initial_secret, rx_label);
        let next_secret = Self::ratchet_secret(&initial_secret, 1);
        let next_rx = DirectionalCipher::from_secret(cipher_kind, &next_secret, rx_label);
        let path_cids = Self::derive_path_cids(&initial_secret, session_id);

        Self {
            session_id,
            is_initiator,
            cipher_kind,
            epoch: 0,
            epoch_secret: initial_secret,
            tx_cipher,
            rx_cipher,
            tx_hp: Aes128::new((&tx_hp_k).into()),
            rx_hp: Aes128::new((&rx_hp_k).into()),
            path_cids,
            prev_path_cids: path_cids,
            prev_rx_cipher: None,
            next_rx_cipher: Some((1, next_rx, next_secret, 1)),
            next_packet_num: 1,
            epoch_packets_sent: 0,
            epoch_started_us: now_us,
            rekey_interval_us: DEFAULT_REKEY_INTERVAL_US,
            rekey_packets_limit: DEFAULT_REKEY_PACKETS,
            rekey_count: 0,
            avoid_mod16_lengths: false,
            replay: ReplayWindow8192::new(),
        }
    }

    /// Enables non-aligned block anti-modulo-16 length de-correlation (`len % 16 != 0`)
    /// by appending `1..3` inner `0x00` `Frame::Padding` bytes whenever an outer datagram would land on `16*k`.
    #[inline]
    pub fn set_avoid_mod16_lengths(&mut self, enable: bool) {
        self.avoid_mod16_lengths = enable;
    }

    fn derive_path_cids(secret: &[u8; 32], session_id: u32) -> [u32; 8] {
        let hk = Hkdf::<Sha256>::new(Some(&session_id.to_be_bytes()), secret);
        let mut raw = [0u8; 32];
        let _ = hk.expand(b"volok-per-path-cids", &mut raw);
        let mut out = [0u32; 8];
        for (i, slot) in out.iter_mut().enumerate() {
            let v =
                u32::from_be_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]]);
            *slot = if v == 0 {
                session_id ^ ((i as u32) + 1)
            } else {
                v
            };
        }
        out
    }

    #[inline]
    pub fn active_path_cids(&self) -> &[u32; 8] {
        &self.path_cids
    }

    #[inline]
    pub fn previous_path_cids(&self) -> &[u32; 8] {
        &self.prev_path_cids
    }

    /// Pre-computes the 8 per-path CIDs for `epoch + 1` so `volok-server` can pre-index them
    /// in `cid_to_session` and accept the very first rekeyed packet across any intermediate relay!
    #[inline]
    pub fn next_path_cids(&self) -> Option<[u32; 8]> {
        self.next_rx_cipher
            .as_ref()
            .map(|(_, _, next_secret, _)| Self::derive_path_cids(next_secret, self.session_id))
    }

    pub fn set_rekey_policy(&mut self, interval_us: u64, max_packets: u64) {
        self.rekey_interval_us = interval_us.max(100_000);
        self.rekey_packets_limit = max_packets.max(16);
    }

    #[inline]
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    #[inline]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    #[inline]
    pub fn rekey_count(&self) -> u64 {
        self.rekey_count
    }

    #[inline]
    pub fn last_sealed_packet_num(&self) -> u64 {
        self.next_packet_num.saturating_sub(1)
    }

    #[inline]
    pub fn recent_ack_bitmap_64(&self) -> u64 {
        self.replay.recent_bitmap_64()
    }

    #[inline]
    pub fn recent_ack_ranges(&self, max_ranges: usize, scan_depth: u64) -> Vec<(u64, u64)> {
        self.replay.recent_ack_ranges(max_ranges, scan_depth)
    }

    #[inline]
    pub fn cipher_kind(&self) -> CipherKind {
        self.cipher_kind
    }

    fn labels(is_initiator: bool) -> (&'static [u8], &'static [u8]) {
        if is_initiator {
            (b"c2s-data", b"s2c-data")
        } else {
            (b"s2c-data", b"c2s-data")
        }
    }

    fn ratchet_secret(cur: &[u8; 32], next_epoch: u32) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(&next_epoch.to_be_bytes()), cur);
        let mut out = [0u8; 32];
        let _ = hk.expand(b"volok-epoch-ratchet", &mut out);
        out
    }

    /// Advances symmetric keys AND rotates all 8 per-path wire CIDs to `epoch + 1`.
    pub fn rotate_keys(&mut self, now_us: u64) -> u32 {
        let old_phase = (self.epoch & 0x03) as u8;
        let next_epoch = self.epoch.wrapping_add(1);
        let next_secret = Self::ratchet_secret(&self.epoch_secret, next_epoch);
        let (tx_label, rx_label) = Self::labels(self.is_initiator);

        let new_tx = DirectionalCipher::from_secret(self.cipher_kind, &next_secret, tx_label);
        let new_rx = DirectionalCipher::from_secret(self.cipher_kind, &next_secret, rx_label);
        let old_rx = std::mem::replace(&mut self.rx_cipher, new_rx);
        self.tx_cipher = new_tx;
        self.prev_rx_cipher = Some((old_phase, old_rx));

        self.prev_path_cids = self.path_cids;
        self.path_cids = Self::derive_path_cids(&next_secret, self.session_id);

        let future_epoch = next_epoch.wrapping_add(1);
        let future_secret = Self::ratchet_secret(&next_secret, future_epoch);
        let future_rx = DirectionalCipher::from_secret(self.cipher_kind, &future_secret, rx_label);
        self.next_rx_cipher = Some((
            (future_epoch & 0x03) as u8,
            future_rx,
            future_secret,
            future_epoch,
        ));

        self.epoch = next_epoch;
        self.epoch_secret = next_secret;
        self.epoch_packets_sent = 0;
        self.epoch_started_us = now_us;
        self.rekey_count += 1;
        self.epoch
    }

    #[inline]
    pub fn needs_rekey(&self, now_us: u64) -> bool {
        self.epoch_packets_sent >= self.rekey_packets_limit
            || now_us.saturating_sub(self.epoch_started_us) >= self.rekey_interval_us
    }

    /// Zero-allocation in-place packet sealer for a specific `path_id` (`0..8`),
    /// writing `9B Masked ShortHeader + Ciphertext + 16B Tag` into `out`.
    pub fn seal_packet_into_for_path(
        &mut self,
        now_us: u64,
        path_id: u8,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) {
        if self.needs_rekey(now_us) {
            self.rotate_keys(now_us);
        }
        let pkt_num = self.next_packet_num;
        self.next_packet_num += 1;
        self.epoch_packets_sent += 1;

        let path_cid = self.path_cids[(path_id as usize) & 7];
        let hdr = ShortHeader {
            key_phase: (self.epoch & 0x03) as u8,
            spin_bit: (pkt_num & 1) != 0,
            path_cid,
            truncated_pn: pkt_num as u32,
        };
        let aad = hdr.encode_unmasked();

        let base_wire = SHORT_HEADER_LEN + plaintext.len() + AEAD_TAG_LEN;
        let extra_pad = if self.avoid_mod16_lengths && base_wire.is_multiple_of(16) {
            1 + ((pkt_num as usize) % 3)
        } else {
            0
        };
        let plain_total = plaintext.len() + extra_pad;

        out.clear();
        out.reserve(SHORT_HEADER_LEN + plain_total + AEAD_TAG_LEN);
        out.extend_from_slice(&aad);
        out.extend_from_slice(plaintext);
        if extra_pad > 0 {
            out.resize(SHORT_HEADER_LEN + plain_total, 0x00); // Valid `Frame::Padding`
        }
        let tag = self.tx_cipher.encrypt_in_place(
            pkt_num,
            &aad,
            &mut out[SHORT_HEADER_LEN..SHORT_HEADER_LEN + plain_total],
        );
        out.extend_from_slice(&tag);

        let mut mask = aes::Block::default();
        mask.copy_from_slice(&tag);
        self.tx_hp.encrypt_block(&mut mask);
        out[0] ^= mask[0];
        out[5] ^= mask[1];
        out[6] ^= mask[2];
        out[7] ^= mask[3];
        out[8] ^= mask[4];
    }

    #[inline]
    pub fn seal_packet_into(&mut self, now_us: u64, plaintext: &[u8], out: &mut Vec<u8>) {
        self.seal_packet_into_for_path(now_us, 0, plaintext, out);
    }

    #[inline]
    pub fn seal_packet_for_path(&mut self, now_us: u64, path_id: u8, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(SHORT_HEADER_LEN + plaintext.len() + AEAD_TAG_LEN + 4);
        self.seal_packet_into_for_path(now_us, path_id, plaintext, &mut out);
        out
    }

    #[inline]
    pub fn seal_packet(&mut self, now_us: u64, plaintext: &[u8]) -> Vec<u8> {
        self.seal_packet_for_path(now_us, 0, plaintext)
    }

    /// Zero-allocation in-place Header-Protection remover, 2048-window replay guard, and AEAD decrypter.
    pub fn open_packet_in_place<'a>(
        &mut self,
        now_us: u64,
        wire_buf: &'a mut [u8],
    ) -> Result<(u64, &'a [u8]), CryptoError> {
        if wire_buf.len() < SHORT_HEADER_LEN + AEAD_TAG_LEN {
            return Err(CryptoError::PacketTooShort);
        }
        let ct_end = wire_buf.len() - AEAD_TAG_LEN;
        let mut tag = [0u8; AEAD_TAG_LEN];
        tag.copy_from_slice(&wire_buf[ct_end..]);

        let mut mask = aes::Block::default();
        mask.copy_from_slice(&tag);
        self.rx_hp.encrypt_block(&mut mask);

        let mut aad = [0u8; SHORT_HEADER_LEN];
        aad.copy_from_slice(&wire_buf[..SHORT_HEADER_LEN]);
        aad[0] ^= mask[0];
        aad[5] ^= mask[1];
        aad[6] ^= mask[2];
        aad[7] ^= mask[3];
        aad[8] ^= mask[4];

        let hdr = ShortHeader::decode_unmasked(&aad).map_err(|_| CryptoError::AeadAuthFailed)?;
        let full_pn = reconstruct_packet_num(self.replay.highest().unwrap_or(0), hdr.truncated_pn);
        if !self.replay.check(full_pn) {
            return Err(CryptoError::ReplayRejected(full_pn));
        }

        let body = &mut wire_buf[SHORT_HEADER_LEN..ct_end];
        let cur_phase = (self.epoch & 0x03) as u8;
        let mut should_rotate = false;

        if hdr.key_phase == cur_phase {
            self.rx_cipher.decrypt_in_place(full_pn, &aad, body, &tag)?;
        } else if let Some((prev_phase, ref prev_cipher)) = self.prev_rx_cipher.as_ref() {
            if hdr.key_phase == *prev_phase {
                prev_cipher.decrypt_in_place(full_pn, &aad, body, &tag)?;
            } else if let Some((np, ref next_cipher, _, _)) = self.next_rx_cipher.as_ref() {
                if *np == hdr.key_phase {
                    next_cipher.decrypt_in_place(full_pn, &aad, body, &tag)?;
                    should_rotate = true;
                } else {
                    return Err(CryptoError::AeadAuthFailed);
                }
            } else {
                return Err(CryptoError::AeadAuthFailed);
            }
        } else if let Some((np, ref next_cipher, _, _)) = self.next_rx_cipher.as_ref() {
            if *np == hdr.key_phase {
                next_cipher.decrypt_in_place(full_pn, &aad, body, &tag)?;
                should_rotate = true;
            } else {
                return Err(CryptoError::AeadAuthFailed);
            }
        } else {
            return Err(CryptoError::AeadAuthFailed);
        }

        if should_rotate {
            self.rotate_keys(now_us);
        }

        if !self.replay.accept(full_pn) {
            return Err(CryptoError::ReplayRejected(full_pn));
        }
        Ok((full_pn, &wire_buf[SHORT_HEADER_LEN..ct_end]))
    }

    #[inline]
    pub fn open_packet(
        &mut self,
        now_us: u64,
        wire_pkt: &[u8],
    ) -> Result<(u64, Vec<u8>), CryptoError> {
        let mut copy = wire_pkt.to_vec();
        let (pn, plain) = self.open_packet_in_place(now_us, &mut copy)?;
        Ok((pn, plain.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_quantum_psk_hndl_binding_rejects_mismatch_with_zero_wire_bloat() {
        let srv_keys = StaticKeypair::generate().unwrap();
        let cli_keys = StaticKeypair::generate().unwrap();
        let psk = [0x9Du8; 32];
        let wrong_psk = [0x9Eu8; 32];

        let (_, baseline_m1) =
            ClientHandshake::start(&cli_keys, &srv_keys.public, CipherKind::Aes256Gcm).unwrap();
        let (chs_pq, pq_m1) = ClientHandshake::start_with_psk(
            &cli_keys,
            &srv_keys.public,
            CipherKind::Aes256Gcm,
            Some(psk),
        )
        .unwrap();

        // Zero wire bloat: Msg 1 byte length is identical!
        assert_eq!(baseline_m1.len(), pq_m1.len());

        // Missing or wrong PQ-PSK fails Noise_IK Msg 1 authentication on the server (`0` bytes replied)!
        assert!(server_accept_handshake(&srv_keys, &pq_m1, None, 1, 1000).is_err());
        assert!(server_accept_handshake_with_psk(
            &srv_keys,
            &pq_m1,
            None,
            Some(&wrong_psk),
            1,
            1000
        )
        .is_err());

        // Matching PQ-PSK succeeds and derives quantum-resistant symmetric session keys!
        let (mut scry, _, m2) =
            server_accept_handshake_with_psk(&srv_keys, &pq_m1, None, Some(&psk), 77, 1000)
                .unwrap();
        let mut ccry = chs_pq.finish(&m2, 77, 2000).unwrap();
        let wire = ccry.seal_packet_for_path(3000, 1, b"pq-protected-frame");
        let (_, plain) = scry.open_packet(3100, &wire).unwrap();
        assert_eq!(plain, b"pq-protected-frame");
    }

    #[test]
    fn x25519_from_private_bytes_matches_snow_keypair_bit_for_bit() {
        for _ in 0..16 {
            let kp = StaticKeypair::generate().unwrap();
            let derived = StaticKeypair::from_private_bytes(kp.private);
            assert_eq!(derived.public, kp.public);
        }
    }

    #[test]
    fn stateless_cookie_guard_blocks_flood_without_dh_and_accepts_echoed_cookie() {
        let mut guard = StatelessCookieGuard::new(5);
        let legit_peer: SocketAddr = "198.51.100.7:54321".parse().unwrap();
        let dcid = [0xAA; 8];

        for i in 0..5 {
            let p: SocketAddr = format!("203.0.113.{i}:1000").parse().unwrap();
            assert!(guard.check_or_issue_cookie(10_000, p, &dcid, None).is_ok());
        }

        let cookie = guard
            .check_or_issue_cookie(10_500, legit_peer, &dcid, None)
            .expect_err("expected retry cookie under flood");

        let spoof: SocketAddr = "198.51.100.8:54321".parse().unwrap();
        assert!(guard
            .check_or_issue_cookie(11_000, spoof, &dcid, Some(&cookie))
            .is_err());

        assert!(guard
            .check_or_issue_cookie(11_500, legit_peer, &dcid, Some(&cookie))
            .is_ok());
        assert_eq!(guard.cookies_verified, 1);
    }

    #[test]
    fn noise_ik_header_protection_mod16_decorrelation_and_zero_drop_rekey() {
        let server_kp = StaticKeypair::generate().unwrap();
        let client_kp = StaticKeypair::generate().unwrap();

        let (c_hs, msg1) = ClientHandshake::start(
            &client_kp,
            &server_kp.public,
            CipherKind::optimal_for_host(),
        )
        .unwrap();
        let (mut srv, _, msg2) =
            server_accept_handshake(&server_kp, &msg1, None, 0x1122_3344, 1_000).unwrap();
        let mut cli = c_hs.finish(&msg2, 0x1122_3344, 2_000).unwrap();

        cli.set_avoid_mod16_lengths(true);
        cli.set_rekey_policy(120_000_000, 16);
        srv.set_rekey_policy(120_000_000, 16);

        // Plaintext length 7 + 9B hdr + 16B tag = 32 (multiple of 16!) -> must auto-pad away from mod 16!
        let mut payload = Vec::new();
        vlk_wire::Frame::IpPacket {
            data: vec![0x77; 4],
        }
        .encode_into(&mut payload);
        assert_eq!((SHORT_HEADER_LEN + payload.len() + AEAD_TAG_LEN) % 16, 0);

        for i in 0..40u64 {
            let wire = cli.seal_packet(10_000 + i * 100, &payload);
            assert_ne!(wire.len() % 16, 0);
            let (_, dec) = srv.open_packet(10_000 + i * 100, &wire).unwrap();
            let frames = vlk_wire::Frame::decode_all(&dec).unwrap();
            assert!(matches!(
                frames.first(),
                Some(vlk_wire::Frame::IpPacket { .. })
            ));
        }
        assert!(cli.epoch() >= 2);
    }
}
