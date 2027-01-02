#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Clean-room wire framing & RFC 9001 / STUN / TLV Wire Framing framing for **Волок (`volok`)** — engineered by [Routuber.org](https://routuber.org):
//! - **Mode 1 (`WireProfile::QuicV1Rfc9001`)**: Cryptographically authentic RFC 9000 / RFC 9001 QUIC v1
//!   Initial & Retry packets (`AES-128-GCM` + `AES-128-ECB` Header Protection) carrying a genuine TLS 1.3
//!   `ClientHello` (`ALPN = "h3"`, **24-domain rotating multi-CDN Multi-CDN SNI pool**, randomized `1200..=1248 B`
//!   datagram sizing to avoid `1452 B` fingerprinting and survive mobile GTP `1260 B` limits).
//! - **Mode 2 (`WireProfile::UniformEntropy`)**: Pure uniform-entropy obfuscation keyed by `server_public_key`
//!   (`Shannon entropy > 7.95 bits/byte`, non-multiple-of-16 length jitter defeating `32 + 16k` 16-byte-block
//!   classifiers, `1..=5` calibration train packets, `0` bytes replied to active probers).
//! - **Mode 3 (`WireProfile::WebRtcStunDtls`)**: Real-time media framing pairing an authentic RFC 5389 STUN
//!   Binding Request (`0x2112A442` magic + IEEE 802.3 CRC-32 `FINGERPRINT` XOR `0x5354554E`) with a keyed
//!   DTLS 1.2 `0x16 0xFE 0xFD` ClientHello envelope for mobile WebRTC/voice/game UDP survival.
//! - **TLV Pre-Flight CPS Compiler (`compile_cps_signature`)**: Clean-room tag compiler (`<b 0x...>`,
//!   `<r N>`, `<rc N>`, `<rd N>`, `<t>`) for hot-swappable per-ISP UDP pre-flight calibrations (`I1..I5`).
//! - **TCP-443 TLS 1.3 Record Fallback (`TcpRecordFramer`)**: Wraps datagrams inside TLS 1.3 `ApplicationData`
//!   (`0x17 0x03 0x03 <u16 len>`) records when an ISP blocks 100% of UDP.
//! - **Zero-Wait Competitive UDP Gaming Frames (`GamingData` `0x0B` + `GamingParity` `0x0C`)**: `0.00 ms`
//!   immediate systematic dispatch + trailing sliding-window XOR micro-parity.

use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Nonce as Aes128Nonce, Tag as Aes128Tag};
use blake2::{Blake2s256, Digest};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// Minimum RFC 9000 §14.1 QUIC Initial datagram size (`1200 B`).
pub const QUIC_INITIAL_MIN_LEN: usize = 1200;
/// Maximum compact QUIC Initial datagram size (`1248 B` — survives carrier GTP/CLAT `1260 B` and avoids `1452 B` fingerprinting).
pub const QUIC_INITIAL_MAX_COMPACT_LEN: usize = 1248;
/// Compact 1-RTT Short-header length: `1B` masked flags + `4B` rotating `path_cid` + `4B` masked truncated PN = `9 B`.
pub const SHORT_HEADER_LEN: usize = 9;

/// Exact RFC 9001 §5.2 QUIC Version 1 Initial Salt (`38762cf7f55934b34d179ae6a4c80cadccbb7f0a`).
pub const RFC9001_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Multi-ASN / Multi-CDN rotating Multi-CDN SNI pool (24 diverse global infrastructure & CDN endpoints,
/// intentionally excluding blocked domains like `www.google.com`, `www.youtube.com`, or `www.facebook.com`).
pub const DEFAULT_CDN_SNI_POOL: [&str; 24] = [
    "a248.e.akamai.net",
    "e10499.dsce9.akamaiedge.net",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "dl.fedoraproject.org",
    "deb.debian.org",
    "archive.ubuntu.com",
    "static.rust-lang.org",
    "index.crates.io",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "repo.maven.apache.org",
    "downloads.apache.org",
    "mirrors.kernel.org",
    "ftp.iana.org",
    "time.akamai.com",
    "ocsp.digicert.com",
    "crl3.digicert.com",
    "ocsp.sectigo.com",
    "s.symcb.com",
    "ajax.aspnetcdn.com",
    "msedge.b.tlu.dl.delivery.mp.microsoft.com",
    "swcdn.apple.com",
];

/// Picks a deterministic yet decorrelated SNI per `(path_id, hop_generation)` from `custom_pool` (if non-empty)
/// or `DEFAULT_CDN_SNI_POOL` so each multipath socket presents an independent multi-CDN SNI and hops away in `<300ms` if cut.
pub fn select_rotating_sni(path_id: u8, hop_generation: u32, custom_pool: &[String]) -> &str {
    let mix = (usize::from(path_id).wrapping_mul(7))
        .wrapping_add((hop_generation as usize).wrapping_mul(5));
    if !custom_pool.is_empty() {
        return custom_pool[mix % custom_pool.len()].as_str();
    }
    DEFAULT_CDN_SNI_POOL[mix % DEFAULT_CDN_SNI_POOL.len()]
}

/// Computes a non-multiple-of-16 compact QUIC Initial datagram target size in `[1200 ..= 1248] B`.
#[inline]
pub fn randomized_quic_initial_len(seed: u64) -> usize {
    let mut len = QUIC_INITIAL_MIN_LEN + ((seed as usize) % 49);
    if len.is_multiple_of(16) {
        len = if len + 3 <= QUIC_INITIAL_MAX_COMPACT_LEN {
            len + 3
        } else {
            len - 3
        };
    }
    len
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WireProfile {
    /// Standard RFC 9001 encrypted QUIC v1 Initial (`AES-128-GCM` + `AES-128-ECB` HP + rotating Multi-CDN SNI).
    #[default]
    QuicV1Rfc9001,
    /// Pure uniform-entropy envelope keyed by `server_public_key` + non-mod-16 sizing + calibration train.
    UniformEntropy,
    /// WebRTC / Discord / Game P2P framing: authentic RFC 5389 STUN Binding Request + keyed DTLS 1.2 ClientHello.
    WebRtcStunDtls,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("packet truncated: needed {needed} bytes, got {got}")]
    Truncated { needed: usize, got: usize },
    #[error("invalid wire header or authentication tag")]
    InvalidHeader,
    #[error("unknown frame tag 0x{0:02x}")]
    UnknownFrameTag(u8),
    #[error("buffer capacity exceeded")]
    BufferTooSmall,
    #[error("invalid CPS signature template: {0}")]
    InvalidCpsTemplate(String),
    #[error("relay envelope authentication or key derivation failed")]
    RelayAuthFailed,
}

/// Generates a cryptographically unpredictable `(dcid, scid)` pair from OS CSPRNG (`RFC 9000 §7.2`),
/// ensuring zero timestamp correlation across rapid or concurrent client launches.
pub fn generate_random_cid_pair() -> ([u8; 8], [u8; 8]) {
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    OsRng.fill_bytes(&mut dcid);
    OsRng.fill_bytes(&mut scid);
    if dcid == scid {
        scid[0] ^= 0x5A;
    }
    (dcid, scid)
}

/// Draws a randomized compact QUIC Initial target size in `[1200 ..= 1248] B` from OS CSPRNG,
/// avoiding multiples of 16 both bare and after `RELAY_ENVELOPE_OVERHEAD` (`20 B`) wrapping when `avoid_mod16` is set.
pub fn random_initial_datagram_target(avoid_mod16: bool) -> usize {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let base = u64::from_le_bytes(rnd);
    for step in 0..49usize {
        let cand = QUIC_INITIAL_MIN_LEN + (((base as usize).wrapping_add(step)) % 49);
        if !avoid_mod16
            || (!cand.is_multiple_of(16) && !(cand + RELAY_ENVELOPE_OVERHEAD).is_multiple_of(16))
        {
            return cand;
        }
    }
    1231
}

/// TLS 1.3 `HKDF-Expand-Label` (`RFC 8446 §7.1`).
fn tls13_hkdf_expand_label(prk: &[u8; 32], label: &[u8], out: &mut [u8]) {
    let Ok(hk) = Hkdf::<Sha256>::from_prk(prk) else {
        return;
    };
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0x00);
    let _ = hk.expand(&info, out);
}

/// Derives RFC 9001 §5.2 QUIC v1 Initial `(Aes128Gcm, 12B IV, Aes128 HP)` keys directly from `client_dcid`.
pub fn derive_rfc9001_initial_keys(
    client_dcid: &[u8],
    is_client_sent: bool,
) -> (Aes128Gcm, [u8; 12], Aes128) {
    let (initial_secret_ga, _) =
        Hkdf::<Sha256>::extract(Some(&RFC9001_V1_INITIAL_SALT), client_dcid);
    let mut initial_secret = [0u8; 32];
    initial_secret.copy_from_slice(&initial_secret_ga);

    let mut side_secret = [0u8; 32];
    let dir_label: &[u8] = if is_client_sent {
        b"client in"
    } else {
        b"server in"
    };
    tls13_hkdf_expand_label(&initial_secret, dir_label, &mut side_secret);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    tls13_hkdf_expand_label(&side_secret, b"quic key", &mut key);
    tls13_hkdf_expand_label(&side_secret, b"quic iv", &mut iv);
    tls13_hkdf_expand_label(&side_secret, b"quic hp", &mut hp);

    let aead = Aes128Gcm::new((&key).into());
    let hp_cipher = Aes128::new((&hp).into());
    (aead, iv, hp_cipher)
}

fn make_quic_nonce(iv: &[u8; 12], pn: u32) -> [u8; 12] {
    let mut n = *iv;
    let pn_be = u64::from(pn).to_be_bytes();
    for i in 0..8 {
        n[4 + i] ^= pn_be[i];
    }
    n
}

/// Computes Shannon byte entropy in `[0.0 ..= 8.0]` bits/byte.
pub fn shannon_entropy_bits(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / total;
            h -= p * p.log2();
        }
    }
    h
}

/// Generates `1..=5` high-entropy randomized calibration UDP datagrams with guaranteed non-multiple-of-16 lengths
/// (`S4 != 16` modulo-decorrelated invariant) to defeat first-packet size/prefix heuristics.
pub fn generate_calibration_train(seed: u64, count: usize) -> Vec<Vec<u8>> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x766F_6C6F_6B5F_6A74);
    let n = count.clamp(1, 5);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let mut len = ((rng.next_u32() as usize) % 240) + 195 + i * 29;
        if len.is_multiple_of(16) {
            len += 5;
        }
        let mut pkt = vec![0u8; len];
        rng.fill_bytes(&mut pkt);
        out.push(pkt);
    }
    out
}

/// Standard IEEE 802.3 CRC-32 used by RFC 5389 §15.5 STUN `FINGERPRINT` (`crc32 ^ 0x5354554e`).
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Generates a bit-authentic RFC 5389 STUN Binding Request (`0x0001`, magic cookie `0x2112A442`,
/// `SOFTWARE` attribute + valid `0x8028` CRC-32 `FINGERPRINT`) used as `I1` WebRTC/voice pre-flight calibration.
pub fn generate_stun_binding_request(seed: u64) -> Vec<u8> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x2112_A442_564C_4B03);
    let mut tx_id = [0u8; 12];
    rng.fill_bytes(&mut tx_id);

    // Attribute 1: SOFTWARE (0x8022) = "WebRTC-ICE-2.0\0\0" (16 bytes total: 4B hdr + 12B value padded to 4B)
    let sw_val = b"WebRTC-ICE20";
    // Attribute 2: FINGERPRINT (0x8028), length = 4 -> total attributes length = (4 + 12) + (4 + 4) = 24 bytes
    let msg_len: u16 = 24;

    let mut pkt = Vec::with_capacity(20 + msg_len as usize);
    pkt.extend_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    pkt.extend_from_slice(&msg_len.to_be_bytes());
    pkt.extend_from_slice(&0x2112_A442u32.to_be_bytes()); // RFC 5389 Magic Cookie
    pkt.extend_from_slice(&tx_id);

    pkt.extend_from_slice(&0x8022u16.to_be_bytes());
    pkt.extend_from_slice(&(sw_val.len() as u16).to_be_bytes());
    pkt.extend_from_slice(sw_val);

    let fp = crc32_ieee(&pkt) ^ 0x5354_554E;
    pkt.extend_from_slice(&0x8028u16.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&fp.to_be_bytes());
    pkt
}

/// Verifies whether `pkt` is a structurally and cryptographically valid RFC 5389 STUN Binding Request with valid CRC-32 `FINGERPRINT`.
pub fn verify_stun_binding_request(pkt: &[u8]) -> bool {
    if pkt.len() < 28 || pkt[0..2] != [0x00, 0x01] || pkt[4..8] != [0x21, 0x12, 0xA4, 0x42] {
        return false;
    }
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if pkt.len() != 20 + msg_len {
        return false;
    }
    let fp_off = pkt.len() - 8;
    if pkt[fp_off..fp_off + 4] != [0x80, 0x28, 0x00, 0x04] {
        return false;
    }
    let expected_fp = crc32_ieee(&pkt[..fp_off]) ^ 0x5354_554E;
    let got_fp = u32::from_be_bytes([
        pkt[fp_off + 4],
        pkt[fp_off + 5],
        pkt[fp_off + 6],
        pkt[fp_off + 7],
    ]);
    expected_fp == got_fp
}

/// Clean-room Programmable TLV Pre-Flight Calibration (`CPS` `I1..I5`) tag compiler!
/// Supports portable tags `<b 0xHEX>`, `<r N>`, `<rc N>`, `<rd N>`, and `<t>` (`N <= 1200`),
/// enabling instant hot-reload of ISP-specific UDP handshake calibrations from TOML config.
pub fn compile_cps_signature(
    template: &str,
    seed: u64,
    now_unix_sec: u32,
) -> Result<Vec<u8>, WireError> {
    const ASCII_LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x4350_535F_2027);
    let mut out = Vec::with_capacity(256);
    let mut rest = template.trim();

    while !rest.is_empty() {
        let Some(open) = rest.find('<') else {
            return Err(WireError::InvalidCpsTemplate(
                "expected '<' tag opener".into(),
            ));
        };
        if !rest[..open].trim().is_empty() {
            return Err(WireError::InvalidCpsTemplate(
                "unexpected text outside tag".into(),
            ));
        }
        rest = &rest[open + 1..];
        let Some(close) = rest.find('>') else {
            return Err(WireError::InvalidCpsTemplate("unclosed '<' tag".into()));
        };
        let inside = rest[..close].trim();
        rest = rest[close + 1..].trim_start();

        if inside == "t" {
            out.extend_from_slice(&now_unix_sec.to_be_bytes());
        } else if let Some(hex_arg) = inside.strip_prefix("b ") {
            let clean = hex_arg
                .trim()
                .strip_prefix("0x")
                .or_else(|| hex_arg.trim().strip_prefix("0X"))
                .unwrap_or(hex_arg.trim());
            if clean.is_empty() || !clean.len().is_multiple_of(2) {
                return Err(WireError::InvalidCpsTemplate(
                    "odd or empty <b 0x...> hex".into(),
                ));
            }
            for pair in clean.as_bytes().as_chunks::<2>().0 {
                let hi = cps_hex_nibble(pair[0])?;
                let lo = cps_hex_nibble(pair[1])?;
                out.push((hi << 4) | lo);
            }
        } else if let Some(n_str) = inside.strip_prefix("rc ") {
            let n = parse_cps_len(n_str)?;
            for _ in 0..n {
                let idx = (rng.next_u32() as usize) % ASCII_LETTERS.len();
                out.push(ASCII_LETTERS[idx]);
            }
        } else if let Some(n_str) = inside.strip_prefix("rd ") {
            let n = parse_cps_len(n_str)?;
            for _ in 0..n {
                out.push(b'0' + ((rng.next_u32() % 10) as u8));
            }
        } else if let Some(n_str) = inside.strip_prefix("r ") {
            let n = parse_cps_len(n_str)?;
            let start = out.len();
            out.resize(start + n, 0);
            rng.fill_bytes(&mut out[start..]);
        } else {
            return Err(WireError::InvalidCpsTemplate(format!(
                "unsupported tag <{inside}>"
            )));
        }

        if out.len() > 1400 {
            return Err(WireError::BufferTooSmall);
        }
    }
    Ok(out)
}

fn parse_cps_len(s: &str) -> Result<usize, WireError> {
    let n: usize = s
        .trim()
        .parse()
        .map_err(|_| WireError::InvalidCpsTemplate(format!("invalid length '{s}'")))?;
    if n > 1200 {
        return Err(WireError::InvalidCpsTemplate(
            "tag length exceeds 1200".into(),
        ));
    }
    Ok(n)
}

fn cps_hex_nibble(b: u8) -> Result<u8, WireError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(WireError::InvalidCpsTemplate("invalid hex digit".into())),
    }
}

/// TLS 1.3 ApplicationData (`0x17 0x03 0x03 <u16 len>`) stream framer for automatic TCP/443 tunnel fallback
/// when an ISP completely drops or throttles UDP.
#[derive(Debug, Default)]
pub struct TcpRecordFramer {
    rx_buf: Vec<u8>,
}

impl TcpRecordFramer {
    pub fn new() -> Self {
        Self {
            rx_buf: Vec::with_capacity(4096),
        }
    }

    /// Wraps a Volok wire datagram inside a standard 5-byte TLS 1.3 `ApplicationData` record header.
    pub fn wrap_tls_app_record(datagram: &[u8], out: &mut Vec<u8>) -> Result<(), WireError> {
        if datagram.len() > 16_384 {
            return Err(WireError::BufferTooSmall);
        }
        out.clear();
        out.reserve(5 + datagram.len());
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
        out.extend_from_slice(datagram);
        Ok(())
    }

    /// Appends raw TCP stream bytes and extracts all complete Volok datagrams.
    pub fn push_tcp_bytes(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, WireError> {
        if self.rx_buf.len() + chunk.len() > 262_144 {
            self.rx_buf.clear();
            return Err(WireError::BufferTooSmall);
        }
        self.rx_buf.extend_from_slice(chunk);
        let mut records = Vec::new();
        let mut cursor = 0usize;
        while self.rx_buf.len() - cursor >= 5 {
            let hdr = &self.rx_buf[cursor..cursor + 5];
            if hdr[0] != 0x17 || hdr[1] != 0x03 || hdr[2] != 0x03 {
                self.rx_buf.clear();
                return Err(WireError::InvalidHeader);
            }
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen > 16_384 {
                self.rx_buf.clear();
                return Err(WireError::InvalidHeader);
            }
            if self.rx_buf.len() - cursor < 5 + rlen {
                break;
            }
            records.push(self.rx_buf[cursor + 5..cursor + 5 + rlen].to_vec());
            cursor += 5 + rlen;
        }
        if cursor > 0 {
            self.rx_buf.drain(..cursor);
        }
        Ok(records)
    }
}

/// Handshake wire messages supporting RFC 9001 QUIC v1, `UniformEntropy`, `WebRtcStunDtls`, and Stateless Retry Cookies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeEnvelope {
    /// Client -> Server `1-RTT` `Noise_IK` initiation (with optional stateless retry cookie).
    ClientInitial {
        dcid: [u8; 8],
        scid: [u8; 8],
        sni: String,
        retry_cookie: Option<[u8; 16]>,
        noise_payload: Vec<u8>,
    },
    /// Server -> Client stateless `BLAKE2s` retry cookie challenge (`<= 92 B`, `< 0.08x` anti-amplification).
    ServerRetry {
        dcid: [u8; 8],
        scid: [u8; 8],
        retry_cookie: [u8; 16],
    },
    /// Server -> Client `Noise_IK` responder completion.
    ServerHandshake {
        dcid: [u8; 8],
        scid: [u8; 8],
        assigned_session_id: u32,
        initial_path_cids: [u32; 8],
        noise_payload: Vec<u8>,
    },
}

impl HandshakeEnvelope {
    /// Encodes handshake message using default `WireProfile::QuicV1Rfc9001`.
    pub fn encode(&self, target_min_len: usize) -> Result<Vec<u8>, WireError> {
        self.encode_with_profile(WireProfile::QuicV1Rfc9001, None, target_min_len)
    }

    /// Encodes handshake message under `QuicV1Rfc9001`, `UniformEntropy`, or `WebRtcStunDtls`.
    pub fn encode_with_profile(
        &self,
        profile: WireProfile,
        server_pub: Option<&[u8; 32]>,
        target_min_len: usize,
    ) -> Result<Vec<u8>, WireError> {
        match profile {
            WireProfile::QuicV1Rfc9001 => self.encode_rfc9001_quic(target_min_len),
            WireProfile::UniformEntropy => {
                let key = server_pub.ok_or(WireError::InvalidHeader)?;
                Ok(self.encode_noise_train(key, target_min_len, false))
            }
            WireProfile::WebRtcStunDtls => {
                let key = server_pub.ok_or(WireError::InvalidHeader)?;
                Ok(self.encode_noise_train(key, target_min_len, true))
            }
        }
    }

    /// Encodes a cryptographically valid RFC 9001 QUIC v1 Initial / Retry packet with `AES-128-GCM` + `AES-128-ECB` HP.
    fn encode_rfc9001_quic(&self, target_min_len: usize) -> Result<Vec<u8>, WireError> {
        match self {
            Self::ClientInitial {
                dcid,
                scid,
                sni,
                retry_cookie,
                noise_payload,
            } => {
                let sni_bytes = sni.as_bytes();
                if sni_bytes.len() > 250 || noise_payload.len() > 1024 {
                    return Err(WireError::BufferTooSmall);
                }

                let mut hdr = Vec::with_capacity(48);
                hdr.push(0xC3);
                hdr.extend_from_slice(&1u32.to_be_bytes());
                hdr.push(8);
                hdr.extend_from_slice(dcid);
                hdr.push(8);
                hdr.extend_from_slice(scid);
                if let Some(cookie) = retry_cookie {
                    hdr.push(16);
                    hdr.extend_from_slice(cookie);
                } else {
                    hdr.push(0x00);
                }

                let seed = u64::from_be_bytes(*dcid) ^ u64::from_be_bytes(*scid) ^ 0x2027_564C_4B01;
                let mut rng = ChaCha8Rng::seed_from_u64(seed);
                let mut exts = Vec::with_capacity(128 + sni_bytes.len() + noise_payload.len());

                // Extension 0x0000: RFC 6066 SNI
                let sni_entry_len = (3 + sni_bytes.len()) as u16;
                let sni_ext_len = 2 + sni_entry_len;
                exts.extend_from_slice(&0x0000u16.to_be_bytes());
                exts.extend_from_slice(&sni_ext_len.to_be_bytes());
                exts.extend_from_slice(&sni_entry_len.to_be_bytes());
                exts.push(0x00);
                exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
                exts.extend_from_slice(sni_bytes);

                // Extension 0x0010: ALPN = "h3"
                exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3']);
                // Extension 0x002b: supported_versions = TLS 1.3 (0x0304)
                exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

                // Extension 0x0033: key_share carrying Noise_IK handshake payload
                let ks_entry_len = (4 + noise_payload.len()) as u16;
                let ks_ext_len = 2 + ks_entry_len;
                exts.extend_from_slice(&0x0033u16.to_be_bytes());
                exts.extend_from_slice(&ks_ext_len.to_be_bytes());
                exts.extend_from_slice(&ks_entry_len.to_be_bytes());
                exts.extend_from_slice(&0x001du16.to_be_bytes());
                exts.extend_from_slice(&(noise_payload.len() as u16).to_be_bytes());
                exts.extend_from_slice(noise_payload);

                // Extension 0x0039: quic_transport_parameters
                exts.extend_from_slice(&[
                    0x00, 0x39, 0x00, 0x08, 0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x08, 0x01,
                ]);

                // Keep exact requested length if caller explicitly specifies >1200 (for unit tests),
                // or clamp within [1200..=1248] compact ceiling when 0 is passed.
                let min_total = if target_min_len == 0 {
                    randomized_quic_initial_len(seed)
                } else {
                    target_min_len.max(QUIC_INITIAL_MIN_LEN)
                };
                let base_before_grease = hdr.len() + 2 + 4 + 4 + 4 + 79 + exts.len() + 16;
                if base_before_grease + 4 < min_total {
                    let grease_len = min_total - base_before_grease - 4;
                    exts.extend_from_slice(&0x2a2au16.to_be_bytes());
                    exts.extend_from_slice(&(grease_len as u16).to_be_bytes());
                    let start = exts.len();
                    exts.resize(start + grease_len, 0);
                    rng.fill_bytes(&mut exts[start..]);
                }

                let mut ch_body = Vec::with_capacity(74 + exts.len());
                ch_body.extend_from_slice(&[0x03, 0x03]);
                let mut random_32 = [0u8; 32];
                rng.fill_bytes(&mut random_32);
                ch_body.extend_from_slice(&random_32);
                ch_body.push(32);
                let mut sess_32 = [0u8; 32];
                rng.fill_bytes(&mut sess_32);
                ch_body.extend_from_slice(&sess_32);
                ch_body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
                ch_body.extend_from_slice(&[0x01, 0x00]);
                ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                ch_body.extend_from_slice(&exts);

                let mut tls_hs = Vec::with_capacity(4 + ch_body.len());
                tls_hs.push(0x01);
                let ch_len_u32 = ch_body.len() as u32;
                tls_hs.extend_from_slice(&ch_len_u32.to_be_bytes()[1..4]);
                tls_hs.extend_from_slice(&ch_body);

                let mut plain = Vec::with_capacity(4 + tls_hs.len() + 16);
                plain.push(0x06);
                plain.push(0x00);
                plain.extend_from_slice(
                    &(0x4000u16 | ((tls_hs.len() as u16) & 0x3FFF)).to_be_bytes(),
                );
                plain.extend_from_slice(&tls_hs);
                if hdr.len() + 2 + 4 + plain.len() + 16 < min_total {
                    plain.resize(min_total - hdr.len() - 2 - 4 - 16, 0x00);
                }

                let quic_rem_len = (4 + plain.len() + 16) as u16;
                hdr.extend_from_slice(&(0x4000u16 | (quic_rem_len & 0x3FFF)).to_be_bytes());
                let pn_offset = hdr.len();
                let pn: u32 = 1;
                hdr.extend_from_slice(&pn.to_be_bytes());

                let (aead, iv, hp) = derive_rfc9001_initial_keys(dcid, true);
                let nonce = make_quic_nonce(&iv, pn);
                let tag = aead
                    .encrypt_in_place_detached(Aes128Nonce::from_slice(&nonce), &hdr, &mut plain)
                    .map_err(|_| WireError::InvalidHeader)?;

                let mut wire = Vec::with_capacity(hdr.len() + plain.len() + 16);
                wire.extend_from_slice(&hdr);
                wire.extend_from_slice(&plain);
                wire.extend_from_slice(&tag);

                let mut sample = aes::Block::default();
                sample.copy_from_slice(&wire[pn_offset + 4..pn_offset + 20]);
                hp.encrypt_block(&mut sample);
                wire[0] ^= sample[0] & 0x0F;
                for i in 0..4 {
                    wire[pn_offset + i] ^= sample[1 + i];
                }
                Ok(wire)
            }

            Self::ServerRetry {
                dcid,
                scid,
                retry_cookie,
            } => {
                let mut wire = Vec::with_capacity(75);
                wire.push(0xF5);
                wire.extend_from_slice(&1u32.to_be_bytes());
                wire.push(8);
                wire.extend_from_slice(dcid);
                wire.push(8);
                wire.extend_from_slice(scid);
                wire.extend_from_slice(retry_cookie);
                let mut hasher = Blake2s256::new();
                hasher.update(b"volok-quic-retry-tag");
                hasher.update(&wire);
                let digest = hasher.finalize();
                wire.extend_from_slice(&digest[..16]);
                Ok(wire)
            }

            Self::ServerHandshake {
                dcid,
                scid,
                assigned_session_id,
                initial_path_cids,
                noise_payload,
            } => {
                let mut hdr = Vec::with_capacity(32);
                hdr.push(0xC3);
                hdr.extend_from_slice(&1u32.to_be_bytes());
                hdr.push(8);
                hdr.extend_from_slice(dcid);
                hdr.push(8);
                hdr.extend_from_slice(scid);
                hdr.push(0x00);

                let mut inner = Vec::with_capacity(44 + noise_payload.len());
                inner.push(0x06);
                inner.push(0x00);
                let body_len = 4 + 32 + 2 + noise_payload.len();
                inner.extend_from_slice(&(0x4000u16 | (body_len as u16)).to_be_bytes());
                inner.extend_from_slice(&assigned_session_id.to_be_bytes());
                for &cid in initial_path_cids {
                    inner.extend_from_slice(&cid.to_be_bytes());
                }
                inner.extend_from_slice(&(noise_payload.len() as u16).to_be_bytes());
                inner.extend_from_slice(noise_payload);

                let min_plain = target_min_len
                    .saturating_sub(hdr.len() + 2 + 4 + 16)
                    .max(inner.len())
                    .max(32);
                if inner.len() < min_plain {
                    inner.resize(min_plain, 0x00);
                }

                let quic_rem_len = (4 + inner.len() + 16) as u16;
                hdr.extend_from_slice(&(0x4000u16 | (quic_rem_len & 0x3FFF)).to_be_bytes());
                let pn_offset = hdr.len();
                let pn: u32 = 1;
                hdr.extend_from_slice(&pn.to_be_bytes());

                let (aead, iv, hp) = derive_rfc9001_initial_keys(scid, false);
                let nonce = make_quic_nonce(&iv, pn);
                let tag = aead
                    .encrypt_in_place_detached(Aes128Nonce::from_slice(&nonce), &hdr, &mut inner)
                    .map_err(|_| WireError::InvalidHeader)?;

                let mut wire = Vec::with_capacity(hdr.len() + inner.len() + 16);
                wire.extend_from_slice(&hdr);
                wire.extend_from_slice(&inner);
                wire.extend_from_slice(&tag);

                let mut sample = aes::Block::default();
                sample.copy_from_slice(&wire[pn_offset + 4..pn_offset + 20]);
                hp.encrypt_block(&mut sample);
                wire[0] ^= sample[0] & 0x0F;
                for i in 0..4 {
                    wire[pn_offset + i] ^= sample[1 + i];
                }
                Ok(wire)
            }
        }
    }

    /// Encodes handshake into either a uniform-random `UniformEntropy` envelope (`dtls_header = false`)
    /// OR a WebRTC DTLS 1.2 Record (`0x16 0xFE 0xFD`, `dtls_header = true`) keyed by `server_pub`,
    /// guaranteeing `(wire.len() % 16) != 0` (`S4 != 16` non-block-aligned modulo invariant!).
    fn encode_noise_train(
        &self,
        server_pub: &[u8; 32],
        target_min_len: usize,
        dtls_header: bool,
    ) -> Vec<u8> {
        let mut raw = Vec::with_capacity(256);
        let mut seed_mix = 0x564C_4B5F_4E54_2027u64;
        match self {
            Self::ClientInitial {
                dcid,
                scid,
                sni,
                retry_cookie,
                noise_payload,
            } => {
                seed_mix ^= u64::from_be_bytes(*dcid);
                raw.push(0x01);
                raw.extend_from_slice(dcid);
                raw.extend_from_slice(scid);
                raw.push(sni.len() as u8);
                raw.extend_from_slice(sni.as_bytes());
                if let Some(c) = retry_cookie {
                    raw.push(1);
                    raw.extend_from_slice(c);
                } else {
                    raw.push(0);
                }
                raw.extend_from_slice(&(noise_payload.len() as u16).to_be_bytes());
                raw.extend_from_slice(noise_payload);
            }
            Self::ServerRetry {
                dcid,
                scid,
                retry_cookie,
            } => {
                seed_mix ^= u64::from_be_bytes(*scid) ^ 0x55;
                raw.push(0x02);
                raw.extend_from_slice(dcid);
                raw.extend_from_slice(scid);
                raw.extend_from_slice(retry_cookie);
            }
            Self::ServerHandshake {
                dcid,
                scid,
                assigned_session_id,
                initial_path_cids,
                noise_payload,
            } => {
                seed_mix ^= u64::from(*assigned_session_id) << 16;
                raw.push(0x03);
                raw.extend_from_slice(dcid);
                raw.extend_from_slice(scid);
                raw.extend_from_slice(&assigned_session_id.to_be_bytes());
                for &c in initial_path_cids {
                    raw.extend_from_slice(&c.to_be_bytes());
                }
                raw.extend_from_slice(&(noise_payload.len() as u16).to_be_bytes());
                raw.extend_from_slice(noise_payload);
            }
        }

        let mut rng = ChaCha8Rng::seed_from_u64(seed_mix);
        let mut salt_nonce = [0u8; 16];
        rng.fill_bytes(&mut salt_nonce);
        if (salt_nonce[0] & 0xF0) == 0xC0 || (salt_nonce[0] & 0xF0) == 0xF0 || salt_nonce[0] == 0x16
        {
            salt_nonce[0] ^= 0x50;
        }

        let prefix_len = if dtls_header { 13 } else { 0 };
        let jitter_pad = ((rng.next_u32() as usize) % 96) + 24;
        let mut desired_body = target_min_len
            .saturating_sub(prefix_len + 32)
            .max(raw.len() + 2 + jitter_pad);
        if (prefix_len + 32 + desired_body).is_multiple_of(16) {
            desired_body += 3; // Enforce `len % 16 != 0` (`S4 != 16` TLV pre-flight non-aligned invariant)
        }

        let mut body = Vec::with_capacity(desired_body);
        body.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        body.extend_from_slice(&raw);
        let pad_start = body.len();
        body.resize(desired_body, 0);
        rng.fill_bytes(&mut body[pad_start..]);

        noise_train_xor_stream(server_pub, &salt_nonce, &mut body);

        let mut mac = Blake2s256::new();
        mac.update(b"volok-noisetrain-mac-v1");
        mac.update(server_pub);
        mac.update(salt_nonce);
        mac.update(&body);
        let tag = mac.finalize();

        let inner_len = 16 + body.len() + 16;
        let mut wire = Vec::with_capacity(prefix_len + inner_len);
        if dtls_header {
            // DTLS 1.2 Handshake Record Header (`0x16`, `0xFE 0xFD`, epoch `0x0000`, 6B seq `0..1`, 2B fragment length)
            wire.extend_from_slice(&[
                0x16, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            ]);
            wire.extend_from_slice(&(inner_len as u16).to_be_bytes());
        }
        wire.extend_from_slice(&salt_nonce);
        wire.extend_from_slice(&body);
        wire.extend_from_slice(&tag[..16]);
        wire
    }

    pub fn decode(pkt: &[u8]) -> Result<Self, WireError> {
        Self::decode_with_key(pkt, None)
    }

    /// Auto-detects and decodes `QuicV1Rfc9001`, `WebRtcStunDtls` (`0x16 0xFE 0xFD`), and `UniformEntropy` packets!
    pub fn decode_with_key(pkt: &[u8], server_pub: Option<&[u8; 32]>) -> Result<Self, WireError> {
        if pkt.len() < 44 {
            return Err(WireError::Truncated {
                needed: 44,
                got: pkt.len(),
            });
        }

        // 1. Check RFC 9000 Retry packet (`0xF0..0xFF` + version `0x00000001`)
        if (pkt[0] & 0xF0) == 0xF0 && pkt.len() == 75 && pkt[1..5] == [0, 0, 0, 1] {
            if pkt[5] != 8 || pkt[14] != 8 {
                return Err(WireError::InvalidHeader);
            }
            let mut hasher = Blake2s256::new();
            hasher.update(b"volok-quic-retry-tag");
            hasher.update(&pkt[..59]);
            let expected = hasher.finalize();
            if expected[..16] != pkt[59..75] {
                return Err(WireError::InvalidHeader);
            }
            let mut dcid = [0u8; 8];
            let mut scid = [0u8; 8];
            let mut cookie = [0u8; 16];
            dcid.copy_from_slice(&pkt[6..14]);
            scid.copy_from_slice(&pkt[15..23]);
            cookie.copy_from_slice(&pkt[23..39]);
            return Ok(Self::ServerRetry {
                dcid,
                scid,
                retry_cookie: cookie,
            });
        }

        // 2. Check RFC 9001 Encrypted QUIC v1 Initial (`(pkt[0] & 0xF0) == 0xC0` + version `0x00000001`)
        if (pkt[0] & 0xF0) == 0xC0 && pkt[1..5] == [0, 0, 0, 1] {
            return Self::decode_rfc9001_quic(pkt);
        }

        // 3. Check WebRTC DTLS 1.2 Record (`0x16 0xFE 0xFD`) or `UniformEntropy` keyed envelope
        if let Some(spub) = server_pub {
            if pkt.len() >= 61 && pkt[0..3] == [0x16, 0xFE, 0xFD] {
                let frag_len = u16::from_be_bytes([pkt[11], pkt[12]]) as usize;
                if 13 + frag_len == pkt.len() {
                    return Self::decode_noise_train(&pkt[13..], spub);
                }
            }
            return Self::decode_noise_train(pkt, spub);
        }

        Err(WireError::InvalidHeader)
    }

    fn decode_rfc9001_quic(pkt: &[u8]) -> Result<Self, WireError> {
        if pkt.len() < 64 || pkt[5] != 8 || pkt[14] != 8 {
            return Err(WireError::InvalidHeader);
        }
        let mut dcid = [0u8; 8];
        let mut scid = [0u8; 8];
        dcid.copy_from_slice(&pkt[6..14]);
        scid.copy_from_slice(&pkt[15..23]);

        let tok_len = pkt[23] as usize;
        if tok_len != 0 && tok_len != 16 {
            return Err(WireError::InvalidHeader);
        }
        let retry_cookie = if tok_len == 16 {
            need(&pkt[24..], 16)?;
            let mut c = [0u8; 16];
            c.copy_from_slice(&pkt[24..40]);
            Some(c)
        } else {
            None
        };
        let len_pos = 24 + tok_len;
        need(&pkt[len_pos..], 2 + 4 + 20)?;
        let rem_raw = u16::from_be_bytes([pkt[len_pos], pkt[len_pos + 1]]);
        if (rem_raw & 0xC000) != 0x4000 {
            return Err(WireError::InvalidHeader);
        }
        let rem_len = (rem_raw & 0x3FFF) as usize;
        let pn_offset = len_pos + 2;
        if rem_len < 24 || pkt.len() < len_pos + 2 + rem_len {
            return Err(WireError::InvalidHeader);
        }

        for &(key_cid, is_client_sent) in &[(&dcid, true), (&scid, false)] {
            let (aead, iv, hp) = derive_rfc9001_initial_keys(key_cid, is_client_sent);
            let mut work = pkt[..len_pos + 2 + rem_len].to_vec();
            let mut sample = aes::Block::default();
            sample.copy_from_slice(&work[pn_offset + 4..pn_offset + 20]);
            hp.encrypt_block(&mut sample);
            work[0] ^= sample[0] & 0x0F;
            if work[0] != 0xC3 {
                continue;
            }
            for i in 0..4 {
                work[pn_offset + i] ^= sample[1 + i];
            }
            let pn = u32::from_be_bytes([
                work[pn_offset],
                work[pn_offset + 1],
                work[pn_offset + 2],
                work[pn_offset + 3],
            ]);
            let ct_start = pn_offset + 4;
            let ct_end = work.len() - 16;
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&work[ct_end..]);
            let mut aad = Vec::with_capacity(ct_start);
            aad.extend_from_slice(&work[..ct_start]);
            let nonce = make_quic_nonce(&iv, pn);
            if aead
                .decrypt_in_place_detached(
                    Aes128Nonce::from_slice(&nonce),
                    &aad,
                    &mut work[ct_start..ct_end],
                    Aes128Tag::from_slice(&tag),
                )
                .is_err()
            {
                continue;
            }

            let plain = &work[ct_start..ct_end];
            if plain.len() < 6 || plain[0] != 0x06 || plain[1] != 0x00 {
                return Err(WireError::InvalidHeader);
            }
            let crypto_len = (u16::from_be_bytes([plain[2], plain[3]]) & 0x3FFF) as usize;
            need(&plain[4..], crypto_len)?;
            let cbody = &plain[4..4 + crypto_len];

            if is_client_sent {
                if cbody.len() < 78 || cbody[0] != 0x01 || cbody[4] != 0x03 || cbody[5] != 0x03 {
                    return Err(WireError::InvalidHeader);
                }
                let sid_len = cbody[38] as usize;
                let mut p = 39 + sid_len;
                need(&cbody[p..], 2)?;
                let suites_len = u16::from_be_bytes([cbody[p], cbody[p + 1]]) as usize;
                p += 2 + suites_len;
                need(&cbody[p..], 1)?;
                let comp_len = cbody[p] as usize;
                p += 1 + comp_len;
                need(&cbody[p..], 2)?;
                let exts_len = u16::from_be_bytes([cbody[p], cbody[p + 1]]) as usize;
                p += 2;
                need(&cbody[p..], exts_len)?;
                let mut exts = &cbody[p..p + exts_len];
                let mut sni_out: Option<String> = None;
                let mut noise_out: Option<Vec<u8>> = None;

                while exts.len() >= 4 {
                    let etype = u16::from_be_bytes([exts[0], exts[1]]);
                    let elen = u16::from_be_bytes([exts[2], exts[3]]) as usize;
                    exts = &exts[4..];
                    need(exts, elen)?;
                    let edata = &exts[..elen];
                    exts = &exts[elen..];
                    if etype == 0x0000 && edata.len() >= 5 {
                        let host_len = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                        if edata.len() >= 5 + host_len {
                            sni_out = Some(
                                std::str::from_utf8(&edata[5..5 + host_len])
                                    .map_err(|_| WireError::InvalidHeader)?
                                    .to_owned(),
                            );
                        }
                    } else if etype == 0x0033 && edata.len() >= 6 {
                        let klen = u16::from_be_bytes([edata[4], edata[5]]) as usize;
                        if edata.len() >= 6 + klen {
                            noise_out = Some(edata[6..6 + klen].to_vec());
                        }
                    }
                }
                return Ok(Self::ClientInitial {
                    dcid,
                    scid,
                    sni: sni_out.ok_or(WireError::InvalidHeader)?,
                    retry_cookie,
                    noise_payload: noise_out.ok_or(WireError::InvalidHeader)?,
                });
            }

            need(cbody, 38)?;
            let assigned_session_id = u32::from_be_bytes([cbody[0], cbody[1], cbody[2], cbody[3]]);
            let mut initial_path_cids = [0u32; 8];
            for (i, slot) in initial_path_cids.iter_mut().enumerate() {
                let o = 4 + i * 4;
                *slot = u32::from_be_bytes([cbody[o], cbody[o + 1], cbody[o + 2], cbody[o + 3]]);
            }
            let nlen = u16::from_be_bytes([cbody[36], cbody[37]]) as usize;
            need(&cbody[38..], nlen)?;
            return Ok(Self::ServerHandshake {
                dcid,
                scid,
                assigned_session_id,
                initial_path_cids,
                noise_payload: cbody[38..38 + nlen].to_vec(),
            });
        }

        Err(WireError::InvalidHeader)
    }

    fn decode_noise_train(pkt: &[u8], server_pub: &[u8; 32]) -> Result<Self, WireError> {
        if pkt.len() < 48 {
            return Err(WireError::InvalidHeader);
        }
        let salt_nonce = &pkt[..16];
        let body_enc = &pkt[16..pkt.len() - 16];
        let tag_wire = &pkt[pkt.len() - 16..];

        let mut mac = Blake2s256::new();
        mac.update(b"volok-noisetrain-mac-v1");
        mac.update(server_pub);
        mac.update(salt_nonce);
        mac.update(body_enc);
        let expected = mac.finalize();
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= expected[i] ^ tag_wire[i];
        }
        if diff != 0 {
            return Err(WireError::InvalidHeader);
        }

        let mut body = body_enc.to_vec();
        let mut sn = [0u8; 16];
        sn.copy_from_slice(salt_nonce);
        noise_train_xor_stream(server_pub, &sn, &mut body);
        need(&body, 3)?;
        let rlen = u16::from_be_bytes([body[0], body[1]]) as usize;
        need(&body[2..], rlen)?;
        let mut r = &body[2..2 + rlen];
        need(r, 17)?;
        let kind = r[0];
        let mut dcid = [0u8; 8];
        let mut scid = [0u8; 8];
        dcid.copy_from_slice(&r[1..9]);
        scid.copy_from_slice(&r[9..17]);
        r = &r[17..];

        match kind {
            0x01 => {
                need(r, 1)?;
                let slen = r[0] as usize;
                r = &r[1..];
                need(r, slen + 1)?;
                let sni = std::str::from_utf8(&r[..slen])
                    .map_err(|_| WireError::InvalidHeader)?
                    .to_owned();
                r = &r[slen..];
                let has_cookie = r[0] != 0;
                r = &r[1..];
                let retry_cookie = if has_cookie {
                    need(r, 16)?;
                    let mut c = [0u8; 16];
                    c.copy_from_slice(&r[..16]);
                    r = &r[16..];
                    Some(c)
                } else {
                    None
                };
                need(r, 2)?;
                let nlen = u16::from_be_bytes([r[0], r[1]]) as usize;
                r = &r[2..];
                need(r, nlen)?;
                Ok(Self::ClientInitial {
                    dcid,
                    scid,
                    sni,
                    retry_cookie,
                    noise_payload: r[..nlen].to_vec(),
                })
            }
            0x02 => {
                need(r, 16)?;
                let mut c = [0u8; 16];
                c.copy_from_slice(&r[..16]);
                Ok(Self::ServerRetry {
                    dcid,
                    scid,
                    retry_cookie: c,
                })
            }
            0x03 => {
                need(r, 38)?;
                let assigned_session_id = u32::from_be_bytes([r[0], r[1], r[2], r[3]]);
                let mut initial_path_cids = [0u32; 8];
                for (i, slot) in initial_path_cids.iter_mut().enumerate() {
                    let o = 4 + i * 4;
                    *slot = u32::from_be_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]]);
                }
                let nlen = u16::from_be_bytes([r[36], r[37]]) as usize;
                r = &r[38..];
                need(r, nlen)?;
                Ok(Self::ServerHandshake {
                    dcid,
                    scid,
                    assigned_session_id,
                    initial_path_cids,
                    noise_payload: r[..nlen].to_vec(),
                })
            }
            _ => Err(WireError::InvalidHeader),
        }
    }
}

fn noise_train_xor_stream(server_pub: &[u8; 32], salt_nonce: &[u8; 16], data: &mut [u8]) {
    for (ctr, chunk) in data.chunks_mut(32).enumerate() {
        let mut h = Blake2s256::new();
        h.update(b"volok-noisetrain-stream");
        h.update(server_pub);
        h.update(salt_nonce);
        h.update((ctr as u32).to_be_bytes());
        let block = h.finalize();
        for (b, &k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= k;
        }
    }
}

/// Compact 9-byte 1-RTT Short Header (`1B` flags + `4B` rotating `path_cid` + `4B` truncated PN).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortHeader {
    pub key_phase: u8,
    pub spin_bit: bool,
    pub path_cid: u32,
    pub truncated_pn: u32,
}

impl ShortHeader {
    #[inline]
    pub fn encode_unmasked(&self) -> [u8; SHORT_HEADER_LEN] {
        let mut hdr = [0u8; SHORT_HEADER_LEN];
        let mut flags = 0x40u8;
        if self.spin_bit {
            flags |= 0x20;
        }
        flags |= (self.key_phase & 0x03) << 2;
        hdr[0] = flags;
        hdr[1..5].copy_from_slice(&self.path_cid.to_be_bytes());
        hdr[5..9].copy_from_slice(&self.truncated_pn.to_be_bytes());
        hdr
    }

    #[inline]
    pub fn peek_path_cid(wire_buf: &[u8]) -> Result<u32, WireError> {
        if wire_buf.len() < SHORT_HEADER_LEN {
            return Err(WireError::Truncated {
                needed: SHORT_HEADER_LEN,
                got: wire_buf.len(),
            });
        }
        Ok(u32::from_be_bytes([
            wire_buf[1],
            wire_buf[2],
            wire_buf[3],
            wire_buf[4],
        ]))
    }

    #[inline]
    pub fn decode_unmasked(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < SHORT_HEADER_LEN {
            return Err(WireError::Truncated {
                needed: SHORT_HEADER_LEN,
                got: buf.len(),
            });
        }
        let flags = buf[0];
        if (flags & 0xC0) != 0x40 {
            return Err(WireError::InvalidHeader);
        }
        Ok(Self {
            key_phase: (flags >> 2) & 0x03,
            spin_bit: (flags & 0x20) != 0,
            path_cid: u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]),
            truncated_pn: u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]),
        })
    }
}

/// RFC 9000 Appendix A full 64-bit packet number reconstruction from 32-bit wire `truncated_pn`.
#[inline]
pub fn reconstruct_packet_num(largest_acked_or_seen: u64, truncated_pn: u32) -> u64 {
    let expected = largest_acked_or_seen.wrapping_add(1);
    let win = 1u64 << 32;
    let half_win = win >> 1;
    let mask = win - 1;
    let candidate = (expected & !mask) | u64::from(truncated_pn);
    if candidate + half_win <= expected && candidate < (u64::MAX - win) {
        candidate + win
    } else if candidate > expected + half_win && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// Inner multiplexed frames carried inside encrypted Volok data packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Padding {
        len: u16,
    },
    IpPacket {
        data: Vec<u8>,
    },
    StreamData {
        stream_id: u32,
        offset: u64,
        fin: bool,
        data: Vec<u8>,
    },
    StreamWindow {
        stream_id: u32,
        max_stream_data: u64,
    },
    StreamReset {
        stream_id: u32,
        error_code: u16,
    },
    FecShard {
        block_id: u32,
        k: u8,
        m: u8,
        shard_idx: u8,
        orig_len: u16,
        shard_data: Vec<u8>,
    },
    Ack {
        path_id: u8,
        largest_pkt: u64,
        ack_delay_us: u32,
        delivered_bytes: u64,
        wire_loss_permille: u16,
        ack_bitmap: u64,
    },
    NackNeedRepair {
        block_id: u32,
        missing_count: u8,
    },
    PathProbe {
        path_id: u8,
        pair_seq: u32,
        is_large: bool,
        target_wire_size: u16,
        sent_ts_us: u64,
    },
    PathProbeAck {
        path_id: u8,
        pair_seq: u32,
        is_large: bool,
        received_wire_size: u16,
        echo_sent_ts_us: u64,
    },
    RekeyNotify {
        next_epoch: u32,
    },
    /// Zero-wait (`0.00 ms` flush hold) real-time UDP gaming / Discord voice systematic packet (`7 B` header).
    GamingData {
        seq: u32,
        data: Vec<u8>,
    },
    /// Trailing sliding-window XOR micro-parity (`8 B` header) protecting `[end_seq - window + 1 ..= end_seq]`.
    GamingParity {
        end_seq: u32,
        window: u8,
        parity_data: Vec<u8>,
    },
    /// End-to-end receiver ACK-clocked flow-control credit, FEC block prune watermark,
    /// and per-stream cumulative ACK + selective gap sync (`18 B` header + `20 B * streams.len()`).
    StreamSync {
        consumed_stream_bytes: u64,
        rwnd_bytes: u32,
        min_incomplete_block_id: u32,
        rx_wire_rate_bps: u64,
        streams: Vec<(u32, u64, u64)>,
    },
    /// QUIC RFC 9000 / RFC 9002 multi-range Selective ACK (`[(start_pn, end_pn)]` inclusive ranges)
    /// enabling pinpoint single-packet SACK loss recovery without blind 48-segment PTO bursts.
    AckRanges {
        largest_pkt: u64,
        ack_delay_us: u32,
        delivered_wire_bytes: u64,
        wire_loss_permille: u16,
        ranges: Vec<(u64, u64)>,
    },
}

impl Frame {
    /// Zero-copy encoder helper for `StreamData` directly from a slice.
    pub fn encode_stream_slice_into(
        stream_id: u32,
        offset: u64,
        fin: bool,
        data: &[u8],
        out: &mut Vec<u8>,
    ) {
        if stream_id <= 0xFF && u32::try_from(offset).is_ok() {
            out.push(if fin { 0x32 } else { 0x22 });
            out.push(stream_id as u8);
            out.extend_from_slice(&(offset as u32).to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        } else {
            out.push(if fin { 0x12 } else { 0x02 });
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.extend_from_slice(&offset.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
    }

    /// Zero-copy encoder helper for `IpPacket` directly from a slice.
    pub fn encode_ip_slice_into(pkt: &[u8], out: &mut Vec<u8>) {
        out.push(0x01);
        out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        out.extend_from_slice(pkt);
    }

    /// Zero-copy encoder helper for `GamingData` (`0.00 ms` immediate systematic UDP gaming/voice frame).
    pub fn encode_gaming_data_slice_into(seq: u32, pkt: &[u8], out: &mut Vec<u8>) {
        out.push(0x0B);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        out.extend_from_slice(pkt);
    }

    /// Zero-copy encoder helper for `GamingParity` (sliding-window XOR repair frame).
    pub fn encode_gaming_parity_slice_into(
        end_seq: u32,
        window: u8,
        parity_data: &[u8],
        out: &mut Vec<u8>,
    ) {
        out.push(0x0C);
        out.extend_from_slice(&end_seq.to_be_bytes());
        out.push(window);
        out.extend_from_slice(&(parity_data.len() as u16).to_be_bytes());
        out.extend_from_slice(parity_data);
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Padding { len } => {
                out.resize(out.len() + (*len as usize), 0x00);
            }
            Self::IpPacket { data } => {
                Self::encode_ip_slice_into(data, out);
            }
            Self::StreamData {
                stream_id,
                offset,
                fin,
                data,
            } => {
                Self::encode_stream_slice_into(*stream_id, *offset, *fin, data, out);
            }
            Self::StreamWindow {
                stream_id,
                max_stream_data,
            } => {
                out.push(0x03);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&max_stream_data.to_be_bytes());
            }
            Self::StreamReset {
                stream_id,
                error_code,
            } => {
                out.push(0x04);
                out.extend_from_slice(&stream_id.to_be_bytes());
                out.extend_from_slice(&error_code.to_be_bytes());
            }
            Self::FecShard {
                block_id,
                k,
                m,
                shard_idx,
                orig_len,
                shard_data,
            } => {
                out.push(0x05);
                out.extend_from_slice(&block_id.to_be_bytes());
                out.push(*k);
                out.push(*m);
                out.push(*shard_idx);
                out.extend_from_slice(&orig_len.to_be_bytes());
                out.extend_from_slice(&(shard_data.len() as u16).to_be_bytes());
                out.extend_from_slice(shard_data);
            }
            Self::Ack {
                path_id,
                largest_pkt,
                ack_delay_us,
                delivered_bytes,
                wire_loss_permille,
                ack_bitmap,
            } => {
                out.push(0x06);
                out.push(*path_id);
                out.extend_from_slice(&largest_pkt.to_be_bytes());
                out.extend_from_slice(&ack_delay_us.to_be_bytes());
                out.extend_from_slice(&delivered_bytes.to_be_bytes());
                out.extend_from_slice(&wire_loss_permille.to_be_bytes());
                out.extend_from_slice(&ack_bitmap.to_be_bytes());
            }
            Self::NackNeedRepair {
                block_id,
                missing_count,
            } => {
                out.push(0x07);
                out.extend_from_slice(&block_id.to_be_bytes());
                out.push(*missing_count);
            }
            Self::PathProbe {
                path_id,
                pair_seq,
                is_large,
                target_wire_size,
                sent_ts_us,
            } => {
                out.push(0x08);
                out.push(*path_id);
                out.extend_from_slice(&pair_seq.to_be_bytes());
                out.push(u8::from(*is_large));
                out.extend_from_slice(&target_wire_size.to_be_bytes());
                out.extend_from_slice(&sent_ts_us.to_be_bytes());
            }
            Self::PathProbeAck {
                path_id,
                pair_seq,
                is_large,
                received_wire_size,
                echo_sent_ts_us,
            } => {
                out.push(0x09);
                out.push(*path_id);
                out.extend_from_slice(&pair_seq.to_be_bytes());
                out.push(u8::from(*is_large));
                out.extend_from_slice(&received_wire_size.to_be_bytes());
                out.extend_from_slice(&echo_sent_ts_us.to_be_bytes());
            }
            Self::RekeyNotify { next_epoch } => {
                out.push(0x0A);
                out.extend_from_slice(&next_epoch.to_be_bytes());
            }
            Self::GamingData { seq, data } => {
                Self::encode_gaming_data_slice_into(*seq, data, out);
            }
            Self::GamingParity {
                end_seq,
                window,
                parity_data,
            } => {
                Self::encode_gaming_parity_slice_into(*end_seq, *window, parity_data, out);
            }
            Self::StreamSync {
                consumed_stream_bytes,
                rwnd_bytes,
                min_incomplete_block_id,
                rx_wire_rate_bps,
                streams,
            } => {
                let count = streams.len().min(u8::MAX as usize);
                out.push(0x0D);
                out.extend_from_slice(&consumed_stream_bytes.to_be_bytes());
                out.extend_from_slice(&rwnd_bytes.to_be_bytes());
                out.extend_from_slice(&min_incomplete_block_id.to_be_bytes());
                out.extend_from_slice(&rx_wire_rate_bps.to_be_bytes());
                out.push(count as u8);
                for &(sid, contig, first_ooo) in streams.iter().take(count) {
                    out.extend_from_slice(&sid.to_be_bytes());
                    out.extend_from_slice(&contig.to_be_bytes());
                    out.extend_from_slice(&first_ooo.to_be_bytes());
                }
            }
            Self::AckRanges {
                largest_pkt,
                ack_delay_us,
                delivered_wire_bytes,
                wire_loss_permille,
                ranges,
            } => {
                let count = ranges.len().min(32);
                out.push(0x0E);
                out.extend_from_slice(&largest_pkt.to_be_bytes());
                out.extend_from_slice(&ack_delay_us.to_be_bytes());
                out.extend_from_slice(&delivered_wire_bytes.to_be_bytes());
                out.extend_from_slice(&wire_loss_permille.to_be_bytes());
                out.push(count as u8);
                for &(start_pn, end_pn) in ranges.iter().take(count) {
                    out.extend_from_slice(&start_pn.to_be_bytes());
                    out.extend_from_slice(&end_pn.to_be_bytes());
                }
            }
        }
    }

    pub fn decode_all(mut buf: &[u8]) -> Result<Vec<Self>, WireError> {
        let mut frames = Vec::new();
        while !buf.is_empty() {
            let tag = buf[0];
            if tag == 0x00 {
                let mut pad = 0usize;
                while pad < buf.len() && buf[pad] == 0x00 {
                    pad += 1;
                }
                frames.push(Self::Padding { len: pad as u16 });
                buf = &buf[pad..];
                continue;
            }
            buf = &buf[1..];
            match tag {
                0x01 => {
                    need(buf, 2)?;
                    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                    buf = &buf[2..];
                    need(buf, len)?;
                    frames.push(Self::IpPacket {
                        data: buf[..len].to_vec(),
                    });
                    buf = &buf[len..];
                }
                0x22 | 0x32 => {
                    need(buf, 7)?;
                    let stream_id = u32::from(buf[0]);
                    let offset = u64::from(u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]));
                    let len = u16::from_be_bytes([buf[5], buf[6]]) as usize;
                    buf = &buf[7..];
                    need(buf, len)?;
                    frames.push(Self::StreamData {
                        stream_id,
                        offset,
                        fin: tag == 0x32,
                        data: buf[..len].to_vec(),
                    });
                    buf = &buf[len..];
                }
                0x02 | 0x12 => {
                    need(buf, 14)?;
                    let stream_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let offset = u64::from_be_bytes([
                        buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
                    ]);
                    let len = u16::from_be_bytes([buf[12], buf[13]]) as usize;
                    buf = &buf[14..];
                    need(buf, len)?;
                    frames.push(Self::StreamData {
                        stream_id,
                        offset,
                        fin: tag == 0x12,
                        data: buf[..len].to_vec(),
                    });
                    buf = &buf[len..];
                }
                0x03 => {
                    need(buf, 12)?;
                    let stream_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let max_stream_data = u64::from_be_bytes([
                        buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
                    ]);
                    frames.push(Self::StreamWindow {
                        stream_id,
                        max_stream_data,
                    });
                    buf = &buf[12..];
                }
                0x04 => {
                    need(buf, 6)?;
                    let stream_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let error_code = u16::from_be_bytes([buf[4], buf[5]]);
                    frames.push(Self::StreamReset {
                        stream_id,
                        error_code,
                    });
                    buf = &buf[6..];
                }
                0x05 => {
                    need(buf, 11)?;
                    let block_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let k = buf[4];
                    let m = buf[5];
                    let shard_idx = buf[6];
                    let orig_len = u16::from_be_bytes([buf[7], buf[8]]);
                    let slen = u16::from_be_bytes([buf[9], buf[10]]) as usize;
                    buf = &buf[11..];
                    need(buf, slen)?;
                    frames.push(Self::FecShard {
                        block_id,
                        k,
                        m,
                        shard_idx,
                        orig_len,
                        shard_data: buf[..slen].to_vec(),
                    });
                    buf = &buf[slen..];
                }
                0x06 => {
                    need(buf, 31)?;
                    let path_id = buf[0];
                    let largest_pkt = u64::from_be_bytes([
                        buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8],
                    ]);
                    let ack_delay_us = u32::from_be_bytes([buf[9], buf[10], buf[11], buf[12]]);
                    let delivered_bytes = u64::from_be_bytes([
                        buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19], buf[20],
                    ]);
                    let wire_loss_permille = u16::from_be_bytes([buf[21], buf[22]]);
                    let ack_bitmap = u64::from_be_bytes([
                        buf[23], buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30],
                    ]);
                    frames.push(Self::Ack {
                        path_id,
                        largest_pkt,
                        ack_delay_us,
                        delivered_bytes,
                        wire_loss_permille,
                        ack_bitmap,
                    });
                    buf = &buf[31..];
                }
                0x07 => {
                    need(buf, 5)?;
                    let block_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let missing_count = buf[4];
                    frames.push(Self::NackNeedRepair {
                        block_id,
                        missing_count,
                    });
                    buf = &buf[5..];
                }
                0x08 => {
                    need(buf, 16)?;
                    let path_id = buf[0];
                    let pair_seq = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                    let is_large = buf[5] != 0;
                    let target_wire_size = u16::from_be_bytes([buf[6], buf[7]]);
                    let sent_ts_us = u64::from_be_bytes([
                        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
                    ]);
                    frames.push(Self::PathProbe {
                        path_id,
                        pair_seq,
                        is_large,
                        target_wire_size,
                        sent_ts_us,
                    });
                    buf = &buf[16..];
                }
                0x09 => {
                    need(buf, 16)?;
                    let path_id = buf[0];
                    let pair_seq = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                    let is_large = buf[5] != 0;
                    let received_wire_size = u16::from_be_bytes([buf[6], buf[7]]);
                    let echo_sent_ts_us = u64::from_be_bytes([
                        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
                    ]);
                    frames.push(Self::PathProbeAck {
                        path_id,
                        pair_seq,
                        is_large,
                        received_wire_size,
                        echo_sent_ts_us,
                    });
                    buf = &buf[16..];
                }
                0x0A => {
                    need(buf, 4)?;
                    let next_epoch = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    frames.push(Self::RekeyNotify { next_epoch });
                    buf = &buf[4..];
                }
                0x0B => {
                    need(buf, 6)?;
                    let seq = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
                    buf = &buf[6..];
                    need(buf, len)?;
                    frames.push(Self::GamingData {
                        seq,
                        data: buf[..len].to_vec(),
                    });
                    buf = &buf[len..];
                }
                0x0C => {
                    need(buf, 7)?;
                    let end_seq = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let window = buf[4];
                    let len = u16::from_be_bytes([buf[5], buf[6]]) as usize;
                    buf = &buf[7..];
                    need(buf, len)?;
                    frames.push(Self::GamingParity {
                        end_seq,
                        window,
                        parity_data: buf[..len].to_vec(),
                    });
                    buf = &buf[len..];
                }
                0x0D => {
                    need(buf, 25)?;
                    let consumed_stream_bytes = u64::from_be_bytes([
                        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                    ]);
                    let rwnd_bytes = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                    let min_incomplete_block_id =
                        u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
                    let rx_wire_rate_bps = u64::from_be_bytes([
                        buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
                    ]);
                    let count = buf[24] as usize;
                    buf = &buf[25..];
                    let bytes_needed = count.saturating_mul(20);
                    need(buf, bytes_needed)?;
                    let mut streams = Vec::with_capacity(count);
                    for i in 0..count {
                        let base = i * 20;
                        let sid = u32::from_be_bytes([
                            buf[base],
                            buf[base + 1],
                            buf[base + 2],
                            buf[base + 3],
                        ]);
                        let contig = u64::from_be_bytes([
                            buf[base + 4],
                            buf[base + 5],
                            buf[base + 6],
                            buf[base + 7],
                            buf[base + 8],
                            buf[base + 9],
                            buf[base + 10],
                            buf[base + 11],
                        ]);
                        let first_ooo = u64::from_be_bytes([
                            buf[base + 12],
                            buf[base + 13],
                            buf[base + 14],
                            buf[base + 15],
                            buf[base + 16],
                            buf[base + 17],
                            buf[base + 18],
                            buf[base + 19],
                        ]);
                        streams.push((sid, contig, first_ooo));
                    }
                    buf = &buf[bytes_needed..];
                    frames.push(Self::StreamSync {
                        consumed_stream_bytes,
                        rwnd_bytes,
                        min_incomplete_block_id,
                        rx_wire_rate_bps,
                        streams,
                    });
                }
                0x0E => {
                    need(buf, 23)?;
                    let largest_pkt = u64::from_be_bytes([
                        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                    ]);
                    let ack_delay_us = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                    let delivered_wire_bytes = u64::from_be_bytes([
                        buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
                    ]);
                    let wire_loss_permille = u16::from_be_bytes([buf[20], buf[21]]);
                    let count = buf[22] as usize;
                    buf = &buf[23..];
                    let bytes_needed = count.saturating_mul(16);
                    need(buf, bytes_needed)?;
                    let mut ranges = Vec::with_capacity(count);
                    for i in 0..count {
                        let b = i * 16;
                        let s_pn = u64::from_be_bytes([
                            buf[b],
                            buf[b + 1],
                            buf[b + 2],
                            buf[b + 3],
                            buf[b + 4],
                            buf[b + 5],
                            buf[b + 6],
                            buf[b + 7],
                        ]);
                        let e_pn = u64::from_be_bytes([
                            buf[b + 8],
                            buf[b + 9],
                            buf[b + 10],
                            buf[b + 11],
                            buf[b + 12],
                            buf[b + 13],
                            buf[b + 14],
                            buf[b + 15],
                        ]);
                        ranges.push((s_pn, e_pn));
                    }
                    buf = &buf[bytes_needed..];
                    frames.push(Self::AckRanges {
                        largest_pkt,
                        ack_delay_us,
                        delivered_wire_bytes,
                        wire_loss_permille,
                        ranges,
                    });
                }
                other => return Err(WireError::UnknownFrameTag(other)),
            }
        }
        Ok(frames)
    }
}

#[inline]
fn need(buf: &[u8], n: usize) -> Result<(), WireError> {
    if buf.len() < n {
        Err(WireError::Truncated {
            needed: n,
            got: buf.len(),
        })
    } else {
        Ok(())
    }
}

/// High-BDP 8192-packet (`~11.3 MB` multi-relay reorder headroom) constant-time sliding anti-replay bitmap.
#[derive(Debug, Clone)]
pub struct ReplayWindow8192 {
    bitmap: [u64; 128],
    highest: Option<u64>,
}

impl Default for ReplayWindow8192 {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow8192 {
    pub const WINDOW_SIZE: u64 = 8192;

    pub fn new() -> Self {
        Self {
            bitmap: [0u64; 128],
            highest: None,
        }
    }

    #[inline]
    pub fn highest(&self) -> Option<u64> {
        self.highest
    }

    #[inline]
    pub fn check(&self, seq: u64) -> bool {
        let Some(top) = self.highest else {
            return true;
        };
        if seq > top {
            return true;
        }
        let diff = top - seq;
        if diff >= Self::WINDOW_SIZE {
            return false;
        }
        let word = ((seq / 64) & 127) as usize;
        let bit = seq & 63;
        (self.bitmap[word] & (1u64 << bit)) == 0
    }

    #[inline]
    pub fn accept(&mut self, seq: u64) -> bool {
        if !self.check(seq) {
            return false;
        }
        match self.highest {
            None => {
                self.highest = Some(seq);
                let word = ((seq / 64) & 127) as usize;
                self.bitmap[word] |= 1u64 << (seq & 63);
            }
            Some(top) if seq > top => {
                let shift_words = (seq / 64) - (top / 64);
                if shift_words >= 128 {
                    self.bitmap.fill(0);
                } else {
                    for w in 1..=shift_words {
                        let clear_idx = (((top / 64) + w) & 127) as usize;
                        self.bitmap[clear_idx] = 0;
                    }
                }
                self.highest = Some(seq);
                let word = ((seq / 64) & 127) as usize;
                self.bitmap[word] |= 1u64 << (seq & 63);
            }
            Some(_) => {
                let word = ((seq / 64) & 127) as usize;
                self.bitmap[word] |= 1u64 << (seq & 63);
            }
        }
        true
    }

    /// Returns `true` if packet number `seq` is currently recorded as received inside the 8192-packet window.
    #[inline]
    pub fn is_received(&self, seq: u64) -> bool {
        let Some(top) = self.highest else {
            return false;
        };
        if seq > top || top - seq >= Self::WINDOW_SIZE {
            return false;
        }
        let word = ((seq / 64) & 127) as usize;
        let bit = seq & 63;
        (self.bitmap[word] & (1u64 << bit)) != 0
    }

    /// Computes an authentic 64-bit packet arrival bitmap anchored at `highest`
    /// (bit `i` = 1 iff packet `highest - i` has been received).
    pub fn recent_bitmap_64(&self) -> u64 {
        let Some(top) = self.highest else {
            return 0;
        };
        let mut mask = 0u64;
        let limit = 64u64.min(top + 1);
        for i in 0..limit {
            if self.is_received(top - i) {
                mask |= 1u64 << i;
            }
        }
        mask
    }

    /// Extracts up to `max_ranges` contiguous `[start_pn, end_pn]` inclusive ACK ranges
    /// descending from `highest` over the most recent `scan_depth` packets (`<= 512`),
    /// matching QUIC RFC 9000 / RFC 9002 `ACK` frames.
    pub fn recent_ack_ranges(&self, max_ranges: usize, scan_depth: u64) -> Vec<(u64, u64)> {
        let Some(top) = self.highest else {
            return Vec::new();
        };
        let depth = scan_depth.min(Self::WINDOW_SIZE).min(top + 1);
        let floor_pn = top + 1 - depth;
        let mut ranges = Vec::with_capacity(max_ranges.min(16));
        let mut cur = top;
        let mut in_range: Option<u64> = None;

        loop {
            if self.is_received(cur) {
                if in_range.is_none() {
                    in_range = Some(cur);
                }
            } else if let Some(end_pn) = in_range.take() {
                ranges.push((cur + 1, end_pn));
                if ranges.len() >= max_ranges {
                    return ranges;
                }
            }
            if cur == floor_pn {
                if let Some(end_pn) = in_range.take() {
                    if ranges.len() < max_ranges {
                        ranges.push((cur, end_pn));
                    }
                }
                break;
            }
            cur -= 1;
        }
        ranges
    }
}

/// RFC 6479 / 16-byte-block-style 2048-packet constant-time sliding anti-replay bitmap.
#[derive(Debug, Clone)]
pub struct ReplayWindow2048 {
    bitmap: [u64; 32],
    highest: Option<u64>,
}

impl Default for ReplayWindow2048 {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow2048 {
    pub const WINDOW_SIZE: u64 = 2048;

    pub fn new() -> Self {
        Self {
            bitmap: [0u64; 32],
            highest: None,
        }
    }

    #[inline]
    pub fn highest(&self) -> Option<u64> {
        self.highest
    }

    #[inline]
    pub fn check(&self, seq: u64) -> bool {
        let Some(top) = self.highest else {
            return true;
        };
        if seq > top {
            return true;
        }
        let diff = top - seq;
        if diff >= Self::WINDOW_SIZE {
            return false;
        }
        let word = ((seq / 64) & 31) as usize;
        let bit = seq & 63;
        (self.bitmap[word] & (1u64 << bit)) == 0
    }

    pub fn accept(&mut self, seq: u64) -> bool {
        if !self.check(seq) {
            return false;
        }
        match self.highest {
            None => {
                self.highest = Some(seq);
                let word = ((seq / 64) & 31) as usize;
                self.bitmap[word] |= 1u64 << (seq & 63);
            }
            Some(top) if seq > top => {
                let shift_words = (seq / 64) - (top / 64);
                if shift_words >= 32 {
                    self.bitmap.fill(0);
                } else {
                    for w in 1..=shift_words {
                        let clear_idx = (((top / 64) + w) & 31) as usize;
                        self.bitmap[clear_idx] = 0;
                    }
                }
                self.highest = Some(seq);
                let word = ((seq / 64) & 31) as usize;
                self.bitmap[word] |= 1u64 << (seq & 63);
            }
            Some(_) => {
                let word = ((seq / 64) & 31) as usize;
                self.bitmap[word] |= 1u64 << (seq & 63);
            }
        }
        true
    }
}

/// Length of the zero-knowledge cascade relay envelope v2:
/// `8B CSPRNG sender context_id (bit 0 = direction) + 4B monotonic packet_seq + 8B AES-128-GMAC-64 tag = 20 B`.
pub const RELAY_ENVELOPE_OVERHEAD: usize = 20;

/// Default maximum packets encrypted under a single derived `(context_id, AES-128-GMAC subkey)`
/// before automatic CSPRNG subkey rotation (`2^30` = 1,073,741,824 packets, strictly preventing `u32` wrap).
pub const DEFAULT_RELAY_REKEY_LIMIT: u32 = 1 << 30;

/// Directional domain tag encoded in `context_id & 1` and bound into `BLAKE2s-256` subkey derivation:
/// - `Uplink` (`0`): Client -> Relay, or Relay_i -> Relay_{i+1}
/// - `Downlink` (`1`): Relay -> Client, or Relay_{i+1} -> Relay_i
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayDirection {
    Uplink = 0,
    Downlink = 1,
}

impl RelayDirection {
    #[inline]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Uplink => Self::Downlink,
            Self::Downlink => Self::Uplink,
        }
    }
}

fn draw_relay_context_id(direction: RelayDirection, avoid: Option<u64>) -> u64 {
    loop {
        let mut raw = [0u8; 8];
        OsRng.fill_bytes(&mut raw);
        let cid = (u64::from_be_bytes(raw) & !1u64) | (direction as u64);
        if cid > 1 && Some(cid) != avoid {
            return cid;
        }
    }
}

fn derive_relay_context_subkey(
    relay_token: &[u8; 32],
    direction: RelayDirection,
    context_id: u64,
) -> (Aes128Gcm, [u8; 8]) {
    let mut kdf = Blake2s256::new();
    kdf.update(b"VOLOK-RELAY-GMAC64-V2");
    kdf.update([direction as u8]);
    kdf.update(relay_token);
    kdf.update(context_id.to_be_bytes());
    let derived = kdf.finalize();
    let mut key_16 = [0u8; 16];
    let mut iv_prefix = [0u8; 8];
    key_16.copy_from_slice(&derived[0..16]);
    iv_prefix.copy_from_slice(&derived[16..24]);
    (Aes128Gcm::new((&key_16).into()), iv_prefix)
}

#[inline]
fn try_compute_gmac64(
    gmac: &Aes128Gcm,
    iv_prefix: [u8; 8],
    context_id: u64,
    seq: u32,
    inner_pkt: &[u8],
) -> Result<[u8; 8], WireError> {
    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(&iv_prefix);
    nonce[8..12].copy_from_slice(&seq.to_be_bytes());
    // Bind `context_id || seq` and `inner_pkt` without heap allocation by passing `inner_pkt` as AAD
    // (`context_id` and `direction` are already cryptographically bound into `gmac` key and `iv_prefix`).
    let _ = context_id;
    let mut empty_plain: [u8; 0] = [];
    let full_tag = gmac
        .encrypt_in_place_detached(Aes128Nonce::from_slice(&nonce), inner_pkt, &mut empty_plain)
        .map_err(|_| WireError::RelayAuthFailed)?;
    let mut tag8 = [0u8; 8];
    tag8.copy_from_slice(&full_tag[..8]);
    Ok(tag8)
}

struct RelayTxState {
    context_id: u64,
    gmac: Aes128Gcm,
    iv_prefix: [u8; 8],
    next_seq: u32,
    rekey_limit: u32,
    rotations: u64,
}

impl RelayTxState {
    fn new(token: &[u8; 32], direction: RelayDirection, rekey_limit: u32) -> Self {
        let cid = draw_relay_context_id(direction, None);
        let (gmac, iv_prefix) = derive_relay_context_subkey(token, direction, cid);
        Self {
            context_id: cid,
            gmac,
            iv_prefix,
            next_seq: 0,
            rekey_limit: rekey_limit.max(1),
            rotations: 0,
        }
    }

    fn rotate(&mut self, token: &[u8; 32], direction: RelayDirection) {
        let next_cid = draw_relay_context_id(direction, Some(self.context_id));
        let (gmac, iv_prefix) = derive_relay_context_subkey(token, direction, next_cid);
        self.context_id = next_cid;
        self.gmac = gmac;
        self.iv_prefix = iv_prefix;
        self.next_seq = 0;
        self.rotations += 1;
    }
}

struct RelayRxSlot {
    context_id: u64,
    gmac: Aes128Gcm,
    iv_prefix: [u8; 8],
    replay: ReplayWindow8192,
    last_seq: u32,
}

struct RelayRxCache {
    sets: Vec<[Option<RelayRxSlot>; 2]>,
}

impl RelayRxCache {
    fn new() -> Self {
        let mut sets = Vec::with_capacity(64);
        for _ in 0..64 {
            sets.push([None, None]);
        }
        Self { sets }
    }

    fn verify_and_accept(
        &mut self,
        token: &[u8; 32],
        expected_dir: RelayDirection,
        context_id: u64,
        seq: u32,
        got_tag: &[u8],
        inner_pkt: &[u8],
    ) -> Result<(), WireError> {
        let idx = ((context_id >> 1) as usize) & 63;
        let pair = &mut self.sets[idx];

        let slot_pos = if pair[0].as_ref().is_some_and(|s| s.context_id == context_id) {
            0
        } else if pair[1].as_ref().is_some_and(|s| s.context_id == context_id) {
            1
        } else {
            let (gmac, iv_prefix) = derive_relay_context_subkey(token, expected_dir, context_id);
            let replace_pos = if pair[0].is_none() {
                0
            } else if pair[1].is_none() {
                1
            } else {
                usize::from(
                    pair[0].as_ref().map_or(0, |s| s.last_seq)
                        > pair[1].as_ref().map_or(0, |s| s.last_seq),
                )
            };
            pair[replace_pos] = Some(RelayRxSlot {
                context_id,
                gmac,
                iv_prefix,
                replay: ReplayWindow8192::new(),
                last_seq: 0,
            });
            replace_pos
        };

        let Some(slot) = pair[slot_pos].as_mut() else {
            return Err(WireError::RelayAuthFailed);
        };
        if !slot.replay.check(u64::from(seq)) {
            return Err(WireError::InvalidHeader);
        }
        let expected_tag =
            try_compute_gmac64(&slot.gmac, slot.iv_prefix, context_id, seq, inner_pkt)?;
        let mut diff = 0u8;
        for i in 0..8 {
            diff |= got_tag[i] ^ expected_tag[i];
        }
        if diff != 0 {
            return Err(WireError::InvalidHeader);
        }
        if !slot.replay.accept(u64::from(seq)) {
            return Err(WireError::InvalidHeader);
        }
        slot.last_seq = slot.last_seq.max(seq);
        Ok(())
    }
}

/// Hardware-accelerated Volok `AES-128-GMAC-64` (`RelayEnvelope v2`, `20 B`) authenticator with:
/// - **Per-instance CSPRNG `context_id` subkey derivation**: distinct `AES-128` key + `64-bit` IV salt
///   across clients, restarts, and uplink/downlink directions (preventing NIST SP 800-38D / RFC 4543 §2
///   key-nonce reuse across senders, directions, and restarts),
/// - **Automatic subkey rotation** prior to sequence-number exhaustion (`DEFAULT_RELAY_REKEY_LIMIT = 2^30`),
/// - **Fail-closed tag generation** (`Result`, zero silent fallback) and per-context `ReplayWindow8192` anti-replay.
#[derive(Clone)]
pub struct RelayAuthenticator {
    token: [u8; 32],
    tx_direction: RelayDirection,
    expected_rx_direction: RelayDirection,
    tx_state: Arc<Mutex<RelayTxState>>,
    rx_cache: Arc<Mutex<RelayRxCache>>,
}

impl RelayAuthenticator {
    /// Creates a client-side (or upstream-facing relay leg) authenticator:
    /// wraps `Uplink` (`bit 0 = 0`) envelopes and verifies incoming `Downlink` (`bit 0 = 1`) envelopes.
    pub fn new_client_side(relay_token: &[u8; 32]) -> Self {
        Self::with_directions(
            relay_token,
            RelayDirection::Uplink,
            RelayDirection::Downlink,
            DEFAULT_RELAY_REKEY_LIMIT,
        )
    }

    /// Creates a relay downstream-listener authenticator:
    /// verifies incoming `Uplink` (`bit 0 = 0`) envelopes from clients and wraps `Downlink` (`bit 0 = 1`) replies.
    pub fn new_relay_side(relay_token: &[u8; 32]) -> Self {
        Self::with_directions(
            relay_token,
            RelayDirection::Downlink,
            RelayDirection::Uplink,
            DEFAULT_RELAY_REKEY_LIMIT,
        )
    }

    /// Symmetric single-direction helper (`Uplink -> Uplink`) for standalone microbenchmarks and unit tests.
    pub fn new(relay_token: &[u8; 32]) -> Self {
        Self::with_directions(
            relay_token,
            RelayDirection::Uplink,
            RelayDirection::Uplink,
            DEFAULT_RELAY_REKEY_LIMIT,
        )
    }

    pub fn with_directions(
        relay_token: &[u8; 32],
        tx_direction: RelayDirection,
        expected_rx_direction: RelayDirection,
        rekey_limit: u32,
    ) -> Self {
        Self {
            token: *relay_token,
            tx_direction,
            expected_rx_direction,
            tx_state: Arc::new(Mutex::new(RelayTxState::new(
                relay_token,
                tx_direction,
                rekey_limit,
            ))),
            rx_cache: Arc::new(Mutex::new(RelayRxCache::new())),
        }
    }

    /// Returns `(current_context_id, next_seq, total_subkey_rotations)` for diagnostics and audit tests.
    pub fn tx_context_snapshot(&self) -> Result<(u64, u32, u64), WireError> {
        let guard = self
            .tx_state
            .lock()
            .map_err(|_| WireError::RelayAuthFailed)?;
        Ok((guard.context_id, guard.next_seq, guard.rotations))
    }

    /// Fail-closed hardware-accelerated envelope wrapper (`[8B context_id || 4B seq || 8B tag || inner_pkt]`).
    #[inline]
    pub fn try_wrap(&self, inner_pkt: &[u8], out: &mut Vec<u8>) -> Result<(), WireError> {
        let (cid, seq, tag8) = {
            let mut guard = self
                .tx_state
                .lock()
                .map_err(|_| WireError::RelayAuthFailed)?;
            if guard.next_seq >= guard.rekey_limit {
                guard.rotate(&self.token, self.tx_direction);
            }
            let seq = guard.next_seq;
            let cid = guard.context_id;
            let tag = try_compute_gmac64(&guard.gmac, guard.iv_prefix, cid, seq, inner_pkt)?;
            guard.next_seq = guard.next_seq.saturating_add(1);
            (cid, seq, tag)
        };
        out.clear();
        out.reserve(RELAY_ENVELOPE_OVERHEAD + inner_pkt.len());
        out.extend_from_slice(&cid.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&tag8);
        out.extend_from_slice(inner_pkt);
        Ok(())
    }

    /// Wraps `inner_pkt` using this authenticator's monotonic `RelayTxState` (`_legacy_hint` ignored).
    #[inline]
    pub fn wrap(&self, _legacy_hint: u32, inner_pkt: &[u8], out: &mut Vec<u8>) {
        if self.try_wrap(inner_pkt, out).is_err() {
            out.clear();
        }
    }

    /// Verifies direction bit, per-context anti-replay window, and constant-time `AES-128-GMAC-64` tag.
    #[inline]
    pub fn unwrap<'a>(&self, wire_pkt: &'a [u8]) -> Result<&'a [u8], WireError> {
        if wire_pkt.len() <= RELAY_ENVELOPE_OVERHEAD {
            return Err(WireError::Truncated {
                needed: RELAY_ENVELOPE_OVERHEAD + 1,
                got: wire_pkt.len(),
            });
        }
        let mut cid_bytes = [0u8; 8];
        cid_bytes.copy_from_slice(&wire_pkt[0..8]);
        let context_id = u64::from_be_bytes(cid_bytes);
        if (context_id & 1) != (self.expected_rx_direction as u64) || context_id <= 1 {
            return Err(WireError::RelayAuthFailed);
        }
        let seq = u32::from_be_bytes([wire_pkt[8], wire_pkt[9], wire_pkt[10], wire_pkt[11]]);
        let got_tag = &wire_pkt[12..20];
        let inner = &wire_pkt[RELAY_ENVELOPE_OVERHEAD..];

        let mut cache = self
            .rx_cache
            .lock()
            .map_err(|_| WireError::RelayAuthFailed)?;
        cache.verify_and_accept(
            &self.token,
            self.expected_rx_direction,
            context_id,
            seq,
            got_tag,
            inner,
        )?;
        Ok(inner)
    }
}

/// Legacy software `BLAKE2s-256` full-packet relay MAC retained solely for comparative A/B benchmarking in `Gate 27`.
#[inline]
pub fn compute_relay_mac8_blake2s_legacy(
    relay_token: &[u8; 32],
    salt: [u8; 4],
    inner_pkt: &[u8],
) -> [u8; 8] {
    let mut hasher = Blake2s256::new();
    hasher.update(b"volok-cascade-relay-v04");
    hasher.update(relay_token);
    hasher.update(salt);
    hasher.update((inner_pkt.len() as u16).to_be_bytes());
    hasher.update(inner_pkt);
    let digest = hasher.finalize();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

std::thread_local! {
    static RELAY_AUTH_CACHE: std::cell::RefCell<Vec<([u8; 32], RelayAuthenticator)>> =
        std::cell::RefCell::new(Vec::with_capacity(8));
}

/// Convenience stateless wrapper backed by a per-thread `RelayAuthenticator` (`Uplink` symmetric profile);
/// production daemons (`volok-client`, `volok-relay`) use explicit directional `new_client_side` / `new_relay_side`.
pub fn wrap_relay_envelope(
    relay_token: &[u8; 32],
    _legacy_hint: u32,
    inner_pkt: &[u8],
    out: &mut Vec<u8>,
) {
    RELAY_AUTH_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some((_, existing)) = cache.iter().find(|(t, _)| t == relay_token) {
            existing.wrap(0, inner_pkt, out);
            return;
        }
        let auth = RelayAuthenticator::new(relay_token);
        auth.wrap(0, inner_pkt, out);
        if cache.len() >= 8 {
            cache.remove(0);
        }
        cache.push((*relay_token, auth));
    });
}

/// Convenience verifier matching `wrap_relay_envelope`.
pub fn unwrap_relay_envelope<'a>(
    relay_token: &[u8; 32],
    wire_pkt: &'a [u8],
) -> Result<&'a [u8], WireError> {
    RELAY_AUTH_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some((_, existing)) = cache.iter().find(|(t, _)| t == relay_token) {
            return existing.unwrap(wire_pkt);
        }
        let auth = RelayAuthenticator::new(relay_token);
        if cache.len() >= 8 {
            cache.remove(0);
        }
        cache.push((*relay_token, auth));
        cache
            .last()
            .ok_or(WireError::RelayAuthFailed)
            .and_then(|(_, a)| a.unwrap(wire_pkt))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rfc9001_quic_initial_white_sni_rotation_and_compact_sizing() {
        let sni0 = select_rotating_sni(0, 0, &[]);
        let sni1 = select_rotating_sni(1, 0, &[]);
        let sni_hop = select_rotating_sni(0, 1, &[]);
        assert_ne!(sni0, sni1);
        assert_ne!(sni0, sni_hop);

        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let scid = [0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01];
        let msg = HandshakeEnvelope::ClientInitial {
            dcid,
            scid,
            sni: sni0.to_string(),
            retry_cookie: None,
            noise_payload: vec![0x7A; 96],
        };
        let wire = msg.encode(0).unwrap();
        assert!((QUIC_INITIAL_MIN_LEN..=QUIC_INITIAL_MAX_COMPACT_LEN).contains(&wire.len()));
        assert_ne!(wire.len() % 16, 0);
        assert_eq!(wire[0] & 0xF0, 0xC0);
        assert_eq!(&wire[1..5], &[0, 0, 0, 1]);

        let body_entropy = shannon_entropy_bits(&wire[26..]);
        assert!(body_entropy > 7.80);
        assert!(!wire.windows(sni0.len()).any(|w| w == sni0.as_bytes()));
        assert!(!wire.windows(16).any(|w| w == [0u8; 16]));
        assert_eq!(HandshakeEnvelope::decode(&wire).unwrap(), msg);
    }

    #[test]
    fn webrtc_stun_dtls_cps_compiler_and_tcp_tls13_fallback_roundtrip() {
        // 1. Authentic RFC 5389 STUN Binding Request with IEEE CRC-32 FINGERPRINT
        let stun = generate_stun_binding_request(0x2027);
        assert!(verify_stun_binding_request(&stun));

        // 2. TLV pre-flight CPS compiler (`<b 0x...>`, `<rc N>`, `<rd N>`, `<t>`, `<r N>`)
        let cps = compile_cps_signature(
            "<b 0x0001001c2112a442><rc 8><rd 4><t><r 12>",
            0x9999,
            1_798_800_000,
        )
        .unwrap();
        assert_eq!(cps.len(), 8 + 8 + 4 + 4 + 12);
        assert_eq!(
            &cps[0..8],
            &[0x00, 0x01, 0x00, 0x1c, 0x21, 0x12, 0xa4, 0x42]
        );

        // 3. WebRTC DTLS 1.2 Handshake Envelope (`0x16 0xFE 0xFD`, non-mod-16 length)
        let server_pub = [0x55u8; 32];
        let msg = HandshakeEnvelope::ClientInitial {
            dcid: [3; 8],
            scid: [4; 8],
            sni: "rtc.routuber.org".to_string(),
            retry_cookie: None,
            noise_payload: vec![0xEE; 96],
        };
        let dtls_wire = msg
            .encode_with_profile(WireProfile::WebRtcStunDtls, Some(&server_pub), 320)
            .unwrap();
        assert_eq!(&dtls_wire[0..3], &[0x16, 0xFE, 0xFD]);
        assert_ne!(dtls_wire.len() % 16, 0);
        assert_eq!(
            HandshakeEnvelope::decode_with_key(&dtls_wire, Some(&server_pub)).unwrap(),
            msg
        );

        // 4. TCP-443 TLS 1.3 ApplicationData Record Fallback Framer (split TCP segment test)
        let mut rec1 = Vec::new();
        let mut rec2 = Vec::new();
        TcpRecordFramer::wrap_tls_app_record(&dtls_wire, &mut rec1).unwrap();
        TcpRecordFramer::wrap_tls_app_record(b"volok-1rtt-datagram", &mut rec2).unwrap();
        let mut stream = rec1;
        stream.extend_from_slice(&rec2);

        let mut framer = TcpRecordFramer::new();
        assert_eq!(framer.push_tcp_bytes(&stream[..11]).unwrap().len(), 0);
        let extracted = framer.push_tcp_bytes(&stream[11..]).unwrap();
        assert_eq!(extracted.len(), 2);
        assert_eq!(extracted[0], dtls_wire);
        assert_eq!(extracted[1], b"volok-1rtt-datagram");
    }

    #[test]
    fn uniform_entropy_profile_rejects_wrong_server_key() {
        let server_pub = [0x42u8; 32];
        let wrong_pub = [0x43u8; 32];
        let junk = generate_calibration_train(0x1234, 4);
        assert_eq!(junk.len(), 4);
        for j in &junk {
            assert_ne!(j.len() % 16, 0);
            assert!(shannon_entropy_bits(j) > 7.0);
        }

        let msg = HandshakeEnvelope::ClientInitial {
            dcid: [1; 8],
            scid: [2; 8],
            sni: "edge.routuber.org".to_string(),
            retry_cookie: Some([0xAB; 16]),
            noise_payload: vec![0xCD; 96],
        };
        let wire = msg
            .encode_with_profile(WireProfile::UniformEntropy, Some(&server_pub), 1200)
            .unwrap();
        assert_ne!(wire.len() % 16, 0);
        assert!(shannon_entropy_bits(&wire) > 7.75);
        assert!(HandshakeEnvelope::decode_with_key(&wire, None).is_err());
        assert!(HandshakeEnvelope::decode_with_key(&wire, Some(&wrong_pub)).is_err());
        assert_eq!(
            HandshakeEnvelope::decode_with_key(&wire, Some(&server_pub)).unwrap(),
            msg
        );
    }

    #[test]
    fn cascade_relay_envelope_authenticates_and_blocks_unauthorized_probes() {
        let token = [0x7Au8; 32];
        let wrong_token = [0x7Bu8; 32];
        let inner = b"encrypted-volok-1rtt-payload-to-exit";

        // 1. Multi-client + restart + directional domain separation + auto-rekey before counter wrap
        let client_a = RelayAuthenticator::with_directions(
            &token,
            RelayDirection::Uplink,
            RelayDirection::Downlink,
            8, // Force subkey rotation after 8 packets!
        );
        let client_b = RelayAuthenticator::new_client_side(&token);
        let client_a_restarted = RelayAuthenticator::new_client_side(&token);
        let relay = RelayAuthenticator::new_relay_side(&token);
        let bad_relay = RelayAuthenticator::new_relay_side(&wrong_token);

        let (cid_a0, _, _) = client_a.tx_context_snapshot().unwrap();
        let (cid_b0, _, _) = client_b.tx_context_snapshot().unwrap();
        let (cid_ar, _, _) = client_a_restarted.tx_context_snapshot().unwrap();
        let (cid_rel, _, _) = relay.tx_context_snapshot().unwrap();
        assert_ne!(cid_a0, cid_b0);
        assert_ne!(cid_a0, cid_ar);
        assert_eq!(cid_a0 & 1, 0); // Uplink bit = 0
        assert_eq!(cid_rel & 1, 1); // Downlink bit = 1

        let mut up_pkt = Vec::new();
        for i in 0..20u32 {
            client_a.try_wrap(inner, &mut up_pkt).unwrap();
            assert_eq!(up_pkt.len(), RELAY_ENVELOPE_OVERHEAD + inner.len());
            assert_eq!(relay.unwrap(&up_pkt).unwrap(), inner);
            // Replay of exact same envelope must be rejected!
            assert!(relay.unwrap(&up_pkt).is_err());
            // Reflection attack (feeding an Uplink packet back into Client's Downlink verifier) must fail!
            assert!(client_a.unwrap(&up_pkt).is_err());
            assert!(bad_relay.unwrap(&up_pkt).is_err());
            if i == 10 {
                let (cid_rot, _, rots) = client_a.tx_context_snapshot().unwrap();
                assert!(rots >= 1);
                assert_ne!(cid_rot, cid_a0);
            }
        }

        // Relay -> Client Downlink direction
        let mut down_pkt = Vec::new();
        relay.try_wrap(inner, &mut down_pkt).unwrap();
        assert_eq!(client_a.unwrap(&down_pkt).unwrap(), inner);
        // Reflecting Downlink packet back into Relay's Uplink verifier must fail!
        assert!(relay.unwrap(&down_pkt).is_err());

        // Bit-flip tamper check
        let mut wrapped = Vec::new();
        wrap_relay_envelope(&token, 0, inner, &mut wrapped);
        assert_eq!(unwrap_relay_envelope(&token, &wrapped).unwrap(), inner);
        wrapped[22] ^= 0x01;
        assert!(unwrap_relay_envelope(&token, &wrapped).is_err());
    }

    #[test]
    fn replay_window_and_rfc9000_pn_reconstruction() {
        let mut rw = ReplayWindow2048::new();
        assert!(rw.accept(100));
        assert!(!rw.accept(100));
        assert!(rw.accept(3000));
        assert!(!rw.check(952));
        assert!(rw.accept(953));

        let high = 0x0000_0001_FFFF_FFF0u64;
        let next_full = 0x0000_0002_0000_0005u64;
        assert_eq!(reconstruct_packet_num(high, next_full as u32), next_full);
    }

    proptest! {
        #[test]
        fn fuzz_wire_decoder_never_panics(random_bytes in prop::collection::vec(any::<u8>(), 0..1600)) {
            let spub = [0x99u8; 32];
            let _ = HandshakeEnvelope::decode_with_key(&random_bytes, Some(&spub));
            let _ = ShortHeader::decode_unmasked(&random_bytes);
            let _ = Frame::decode_all(&random_bytes);
            let _ = verify_stun_binding_request(&random_bytes);
            let _ = unwrap_relay_envelope(&spub, &random_bytes);
        }

        #[test]
        fn prop_frames_roundtrip(
            stream_id in any::<u32>(),
            offset in any::<u64>(),
            payload in prop::collection::vec(any::<u8>(), 0..512),
            block_id in any::<u32>(),
            largest_pkt in any::<u64>()
        ) {
            let frames = vec![
                Frame::StreamData { stream_id: stream_id & 0x7F, offset: offset & 0xFFFF_FFFF, fin: false, data: payload.clone() },
                Frame::StreamData { stream_id, offset, fin: true, data: payload.clone() },
                Frame::FecShard { block_id, k: 16, m: 4, shard_idx: 3, orig_len: payload.len() as u16, shard_data: payload.clone() },
                Frame::GamingData { seq: block_id, data: payload.clone() },
                Frame::GamingParity { end_seq: block_id, window: 2, parity_data: payload },
                Frame::Ack { path_id: 2, largest_pkt, ack_delay_us: 450, delivered_bytes: 98304, wire_loss_permille: 145, ack_bitmap: 0xFFFF_00FF },
                Frame::NackNeedRepair { block_id, missing_count: 2 },
                Frame::StreamSync {
                    consumed_stream_bytes: offset,
                    rwnd_bytes: 524_288,
                    min_incomplete_block_id: block_id,
                    rx_wire_rate_bps: 5_000_000,
                    streams: vec![(stream_id, offset, offset.saturating_add(1400))],
                },
                Frame::AckRanges {
                    largest_pkt,
                    ack_delay_us: 320,
                    delivered_wire_bytes: 131_072,
                    wire_loss_permille: 12,
                    ranges: vec![(largest_pkt.saturating_sub(10), largest_pkt)],
                },
                Frame::Padding { len: 17 },
            ];
            let mut buf = Vec::new();
            for f in &frames {
                f.encode_into(&mut buf);
            }
            let parsed = Frame::decode_all(&buf).unwrap();
            prop_assert_eq!(parsed, frames);
        }
    }
}
