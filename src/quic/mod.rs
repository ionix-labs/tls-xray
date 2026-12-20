use std::collections::BTreeMap;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;

/// RFC 9000 QUIC Version 1 wire version number.
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
/// RFC 9369 QUIC Version 2 wire version number.
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

/// RFC 9001 §5.2 QUIC v1 Initial Salt.
pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 §3.3.1 QUIC v2 Initial Salt.
pub const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Maximum Connection ID length permitted in QUIC v1 / v2 long headers (RFC 9000 §17.2).
pub const MAX_QUIC_CID_LEN: usize = 20;

/// Hard per-direction cap (16 KiB) for QUIC `CRYPTO` stream reassembly.
pub const MAX_QUIC_CRYPTO_BUFFER: usize = 16_384;

/// Hard cap on disjoint out-of-order segments in `QuicCryptoBuffer` (anti-fragmentation DoS).
pub const MAX_QUIC_CRYPTO_SEGMENTS: usize = 64;

/// Maximum buffered out-of-order single packet when Server Initial arrives before Client Initial.
pub const MAX_PENDING_INITIAL_PACKET: usize = 4_096;

/// Maximum coalesced Initial packets processed from a single UDP datagram.
const MAX_COALESCED_INITIALS: usize = 4;

/// Supported QUIC wire versions for Initial packet decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuicVersion {
    V1,
    V2,
}

impl QuicVersion {
    #[inline]
    pub const fn from_wire(version: u32) -> Option<Self> {
        match version {
            QUIC_VERSION_1 => Some(Self::V1),
            QUIC_VERSION_2 => Some(Self::V2),
            _ => None,
        }
    }

    #[inline]
    pub const fn initial_salt(self) -> &'static [u8; 20] {
        match self {
            Self::V1 => &QUIC_V1_INITIAL_SALT,
            Self::V2 => &QUIC_V2_INITIAL_SALT,
        }
    }

    #[inline]
    pub const fn initial_type_bits(self) -> u8 {
        match self {
            Self::V1 => 0x00,
            Self::V2 => 0x10,
        }
    }

    #[inline]
    const fn key_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic key",
            Self::V2 => b"quicv2 key",
        }
    }

    #[inline]
    const fn iv_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic iv",
            Self::V2 => b"quicv2 iv",
        }
    }

    #[inline]
    const fn hp_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic hp",
            Self::V2 => b"quicv2 hp",
        }
    }
}

/// Endpoint role for QUIC Initial key derivation (`"client in"` vs `"server in"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuicRole {
    Client,
    Server,
}

impl QuicRole {
    #[inline]
    const fn initial_secret_label(self) -> &'static [u8] {
        match self {
            Self::Client => b"client in",
            Self::Server => b"server in",
        }
    }
}

/// Errors returned by panic-free QUIC Initial header parsing and AEAD decryption.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QuicError {
    #[error("QUIC packet is truncated")]
    Truncated,
    #[error("not a QUIC v1/v2 Initial long-header packet")]
    NotInitialPacket,
    #[error("invalid QUIC header length or CID length")]
    InvalidHeader,
    #[error("HKDF key derivation failed")]
    KeyDerivationFailed,
    #[error("AES-128-GCM authentication or decryption failed")]
    DecryptionFailed,
}

/// Derived RFC 9001 §5.2 / RFC 9369 §3.3 Initial packet & header protection keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// Decrypted QUIC v1/v2 Initial packet metadata and plaintext frame payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedInitialPacket {
    pub version: QuicVersion,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub token: Vec<u8>,
    pub packet_number: u64,
    pub header: Vec<u8>,
    pub payload: Vec<u8>,
    /// Exact byte length of this Initial packet within the UDP datagram (for coalesced packets).
    pub consumed_len: usize,
}

/// Extracted QUIC `CRYPTO` frame (`frame_type == 0x06`) carrying raw TLS 1.3 handshake bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicCryptoFrame {
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Panic-free cursor over a QUIC packet or frame payload slice.
struct QuicCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> QuicCursor<'a> {
    #[inline]
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    const fn position(&self) -> usize {
        self.pos
    }

    #[inline]
    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], QuicError> {
        let end = self.pos.checked_add(n).ok_or(QuicError::InvalidHeader)?;
        let slice = self.buf.get(self.pos..end).ok_or(QuicError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8, QuicError> {
        let b = self.read_exact(1)?;
        Ok(*b.first().ok_or(QuicError::Truncated)?)
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32, QuicError> {
        let b = self.read_exact(4)?;
        let arr: [u8; 4] = b.try_into().map_err(|_| QuicError::Truncated)?;
        Ok(u32::from_be_bytes(arr))
    }

    /// Decode an RFC 9000 §16 Variable-Length Integer without panicking.
    #[inline]
    fn read_varint(&mut self) -> Result<u64, QuicError> {
        let first = self.read_u8()?;
        let prefix = first >> 6;
        let low = (first & 0x3f) as u64;
        match prefix {
            0 => Ok(low),
            1 => {
                let b1 = self.read_u8()? as u64;
                Ok((low << 8) | b1)
            }
            2 => {
                let rest = self.read_exact(3)?;
                let b1 = *rest.first().ok_or(QuicError::Truncated)? as u64;
                let b2 = *rest.get(1).ok_or(QuicError::Truncated)? as u64;
                let b3 = *rest.get(2).ok_or(QuicError::Truncated)? as u64;
                Ok((low << 24) | (b1 << 16) | (b2 << 8) | b3)
            }
            _ => {
                let rest = self.read_exact(7)?;
                let mut val = low;
                for &byte in rest {
                    val = (val << 8) | (byte as u64);
                }
                Ok(val)
            }
        }
    }
}

/// Zero-allocation RFC 8446 §7.1 / RFC 9001 §5.2 `HKDF-Expand-Label(Secret, Label, "", Length)`.
fn hkdf_expand_label(prk: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Result<(), QuicError> {
    let full_label_len = 6usize
        .checked_add(label.len())
        .ok_or(QuicError::KeyDerivationFailed)?;
    let info_len = 2usize
        .checked_add(1)
        .and_then(|v| v.checked_add(full_label_len))
        .and_then(|v| v.checked_add(1))
        .ok_or(QuicError::KeyDerivationFailed)?;
    if full_label_len > 255 || info_len > 32 || out.len() > u16::MAX as usize {
        return Err(QuicError::KeyDerivationFailed);
    }

    let mut info = [0u8; 32];
    let len_be = (out.len() as u16).to_be_bytes();
    info[0] = len_be[0];
    info[1] = len_be[1];
    info[2] = full_label_len as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    info[9 + label.len()] = 0; // empty context

    prk.expand(&info[..info_len], out)
        .map_err(|_| QuicError::KeyDerivationFailed)
}

/// Derive RFC 9001 §5.2 / RFC 9369 §3.3 Initial packet & header protection keys (`key`, `iv`, `hp`).
pub fn derive_initial_keys(
    version: QuicVersion,
    dcid: &[u8],
    role: QuicRole,
) -> Result<InitialKeys, QuicError> {
    let initial_hkdf = Hkdf::<Sha256>::new(Some(version.initial_salt()), dcid);

    let mut role_secret = [0u8; 32];
    hkdf_expand_label(&initial_hkdf, role.initial_secret_label(), &mut role_secret)?;

    let role_hkdf =
        Hkdf::<Sha256>::from_prk(&role_secret).map_err(|_| QuicError::KeyDerivationFailed)?;

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&role_hkdf, version.key_label(), &mut key)?;
    hkdf_expand_label(&role_hkdf, version.iv_label(), &mut iv)?;
    hkdf_expand_label(&role_hkdf, version.hp_label(), &mut hp)?;

    Ok(InitialKeys { key, iv, hp })
}

/// RFC 9000 Appendix A.3 packet number reconstruction from a truncated 1..4 byte wire PN.
pub fn decode_packet_number(largest_pn: Option<u64>, truncated_pn: u32, pn_len: usize) -> u64 {
    let Some(largest) = largest_pn else {
        return truncated_pn as u64;
    };
    let pn_nbits = (pn_len as u32).clamp(1, 4).saturating_mul(8);
    let expected_pn = largest.saturating_add(1);
    let pn_win: u64 = 1u64 << pn_nbits;
    let pn_hwin: u64 = pn_win >> 1;
    let pn_mask: u64 = pn_win.saturating_sub(1);

    let candidate_pn = (expected_pn & !pn_mask) | (truncated_pn as u64);
    let max_pn_limit = (1u64 << 62).saturating_sub(pn_win);

    if candidate_pn
        .checked_add(pn_hwin)
        .is_some_and(|v| v <= expected_pn)
        && candidate_pn < max_pn_limit
    {
        candidate_pn.saturating_add(pn_win)
    } else if expected_pn
        .checked_add(pn_hwin)
        .is_some_and(|v| candidate_pn > v)
        && candidate_pn >= pn_win
    {
        candidate_pn.saturating_sub(pn_win)
    } else {
        candidate_pn
    }
}

struct InitialHeaderPrefix<'a> {
    version: QuicVersion,
    dcid: &'a [u8],
    scid: &'a [u8],
    token: &'a [u8],
    pn_offset: usize,
    pkt_end: usize,
}

fn parse_initial_header_prefix(datagram: &[u8]) -> Result<InitialHeaderPrefix<'_>, QuicError> {
    let mut cur = QuicCursor::new(datagram);
    let first_byte = cur.read_u8()?;

    // Long Header (bit 7 = 1) and Fixed Bit (bit 6 = 1).
    if (first_byte & 0xc0) != 0xc0 {
        return Err(QuicError::NotInitialPacket);
    }

    let wire_ver = cur.read_u32()?;
    let version = QuicVersion::from_wire(wire_ver).ok_or(QuicError::NotInitialPacket)?;
    if (first_byte & 0x30) != version.initial_type_bits() {
        return Err(QuicError::NotInitialPacket);
    }

    let dcid_len = cur.read_u8()? as usize;
    if dcid_len > MAX_QUIC_CID_LEN {
        return Err(QuicError::InvalidHeader);
    }
    let dcid = cur.read_exact(dcid_len)?;

    let scid_len = cur.read_u8()? as usize;
    if scid_len > MAX_QUIC_CID_LEN {
        return Err(QuicError::InvalidHeader);
    }
    let scid = cur.read_exact(scid_len)?;

    let token_len_u64 = cur.read_varint()?;
    let token_len = usize::try_from(token_len_u64).map_err(|_| QuicError::InvalidHeader)?;
    let token = cur.read_exact(token_len)?;

    let length_u64 = cur.read_varint()?;
    let length = usize::try_from(length_u64).map_err(|_| QuicError::InvalidHeader)?;
    let pn_offset = cur.position();
    let pkt_end = pn_offset
        .checked_add(length)
        .ok_or(QuicError::InvalidHeader)?;

    // Header protection requires sampling 16 bytes at `pn_offset + 4`.
    let sample_end = pn_offset.checked_add(20).ok_or(QuicError::InvalidHeader)?;
    if pkt_end > datagram.len() || sample_end > pkt_end {
        return Err(QuicError::Truncated);
    }

    Ok(InitialHeaderPrefix {
        version,
        dcid,
        scid,
        token,
        pn_offset,
        pkt_end,
    })
}

/// Lightweight unauthenticated Initial header preview (for flow/CID routing before allocation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicInitialPeek {
    pub version: QuicVersion,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub token_len: usize,
    pub pkt_len: usize,
}

/// Peek the first QUIC v1/v2 Initial packet header in a datagram without decrypting or allocating state.
pub fn peek_initial_header(datagram: &[u8]) -> Option<QuicInitialPeek> {
    let prefix = parse_initial_header_prefix(datagram).ok()?;
    Some(QuicInitialPeek {
        version: prefix.version,
        dcid: prefix.dcid.to_vec(),
        scid: prefix.scid.to_vec(),
        token_len: prefix.token.len(),
        pkt_len: prefix.pkt_end,
    })
}

/// Attempt to authenticate and decrypt the first packet in `datagram` as a QUIC Client Initial.
/// Used to reject forged/unauthenticated packets before allocating per-connection state.
pub fn try_authenticate_client_initial(datagram: &[u8]) -> Option<DecryptedInitialPacket> {
    let prefix = parse_initial_header_prefix(datagram).ok()?;
    let pkt = datagram.get(..prefix.pkt_end)?;
    decrypt_initial_packet(pkt, QuicRole::Client, None, None).ok()
}

/// Panic-free pure-Rust decryptor for a single QUIC v1 or v2 Initial packet (RFC 9001 / RFC 9369).
///
/// - If `key_dcid` is `None`, Initial keys are derived from the packet's own `DCID` (Client Initial).
/// - If `key_dcid` is `Some(dcid)`, Initial keys are derived from `dcid` (Server Initial, which
///   uses the client's original `DCID` rather than the server header's `DCID`).
pub fn decrypt_initial_packet(
    datagram: &[u8],
    role: QuicRole,
    key_dcid: Option<&[u8]>,
    largest_pn: Option<u64>,
) -> Result<DecryptedInitialPacket, QuicError> {
    let prefix = parse_initial_header_prefix(datagram)?;
    let pkt = datagram
        .get(..prefix.pkt_end)
        .ok_or(QuicError::Truncated)?;

    let derivation_dcid = key_dcid.unwrap_or(prefix.dcid);
    let keys = derive_initial_keys(prefix.version, derivation_dcid, role)?;

    // RFC 9001 §5.4.1 / §5.4.3: AES-128-ECB Header Protection removal.
    let sample_start = prefix
        .pn_offset
        .checked_add(4)
        .ok_or(QuicError::InvalidHeader)?;
    let sample_end = sample_start
        .checked_add(16)
        .ok_or(QuicError::InvalidHeader)?;
    let sample = pkt
        .get(sample_start..sample_end)
        .ok_or(QuicError::Truncated)?;

    let mut mask = Block::default();
    mask.copy_from_slice(sample);
    let hp_cipher = Aes128::new_from_slice(&keys.hp).map_err(|_| QuicError::KeyDerivationFailed)?;
    hp_cipher.encrypt_block(&mut mask);

    let first_protected = *pkt.first().ok_or(QuicError::Truncated)?;
    let unmasked_first = first_protected ^ (mask[0] & 0x0f);
    let pn_len = ((unmasked_first & 0x03) as usize) + 1;

    let pn_end = prefix
        .pn_offset
        .checked_add(pn_len)
        .ok_or(QuicError::InvalidHeader)?;
    let min_end = pn_end.checked_add(16).ok_or(QuicError::InvalidHeader)?;
    if min_end > pkt.len() {
        return Err(QuicError::Truncated);
    }

    let mut unmasked_pn_bytes = [0u8; 4];
    let mut truncated_pn = 0u32;
    let protected_pn = pkt
        .get(prefix.pn_offset..pn_end)
        .ok_or(QuicError::Truncated)?;
    for i in 0..pn_len {
        let plain = protected_pn[i] ^ mask[1 + i];
        unmasked_pn_bytes[i] = plain;
        truncated_pn = (truncated_pn << 8) | (plain as u32);
    }

    let packet_number = decode_packet_number(largest_pn, truncated_pn, pn_len);

    // Build unmasked header AAD (`0..pn_offset + pn_len`).
    let mut header = pkt
        .get(..pn_end)
        .ok_or(QuicError::Truncated)?
        .to_vec();
    if let Some(first_slot) = header.first_mut() {
        *first_slot = unmasked_first;
    }
    if let Some(pn_slot) = header.get_mut(prefix.pn_offset..pn_end) {
        pn_slot.copy_from_slice(&unmasked_pn_bytes[..pn_len]);
    }

    // RFC 9001 §5.3: nonce = iv XOR left-padded 12-byte big-endian packet_number.
    let mut nonce_bytes = keys.iv;
    let pn_be = packet_number.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let ciphertext = pkt.get(pn_end..).ok_or(QuicError::Truncated)?;
    let aead = Aes128Gcm::new_from_slice(&keys.key).map_err(|_| QuicError::KeyDerivationFailed)?;
    let payload = aead
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &header,
            },
        )
        .map_err(|_| QuicError::DecryptionFailed)?;

    Ok(DecryptedInitialPacket {
        version: prefix.version,
        dcid: prefix.dcid.to_vec(),
        scid: prefix.scid.to_vec(),
        token: prefix.token.to_vec(),
        packet_number,
        header,
        payload,
        consumed_len: prefix.pkt_end,
    })
}

/// Panic-free parser extracting `CRYPTO` frames (`0x06`) from a decrypted QUIC Initial payload.
///
/// Properly skips `PADDING` (`0x00`), `PING` (`0x01`), `ACK` (`0x02`), `ACK_ECN` (`0x03`),
/// and `CONNECTION_CLOSE` (`0x1c` / `0x1d`). Stops cleanly on any unknown frame type.
pub fn parse_initial_crypto_frames(payload: &[u8]) -> Vec<QuicCryptoFrame> {
    let mut frames = Vec::new();
    let mut cur = QuicCursor::new(payload);

    while cur.remaining() > 0 {
        let Ok(frame_type) = cur.read_varint() else {
            break;
        };
        match frame_type {
            0x00 => {
                // PADDING: skip consecutive zero bytes quickly.
                while cur.buf.get(cur.pos) == Some(&0x00) {
                    cur.pos = cur.pos.saturating_add(1);
                }
            }
            0x01 => {
                // PING: no payload fields.
            }
            0x02 | 0x03 => {
                // ACK (0x02) / ACK_ECN (0x03) per RFC 9000 §19.3.
                if cur.read_varint().is_err() {
                    break; // Largest Acknowledged
                }
                if cur.read_varint().is_err() {
                    break; // ACK Delay
                }
                let Ok(ack_range_count) = cur.read_varint() else {
                    break;
                };
                if cur.read_varint().is_err() {
                    break; // First ACK Range
                }
                // Guard against adversarial huge ack_range_count (each range is at least 2 bytes).
                if ack_range_count > (cur.remaining() / 2) as u64 {
                    break;
                }
                let mut ok = true;
                for _ in 0..ack_range_count {
                    if cur.read_varint().is_err() || cur.read_varint().is_err() {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    break;
                }
                if frame_type == 0x03 {
                    // ECN Counts: ECT(0), ECT(1), ECN-CE
                    if cur.read_varint().is_err()
                        || cur.read_varint().is_err()
                        || cur.read_varint().is_err()
                    {
                        break;
                    }
                }
            }
            0x06 => {
                // CRYPTO frame per RFC 9000 §19.6.
                let Ok(offset) = cur.read_varint() else {
                    break;
                };
                let Ok(len_u64) = cur.read_varint() else {
                    break;
                };
                let Ok(len) = usize::try_from(len_u64) else {
                    break;
                };
                let Ok(data) = cur.read_exact(len) else {
                    break;
                };
                if !data.is_empty() {
                    frames.push(QuicCryptoFrame {
                        offset,
                        data: data.to_vec(),
                    });
                }
            }
            0x1c => {
                // CONNECTION_CLOSE (QUIC transport layer, RFC 9000 §19.19).
                if cur.read_varint().is_err() || cur.read_varint().is_err() {
                    break;
                }
                let Ok(reason_len_u64) = cur.read_varint() else {
                    break;
                };
                let Ok(reason_len) = usize::try_from(reason_len_u64) else {
                    break;
                };
                if cur.read_exact(reason_len).is_err() {
                    break;
                }
            }
            0x1d => {
                // CONNECTION_CLOSE (application layer, RFC 9000 §19.19).
                if cur.read_varint().is_err() {
                    break;
                }
                let Ok(reason_len_u64) = cur.read_varint() else {
                    break;
                };
                let Ok(reason_len) = usize::try_from(reason_len_u64) else {
                    break;
                };
                if cur.read_exact(reason_len).is_err() {
                    break;
                }
            }
            _ => {
                // Unknown or disallowed frame type in Initial: stop cleanly without panicking.
                break;
            }
        }
    }

    frames
}

/// Bounded (16 KiB) QUIC `CRYPTO` stream reassembler handling out-of-order and overlapping frames.
#[derive(Debug, Default)]
pub struct QuicCryptoBuffer {
    next_offset: u64,
    segments: BTreeMap<u64, Vec<u8>>,
    buffered_bytes: usize,
}

impl QuicCryptoBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn next_offset(&self) -> u64 {
        self.next_offset
    }

    #[inline]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    #[inline]
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Insert a `(offset, data)` CRYPTO frame slice and return any newly contiguous bytes.
    /// Adjacent and overlapping out-of-order intervals are coalesced, and disjoint segments
    /// are strictly bounded by `MAX_QUIC_CRYPTO_SEGMENTS` and `MAX_QUIC_CRYPTO_BUFFER`.
    pub fn insert(&mut self, offset: u64, data: &[u8]) -> Vec<u8> {
        let cap = MAX_QUIC_CRYPTO_BUFFER as u64;
        if data.is_empty() || self.next_offset >= cap {
            return Vec::new();
        }

        let end = offset.saturating_add(data.len() as u64);
        if end <= self.next_offset {
            return Vec::new();
        }

        let start = offset.max(self.next_offset);
        let clipped_end = end.min(cap);
        if clipped_end <= start {
            return Vec::new();
        }

        let skip = start.saturating_sub(offset) as usize;
        let take = (clipped_end - start) as usize;
        let Some(slice) = data.get(skip..skip.saturating_add(take)) else {
            return Vec::new();
        };

        // Fast path: in-order chunk with no buffered out-of-order segments.
        if start == self.next_offset && self.segments.is_empty() {
            self.next_offset = clipped_end;
            return slice.to_vec();
        }

        let mut out = Vec::new();
        if start == self.next_offset {
            out.extend_from_slice(slice);
            self.next_offset = clipped_end;
            self.drain_contiguous(&mut out);
            return out;
        }

        // Out-of-order segment (`start > self.next_offset`): find all overlapping or adjacent
        // existing intervals `[seg_start, seg_end]` that touch `[start, clipped_end]`.
        let mut touching_keys: Vec<u64> = Vec::new();
        let mut merged_start = start;
        let mut merged_end = clipped_end;
        let mut old_bytes = 0usize;

        if let Some((&prev_start, prev_data)) = self.segments.range(..=start).next_back() {
            let prev_end = prev_start.saturating_add(prev_data.len() as u64);
            if prev_end >= start {
                touching_keys.push(prev_start);
                merged_start = merged_start.min(prev_start);
                merged_end = merged_end.max(prev_end);
                old_bytes = old_bytes.saturating_add(prev_data.len());
            }
        }

        for (&seg_start, seg_data) in self.segments.range((start + 1)..=clipped_end) {
            let seg_end = seg_start.saturating_add(seg_data.len() as u64);
            touching_keys.push(seg_start);
            merged_end = merged_end.max(seg_end);
            old_bytes = old_bytes.saturating_add(seg_data.len());
        }

        if touching_keys.is_empty() {
            if self.segments.len() >= MAX_QUIC_CRYPTO_SEGMENTS {
                return out;
            }
            if self.buffered_bytes.saturating_add(slice.len()) > MAX_QUIC_CRYPTO_BUFFER {
                return out;
            }
            self.buffered_bytes = self.buffered_bytes.saturating_add(slice.len());
            self.segments.insert(start, slice.to_vec());
            return out;
        }

        let new_len = (merged_end - merged_start) as usize;
        let next_buffered = self
            .buffered_bytes
            .saturating_sub(old_bytes)
            .saturating_add(new_len);
        if next_buffered > MAX_QUIC_CRYPTO_BUFFER {
            return out;
        }

        let mut merged = vec![0u8; new_len];
        for key in &touching_keys {
            if let Some(seg_data) = self.segments.remove(key) {
                let rel = key.saturating_sub(merged_start) as usize;
                if let Some(dst) = merged.get_mut(rel..rel.saturating_add(seg_data.len())) {
                    dst.copy_from_slice(&seg_data);
                }
            }
        }
        let slice_rel = start.saturating_sub(merged_start) as usize;
        if let Some(dst) = merged.get_mut(slice_rel..slice_rel.saturating_add(slice.len())) {
            dst.copy_from_slice(slice);
        }

        self.buffered_bytes = next_buffered;
        self.segments.insert(merged_start, merged);

        out
    }

    fn drain_contiguous(&mut self, out: &mut Vec<u8>) {
        while let Some((&seg_start, _)) = self.segments.first_key_value() {
            if seg_start > self.next_offset {
                break;
            }
            let Some((_, seg_data)) = self.segments.pop_first() else {
                break;
            };
            self.buffered_bytes = self.buffered_bytes.saturating_sub(seg_data.len());
            let seg_end = seg_start.saturating_add(seg_data.len() as u64);
            if seg_end <= self.next_offset {
                continue;
            }
            let overlap = self.next_offset.saturating_sub(seg_start) as usize;
            if let Some(tail) = seg_data.get(overlap..) {
                out.extend_from_slice(tail);
            }
            self.next_offset = seg_end;
        }
    }
}

/// Newly reassembled raw TLS 1.3 handshake byte chunks emitted by [`QuicInitialTracker::ingest`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct QuicIngestOutput {
    pub client_crypto: Vec<u8>,
    pub server_crypto: Vec<u8>,
    /// True when at least one Initial packet in this datagram passed AES-128-GCM AEAD authentication.
    pub authenticated: bool,
    /// True when a QUIC Retry (non-empty token, before Server Initial) reset the CRYPTO buffers.
    pub retry_reset: bool,
}

/// Per-connection QUIC v1/v2 Initial decryptor with dynamic client/server role detection,
/// post-Retry DCID updates, coalesced datagram support, and out-of-order CRYPTO reassembly.
#[derive(Debug, Default)]
pub struct QuicInitialTracker {
    client_is_tx: Option<bool>,
    latest_client_initial_dcid: Option<Vec<u8>>,
    client_scid: Option<Vec<u8>>,
    retry_seen: bool,
    largest_client_pn: Option<u64>,
    largest_server_pn: Option<u64>,
    client_crypto: QuicCryptoBuffer,
    server_crypto: QuicCryptoBuffer,
    /// Single-slot buffer if a Server Initial arrives slightly before the first Client Initial.
    pending_early_packet: Option<(bool, Vec<u8>)>,
}

impl QuicInitialTracker {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn client_is_tx(&self) -> Option<bool> {
        self.client_is_tx
    }

    #[inline]
    pub fn latest_client_initial_dcid(&self) -> Option<&[u8]> {
        self.latest_client_initial_dcid.as_deref()
    }

    #[inline]
    pub fn client_scid(&self) -> Option<&[u8]> {
        self.client_scid.as_deref()
    }

    #[inline]
    pub fn retry_seen(&self) -> bool {
        self.retry_seen
    }

    #[inline]
    pub fn largest_server_pn(&self) -> Option<u64> {
        self.largest_server_pn
    }

    /// Ingest a QUIC UDP datagram (either TX or RX) and return any newly reassembled contiguous
    /// Client / Server raw TLS 1.3 handshake bytes from decrypted Initial `CRYPTO` frames.
    pub fn ingest(&mut self, is_tx: bool, datagram: &[u8]) -> QuicIngestOutput {
        let mut out = QuicIngestOutput::default();
        let mut offset = 0usize;
        let mut count = 0usize;

        while offset < datagram.len() && count < MAX_COALESCED_INITIALS {
            let Some(slice) = datagram.get(offset..) else {
                break;
            };
            let Ok(prefix) = parse_initial_header_prefix(slice) else {
                // Non-Initial coalesced packet (Handshake / 0-RTT / Short Header): stop immediately.
                break;
            };
            let pkt_len = prefix.pkt_end;
            if pkt_len == 0 {
                break;
            }
            let Some(pkt_slice) = slice.get(..pkt_len) else {
                break;
            };

            self.ingest_single_initial(is_tx, pkt_slice, &mut out);

            offset = offset.saturating_add(pkt_len);
            count = count.saturating_add(1);
        }

        out
    }

    fn ingest_single_initial(&mut self, is_tx: bool, pkt: &[u8], out: &mut QuicIngestOutput) {
        match self.client_is_tx {
            None => {
                // Dynamic role detection: try Client Initial decryption using the packet's own DCID.
                if let Ok(dec) = decrypt_initial_packet(pkt, QuicRole::Client, None, None) {
                    self.client_is_tx = Some(is_tx);
                    self.latest_client_initial_dcid = Some(dec.dcid.clone());
                    self.client_scid = Some(dec.scid.clone());
                    self.largest_client_pn = Some(dec.packet_number);
                    out.authenticated = true;
                    self.push_crypto_frames(true, &dec.payload, out);

                    // Replay any early opposite-direction Server Initial buffered before Client Initial.
                    if let Some((pending_is_tx, pending_pkt)) = self.pending_early_packet.take() {
                        if pending_is_tx != is_tx {
                            self.decrypt_server_initial(&pending_pkt, out);
                        }
                    }
                } else if self.pending_early_packet.is_none()
                    && pkt.len() <= MAX_PENDING_INITIAL_PACKET
                {
                    // Could be a Server Initial that raced ahead of Client Initial across CPUs.
                    self.pending_early_packet = Some((is_tx, pkt.to_vec()));
                }
            }
            Some(c_tx) if c_tx == is_tx => {
                // Client direction: always decrypt using the packet's own DCID so post-Retry
                // Client Initials with a new Retry SCID seamlessly update `latest_client_initial_dcid`.
                let dec_res = decrypt_initial_packet(
                    pkt,
                    QuicRole::Client,
                    None,
                    self.largest_client_pn,
                )
                .or_else(|_| {
                    if self.largest_client_pn.is_some() {
                        decrypt_initial_packet(pkt, QuicRole::Client, None, None)
                    } else {
                        Err(QuicError::DecryptionFailed)
                    }
                });

                if let Ok(dec) = dec_res {
                    let dcid_changed =
                        self.latest_client_initial_dcid.as_deref() != Some(dec.dcid.as_slice());
                    if dcid_changed {
                        // QUIC Retry (RFC 9000 §8.1 & §17.2.5): at most one Retry per connection,
                        // non-empty Retry token, before Server Initial, and matching Client SCID.
                        let valid_retry = !self.retry_seen
                            && !dec.token.is_empty()
                            && self.largest_server_pn.is_none()
                            && self.client_scid.as_deref() == Some(dec.scid.as_slice());
                        if valid_retry {
                            self.retry_seen = true;
                            self.latest_client_initial_dcid = Some(dec.dcid.clone());
                            self.largest_client_pn = Some(dec.packet_number);
                            self.largest_server_pn = None;
                            self.client_crypto = QuicCryptoBuffer::new();
                            self.server_crypto = QuicCryptoBuffer::new();
                            out.client_crypto.clear();
                            out.server_crypto.clear();
                            out.retry_reset = true;
                            out.authenticated = true;
                        } else {
                            // Non-Retry DCID change (or forged repeat Retry / NEW_TOKEN flow)
                            // belongs to a distinct connection or is invalid; ignore cleanly.
                            return;
                        }
                    } else {
                        // RFC 9000 §7.2: Client SCID is fixed across a connection's Initial packets.
                        // Reject spoofed packets reusing the public DCID with a mismatched SCID.
                        if self.client_scid.as_deref() != Some(dec.scid.as_slice()) {
                            return;
                        }
                        out.authenticated = true;
                        self.largest_client_pn = Some(
                            self.largest_client_pn
                                .map_or(dec.packet_number, |prev| prev.max(dec.packet_number)),
                        );
                    }
                    self.push_crypto_frames(true, &dec.payload, out);
                }
            }
            Some(_) => {
                // Opposite direction: Server Initial using `latest_client_initial_dcid`.
                self.decrypt_server_initial(pkt, out);
            }
        }
    }

    fn decrypt_server_initial(&mut self, pkt: &[u8], out: &mut QuicIngestOutput) {
        let Some(client_dcid) = self.latest_client_initial_dcid.as_deref() else {
            return;
        };
        let dec_res = decrypt_initial_packet(
            pkt,
            QuicRole::Server,
            Some(client_dcid),
            self.largest_server_pn,
        )
        .or_else(|_| {
            if self.largest_server_pn.is_some() {
                decrypt_initial_packet(pkt, QuicRole::Server, Some(client_dcid), None)
            } else {
                Err(QuicError::DecryptionFailed)
            }
        });

        if let Ok(dec) = dec_res {
            out.authenticated = true;
            self.largest_server_pn = Some(
                self.largest_server_pn
                    .map_or(dec.packet_number, |prev| prev.max(dec.packet_number)),
            );
            self.push_crypto_frames(false, &dec.payload, out);
        }
    }

    fn push_crypto_frames(&mut self, is_client: bool, payload: &[u8], out: &mut QuicIngestOutput) {
        let frames = parse_initial_crypto_frames(payload);
        for frame in frames {
            if is_client {
                let chunk = self.client_crypto.insert(frame.offset, &frame.data);
                if !chunk.is_empty() {
                    out.client_crypto.extend_from_slice(&chunk);
                }
            } else {
                let chunk = self.server_crypto.insert(frame.offset, &frame.data);
                if !chunk.is_empty() {
                    out.server_crypto.extend_from_slice(&chunk);
                }
            }
        }
    }
}
