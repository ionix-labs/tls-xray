use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::tls::pqc::{is_grease, lookup_named_group};

/// Hard per-direction cap (16 KiB) for TLS record/handshake reassembly.
pub const MAX_DIRECTION_BUFFER: usize = 16_384;

/// Maximum number of DER certificates extracted from a TLS 1.2 plaintext Certificate message.
pub const MAX_TLS12_CERTS: usize = 10;

/// Maximum single certificate DER size (aligned with BPF `TLS_XRAY_MAX_DER` / ML-DSA-87 DER).
pub const MAX_CERT_DER_LEN: usize = 16_384;

/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic `ServerHello.random`.
pub const HRR_MAGIC_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

pub const TLS_VERSION_SSL_3_0: u16 = 0x0300;
pub const TLS_VERSION_1_0: u16 = 0x0301;
pub const TLS_VERSION_1_1: u16 = 0x0302;
pub const TLS_VERSION_1_2: u16 = 0x0303;
pub const TLS_VERSION_1_3: u16 = 0x0304;

pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_SUPPORTED_GROUPS: u16 = 0x000A;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000D;
pub const EXT_ALPN: u16 = 0x0010;
pub const EXT_SUPPORTED_VERSIONS: u16 = 0x002B;
/// RFC 8446 §4.2.3 `signature_algorithms_cert` (also used by `draft-ietf-tls-composite-mldsa-00` §6.1).
pub const EXT_SIGNATURE_ALGORITHMS_CERT: u16 = 0x0032;
pub const EXT_KEY_SHARE: u16 = 0x0033;
/// RFC 9849 Encrypted Client Hello (`encrypted_client_hello`, 0xFE0D).
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xFE0D;

pub const HS_CLIENT_HELLO: u8 = 0x01;
pub const HS_SERVER_HELLO: u8 = 0x02;
pub const HS_NEW_SESSION_TICKET: u8 = 0x04;
pub const HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
pub const HS_CERTIFICATE: u8 = 0x0B;
pub const HS_SERVER_KEY_EXCHANGE: u8 = 0x0C;
pub const HS_CERTIFICATE_REQUEST: u8 = 0x0D;
pub const HS_SERVER_HELLO_DONE: u8 = 0x0E;
pub const HS_CERTIFICATE_VERIFY: u8 = 0x0F;
pub const HS_CLIENT_KEY_EXCHANGE: u8 = 0x10;
pub const HS_FINISHED: u8 = 0x14;
pub const HS_CERTIFICATE_STATUS: u8 = 0x16;
pub const HS_KEY_UPDATE: u8 = 0x18;

/// Human-readable TLS protocol version string.
pub fn tls_version_name(ver: u16) -> &'static str {
    match ver {
        TLS_VERSION_SSL_3_0 => "SSL 3.0",
        TLS_VERSION_1_0 => "TLS 1.0",
        TLS_VERSION_1_1 => "TLS 1.1",
        TLS_VERSION_1_2 => "TLS 1.2",
        TLS_VERSION_1_3 => "TLS 1.3",
        _ => "Unknown",
    }
}

/// Short numeric version string suitable for CycloneDX `protocolProperties.version`.
pub fn tls_version_short(ver: u16) -> Option<&'static str> {
    match ver {
        TLS_VERSION_SSL_3_0 => Some("3.0"),
        TLS_VERSION_1_0 => Some("1.0"),
        TLS_VERSION_1_1 => Some("1.1"),
        TLS_VERSION_1_2 => Some("1.2"),
        TLS_VERSION_1_3 => Some("1.3"),
        _ => None,
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TlsParseError {
    #[error("unexpected end of TLS buffer")]
    Truncated,
    #[error("invalid TLS length or framing")]
    InvalidLength,
    #[error("unsupported or non-ECDHE ServerKeyExchange")]
    UnsupportedKeyExchange,
}

/// Zero-copy, panic-free cursor over a byte slice.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], TlsParseError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(TlsParseError::InvalidLength)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(TlsParseError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    fn skip(&mut self, n: usize) -> Result<(), TlsParseError> {
        let _ = self.read_exact(n)?;
        Ok(())
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8, TlsParseError> {
        let b = self.read_exact(1)?;
        Ok(*b.first().ok_or(TlsParseError::Truncated)?)
    }

    #[inline]
    fn read_u16(&mut self) -> Result<u16, TlsParseError> {
        let b = self.read_exact(2)?;
        let hi = *b.first().ok_or(TlsParseError::Truncated)?;
        let lo = *b.get(1).ok_or(TlsParseError::Truncated)?;
        Ok(u16::from_be_bytes([hi, lo]))
    }

    #[inline]
    fn read_u24(&mut self) -> Result<usize, TlsParseError> {
        let b = self.read_exact(3)?;
        let b0 = *b.first().ok_or(TlsParseError::Truncated)? as usize;
        let b1 = *b.get(1).ok_or(TlsParseError::Truncated)? as usize;
        let b2 = *b.get(2).ok_or(TlsParseError::Truncated)? as usize;
        Ok((b0 << 16) | (b1 << 8) | b2)
    }

    #[inline]
    fn read_vec_u8(&mut self) -> Result<&'a [u8], TlsParseError> {
        let len = self.read_u8()? as usize;
        self.read_exact(len)
    }

    #[inline]
    fn read_vec_u16(&mut self) -> Result<&'a [u8], TlsParseError> {
        let len = self.read_u16()? as usize;
        self.read_exact(len)
    }

    #[inline]
    fn read_vec_u24(&mut self) -> Result<&'a [u8], TlsParseError> {
        let len = self.read_u24()?;
        self.read_exact(len)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedClientHello {
    pub legacy_version: u16,
    pub supported_versions: Vec<u16>,
    pub cipher_suites: Vec<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub offered_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature_algorithms_cert: Vec<u16>,
    #[serde(default)]
    pub ech_offered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_config_id: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedServerHello {
    pub legacy_version: u16,
    pub negotiated_version: u16,
    pub cipher_suite: u16,
    pub is_hrr: bool,
    pub selected_group: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeEvent {
    ClientHello(ParsedClientHello),
    ServerHello(ParsedServerHello),
    /// TLS 1.2 `ServerKeyExchange` named_curve (`curve_type == 0x03`).
    ServerKeyExchangeCurve(u16),
    /// TLS 1.2 unencrypted `Certificate` message DER blobs (Layer-1 fallback).
    Tls12Certificates(Vec<Vec<u8>>),
}

/// Panic-free parser for a complete TLS `ClientHello` handshake body (excluding 4-byte HS header).
pub fn parse_client_hello(body: &[u8]) -> Result<ParsedClientHello, TlsParseError> {
    let mut cur = Cursor::new(body);

    let legacy_version = cur.read_u16()?;
    cur.skip(32)?; // client random
    let _legacy_session_id = cur.read_vec_u8()?;

    let cs_bytes = cur.read_vec_u16()?;
    if cs_bytes.len() % 2 != 0 {
        return Err(TlsParseError::InvalidLength);
    }
    let mut cipher_suites = Vec::with_capacity(cs_bytes.len() / 2);
    let mut cs_cur = Cursor::new(cs_bytes);
    while cs_cur.remaining() >= 2 {
        let cs = cs_cur.read_u16()?;
        if !is_grease(cs) {
            cipher_suites.push(cs);
        }
    }

    let _compression_methods = cur.read_vec_u8()?;

    let mut supported_versions = Vec::new();
    let mut sni: Option<String> = None;
    let mut alpn = Vec::new();
    let mut offered_groups = Vec::new();
    let mut key_share_groups = Vec::new();
    let mut signature_algorithms = Vec::new();
    let mut signature_algorithms_cert = Vec::new();
    let mut ech_offered = false;
    let mut ech_config_id: Option<u8> = None;

    if cur.remaining() >= 2 {
        let ext_bytes = cur.read_vec_u16()?;
        let mut ext_cur = Cursor::new(ext_bytes);
        while ext_cur.remaining() > 0 {
            let ext_type = ext_cur.read_u16()?;
            let ext_data = ext_cur.read_vec_u16()?;
            if is_grease(ext_type) {
                continue;
            }
            match ext_type {
                EXT_SERVER_NAME => {
                    if sni.is_none() {
                        sni = parse_sni_extension(ext_data);
                    }
                }
                EXT_SUPPORTED_GROUPS => {
                    parse_u16_list_ext(ext_data, &mut offered_groups);
                }
                EXT_SIGNATURE_ALGORITHMS => {
                    parse_u16_list_ext(ext_data, &mut signature_algorithms);
                }
                EXT_SIGNATURE_ALGORITHMS_CERT => {
                    parse_u16_list_ext(ext_data, &mut signature_algorithms_cert);
                }
                EXT_ALPN => {
                    parse_alpn_extension(ext_data, &mut alpn);
                }
                EXT_SUPPORTED_VERSIONS => {
                    parse_client_supported_versions(ext_data, &mut supported_versions);
                }
                EXT_KEY_SHARE => {
                    parse_client_key_share(ext_data, &mut key_share_groups);
                }
                EXT_ENCRYPTED_CLIENT_HELLO => {
                    if let Some((offered, cfg_id)) = parse_ech_extension(ext_data) {
                        ech_offered = offered;
                        ech_config_id = cfg_id;
                    }
                }
                _ => {}
            }
        }
    }

    Ok(ParsedClientHello {
        legacy_version,
        supported_versions,
        cipher_suites,
        sni,
        alpn,
        offered_groups,
        key_share_groups,
        signature_algorithms,
        signature_algorithms_cert,
        ech_offered,
        ech_config_id,
    })
}

/// Strictly zero-copy, zero-allocation length-prefix validation and cursor advance.
///
/// Reads a 2-byte big-endian length prefix at `buf[*off..*off + 2]`, validates
/// `*off + 2 + len <= buf.len()` via `checked_add`, advances `*off` past the payload
/// without constructing any `Vec` or copying/retaining payload bytes, and returns `len`.
#[inline]
fn skip_vec_u16(buf: &[u8], off: &mut usize) -> Option<usize> {
    let hdr_end = off.checked_add(2)?;
    let hdr = buf.get(*off..hdr_end)?;
    let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
    let end = hdr_end.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    *off = end;
    Some(len)
}

/// Panic-free, strictly zero-copy, zero-plaintext parser for RFC 9849 §5.1 `ECHClientHello` (`0xFE0D`).
///
/// Validates wire structure via offset arithmetic (`skip_vec_u16`) without allocating any `Vec`,
/// without copying or storing `enc` or `payload` bytes, without decrypting ECH, and without
/// inferring `ech_accepted`:
/// - `outer(0)`: 4B `cipher_suite` + 1B `config_id` + `enc<0..>` + `payload<1..>`, exact length.
/// - `inner(1)`: exactly 0 trailing bytes.
/// - Any other type, truncation, length overflow, empty outer payload, or trailing garbage fails closed (`None`).
pub fn parse_ech_extension(data: &[u8]) -> Option<(bool, Option<u8>)> {
    let &ech_type = data.first()?;
    match ech_type {
        0 => {
            // outer(0): 1B type + 4B HpkeSymmetricCipherSuite (2B kdf_id + 2B aead_id) + 1B config_id
            let &config_id = data.get(5)?;
            let mut off: usize = 6;
            let _enc_len = skip_vec_u16(data, &mut off)?;
            let payload_len = skip_vec_u16(data, &mut off)?;
            if payload_len == 0 || off != data.len() {
                return None;
            }
            Some((true, Some(config_id)))
        }
        1 => {
            // inner(1): zero trailing bytes
            if data.len() != 1 {
                return None;
            }
            Some((true, None))
        }
        _ => None,
    }
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    let mut cur = Cursor::new(data);
    let list_bytes = cur.read_vec_u16().ok()?;
    let mut list_cur = Cursor::new(list_bytes);
    while list_cur.remaining() > 0 {
        let name_type = list_cur.read_u8().ok()?;
        let name_bytes = list_cur.read_vec_u16().ok()?;
        if name_type == 0 && !name_bytes.is_empty() && name_bytes.len() <= 255 {
            if let Ok(host) = std::str::from_utf8(name_bytes) {
                if host
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b.is_ascii_control())
                {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

fn parse_u16_list_ext(data: &[u8], out: &mut Vec<u16>) {
    let mut cur = Cursor::new(data);
    let Ok(list_bytes) = cur.read_vec_u16() else {
        return;
    };
    if list_bytes.len() % 2 != 0 {
        return;
    }
    let mut list_cur = Cursor::new(list_bytes);
    while list_cur.remaining() >= 2 {
        if let Ok(val) = list_cur.read_u16() {
            if !is_grease(val) {
                out.push(val);
            }
        }
    }
}

fn parse_alpn_extension(data: &[u8], out: &mut Vec<String>) {
    let mut cur = Cursor::new(data);
    let Ok(list_bytes) = cur.read_vec_u16() else {
        return;
    };
    let mut list_cur = Cursor::new(list_bytes);
    while list_cur.remaining() > 0 {
        let Ok(proto) = list_cur.read_vec_u8() else {
            break;
        };
        if !proto.is_empty() {
            if let Ok(s) = std::str::from_utf8(proto) {
                if s.bytes().all(|b| b.is_ascii_graphic()) {
                    out.push(s.to_string());
                }
            }
        }
    }
}

fn parse_client_supported_versions(data: &[u8], out: &mut Vec<u16>) {
    let mut cur = Cursor::new(data);
    let Ok(list_bytes) = cur.read_vec_u8() else {
        return;
    };
    if list_bytes.len() % 2 != 0 {
        return;
    }
    let mut list_cur = Cursor::new(list_bytes);
    while list_cur.remaining() >= 2 {
        if let Ok(ver) = list_cur.read_u16() {
            if !is_grease(ver) {
                out.push(ver);
            }
        }
    }
}

fn parse_client_key_share(data: &[u8], out: &mut Vec<u16>) {
    let mut cur = Cursor::new(data);
    let Ok(shares_bytes) = cur.read_vec_u16() else {
        return;
    };
    let mut shares_cur = Cursor::new(shares_bytes);
    while shares_cur.remaining() > 0 {
        let Ok(group) = shares_cur.read_u16() else {
            break;
        };
        if shares_cur.read_vec_u16().is_err() {
            break;
        }
        if !is_grease(group) {
            out.push(group);
        }
    }
}

/// Panic-free parser for a complete TLS `ServerHello` (including `HelloRetryRequest`) body.
pub fn parse_server_hello(body: &[u8]) -> Result<ParsedServerHello, TlsParseError> {
    let mut cur = Cursor::new(body);

    let legacy_version = cur.read_u16()?;
    let random = cur.read_exact(32)?;
    let is_hrr = random == HRR_MAGIC_RANDOM;

    let _legacy_session_id_echo = cur.read_vec_u8()?;
    let cipher_suite = cur.read_u16()?;
    let _legacy_compression = cur.read_u8()?;

    let mut negotiated_version = legacy_version;
    let mut selected_group: Option<u16> = None;

    if cur.remaining() >= 2 {
        let ext_bytes = cur.read_vec_u16()?;
        let mut ext_cur = Cursor::new(ext_bytes);
        while ext_cur.remaining() > 0 {
            let ext_type = ext_cur.read_u16()?;
            let ext_data = ext_cur.read_vec_u16()?;
            if is_grease(ext_type) {
                continue;
            }
            match ext_type {
                EXT_SUPPORTED_VERSIONS => {
                    // RFC 8446 §4.2.1: ServerHello.supported_versions is a bare 2-byte ProtocolVersion.
                    let mut vcur = Cursor::new(ext_data);
                    if vcur.remaining() == 2 {
                        if let Ok(ver) = vcur.read_u16() {
                            if !is_grease(ver) {
                                negotiated_version = ver;
                            }
                        }
                    }
                }
                EXT_KEY_SHARE => {
                    let mut kcur = Cursor::new(ext_data);
                    if is_hrr {
                        // RFC 8446 §4.2.8: HelloRetryRequest key_share is ONLY 2 bytes (selected_group).
                        if kcur.remaining() == 2 {
                            if let Ok(group) = kcur.read_u16() {
                                if !is_grease(group) {
                                    selected_group = Some(group);
                                }
                            }
                        }
                    } else if let Ok(group) = kcur.read_u16() {
                        // Normal ServerHello: KeyShareEntry { group(2), key_exchange(2 + len) }
                        if kcur.read_vec_u16().is_ok() && !is_grease(group) {
                            selected_group = Some(group);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(ParsedServerHello {
        legacy_version,
        negotiated_version,
        cipher_suite,
        is_hrr,
        selected_group,
    })
}

/// Panic-free parser for TLS 1.2 `ServerKeyExchange` (`msg_type == 0x0C`) ECDHE named_curve.
pub fn parse_tls12_server_key_exchange(body: &[u8]) -> Result<u16, TlsParseError> {
    let mut cur = Cursor::new(body);
    let curve_type = cur.read_u8()?;
    // RFC 8422 §5.4: ECCurveType::named_curve == 3
    if curve_type != 0x03 {
        return Err(TlsParseError::UnsupportedKeyExchange);
    }
    let named_curve = cur.read_u16()?;
    // Guard against DHE ServerKeyExchange (e.g. 6144-bit dh_p length 0x0300) false-matching as ECDHE.
    if lookup_named_group(named_curve).is_none() {
        return Err(TlsParseError::UnsupportedKeyExchange);
    }
    // Validate ECPoint public key length prefix is present and within bounds to avoid false positives.
    let pubkey = cur.read_vec_u8()?;
    if pubkey.is_empty() {
        return Err(TlsParseError::InvalidLength);
    }
    Ok(named_curve)
}

/// Panic-free parser for TLS 1.2 unencrypted `Certificate` (`msg_type == 0x0B`) message.
pub fn parse_tls12_certificate(body: &[u8]) -> Result<Vec<Vec<u8>>, TlsParseError> {
    let mut cur = Cursor::new(body);
    let certs_list = cur.read_vec_u24()?;
    let mut list_cur = Cursor::new(certs_list);
    let mut certs = Vec::new();
    while list_cur.remaining() > 0 && certs.len() < MAX_TLS12_CERTS {
        let der = list_cur.read_vec_u24()?;
        if der.len() >= 4 && der.len() <= MAX_CERT_DER_LEN && der.first() == Some(&0x30) {
            certs.push(der.to_vec());
        } else {
            return Err(TlsParseError::InvalidLength);
        }
    }
    Ok(certs)
}

/// Streaming per-direction TLS record and handshake message reassembler.
///
/// Bounded to [`MAX_DIRECTION_BUFFER`] (16,384 bytes) per direction.
/// Handles:
/// - Split 5-byte TLS record headers across arbitrary chunks
/// - Split 4-byte TLS handshake headers across chunks or records
/// - Single handshake message spanning multiple TLS records (e.g., fragmented ML-KEM ClientHello)
/// - Multiple handshake messages coalesced inside one TLS record
/// - Multiple `ClientHello` / `ServerHello` messages (HRR flow + ChangeCipherSpec skip)
/// - Fail-closed termination on `0x17` Application Data or malformed framing
#[derive(Debug, Default)]
pub struct TlsStreamReassembler {
    hdr_buf: [u8; 5],
    hdr_len: usize,
    cur_rec_type: u8,
    cur_rec_rem: usize,
    hs_buf: Vec<u8>,
    total_ingested: usize,
    failed: bool,
}

impl TlsStreamReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true once this direction stopped parsing (0x17 Application Data, malformed record,
    /// or per-direction budget exhausted).
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.failed || self.total_ingested >= MAX_DIRECTION_BUFFER
    }

    /// Current heap capacity retained by the internal handshake reassembly buffer.
    #[inline]
    pub fn hs_buf_capacity(&self) -> usize {
        self.hs_buf.capacity()
    }

    #[inline]
    fn fail_closed(&mut self) {
        self.failed = true;
        // Release heap capacity immediately instead of retaining up to 16 KiB until connection TTL expiry.
        self.hs_buf = Vec::new();
    }

    /// Ingest a chunk of TLS stream bytes from this direction and return any newly completed
    /// handshake events. Guaranteed panic-free on arbitrary bytes.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<HandshakeEvent> {
        let mut events = Vec::new();
        if self.failed || chunk.is_empty() || self.total_ingested >= MAX_DIRECTION_BUFFER {
            return events;
        }

        let budget_rem = MAX_DIRECTION_BUFFER.saturating_sub(self.total_ingested);
        let slice_len = chunk.len().min(budget_rem);
        let Some(slice) = chunk.get(..slice_len) else {
            return events;
        };
        self.total_ingested = self.total_ingested.saturating_add(slice.len());

        let mut pos = 0usize;
        while pos < slice.len() && !self.failed {
            if self.cur_rec_rem == 0 {
                let need = 5usize.saturating_sub(self.hdr_len);
                let avail = slice.len().saturating_sub(pos);
                let take = avail.min(need);
                if take == 0 {
                    break;
                }
                if let (Some(src), Some(dst)) = (
                    slice.get(pos..pos + take),
                    self.hdr_buf.get_mut(self.hdr_len..self.hdr_len + take),
                ) {
                    dst.copy_from_slice(src);
                } else {
                    self.fail_closed();
                    break;
                }
                self.hdr_len = self.hdr_len.saturating_add(take);
                pos = pos.saturating_add(take);

                if self.hdr_len < 5 {
                    break;
                }

                let rtype = self.hdr_buf[0];
                let vmaj = self.hdr_buf[1];
                let vmin = self.hdr_buf[2];
                let rlen = u16::from_be_bytes([self.hdr_buf[3], self.hdr_buf[4]]) as usize;
                self.hdr_len = 0;

                match rtype {
                    0x16 => {
                        // TLS Handshake record
                        if vmaj != 0x03 || vmin > 0x04 || rlen == 0 || rlen > 16_384 {
                            self.fail_closed();
                            break;
                        }
                        self.cur_rec_type = 0x16;
                        self.cur_rec_rem = rlen;
                    }
                    0x14 => {
                        // RFC 8446 §D.4 ChangeCipherSpec: skip payload to preserve HRR / TLS 1.2 flows.
                        if vmaj != 0x03 || vmin > 0x04 || rlen > 64 {
                            self.fail_closed();
                            break;
                        }
                        self.cur_rec_type = 0x14;
                        self.cur_rec_rem = rlen;
                    }
                    0x15 => {
                        // TLS Alert record: skip payload cleanly.
                        if vmaj != 0x03 || vmin > 0x04 || rlen > 256 {
                            self.fail_closed();
                            break;
                        }
                        self.cur_rec_type = 0x15;
                        self.cur_rec_rem = rlen;
                    }
                    0x17 => {
                        // Application Data: zero-plaintext fail-closed immediately.
                        self.fail_closed();
                        break;
                    }
                    _ => {
                        self.fail_closed();
                        break;
                    }
                }
            }

            if pos >= slice.len() {
                break;
            }

            let avail = slice.len().saturating_sub(pos);
            let take = avail.min(self.cur_rec_rem);
            if self.cur_rec_type == 0x16 {
                let hs_space = MAX_DIRECTION_BUFFER.saturating_sub(self.hs_buf.len());
                let copy_len = take.min(hs_space);
                if let Some(payload) = slice.get(pos..pos + copy_len) {
                    self.hs_buf.extend_from_slice(payload);
                }
                if copy_len < take {
                    // Handshake buffer cap exceeded.
                    self.fail_closed();
                    break;
                }
                self.drain_handshake_messages(&mut events);
            }
            pos = pos.saturating_add(take);
            self.cur_rec_rem = self.cur_rec_rem.saturating_sub(take);
        }

        if self.total_ingested >= MAX_DIRECTION_BUFFER {
            self.hs_buf = Vec::new();
        }

        events
    }

    /// Ingest raw TLS handshake message bytes without a 5-byte TLS record header
    /// (e.g. decrypted QUIC `CRYPTO` frames). Bounded at [`MAX_DIRECTION_BUFFER`] (16,384 bytes)
    /// and guaranteed panic-free on arbitrary bytes.
    pub fn push_raw_handshake(&mut self, bytes: &[u8]) -> Vec<HandshakeEvent> {
        let mut events = Vec::new();
        if self.failed || bytes.is_empty() || self.total_ingested >= MAX_DIRECTION_BUFFER {
            return events;
        }

        let budget_rem = MAX_DIRECTION_BUFFER.saturating_sub(self.total_ingested);
        let slice_len = bytes.len().min(budget_rem);
        let Some(slice) = bytes.get(..slice_len) else {
            return events;
        };
        self.total_ingested = self.total_ingested.saturating_add(slice.len());

        let hs_space = MAX_DIRECTION_BUFFER.saturating_sub(self.hs_buf.len());
        let copy_len = slice.len().min(hs_space);
        if let Some(payload) = slice.get(..copy_len) {
            self.hs_buf.extend_from_slice(payload);
        }
        if copy_len < slice.len() {
            self.fail_closed();
            return events;
        }

        self.drain_handshake_messages(&mut events);

        if self.total_ingested >= MAX_DIRECTION_BUFFER {
            self.hs_buf = Vec::new();
        }

        events
    }

    fn drain_handshake_messages(&mut self, out: &mut Vec<HandshakeEvent>) {
        while self.hs_buf.len() >= 4 && !self.failed {
            let Some(&msg_type) = self.hs_buf.first() else {
                break;
            };
            let (Some(&b1), Some(&b2), Some(&b3)) =
                (self.hs_buf.get(1), self.hs_buf.get(2), self.hs_buf.get(3))
            else {
                break;
            };
            let msg_len = ((b1 as usize) << 16) | ((b2 as usize) << 8) | (b3 as usize);
            if msg_len > MAX_DIRECTION_BUFFER {
                self.fail_closed();
                break;
            }
            let Some(total) = 4usize.checked_add(msg_len) else {
                self.fail_closed();
                break;
            };
            if self.hs_buf.len() < total {
                // Wait for remaining fragments across subsequent chunks/records.
                break;
            }

            if let Some(body) = self.hs_buf.get(4..total) {
                match msg_type {
                    HS_CLIENT_HELLO => {
                        if let Ok(ch) = parse_client_hello(body) {
                            out.push(HandshakeEvent::ClientHello(ch));
                        }
                    }
                    HS_SERVER_HELLO => {
                        if let Ok(sh) = parse_server_hello(body) {
                            out.push(HandshakeEvent::ServerHello(sh));
                        }
                    }
                    HS_SERVER_KEY_EXCHANGE => {
                        if let Ok(curve) = parse_tls12_server_key_exchange(body) {
                            out.push(HandshakeEvent::ServerKeyExchangeCurve(curve));
                        }
                    }
                    HS_CERTIFICATE => {
                        if let Ok(certs) = parse_tls12_certificate(body) {
                            if !certs.is_empty() {
                                out.push(HandshakeEvent::Tls12Certificates(certs));
                            }
                        }
                    }
                    HS_NEW_SESSION_TICKET
                    | HS_ENCRYPTED_EXTENSIONS
                    | HS_CERTIFICATE_REQUEST
                    | HS_SERVER_HELLO_DONE
                    | HS_CERTIFICATE_VERIFY
                    | HS_CLIENT_KEY_EXCHANGE
                    | HS_FINISHED
                    | HS_CERTIFICATE_STATUS
                    | HS_KEY_UPDATE => {
                        // Recognized handshake message types that carry no additional needed fields.
                    }
                    _ => {
                        // Unknown or encrypted handshake type: fail closed to prevent misparsing.
                        self.fail_closed();
                        break;
                    }
                }
            }

            if !self.failed {
                self.hs_buf.drain(..total);
            }
        }
    }
}
