use serde::{Deserialize, Serialize};

/// RFC 8701 GREASE (Generate Random Extensions And Sustain Extensibility) detector.
/// Valid GREASE codepoints are `0x0A0A`, `0x1A1A`, ..., `0xFAFA`.
#[inline]
pub const fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

/// Classification of a TLS NamedGroup (RFC 8446, RFC 10024, NIST FIPS 203).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NamedGroupKind {
    /// RFC 10024 standardized hybrid post-quantum key exchange (e.g., X25519MLKEM768).
    HybridPqc,
    /// NIST FIPS 203 pure ML-KEM named group.
    PurePqc,
    /// Legacy pre-standard draft PQC group (e.g., 0x6399 X25519Kyber768Draft00) needing upgrade.
    DraftPqc,
    /// Classical ECDHE / FFDHE key agreement.
    Classical,
    /// Unrecognized named group codepoint.
    Unknown,
}

/// Static metadata for a TLS NamedGroup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedGroupInfo {
    pub id: u16,
    pub name: &'static str,
    pub kind: NamedGroupKind,
    /// NIST Post-Quantum security level (0 = classical/broken by Shor's, 1/3/5 = NIST L1/L3/L5).
    pub nist_quantum_level: u8,
    /// CycloneDX 1.6 valid algorithm `primitive` enum value (`"kem"` or `"key-agree"`).
    pub cbom_primitive: &'static str,
    pub parameter_set_identifier: Option<&'static str>,
    pub curve: Option<&'static str>,
    pub oid: Option<&'static str>,
}

/// Lookup metadata for RFC 10024 hybrid PQC, OpenSSL 4.0 hybrid groups (`curveSM2MLKEM768`),
/// pure ML-KEM, legacy draft PQC, RFC 8998 (`curveSM2`), and classical groups.
///
/// Upstream IANA / OpenSSL 4.0 verification date: 2026-12-25.
/// `draft-beck-tls-hybrid-codepoints-00` (`TBD1`–`TBD6`) and
/// `draft-ietf-tls-composite-mldsa-00` (`TBD1`–`TBD16`) remain `Unassigned` in the IANA TLS
/// registries and are intentionally not hardcoded.
pub const fn lookup_named_group(id: u16) -> Option<NamedGroupInfo> {
    match id {
        // RFC 10024 & OpenSSL 4.0 Hybrid PQC NamedGroups
        0x11EC => Some(NamedGroupInfo {
            id,
            name: "X25519MLKEM768",
            kind: NamedGroupKind::HybridPqc,
            nist_quantum_level: 3,
            cbom_primitive: "kem",
            parameter_set_identifier: Some("768"),
            curve: None,
            oid: None,
        }),
        0x11EB => Some(NamedGroupInfo {
            id,
            name: "SecP256r1MLKEM768",
            kind: NamedGroupKind::HybridPqc,
            nist_quantum_level: 3,
            cbom_primitive: "kem",
            parameter_set_identifier: Some("768"),
            curve: None,
            oid: None,
        }),
        0x11ED => Some(NamedGroupInfo {
            id,
            name: "SecP384r1MLKEM1024",
            kind: NamedGroupKind::HybridPqc,
            nist_quantum_level: 5,
            cbom_primitive: "kem",
            parameter_set_identifier: Some("1024"),
            curve: None,
            oid: None,
        }),
        0x11EE => Some(NamedGroupInfo {
            id,
            name: "curveSM2MLKEM768",
            kind: NamedGroupKind::HybridPqc,
            nist_quantum_level: 3,
            cbom_primitive: "kem",
            parameter_set_identifier: Some("768"),
            curve: None,
            oid: None,
        }),

        // Pure NIST FIPS 203 ML-KEM NamedGroups
        0x0200 => Some(NamedGroupInfo {
            id,
            name: "ML-KEM-512",
            kind: NamedGroupKind::PurePqc,
            nist_quantum_level: 1,
            cbom_primitive: "kem",
            parameter_set_identifier: Some("512"),
            curve: None,
            oid: Some("2.16.840.1.101.3.4.4.1"),
        }),
        0x0201 => Some(NamedGroupInfo {
            id,
            name: "ML-KEM-768",
            kind: NamedGroupKind::PurePqc,
            nist_quantum_level: 3,
            cbom_primitive: "kem",
            parameter_set_identifier: Some("768"),
            curve: None,
            oid: Some("2.16.840.1.101.3.4.4.2"),
        }),
        0x0202 => Some(NamedGroupInfo {
            id,
            name: "ML-KEM-1024",
            kind: NamedGroupKind::PurePqc,
            nist_quantum_level: 5,
            cbom_primitive: "kem",
            parameter_set_identifier: Some("1024"),
            curve: None,
            oid: Some("2.16.840.1.101.3.4.4.3"),
        }),

        // Legacy Pre-Standard Draft PQC (needs upgrade to RFC 10024 0x11EC)
        0x6399 => Some(NamedGroupInfo {
            id,
            name: "X25519Kyber768Draft00",
            kind: NamedGroupKind::DraftPqc,
            nist_quantum_level: 3,
            cbom_primitive: "kem",
            parameter_set_identifier: Some("768"),
            curve: None,
            oid: None,
        }),
        0x639A => Some(NamedGroupInfo {
            id,
            name: "X25519Kyber512Draft00",
            kind: NamedGroupKind::DraftPqc,
            nist_quantum_level: 1,
            cbom_primitive: "kem",
            parameter_set_identifier: Some("512"),
            curve: None,
            oid: None,
        }),

        // Classical Elliptic Curve Groups
        0x001D => Some(NamedGroupInfo {
            id,
            name: "X25519",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("255"),
            curve: Some("X25519"),
            oid: Some("1.3.101.110"),
        }),
        0x001E => Some(NamedGroupInfo {
            id,
            name: "X448",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("448"),
            curve: Some("X448"),
            oid: Some("1.3.101.111"),
        }),
        0x0017 => Some(NamedGroupInfo {
            id,
            name: "secp256r1",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("256"),
            curve: Some("secp256r1"),
            oid: Some("1.2.840.10045.3.1.7"),
        }),
        0x0018 => Some(NamedGroupInfo {
            id,
            name: "secp384r1",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("384"),
            curve: Some("secp384r1"),
            oid: Some("1.3.132.0.34"),
        }),
        0x0019 => Some(NamedGroupInfo {
            id,
            name: "secp521r1",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("521"),
            curve: Some("secp521r1"),
            oid: Some("1.3.132.0.35"),
        }),
        // RFC 8998 ShangMi SM2 NamedGroup
        0x0029 => Some(NamedGroupInfo {
            id,
            name: "curveSM2",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("256"),
            curve: Some("SM2"),
            oid: Some("1.2.156.10197.1.301"),
        }),

        // Classical Finite Field Diffie-Hellman Groups (RFC 7919)
        0x0100 => Some(NamedGroupInfo {
            id,
            name: "ffdhe2048",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("2048"),
            curve: None,
            oid: None,
        }),
        0x0101 => Some(NamedGroupInfo {
            id,
            name: "ffdhe3072",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("3072"),
            curve: None,
            oid: None,
        }),
        0x0102 => Some(NamedGroupInfo {
            id,
            name: "ffdhe4096",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("4096"),
            curve: None,
            oid: None,
        }),
        0x0103 => Some(NamedGroupInfo {
            id,
            name: "ffdhe6144",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("6144"),
            curve: None,
            oid: None,
        }),
        0x0104 => Some(NamedGroupInfo {
            id,
            name: "ffdhe8192",
            kind: NamedGroupKind::Classical,
            nist_quantum_level: 0,
            cbom_primitive: "key-agree",
            parameter_set_identifier: Some("8192"),
            curve: None,
            oid: None,
        }),

        _ => None,
    }
}

/// Human-readable NamedGroup name, falling back to `0xXXXX` hex formatting.
pub fn named_group_display(id: u16) -> String {
    match lookup_named_group(id) {
        Some(info) => info.name.to_string(),
        None => format!("0x{id:04X}"),
    }
}

/// Returns `true` if the NamedGroup is a standardized RFC 10024 hybrid or NIST FIPS 203 pure PQC group.
#[inline]
pub const fn is_standardized_pqc_group(id: u16) -> bool {
    match lookup_named_group(id) {
        Some(info) => matches!(
            info.kind,
            NamedGroupKind::HybridPqc | NamedGroupKind::PurePqc
        ),
        None => false,
    }
}

/// Returns `true` if the NamedGroup is a legacy pre-standard draft PQC group (e.g. `0x6399`).
#[inline]
pub const fn is_draft_pqc_group(id: u16) -> bool {
    match lookup_named_group(id) {
        Some(info) => matches!(info.kind, NamedGroupKind::DraftPqc),
        None => false,
    }
}

/// Static metadata for a TLS CipherSuite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherSuiteInfo {
    pub id: u16,
    pub name: &'static str,
    pub aead: &'static str,
    pub mode: Option<&'static str>,
    pub hash: &'static str,
    pub symmetric_bits: u16,
    /// NIST quantum security level for symmetric AEAD (AES-128 -> 1, AES-256 / ChaCha20 -> 5).
    pub nist_quantum_level: u8,
    pub is_tls13: bool,
    pub is_weak: bool,
}

/// Lookup metadata for TLS 1.3 (`0x1301..0x1305`) and common TLS 1.2 cipher suites.
pub const fn lookup_cipher_suite(id: u16) -> Option<CipherSuiteInfo> {
    match id {
        // TLS 1.3 AEAD Cipher Suites (RFC 8446)
        0x1301 => Some(CipherSuiteInfo {
            id,
            name: "TLS_AES_128_GCM_SHA256",
            aead: "AES-128-GCM",
            mode: Some("gcm"),
            hash: "SHA-256",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: true,
            is_weak: false,
        }),
        0x1302 => Some(CipherSuiteInfo {
            id,
            name: "TLS_AES_256_GCM_SHA384",
            aead: "AES-256-GCM",
            mode: Some("gcm"),
            hash: "SHA-384",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: true,
            is_weak: false,
        }),
        0x1303 => Some(CipherSuiteInfo {
            id,
            name: "TLS_CHACHA20_POLY1305_SHA256",
            aead: "ChaCha20-Poly1305",
            mode: None,
            hash: "SHA-256",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: true,
            is_weak: false,
        }),
        0x1304 => Some(CipherSuiteInfo {
            id,
            name: "TLS_AES_128_CCM_SHA256",
            aead: "AES-128-CCM",
            mode: Some("ccm"),
            hash: "SHA-256",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: true,
            is_weak: false,
        }),
        0x1305 => Some(CipherSuiteInfo {
            id,
            name: "TLS_AES_128_CCM_8_SHA256",
            aead: "AES-128-CCM-8",
            mode: Some("ccm"),
            hash: "SHA-256",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: true,
            is_weak: false,
        }),
        // RFC 8998 TLS 1.3 ShangMi Cipher Suites
        0x00C6 => Some(CipherSuiteInfo {
            id,
            name: "TLS_SM4_GCM_SM3",
            aead: "SM4-GCM",
            mode: Some("gcm"),
            hash: "SM3",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: true,
            is_weak: false,
        }),
        0x00C7 => Some(CipherSuiteInfo {
            id,
            name: "TLS_SM4_CCM_SM3",
            aead: "SM4-CCM",
            mode: Some("ccm"),
            hash: "SM3",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: true,
            is_weak: false,
        }),

        // Common TLS 1.2 ECDHE AEAD Cipher Suites
        0xC02F => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            aead: "AES-128-GCM",
            mode: Some("gcm"),
            hash: "SHA-256",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: false,
            is_weak: false,
        }),
        0xC030 => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            aead: "AES-256-GCM",
            mode: Some("gcm"),
            hash: "SHA-384",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: false,
        }),
        0xC02B => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            aead: "AES-128-GCM",
            mode: Some("gcm"),
            hash: "SHA-256",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: false,
            is_weak: false,
        }),
        0xC02C => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            aead: "AES-256-GCM",
            mode: Some("gcm"),
            hash: "SHA-384",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: false,
        }),
        0xCCA8 => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            aead: "ChaCha20-Poly1305",
            mode: None,
            hash: "SHA-256",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: false,
        }),
        0xCCA9 => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            aead: "ChaCha20-Poly1305",
            mode: None,
            hash: "SHA-256",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: false,
        }),

        // Common TLS 1.2 DHE & Static RSA Suites
        0x009C => Some(CipherSuiteInfo {
            id,
            name: "TLS_RSA_WITH_AES_128_GCM_SHA256",
            aead: "AES-128-GCM",
            mode: Some("gcm"),
            hash: "SHA-256",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: false,
            is_weak: false,
        }),
        0x009D => Some(CipherSuiteInfo {
            id,
            name: "TLS_RSA_WITH_AES_256_GCM_SHA384",
            aead: "AES-256-GCM",
            mode: Some("gcm"),
            hash: "SHA-384",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: false,
        }),
        0x009E => Some(CipherSuiteInfo {
            id,
            name: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            aead: "AES-128-GCM",
            mode: Some("gcm"),
            hash: "SHA-256",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: false,
            is_weak: false,
        }),
        0x009F => Some(CipherSuiteInfo {
            id,
            name: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            aead: "AES-256-GCM",
            mode: Some("gcm"),
            hash: "SHA-384",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: false,
        }),
        0xC027 => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
            aead: "AES-128-CBC",
            mode: Some("cbc"),
            hash: "SHA-256",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: false,
            is_weak: false,
        }),
        0xC028 => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
            aead: "AES-256-CBC",
            mode: Some("cbc"),
            hash: "SHA-384",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: false,
        }),
        0xC023 => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
            aead: "AES-128-CBC",
            mode: Some("cbc"),
            hash: "SHA-256",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: false,
            is_weak: false,
        }),
        0xC024 => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
            aead: "AES-256-CBC",
            mode: Some("cbc"),
            hash: "SHA-384",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: false,
        }),
        0x003C => Some(CipherSuiteInfo {
            id,
            name: "TLS_RSA_WITH_AES_128_CBC_SHA256",
            aead: "AES-128-CBC",
            mode: Some("cbc"),
            hash: "SHA-256",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: false,
            is_weak: false,
        }),
        0x003D => Some(CipherSuiteInfo {
            id,
            name: "TLS_RSA_WITH_AES_256_CBC_SHA384",
            aead: "AES-256-CBC",
            mode: Some("cbc"),
            hash: "SHA-384",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: false,
        }),

        // Legacy / Weak Suites (SHA-1 MAC / 3DES / RC4)
        // Note: `nist_quantum_level` reflects the symmetric cipher primitive itself (AES-128=1,
        // AES-256=5, 3DES=0); SHA-1 weakness is captured by `is_weak: true` and `alg:hash:sha-1` (0).
        0xC013 => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            aead: "AES-128-CBC",
            mode: Some("cbc"),
            hash: "SHA-1",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: false,
            is_weak: true,
        }),
        0xC014 => Some(CipherSuiteInfo {
            id,
            name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            aead: "AES-256-CBC",
            mode: Some("cbc"),
            hash: "SHA-1",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: true,
        }),
        0x002F => Some(CipherSuiteInfo {
            id,
            name: "TLS_RSA_WITH_AES_128_CBC_SHA",
            aead: "AES-128-CBC",
            mode: Some("cbc"),
            hash: "SHA-1",
            symmetric_bits: 128,
            nist_quantum_level: 1,
            is_tls13: false,
            is_weak: true,
        }),
        0x0035 => Some(CipherSuiteInfo {
            id,
            name: "TLS_RSA_WITH_AES_256_CBC_SHA",
            aead: "AES-256-CBC",
            mode: Some("cbc"),
            hash: "SHA-1",
            symmetric_bits: 256,
            nist_quantum_level: 5,
            is_tls13: false,
            is_weak: true,
        }),
        0x000A => Some(CipherSuiteInfo {
            id,
            name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            aead: "3DES-EDE-CBC",
            mode: Some("cbc"),
            hash: "SHA-1",
            symmetric_bits: 112,
            nist_quantum_level: 0,
            is_tls13: false,
            is_weak: true,
        }),

        _ => None,
    }
}

/// Human-readable CipherSuite name, falling back to `0xXXXX` hex formatting.
pub fn cipher_suite_display(id: u16) -> String {
    match lookup_cipher_suite(id) {
        Some(info) => info.name.to_string(),
        None => format!("0x{id:04X}"),
    }
}

/// Static metadata for a TLS `SignatureScheme` (RFC 8446, draft-ietf-tls-mldsa, draft-reddy-tls-slhdsa).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureSchemeInfo {
    pub id: u16,
    pub name: &'static str,
    pub is_pqc: bool,
    pub nist_quantum_level: u8,
    pub oid: Option<&'static str>,
}

/// Lookup metadata for PQC (ML-DSA-44/65/87, SLH-DSA `0x0911`–`0x091C`), RFC 8998 (`sm2sig_sm3`),
/// and common classical TLS `SignatureScheme` codepoints.
///
/// Upstream IANA / OpenSSL 4.0 verification date: 2026-12-25.
/// `draft-ietf-tls-composite-mldsa-00` (`TBD1`–`TBD16`) and
/// `draft-beck-tls-hybrid-codepoints-00` (`TBD1`–`TBD6`) remain `Unassigned` in the IANA TLS
/// registries and are intentionally not hardcoded.
pub const fn lookup_signature_scheme(id: u16) -> Option<SignatureSchemeInfo> {
    match id {
        // NIST FIPS 204 ML-DSA TLS SignatureSchemes (IANA / draft-ietf-tls-mldsa)
        0x0904 => Some(SignatureSchemeInfo {
            id,
            name: "ML-DSA-44",
            is_pqc: true,
            nist_quantum_level: 2,
            oid: Some("2.16.840.1.101.3.4.3.17"),
        }),
        0x0905 => Some(SignatureSchemeInfo {
            id,
            name: "ML-DSA-65",
            is_pqc: true,
            nist_quantum_level: 3,
            oid: Some("2.16.840.1.101.3.4.3.18"),
        }),
        0x0906 => Some(SignatureSchemeInfo {
            id,
            name: "ML-DSA-87",
            is_pqc: true,
            nist_quantum_level: 5,
            oid: Some("2.16.840.1.101.3.4.3.19"),
        }),

        // NIST FIPS 205 SLH-DSA TLS SignatureSchemes (IANA 0x0911–0x091C / draft-reddy-tls-slhdsa-01)
        0x0911 => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_sha2_128s",
            is_pqc: true,
            nist_quantum_level: 1,
            oid: Some("2.16.840.1.101.3.4.3.20"),
        }),
        0x0912 => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_sha2_128f",
            is_pqc: true,
            nist_quantum_level: 1,
            oid: Some("2.16.840.1.101.3.4.3.21"),
        }),
        0x0913 => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_sha2_192s",
            is_pqc: true,
            nist_quantum_level: 3,
            oid: Some("2.16.840.1.101.3.4.3.22"),
        }),
        0x0914 => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_sha2_192f",
            is_pqc: true,
            nist_quantum_level: 3,
            oid: Some("2.16.840.1.101.3.4.3.23"),
        }),
        0x0915 => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_sha2_256s",
            is_pqc: true,
            nist_quantum_level: 5,
            oid: Some("2.16.840.1.101.3.4.3.24"),
        }),
        0x0916 => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_sha2_256f",
            is_pqc: true,
            nist_quantum_level: 5,
            oid: Some("2.16.840.1.101.3.4.3.25"),
        }),
        0x0917 => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_shake_128s",
            is_pqc: true,
            nist_quantum_level: 1,
            oid: Some("2.16.840.1.101.3.4.3.26"),
        }),
        0x0918 => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_shake_128f",
            is_pqc: true,
            nist_quantum_level: 1,
            oid: Some("2.16.840.1.101.3.4.3.27"),
        }),
        0x0919 => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_shake_192s",
            is_pqc: true,
            nist_quantum_level: 3,
            oid: Some("2.16.840.1.101.3.4.3.28"),
        }),
        0x091A => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_shake_192f",
            is_pqc: true,
            nist_quantum_level: 3,
            oid: Some("2.16.840.1.101.3.4.3.29"),
        }),
        0x091B => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_shake_256s",
            is_pqc: true,
            nist_quantum_level: 5,
            oid: Some("2.16.840.1.101.3.4.3.30"),
        }),
        0x091C => Some(SignatureSchemeInfo {
            id,
            name: "slhdsa_shake_256f",
            is_pqc: true,
            nist_quantum_level: 5,
            oid: Some("2.16.840.1.101.3.4.3.31"),
        }),
        // Common classical TLS 1.3 SignatureSchemes
        0x0403 => Some(SignatureSchemeInfo {
            id,
            name: "ecdsa_secp256r1_sha256",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: Some("1.2.840.10045.4.3.2"),
        }),
        0x0503 => Some(SignatureSchemeInfo {
            id,
            name: "ecdsa_secp384r1_sha384",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: Some("1.2.840.10045.4.3.3"),
        }),
        0x0603 => Some(SignatureSchemeInfo {
            id,
            name: "ecdsa_secp521r1_sha512",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: Some("1.2.840.10045.4.3.4"),
        }),
        0x0804 => Some(SignatureSchemeInfo {
            id,
            name: "rsa_pss_rsae_sha256",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: None,
        }),
        0x0805 => Some(SignatureSchemeInfo {
            id,
            name: "rsa_pss_rsae_sha384",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: None,
        }),
        0x0806 => Some(SignatureSchemeInfo {
            id,
            name: "rsa_pss_rsae_sha512",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: None,
        }),
        0x0807 => Some(SignatureSchemeInfo {
            id,
            name: "ed25519",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: Some("1.3.101.112"),
        }),
        0x0808 => Some(SignatureSchemeInfo {
            id,
            name: "ed448",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: Some("1.3.101.113"),
        }),
        0x0401 => Some(SignatureSchemeInfo {
            id,
            name: "rsa_pkcs1_sha256",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: Some("1.2.840.113549.1.1.11"),
        }),
        0x0501 => Some(SignatureSchemeInfo {
            id,
            name: "rsa_pkcs1_sha384",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: Some("1.2.840.113549.1.1.12"),
        }),
        0x0601 => Some(SignatureSchemeInfo {
            id,
            name: "rsa_pkcs1_sha512",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: Some("1.2.840.113549.1.1.13"),
        }),
        // RFC 8998 ShangMi SM2 with SM3 SignatureScheme
        0x0708 => Some(SignatureSchemeInfo {
            id,
            name: "sm2sig_sm3",
            is_pqc: false,
            nist_quantum_level: 0,
            oid: Some("1.2.156.10197.1.501"),
        }),
        _ => None,
    }
}

/// Returns `true` if the TLS `SignatureScheme` codepoint is a standardized PQC scheme (ML-DSA-44/65/87).
#[inline]
pub const fn is_pqc_signature_scheme(id: u16) -> bool {
    match lookup_signature_scheme(id) {
        Some(info) => info.is_pqc,
        None => false,
    }
}

/// Human-readable TLS `SignatureScheme` display name.
pub fn signature_scheme_display(id: u16) -> String {
    match lookup_signature_scheme(id) {
        Some(info) => info.name.to_string(),
        None => format!("0x{id:04X}"),
    }
}

/// Result of comparing client offered/key_share groups against server negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcDowngradeAnalysis {
    pub client_offered_rfc10024_pqc: bool,
    pub client_offered_draft_pqc: bool,
    /// True when the client offered standardized RFC 10024/ML-KEM PQC, yet the server
    /// silently downgraded to a classical key exchange or TLS <= 1.2.
    pub pqc_downgrade: bool,
    /// True when the server negotiated a legacy pre-standard draft PQC group (e.g. `0x6399`).
    pub draft_pqc: bool,
    pub negotiated_kind: Option<NamedGroupKind>,
}

/// Analyze whether a TLS handshake suffered a PQC silent downgrade or used legacy draft PQC.
pub fn analyze_pqc_downgrade(
    tls_version: Option<u16>,
    offered_groups: &[u16],
    key_share_groups: &[u16],
    negotiated_group: Option<u16>,
) -> PqcDowngradeAnalysis {
    let client_offered_rfc10024_pqc = offered_groups
        .iter()
        .chain(key_share_groups.iter())
        .any(|&g| is_standardized_pqc_group(g));

    let client_offered_draft_pqc = offered_groups
        .iter()
        .chain(key_share_groups.iter())
        .any(|&g| is_draft_pqc_group(g));

    let negotiated_kind = negotiated_group.map(|g| {
        lookup_named_group(g)
            .map(|info| info.kind)
            .unwrap_or(NamedGroupKind::Unknown)
    });

    let draft_pqc = matches!(negotiated_kind, Some(NamedGroupKind::DraftPqc));

    let server_downgraded_version = tls_version.is_some_and(|v| v <= 0x0303);
    let server_selected_classical = matches!(negotiated_kind, Some(NamedGroupKind::Classical));

    let pqc_downgrade =
        client_offered_rfc10024_pqc && (server_downgraded_version || server_selected_classical);

    PqcDowngradeAnalysis {
        client_offered_rfc10024_pqc,
        client_offered_draft_pqc,
        pqc_downgrade,
        draft_pqc,
        negotiated_kind,
    }
}
