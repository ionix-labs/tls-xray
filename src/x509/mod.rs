pub mod sc081;

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
use x509_parser::public_key::PublicKey;

pub use sc081::{
    classify_cert_trust_scope, days_until_sc081_100d_milestone, evaluate_sc081,
    evaluate_sc081_leaf, sc081_milestone_100d, sc081_milestone_200d, sc081_milestone_47d,
    CertTrustScope, Sc081Assessment, Sc081Status, SC081_LIMIT_100D_SECS, SC081_LIMIT_200D_SECS,
    SC081_LIMIT_47D_SECS, SECS_PER_DAY,
};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum X509Error {
    #[error("empty DER payload")]
    EmptyInput,
    #[error("DER payload exceeds maximum allowed size ({0} bytes)")]
    TooLarge(usize),
    #[error("failed to parse X.509 DER certificate: {0}")]
    ParseFailed(String),
    #[error("invalid X.509 validity timestamp")]
    InvalidTimestamp,
}

/// Static cryptographic metadata for X.509 signature and public-key OIDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidAlgorithmMeta {
    pub oid: &'static str,
    pub name: &'static str,
    pub is_pqc: bool,
    pub is_weak: bool,
    pub is_composite: bool,
    pub nist_quantum_level: u8,
    pub parameter_set: Option<&'static str>,
    pub default_bits: Option<u32>,
}

/// Lookup X.509 signature / PQC algorithm OIDs (RSA, ECDSA, EdDSA, NIST FIPS 204 ML-DSA,
/// NIST FIPS 205 SLH-DSA, RFC 10073 Composite ML-DSA).
pub fn lookup_algorithm_oid(oid: &str) -> Option<OidAlgorithmMeta> {
    match oid {
        // NIST FIPS 204 ML-DSA (Dilithium)
        "2.16.840.1.101.3.4.3.17" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.17",
            name: "ML-DSA-44",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 2,
            parameter_set: Some("44"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.18" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.18",
            name: "ML-DSA-65",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 3,
            parameter_set: Some("65"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.19" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.19",
            name: "ML-DSA-87",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 5,
            parameter_set: Some("87"),
            default_bits: None,
        }),

        // RFC 10073 Composite ML-DSA X.509 OIDs (IANA 1.3.6.1.5.5.7.6.37–.54)
        "1.3.6.1.5.5.7.6.37" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.37",
            name: "id-MLDSA44-RSA2048-PSS-SHA256",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 2,
            parameter_set: Some("44"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.38" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.38",
            name: "id-MLDSA44-RSA2048-PKCS15-SHA256",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 2,
            parameter_set: Some("44"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.39" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.39",
            name: "id-MLDSA44-Ed25519-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 2,
            parameter_set: Some("44"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.40" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.40",
            name: "id-MLDSA44-ECDSA-P256-SHA256",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 2,
            parameter_set: Some("44"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.41" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.41",
            name: "id-MLDSA65-RSA3072-PSS-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 3,
            parameter_set: Some("65"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.42" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.42",
            name: "id-MLDSA65-RSA3072-PKCS15-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 3,
            parameter_set: Some("65"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.43" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.43",
            name: "id-MLDSA65-RSA4096-PSS-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 3,
            parameter_set: Some("65"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.44" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.44",
            name: "id-MLDSA65-RSA4096-PKCS15-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 3,
            parameter_set: Some("65"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.45" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.45",
            name: "id-MLDSA65-ECDSA-P256-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 3,
            parameter_set: Some("65"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.46" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.46",
            name: "id-MLDSA65-ECDSA-P384-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 3,
            parameter_set: Some("65"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.47" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.47",
            name: "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 3,
            parameter_set: Some("65"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.48" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.48",
            name: "id-MLDSA65-Ed25519-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 3,
            parameter_set: Some("65"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.49" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.49",
            name: "id-MLDSA87-ECDSA-P384-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 5,
            parameter_set: Some("87"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.50" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.50",
            name: "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 5,
            parameter_set: Some("87"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.51" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.51",
            name: "id-MLDSA87-Ed448-SHAKE256",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 5,
            parameter_set: Some("87"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.52" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.52",
            name: "id-MLDSA87-RSA3072-PSS-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 5,
            parameter_set: Some("87"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.53" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.53",
            name: "id-MLDSA87-RSA4096-PSS-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 5,
            parameter_set: Some("87"),
            default_bits: None,
        }),
        "1.3.6.1.5.5.7.6.54" => Some(OidAlgorithmMeta {
            oid: "1.3.6.1.5.5.7.6.54",
            name: "id-MLDSA87-ECDSA-P521-SHA512",
            is_pqc: true,
            is_weak: false,
            is_composite: true,
            nist_quantum_level: 5,
            parameter_set: Some("87"),
            default_bits: None,
        }),

        // NIST FIPS 205 SLH-DSA (SPHINCS+)
        "2.16.840.1.101.3.4.3.20" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.20",
            name: "SLH-DSA-SHA2-128s",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 1,
            parameter_set: Some("128s"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.21" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.21",
            name: "SLH-DSA-SHA2-128f",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 1,
            parameter_set: Some("128f"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.22" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.22",
            name: "SLH-DSA-SHA2-192s",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 3,
            parameter_set: Some("192s"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.23" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.23",
            name: "SLH-DSA-SHA2-192f",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 3,
            parameter_set: Some("192f"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.24" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.24",
            name: "SLH-DSA-SHA2-256s",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 5,
            parameter_set: Some("256s"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.25" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.25",
            name: "SLH-DSA-SHA2-256f",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 5,
            parameter_set: Some("256f"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.26" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.26",
            name: "SLH-DSA-SHAKE-128s",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 1,
            parameter_set: Some("128s"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.27" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.27",
            name: "SLH-DSA-SHAKE-128f",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 1,
            parameter_set: Some("128f"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.28" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.28",
            name: "SLH-DSA-SHAKE-192s",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 3,
            parameter_set: Some("192s"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.29" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.29",
            name: "SLH-DSA-SHAKE-192f",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 3,
            parameter_set: Some("192f"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.30" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.30",
            name: "SLH-DSA-SHAKE-256s",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 5,
            parameter_set: Some("256s"),
            default_bits: None,
        }),
        "2.16.840.1.101.3.4.3.31" => Some(OidAlgorithmMeta {
            oid: "2.16.840.1.101.3.4.3.31",
            name: "SLH-DSA-SHAKE-256f",
            is_pqc: true,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 5,
            parameter_set: Some("256f"),
            default_bits: None,
        }),

        // Classical EdDSA
        "1.3.101.112" => Some(OidAlgorithmMeta {
            oid: "1.3.101.112",
            name: "Ed25519",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: Some("255"),
            default_bits: Some(256),
        }),
        "1.3.101.113" => Some(OidAlgorithmMeta {
            oid: "1.3.101.113",
            name: "Ed448",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: Some("448"),
            default_bits: Some(448),
        }),

        // Classical ECDSA Signature Algorithms
        "1.2.840.10045.4.3.2" => Some(OidAlgorithmMeta {
            oid: "1.2.840.10045.4.3.2",
            name: "ECDSA-SHA256",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: Some("256"),
            default_bits: None,
        }),
        "1.2.840.10045.4.3.3" => Some(OidAlgorithmMeta {
            oid: "1.2.840.10045.4.3.3",
            name: "ECDSA-SHA384",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: Some("384"),
            default_bits: None,
        }),
        "1.2.840.10045.4.3.4" => Some(OidAlgorithmMeta {
            oid: "1.2.840.10045.4.3.4",
            name: "ECDSA-SHA512",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: Some("521"),
            default_bits: None,
        }),
        "1.2.840.10045.4.1" => Some(OidAlgorithmMeta {
            oid: "1.2.840.10045.4.1",
            name: "ECDSA-SHA1",
            is_pqc: false,
            is_weak: true,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: None,
            default_bits: None,
        }),

        // Classical RSA Signature Algorithms
        "1.2.840.113549.1.1.11" => Some(OidAlgorithmMeta {
            oid: "1.2.840.113549.1.1.11",
            name: "RSA-SHA256",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: None,
            default_bits: None,
        }),
        "1.2.840.113549.1.1.12" => Some(OidAlgorithmMeta {
            oid: "1.2.840.113549.1.1.12",
            name: "RSA-SHA384",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: None,
            default_bits: None,
        }),
        "1.2.840.113549.1.1.13" => Some(OidAlgorithmMeta {
            oid: "1.2.840.113549.1.1.13",
            name: "RSA-SHA512",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: None,
            default_bits: None,
        }),
        "1.2.840.113549.1.1.10" => Some(OidAlgorithmMeta {
            oid: "1.2.840.113549.1.1.10",
            name: "RSASSA-PSS",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: None,
            default_bits: None,
        }),
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => Some(OidAlgorithmMeta {
            oid: "1.2.840.113549.1.1.5",
            name: "RSA-SHA1",
            is_pqc: false,
            is_weak: true,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: None,
            default_bits: None,
        }),
        "1.2.840.113549.1.1.4" => Some(OidAlgorithmMeta {
            oid: "1.2.840.113549.1.1.4",
            name: "RSA-MD5",
            is_pqc: false,
            is_weak: true,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: None,
            default_bits: None,
        }),
        "1.2.840.113549.1.1.2" => Some(OidAlgorithmMeta {
            oid: "1.2.840.113549.1.1.2",
            name: "RSA-MD2",
            is_pqc: false,
            is_weak: true,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: None,
            default_bits: None,
        }),

        // RFC 8998 / GM/T 0006 ShangMi SM2 Signature & Public Key OIDs
        "1.2.156.10197.1.501" => Some(OidAlgorithmMeta {
            oid: "1.2.156.10197.1.501",
            name: "SM2-SM3",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: Some("256"),
            default_bits: None,
        }),
        "1.2.156.10197.1.301" => Some(OidAlgorithmMeta {
            oid: "1.2.156.10197.1.301",
            name: "SM2",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: Some("256"),
            default_bits: Some(256),
        }),

        // Public Key Container OIDs
        "1.2.840.113549.1.1.1" => Some(OidAlgorithmMeta {
            oid: "1.2.840.113549.1.1.1",
            name: "RSA",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: None,
            default_bits: None,
        }),
        "1.2.840.10045.2.1" => Some(OidAlgorithmMeta {
            oid: "1.2.840.10045.2.1",
            name: "ECDSA",
            is_pqc: false,
            is_weak: false,
            is_composite: false,
            nist_quantum_level: 0,
            parameter_set: None,
            default_bits: None,
        }),

        _ => None,
    }
}

/// Lookup elliptic curve name and bit size from ECDSA / SM2 SPKI parameter OID.
fn lookup_ec_curve_oid(oid: &str) -> Option<(&'static str, u32)> {
    match oid {
        "1.2.840.10045.3.1.7" => Some(("P-256", 256)),
        "1.3.132.0.34" => Some(("P-384", 384)),
        "1.3.132.0.35" => Some(("P-521", 521)),
        "1.2.156.10197.1.301" => Some(("SM2", 256)),
        _ => None,
    }
}

/// Parsed X.509 certificate metadata extracted strictly from public DER bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCertificate {
    pub sha256_fingerprint: String,
    pub subject_dn: String,
    pub subject_cn: Option<String>,
    pub issuer_dn: String,
    pub issuer_cn: Option<String>,
    pub san_dns: Vec<String>,
    pub san_ips: Vec<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub is_ca: bool,
    #[serde(default)]
    pub is_self_signed: bool,
    #[serde(default)]
    pub has_ct_scts: bool,
    #[serde(default)]
    pub has_cabf_policy_oid: bool,
    pub sig_alg_oid: String,
    pub sig_alg_name: String,
    pub sig_alg_is_pqc: bool,
    pub sig_alg_is_weak: bool,
    pub sig_alg_quantum_level: u8,
    pub pubkey_oid: String,
    pub pubkey_alg_name: String,
    pub pubkey_bits: Option<u32>,
    pub pubkey_is_pqc: bool,
    pub pubkey_is_weak: bool,
    pub pubkey_quantum_level: u8,
    pub der_len: usize,
}

impl ParsedCertificate {
    /// Returns true if `host` (e.g., TLS ClientHello SNI) matches any SAN DNS/IP entry,
    /// supporting RFC 6125 single-label wildcard matching (`*.example.com`), or falls back
    /// to `subject_cn` when no DNS SANs exist.
    pub fn matches_hostname(&self, host: &str) -> bool {
        let host_lc = host.trim().to_ascii_lowercase();
        if host_lc.is_empty() {
            return false;
        }
        if self
            .san_ips
            .iter()
            .any(|ip| ip.eq_ignore_ascii_case(&host_lc))
        {
            return true;
        }
        if !self.san_dns.is_empty() {
            return self
                .san_dns
                .iter()
                .any(|pattern| dns_pattern_matches(pattern, &host_lc));
        }
        if let Some(ref cn) = self.subject_cn {
            return dns_pattern_matches(cn, &host_lc);
        }
        false
    }
}

fn dns_pattern_matches(pattern: &str, host_lc: &str) -> bool {
    let pat_lc = pattern.trim().to_ascii_lowercase();
    if pat_lc == host_lc {
        return true;
    }
    if let Some(suffix) = pat_lc.strip_prefix("*.") {
        // RFC 6125 single-label wildcard: `*.example.com` matches `api.example.com`, not `example.com` or `a.b.example.com`.
        if let Some(prefix) = host_lc.strip_suffix(suffix) {
            if let Some(label) = prefix.strip_suffix('.') {
                return !label.is_empty() && !label.contains('.');
            }
        }
    }
    false
}

/// Format raw bytes as lowercase hexadecimal string without external crate dependencies.
fn to_lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Panic-free X.509 DER parser with NIST FIPS 204/205 PQC OID recognition.
pub fn parse_x509_der(der: &[u8]) -> Result<ParsedCertificate, X509Error> {
    if der.is_empty() {
        return Err(X509Error::EmptyInput);
    }
    if der.len() > 65_536 {
        return Err(X509Error::TooLarge(der.len()));
    }

    let (_, cert) =
        X509Certificate::from_der(der).map_err(|e| X509Error::ParseFailed(e.to_string()))?;

    let digest = Sha256::digest(der);
    let sha256_fingerprint = to_lower_hex(&digest);

    let subject_dn = cert.subject().to_string();
    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);

    let issuer_dn = cert.issuer().to_string();
    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);

    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after_ts = cert.validity().not_after.timestamp();
    let not_before =
        DateTime::from_timestamp(not_before_ts, 0).ok_or(X509Error::InvalidTimestamp)?;
    let not_after = DateTime::from_timestamp(not_after_ts, 0).ok_or(X509Error::InvalidTimestamp)?;

    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|bc| bc.value.ca)
        .unwrap_or(false);

    let is_self_signed =
        !cert.subject().as_raw().is_empty() && cert.subject().as_raw() == cert.issuer().as_raw();

    let mut has_ct_scts = false;
    let mut has_cabf_policy_oid = false;
    for ext in cert.extensions() {
        let oid_str = ext.oid.to_id_string();
        if oid_str == "1.3.6.1.4.1.11129.2.4.2" {
            has_ct_scts = true;
        }
        if let x509_parser::extensions::ParsedExtension::CertificatePolicies(policies) =
            ext.parsed_extension()
        {
            for pol in policies {
                let p_oid = pol.policy_id.to_id_string();
                if matches!(
                    p_oid.as_str(),
                    "2.23.140.1.1" | "2.23.140.1.2.1" | "2.23.140.1.2.2" | "2.23.140.1.2.3"
                ) {
                    has_cabf_policy_oid = true;
                }
            }
        }
    }

    let mut san_dns = Vec::new();
    let mut san_ips = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => san_dns.push((*dns).to_string()),
                GeneralName::IPAddress(bytes) => {
                    if bytes.len() == 4 {
                        let ip = IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]));
                        san_ips.push(ip.to_string());
                    } else if bytes.len() == 16 {
                        if let Ok(arr) = <[u8; 16]>::try_from(*bytes) {
                            san_ips.push(IpAddr::V6(Ipv6Addr::from(arr)).to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Signature algorithm metadata
    let sig_alg_oid = cert.signature_algorithm.algorithm.to_id_string();
    let (sig_alg_name, sig_alg_is_pqc, sig_alg_is_weak, sig_alg_quantum_level) =
        match lookup_algorithm_oid(&sig_alg_oid) {
            Some(meta) => (
                meta.name.to_string(),
                meta.is_pqc,
                meta.is_weak,
                meta.nist_quantum_level,
            ),
            None => (format!("OID:{sig_alg_oid}"), false, false, 0),
        };

    // SubjectPublicKeyInfo metadata
    let spki = cert.public_key();
    let pubkey_oid = spki.algorithm.algorithm.to_id_string();
    let param_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());

    let parsed_bits = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => Some(rsa.key_size() as u32),
        Ok(PublicKey::EC(ec)) => Some(ec.key_size() as u32),
        Ok(PublicKey::DSA(dsa)) => Some((dsa.len().saturating_mul(8)) as u32),
        _ => None,
    };

    let (pubkey_alg_name, pubkey_bits, pubkey_is_pqc, pubkey_is_weak, pubkey_quantum_level) =
        if pubkey_oid == "1.2.840.10045.2.1" {
            // ECDSA / SM2 public key — resolve curve from parameter OID
            if let Some((curve_name, curve_bits)) =
                param_oid.as_deref().and_then(lookup_ec_curve_oid)
            {
                let alg_name = if curve_name == "SM2" {
                    "SM2".to_string()
                } else {
                    format!("ECDSA-{curve_name}")
                };
                (alg_name, Some(curve_bits), false, curve_bits < 256, 0)
            } else {
                let bits = parsed_bits;
                (
                    "ECDSA".to_string(),
                    bits,
                    false,
                    bits.is_some_and(|b| b < 256),
                    0,
                )
            }
        } else if pubkey_oid == "1.2.840.113549.1.1.1" {
            // RSA public key — < 2048 bits is weak/critical
            let is_weak = parsed_bits.is_some_and(|b| b < 2048);
            let name = match parsed_bits {
                Some(b) => format!("RSA-{b}"),
                None => "RSA".to_string(),
            };
            (name, parsed_bits, false, is_weak, 0)
        } else if let Some(meta) = lookup_algorithm_oid(&pubkey_oid) {
            (
                meta.name.to_string(),
                parsed_bits.or(meta.default_bits),
                meta.is_pqc,
                meta.is_weak,
                meta.nist_quantum_level,
            )
        } else {
            (format!("OID:{pubkey_oid}"), parsed_bits, false, false, 0)
        };

    Ok(ParsedCertificate {
        sha256_fingerprint,
        subject_dn,
        subject_cn,
        issuer_dn,
        issuer_cn,
        san_dns,
        san_ips,
        not_before,
        not_after,
        is_ca,
        is_self_signed,
        has_ct_scts,
        has_cabf_policy_oid,
        sig_alg_oid,
        sig_alg_name,
        sig_alg_is_pqc,
        sig_alg_is_weak,
        sig_alg_quantum_level,
        pubkey_oid,
        pubkey_alg_name,
        pubkey_bits,
        pubkey_is_pqc,
        pubkey_is_weak,
        pubkey_quantum_level,
        der_len: der.len(),
    })
}
