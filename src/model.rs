use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::events::CertSource;
use crate::tls::{
    lookup_cipher_suite, lookup_named_group, named_group_display, tls_version_name, NamedGroupKind,
    TLS_VERSION_1_1, TLS_VERSION_1_2, TLS_VERSION_1_3,
};
use crate::x509::{CertTrustScope, ParsedCertificate, Sc081Assessment, Sc081Status};

/// Unified runtime cryptographic risk level combining protocol, PQC, and CA/B SC-081 posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    Critical,
    HighPqcVulnerable,
    MediumHybridPartial,
    QuantumSafe,
}

impl RiskLevel {
    pub const fn as_display_label(&self) -> &'static str {
        match self {
            RiskLevel::Critical => "CRITICAL",
            RiskLevel::HighPqcVulnerable => "HIGH (PQC-VULNERABLE)",
            RiskLevel::MediumHybridPartial => "MEDIUM (HYBRID-PARTIAL)",
            RiskLevel::QuantumSafe => "QUANTUM-SAFE",
        }
    }

    pub const fn as_cbom_value(&self) -> &'static str {
        match self {
            RiskLevel::Critical => "CRITICAL",
            RiskLevel::HighPqcVulnerable => "HIGH_PQC_VULNERABLE",
            RiskLevel::MediumHybridPartial => "MEDIUM_HYBRID_PARTIAL",
            RiskLevel::QuantumSafe => "QUANTUM_SAFE",
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_display_label())
    }
}

/// Underlying transport protocol carrying the observed TLS handshake.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Tcp,
    Quic,
}

/// Complete correlated observation for a single observed TLS connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCryptoObservation {
    // Process & socket metadata
    pub sock_cookie: u64,
    #[serde(default)]
    pub transport: Transport,
    pub pid: u32,
    pub comm: String,
    pub cgroup_id: u64,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub pod_uid: Option<String>,
    pub src_ip: Option<IpAddr>,
    pub src_port: u16,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,

    // TLS handshake details
    pub tls_version: Option<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub cipher_suite: Option<u16>,
    pub offered_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offered_signature_algorithms: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offered_pqc_signature_algorithms: Vec<String>,
    pub negotiated_group: Option<u16>,
    #[serde(default)]
    pub ech_offered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_config_id: Option<u8>,
    pub hrr_triggered: bool,
    pub hrr_requested_group: Option<u16>,
    pub pqc_downgrade: bool,
    pub draft_pqc: bool,

    // Certificate & SC-081 compliance
    pub leaf_cert: Option<ParsedCertificate>,
    #[serde(default)]
    pub cert_source: Option<CertSource>,
    pub chain_len: usize,
    pub cert_verify_ret: Option<i32>,
    pub sc081: Option<Sc081Assessment>,

    // Risk classification
    pub risk_level: RiskLevel,
    pub risk_reasons: Vec<String>,
}

impl TlsCryptoObservation {
    /// Human-readable remote endpoint string (`dst_ip:dst_port` or `sni:dst_port`).
    pub fn endpoint_display(&self) -> String {
        match (self.dst_ip, self.dst_port) {
            (Some(IpAddr::V4(v4)), p) if p > 0 => format!("{v4}:{p}"),
            (Some(IpAddr::V6(v6)), p) if p > 0 => format!("[{v6}]:{p}"),
            (Some(ip), _) => ip.to_string(),
            (None, p) => match (&self.sni, p) {
                (Some(sni), p) if p > 0 => format!("{sni}:{p}"),
                (Some(sni), _) => sni.clone(),
                (None, p) if p > 0 => format!("unknown:{p}"),
                _ => "unknown".to_string(),
            },
        }
    }

    /// Recompute `risk_level` and `risk_reasons` from the observation's fields.
    pub fn recompute_risk(&mut self) {
        let (level, reasons) = evaluate_risk(self);
        self.risk_level = level;
        self.risk_reasons = reasons;
    }
}

/// Evaluate deterministic risk classification and explanatory reasons for an observation.
pub fn evaluate_risk(obs: &TlsCryptoObservation) -> (RiskLevel, Vec<String>) {
    let mut critical_reasons = Vec::new();
    let mut high_reasons = Vec::new();
    let mut medium_reasons = Vec::new();

    // --- 1. CRITICAL checks ---
    if let Some(ver) = obs.tls_version {
        if ver <= TLS_VERSION_1_1 {
            critical_reasons.push(format!("Deprecated TLS version: {}", tls_version_name(ver)));
        }
    }

    if let Some(cs_id) = obs.cipher_suite {
        if let Some(cs) = lookup_cipher_suite(cs_id) {
            if cs.is_weak {
                critical_reasons.push(format!("Weak cipher suite: {}", cs.name));
            }
        }
    }

    if let Some(ret) = obs.cert_verify_ret {
        if ret <= 0 {
            if obs.cert_source == Some(CertSource::GnuTlsX509) {
                critical_reasons.push(format!(
                    "X.509 certificate verification failed (GnuTLS verify_peers={ret})"
                ));
            } else {
                critical_reasons.push(format!(
                    "X.509 certificate verification failed (X509_verify_cert={ret})"
                ));
            }
        }
    }

    if let Some(ref sc) = obs.sc081 {
        if sc.is_expired {
            critical_reasons.push("Leaf certificate is expired".to_string());
        }
        if sc.is_not_yet_valid {
            critical_reasons.push("Leaf certificate is not yet valid".to_string());
        }
        match sc.status {
            Sc081Status::ActiveViolation { active_limit_days } => {
                let days = sc.validity_days_ceil.unwrap_or(0);
                if sc.trust_scope == CertTrustScope::PublicTrusted {
                    critical_reasons.push(format!(
                        "Active CA/B SC-081v3 violation: {days}d exceeds {active_limit_days}d limit"
                    ));
                } else {
                    let scope_label = match sc.trust_scope {
                        CertTrustScope::SelfSigned => "self-signed",
                        CertTrustScope::LikelyPrivatePki => "private PKI",
                        CertTrustScope::PublicTrusted => "public",
                    };
                    medium_reasons.push(format!(
                        "Advisory SC-081v3 lifetime ({scope_label}): {days}d exceeds {active_limit_days}d public CA limit"
                    ));
                }
            }
            Sc081Status::InvalidDates => {
                critical_reasons.push(
                    "Certificate has invalid validity dates (not_after < not_before)".to_string(),
                );
            }
            Sc081Status::FutureReadinessWarning { exceeds_limit_days } => {
                let days = sc.validity_days_ceil.unwrap_or(0);
                medium_reasons.push(format!(
                    "SC-081v3 future readiness warning: {days}d exceeds upcoming {exceeds_limit_days}d milestone"
                ));
            }
            Sc081Status::Compliant47d | Sc081Status::NotApplicableCa => {}
        }
    }

    if let Some(ref cert) = obs.leaf_cert {
        if cert.sig_alg_is_weak {
            critical_reasons.push(format!(
                "Weak certificate signature algorithm: {}",
                cert.sig_alg_name
            ));
        }
        if cert.pubkey_is_weak {
            critical_reasons.push(format!(
                "Weak certificate public key: {}",
                cert.pubkey_alg_name
            ));
        }
    }

    if !critical_reasons.is_empty() {
        return (RiskLevel::Critical, critical_reasons);
    }

    // --- 2. Key Exchange & Protocol PQC checks ---
    let negotiated_kind = obs.negotiated_group.map(|g| {
        lookup_named_group(g)
            .map(|i| i.kind)
            .unwrap_or(NamedGroupKind::Unknown)
    });

    if obs.pqc_downgrade {
        let neg = obs
            .negotiated_group
            .map(named_group_display)
            .unwrap_or_else(|| "none".to_string());
        high_reasons.push(format!(
            "PQC silent downgrade: client offered RFC 10024 PQC but server negotiated {neg}"
        ));
    }

    if obs.tls_version == Some(TLS_VERSION_1_2) {
        high_reasons.push("TLS 1.2 cannot negotiate RFC 10024 ML-KEM key exchange".to_string());
    }

    let has_standardized_pqc_kex = matches!(
        negotiated_kind,
        Some(NamedGroupKind::HybridPqc | NamedGroupKind::PurePqc)
    );

    if !has_standardized_pqc_kex && !obs.draft_pqc {
        if let Some(g) = obs.negotiated_group {
            high_reasons.push(format!(
                "Classical key exchange vulnerable to HNDL: {}",
                named_group_display(g)
            ));
        } else if high_reasons.is_empty() {
            high_reasons.push("No post-quantum key exchange negotiated".to_string());
        }
    }

    if !high_reasons.is_empty() {
        return (RiskLevel::HighPqcVulnerable, high_reasons);
    }

    // --- 3. MEDIUM (Hybrid-Partial / Draft PQC / Future SC-081) vs QUANTUM-SAFE ---
    if obs.draft_pqc {
        medium_reasons.push(
            "Legacy draft PQC group negotiated (e.g. 0x6399); upgrade to RFC 10024 X25519MLKEM768 (0x11EC)"
                .to_string(),
        );
    }

    match &obs.leaf_cert {
        Some(cert) => {
            if !cert.sig_alg_is_pqc {
                medium_reasons.push(format!(
                    "Hybrid/PQC key exchange with classical certificate signature ({})",
                    cert.sig_alg_name
                ));
            }
            if !cert.pubkey_is_pqc {
                medium_reasons.push(format!(
                    "Hybrid/PQC key exchange with classical certificate public key ({})",
                    cert.pubkey_alg_name
                ));
            }
        }
        None => {
            medium_reasons.push("Leaf certificate metadata not observed".to_string());
        }
    }

    if obs.tls_version != Some(TLS_VERSION_1_3) {
        medium_reasons.push("TLS 1.3 not confirmed".to_string());
    }

    if obs.cert_source != Some(CertSource::LocalI2d) && obs.cert_verify_ret != Some(1) {
        if obs.cert_source == Some(CertSource::GoX509) && obs.cert_verify_ret.is_none() {
            medium_reasons
                .push("Certificate verification result not observed (Go runtime)".to_string());
        } else if obs.cert_source == Some(CertSource::GnuTlsX509) {
            medium_reasons.push(
                "Certificate verification not confirmed (GnuTLS verify_peers not observed)"
                    .to_string(),
            );
        } else {
            medium_reasons.push(
                "Certificate verification not confirmed (X509_verify_cert not observed)"
                    .to_string(),
            );
        }
    }

    if obs.sc081.is_none() {
        medium_reasons.push("SC-081v3 compliance not evaluated".to_string());
    }

    if !medium_reasons.is_empty() {
        return (RiskLevel::MediumHybridPartial, medium_reasons);
    }

    let cert_status =
        if obs.cert_source == Some(CertSource::LocalI2d) && obs.cert_verify_ret.is_none() {
            "local server certificate"
        } else {
            "verified chain"
        };

    let sc081_status = match obs.sc081.as_ref().map(|s| s.status) {
        Some(Sc081Status::NotApplicableCa) => "SC-081v3 N/A (CA/non-leaf certificate)",
        _ => "SC-081v3 47d compliance",
    };

    (
        RiskLevel::QuantumSafe,
        vec![format!(
            "TLS 1.3 with RFC 10024/ML-KEM key exchange, PQC certificate signature & public key, {cert_status}, and {sc081_status}"
        )],
    )
}

/// Zero-allocation risk level classifier mirroring `evaluate_risk` for hot-path metrics aggregation.
#[allow(clippy::too_many_arguments)]
pub fn classify_risk_level_ref(
    tls_version: Option<u16>,
    cipher_suite: Option<u16>,
    negotiated_group: Option<u16>,
    pqc_downgrade: bool,
    draft_pqc: bool,
    leaf_cert: Option<&ParsedCertificate>,
    cert_source: Option<CertSource>,
    cert_verify_ret: Option<i32>,
    sc081: Option<&Sc081Assessment>,
) -> RiskLevel {
    if tls_version.is_some_and(|v| v <= TLS_VERSION_1_1) {
        return RiskLevel::Critical;
    }
    if cipher_suite
        .and_then(lookup_cipher_suite)
        .is_some_and(|cs| cs.is_weak)
    {
        return RiskLevel::Critical;
    }
    if cert_verify_ret.is_some_and(|r| r <= 0) {
        return RiskLevel::Critical;
    }
    let mut has_sc081_warning = false;
    if let Some(sc) = sc081 {
        if sc.is_expired || sc.is_not_yet_valid {
            return RiskLevel::Critical;
        }
        match sc.status {
            Sc081Status::InvalidDates => {
                return RiskLevel::Critical;
            }
            Sc081Status::ActiveViolation { .. } => {
                if sc.trust_scope == CertTrustScope::PublicTrusted {
                    return RiskLevel::Critical;
                }
                has_sc081_warning = true;
            }
            Sc081Status::FutureReadinessWarning { .. } => has_sc081_warning = true,
            Sc081Status::Compliant47d | Sc081Status::NotApplicableCa => {}
        }
    }
    if let Some(cert) = leaf_cert {
        if cert.sig_alg_is_weak || cert.pubkey_is_weak {
            return RiskLevel::Critical;
        }
    }

    let negotiated_kind = negotiated_group.map(|g| {
        lookup_named_group(g)
            .map(|i| i.kind)
            .unwrap_or(NamedGroupKind::Unknown)
    });
    let has_std_pqc_kex = matches!(
        negotiated_kind,
        Some(NamedGroupKind::HybridPqc | NamedGroupKind::PurePqc)
    );
    if pqc_downgrade || tls_version == Some(TLS_VERSION_1_2) || (!has_std_pqc_kex && !draft_pqc) {
        return RiskLevel::HighPqcVulnerable;
    }

    if draft_pqc
        || has_sc081_warning
        || tls_version != Some(TLS_VERSION_1_3)
        || sc081.is_none()
        || (cert_source != Some(CertSource::LocalI2d) && cert_verify_ret != Some(1))
    {
        return RiskLevel::MediumHybridPartial;
    }
    match leaf_cert {
        Some(cert) if cert.sig_alg_is_pqc && cert.pubkey_is_pqc => RiskLevel::QuantumSafe,
        _ => RiskLevel::MediumHybridPartial,
    }
}
