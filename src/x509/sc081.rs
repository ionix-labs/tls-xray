use std::net::IpAddr;

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};

use crate::events::CertSource;
use crate::x509::ParsedCertificate;

pub const SECS_PER_DAY: i64 = 86_400;

/// Exact CA/B Forum Ballot SC-081v3 inclusive second thresholds.
pub const SC081_LIMIT_200D_SECS: i64 = 200 * SECS_PER_DAY; // 17,280,000s (effective 2026-03-15)
pub const SC081_LIMIT_100D_SECS: i64 = 100 * SECS_PER_DAY; //  8,640,000s (effective 2027-03-15)
pub const SC081_LIMIT_47D_SECS: i64 = 47 * SECS_PER_DAY; //  4,060,800s (effective 2029-03-15)

/// Trust scope distinguishing publicly trusted CA/B Forum certificates from self-signed and
/// private/enterprise PKI certificates (which are advisory under SC-081v3).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CertTrustScope {
    /// Non-self-signed certificate carrying public CA signals (CT SCTs or CA/B policy OIDs)
    /// and at least one non-internal/non-private subject identifier.
    PublicTrusted,
    /// Self-signed certificate (`subject == issuer`).
    SelfSigned,
    /// Non-self-signed certificate lacking public CA signals or scoped solely to private/internal
    /// hostnames or private IP ranges.
    #[default]
    LikelyPrivatePki,
}

impl CertTrustScope {
    pub const fn as_label(&self) -> &'static str {
        match self {
            CertTrustScope::PublicTrusted => "public_trusted",
            CertTrustScope::SelfSigned => "self_signed",
            CertTrustScope::LikelyPrivatePki => "likely_private_pki",
        }
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (oct[0] == 100 && (oct[1] & 0xc0) == 64) // RFC 6598 CGNAT 100.64.0.0/10
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2) // RFC 5737 TEST-NET-1 192.0.2.0/24
                || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100) // RFC 5737 TEST-NET-2 198.51.100.0/24
                || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113) // RFC 5737 TEST-NET-3 203.0.113.0/24
                || (oct[0] == 198 && (oct[1] & 0xfe) == 18) // RFC 2544 benchmark 198.18.0.0/15
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (segs[0] & 0xfe00) == 0xfc00 // RFC 4193 ULA fc00::/7
                || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
                || (segs[0] == 0x2001 && segs[1] == 0x0db8) // RFC 3849 documentation 2001:db8::/32
        }
    }
}

fn is_internal_or_private_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return is_private_ip(ip);
    }
    if !trimmed.contains('.') {
        return true;
    }
    const INTERNAL_SUFFIXES: &[&str] = &[
        ".localhost",
        ".test",
        ".example",
        ".invalid",
        ".private",
        ".alt",
        ".local",
        ".internal",
        ".localdomain",
        ".lan",
        ".home",
        ".home.arpa",
        ".corp",
        ".intranet",
        ".svc",
        ".cluster.local",
    ];
    trimmed == "localhost"
        || INTERNAL_SUFFIXES
            .iter()
            .any(|suffix| trimmed.ends_with(suffix))
}

fn is_internal_or_private_only(cert: &ParsedCertificate) -> bool {
    let mut saw_any = false;
    for dns in &cert.san_dns {
        saw_any = true;
        if !is_internal_or_private_host(dns) {
            return false;
        }
    }
    for ip_str in &cert.san_ips {
        saw_any = true;
        match ip_str.trim().parse::<IpAddr>() {
            Ok(ip) if !is_private_ip(ip) => return false,
            Ok(_) => {}
            Err(_) => {
                if !is_internal_or_private_host(ip_str) {
                    return false;
                }
            }
        }
    }
    if !saw_any {
        if let Some(ref cn) = cert.subject_cn {
            saw_any = true;
            if !is_internal_or_private_host(cn) {
                return false;
            }
        }
    }
    // Certificates lacking any SAN DNS, SAN IP, or Subject CN cannot be classified PublicTrusted.
    if !saw_any {
        return true;
    }
    true
}

/// Classify a certificate's trust scope for CA/B Forum SC-081v3 enforcement vs advisory reporting.
pub fn classify_cert_trust_scope(cert: &ParsedCertificate) -> CertTrustScope {
    let self_signed =
        cert.is_self_signed || (!cert.subject_dn.is_empty() && cert.subject_dn == cert.issuer_dn);
    if self_signed {
        return CertTrustScope::SelfSigned;
    }
    if (cert.has_ct_scts || cert.has_cabf_policy_oid) && !is_internal_or_private_only(cert) {
        return CertTrustScope::PublicTrusted;
    }
    CertTrustScope::LikelyPrivatePki
}

/// Days remaining until the CA/B Forum SC-081v3 100-day milestone (`2027-03-15T00:00:00Z`),
/// returning `0` on or after the milestone date (`2026-12-25T00:00:00Z -> 80`).
pub fn days_until_sc081_100d_milestone(now: DateTime<Utc>) -> i64 {
    let diff = sc081_milestone_100d()
        .timestamp()
        .saturating_sub(now.timestamp());
    if diff <= 0 {
        0
    } else {
        diff.saturating_add(SECS_PER_DAY - 1) / SECS_PER_DAY
    }
}

/// CA/B Forum Ballot SC-081v3 compliance status.
///
/// Note: CA/B Forum Ballot SC-081v3 legally governs publicly trusted TLS server subscriber
/// certificates, while private/enterprise PKI leaf certificates are still evaluated against
/// the same 200d/100d/47d readiness thresholds as an advisory posture signal (distinguished
/// from CA/non-leaf certificates which receive `NotApplicableCa`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Sc081Status {
    /// Intermediate CA, Root CA, VerifyStore trust anchor, or non-leaf certificate (SC-081v3 N/A).
    NotApplicableCa,
    /// `not_after < not_before` or timestamp arithmetic overflow.
    InvalidDates,
    /// Violates the currently active SC-081v3 maximum validity period for its `not_before` milestone.
    ActiveViolation { active_limit_days: u32 },
    /// Compliant under the active limit (or issued pre-2026-03-15), but exceeds an upcoming
    /// SC-081v3 milestone (100d on 2027-03-15 or 47d on 2029-03-15).
    FutureReadinessWarning { exceeds_limit_days: u32 },
    /// Fully ready through the 2029-03-15 47-day maximum validity milestone.
    Compliant47d,
}

impl Sc081Status {
    pub const fn as_label(&self) -> &'static str {
        match self {
            Sc081Status::NotApplicableCa => "NOT_APPLICABLE_CA",
            Sc081Status::InvalidDates => "INVALID_DATES",
            Sc081Status::ActiveViolation { .. } => "ACTIVE_VIOLATION",
            Sc081Status::FutureReadinessWarning { .. } => "FUTURE_READINESS_WARNING",
            Sc081Status::Compliant47d => "COMPLIANT_47D",
        }
    }
}

/// Complete SC-081v3 and certificate lifetime evaluation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sc081Assessment {
    pub status: Sc081Status,
    #[serde(default)]
    pub trust_scope: CertTrustScope,
    /// Inclusive validity duration in seconds: `(not_after - not_before) + 1`.
    pub inclusive_secs: Option<i64>,
    /// Ceiling validity days: `(inclusive_secs + 86_399) / 86_400`.
    pub validity_days_ceil: Option<u64>,
    pub is_expired: bool,
    pub is_not_yet_valid: bool,
    pub days_remaining: i64,
    #[serde(default)]
    pub days_until_100d_milestone: i64,
    #[serde(default)]
    pub exceeds_100d_limit: bool,
}

impl Sc081Assessment {
    #[inline]
    pub const fn is_active_violation(&self) -> bool {
        matches!(
            self.status,
            Sc081Status::ActiveViolation { .. } | Sc081Status::InvalidDates
        )
    }

    #[inline]
    pub const fn is_public_active_violation(&self) -> bool {
        match self.status {
            Sc081Status::InvalidDates => true,
            Sc081Status::ActiveViolation { .. } => {
                matches!(self.trust_scope, CertTrustScope::PublicTrusted)
            }
            _ => false,
        }
    }

    #[inline]
    pub const fn is_private_pki_advisory(&self) -> bool {
        matches!(self.status, Sc081Status::ActiveViolation { .. })
            && !matches!(self.trust_scope, CertTrustScope::PublicTrusted)
    }

    #[inline]
    pub const fn is_future_warning(&self) -> bool {
        matches!(self.status, Sc081Status::FutureReadinessWarning { .. })
    }

    #[inline]
    pub const fn is_compliant_47d(&self) -> bool {
        matches!(self.status, Sc081Status::Compliant47d)
    }
}

/// Milestone effective date: 2026-03-15T00:00:00Z (200-day limit).
pub fn sc081_milestone_200d() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 3, 15, 0, 0, 0)
        .single()
        .expect("valid constant date 2026-03-15")
}

/// Milestone effective date: 2027-03-15T00:00:00Z (100-day limit).
pub fn sc081_milestone_100d() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2027, 3, 15, 0, 0, 0)
        .single()
        .expect("valid constant date 2027-03-15")
}

/// Milestone effective date: 2029-03-15T00:00:00Z (47-day limit).
pub fn sc081_milestone_47d() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2029, 3, 15, 0, 0, 0)
        .single()
        .expect("valid constant date 2029-03-15")
}

/// Evaluate CA/B Forum Ballot SC-081v3 compliance for a parsed certificate.
///
/// SC-081v3 applies ONLY to end-entity subscriber certificates:
/// `!cert.is_ca && cert_source != CertSource::VerifyStore && cert_index == 0`.
pub fn evaluate_sc081(
    cert: &ParsedCertificate,
    cert_source: CertSource,
    cert_index: u8,
    now: DateTime<Utc>,
) -> Sc081Assessment {
    evaluate_sc081_leaf(cert, cert_source, cert_index == 0, now)
}

/// Evaluate SC-081v3 with an explicit `is_leaf` indicator (e.g. first non-CA certificate in chain).
pub fn evaluate_sc081_leaf(
    cert: &ParsedCertificate,
    cert_source: CertSource,
    is_leaf: bool,
    now: DateTime<Utc>,
) -> Sc081Assessment {
    let is_expired = now > cert.not_after;
    let is_not_yet_valid = now < cert.not_before;
    let days_remaining = cert.not_after.timestamp().saturating_sub(now.timestamp()) / SECS_PER_DAY;
    let trust_scope = classify_cert_trust_scope(cert);
    let days_until_100d_milestone = days_until_sc081_100d_milestone(now);

    let inclusive_secs = cert
        .not_after
        .timestamp()
        .checked_sub(cert.not_before.timestamp())
        .filter(|&diff| diff >= 0)
        .and_then(|diff| diff.checked_add(1));

    let validity_days_ceil = inclusive_secs.and_then(|secs| {
        secs.checked_add(SECS_PER_DAY - 1)
            .map(|num| (num / SECS_PER_DAY) as u64)
    });

    // CA certificates, VerifyStore trust anchors, and non-leaf chain entries are exempt from SC-081v3.
    if cert.is_ca || cert_source == CertSource::VerifyStore || !is_leaf {
        return Sc081Assessment {
            status: Sc081Status::NotApplicableCa,
            trust_scope,
            inclusive_secs,
            validity_days_ceil,
            is_expired,
            is_not_yet_valid,
            days_remaining,
            days_until_100d_milestone,
            exceeds_100d_limit: false,
        };
    }

    let Some(secs) = inclusive_secs else {
        return Sc081Assessment {
            status: Sc081Status::InvalidDates,
            trust_scope,
            inclusive_secs: None,
            validity_days_ceil: None,
            is_expired,
            is_not_yet_valid,
            days_remaining,
            days_until_100d_milestone,
            exceeds_100d_limit: false,
        };
    };

    let exceeds_100d_limit = secs > SC081_LIMIT_100D_SECS;

    let m200 = sc081_milestone_200d();
    let m100 = sc081_milestone_100d();
    let m47 = sc081_milestone_47d();

    // Determine active limit from certificate issuance date (`not_before`).
    let active_limit: Option<(i64, u32)> = if cert.not_before >= m47 {
        Some((SC081_LIMIT_47D_SECS, 47))
    } else if cert.not_before >= m100 {
        Some((SC081_LIMIT_100D_SECS, 100))
    } else if cert.not_before >= m200 {
        Some((SC081_LIMIT_200D_SECS, 200))
    } else {
        None
    };

    if let Some((limit_secs, limit_days)) = active_limit {
        if secs > limit_secs {
            return Sc081Assessment {
                status: Sc081Status::ActiveViolation {
                    active_limit_days: limit_days,
                },
                trust_scope,
                inclusive_secs: Some(secs),
                validity_days_ceil,
                is_expired,
                is_not_yet_valid,
                days_remaining,
                days_until_100d_milestone,
                exceeds_100d_limit,
            };
        }
    }

    // Compliant today (or pre-2026-03-15 issuance); classify future readiness against upcoming milestones.
    let status = if secs <= SC081_LIMIT_47D_SECS {
        Sc081Status::Compliant47d
    } else if secs > SC081_LIMIT_200D_SECS {
        Sc081Status::FutureReadinessWarning {
            exceeds_limit_days: 200,
        }
    } else if secs > SC081_LIMIT_100D_SECS {
        Sc081Status::FutureReadinessWarning {
            exceeds_limit_days: 100,
        }
    } else {
        Sc081Status::FutureReadinessWarning {
            exceeds_limit_days: 47,
        }
    };

    Sc081Assessment {
        status,
        trust_scope,
        inclusive_secs: Some(secs),
        validity_days_ceil,
        is_expired,
        is_not_yet_valid,
        days_remaining,
        days_until_100d_milestone,
        exceeds_100d_limit,
    }
}
