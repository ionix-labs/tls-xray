use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};

use crate::events::CertSource;
use crate::x509::ParsedCertificate;

pub const SECS_PER_DAY: i64 = 86_400;

/// Exact CA/B Forum Ballot SC-081v3 inclusive second thresholds.
pub const SC081_LIMIT_200D_SECS: i64 = 200 * SECS_PER_DAY; // 17,280,000s (effective 2026-03-15)
pub const SC081_LIMIT_100D_SECS: i64 = 100 * SECS_PER_DAY; //  8,640,000s (effective 2027-03-15)
pub const SC081_LIMIT_47D_SECS: i64 = 47 * SECS_PER_DAY;   //  4,060,800s (effective 2029-03-15)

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
    /// Inclusive validity duration in seconds: `(not_after - not_before) + 1`.
    pub inclusive_secs: Option<i64>,
    /// Ceiling validity days: `(inclusive_secs + 86_399) / 86_400`.
    pub validity_days_ceil: Option<u64>,
    pub is_expired: bool,
    pub is_not_yet_valid: bool,
    pub days_remaining: i64,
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
    let days_remaining = cert
        .not_after
        .timestamp()
        .saturating_sub(now.timestamp())
        / SECS_PER_DAY;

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
            inclusive_secs,
            validity_days_ceil,
            is_expired,
            is_not_yet_valid,
            days_remaining,
        };
    }

    let Some(secs) = inclusive_secs else {
        return Sc081Assessment {
            status: Sc081Status::InvalidDates,
            inclusive_secs: None,
            validity_days_ceil: None,
            is_expired,
            is_not_yet_valid,
            days_remaining,
        };
    };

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
                inclusive_secs: Some(secs),
                validity_days_ceil,
                is_expired,
                is_not_yet_valid,
                days_remaining,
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
        inclusive_secs: Some(secs),
        validity_days_ceil,
        is_expired,
        is_not_yet_valid,
        days_remaining,
    }
}
