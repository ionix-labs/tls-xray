use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use comfy_table::modifiers::UTF8_ROUND_CORNERS;
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Attribute, Cell, Color, ContentArrangement, Table};

use crate::cbom::CbomSpecVersion;
use crate::events::ProbeStats;
use crate::model::{RiskLevel, TlsCryptoObservation, Transport};
use crate::tls::{named_group_display, tls_version_name};
use crate::x509::{CertTrustScope, Sc081Status};

#[derive(Debug, Parser)]
#[command(
    name = "tls-xray",
    version,
    about = "Zero-plaintext cloud-native runtime TLS, CA/B SC-081 & Post-Quantum Cryptography (PQC) eBPF observability engine"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Observe live runtime TLS handshakes, PQC key exchange, and X.509/SC-081 certificates
    Scan(ScanArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FailThreshold {
    Critical,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable UTF-8 summary table (default)
    Table,
    /// Machine-readable newline-delimited JSON (JSONL) for SIEM pipelines
    Jsonl,
}

fn parse_positive_duration(s: &str) -> Result<Duration, String> {
    let dur = humantime::parse_duration(s).map_err(|e| e.to_string())?;
    if dur.is_zero() {
        return Err("duration must be greater than 0".to_string());
    }
    Ok(dur)
}

#[derive(Debug, Parser)]
pub struct ScanArgs {
    /// Scan duration (e.g. 15s, 60s, 5m). Omit to run until Ctrl-C.
    #[arg(short, long, value_parser = humantime::parse_duration)]
    pub duration: Option<Duration>,

    /// Export CycloneDX CBOM JSON (1.6 or 1.7) to this file path
    #[arg(long)]
    pub cbom: Option<PathBuf>,

    /// CycloneDX CBOM specification version (`1.6` or `1.7`, default `1.6`)
    #[arg(long, value_enum, default_value_t = CbomSpecVersion::V1_6)]
    pub cbom_spec: CbomSpecVersion,

    /// Periodically flush CycloneDX CBOM atomically during long-running scans (e.g. 60s; requires --cbom and > 0)
    #[arg(long, requires = "cbom", value_parser = parse_positive_duration)]
    pub cbom_interval: Option<Duration>,

    /// Export raw correlated JSON observations to this file path
    #[arg(long)]
    pub json: Option<PathBuf>,

    /// Additional libssl/libcrypto/binary paths to attach Layer-2 uprobes to (repeatable)
    #[arg(long = "lib")]
    pub extra_libs: Vec<PathBuf>,

    /// Disable Layer-2 uprobes (run Layer-1 kernel socket telemetry only)
    #[arg(long)]
    pub no_uprobes: bool,

    /// Disable QUIC / HTTP3 UDP Initial-packet capture
    #[arg(long)]
    pub no_quic: bool,

    /// Output format for stdout (`table` or `jsonl`)
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Exit with non-zero status if any observed connection reaches this risk level
    #[arg(long, value_enum)]
    pub fail_on: Option<FailThreshold>,

    /// Expose Prometheus OpenMetrics `/metrics` on this address (e.g. 127.0.0.1:9464)
    #[arg(long)]
    pub metrics_addr: Option<std::net::SocketAddr>,

    /// Suppress kernel telemetry summary line
    #[arg(long)]
    pub quiet: bool,
}

fn risk_cell(level: RiskLevel) -> Cell {
    let cell = Cell::new(level.as_display_label());
    match level {
        RiskLevel::Critical => cell.fg(Color::Red).add_attribute(Attribute::Bold),
        RiskLevel::HighPqcVulnerable => cell.fg(Color::Yellow).add_attribute(Attribute::Bold),
        RiskLevel::MediumHybridPartial => cell.fg(Color::Cyan),
        RiskLevel::QuantumSafe => cell.fg(Color::Green).add_attribute(Attribute::Bold),
    }
}

fn format_kex(obs: &TlsCryptoObservation) -> String {
    let mut parts = Vec::new();
    if let Some(g) = obs.negotiated_group {
        parts.push(named_group_display(g));
    } else if !obs.key_share_groups.is_empty() {
        let offered: Vec<String> = obs
            .key_share_groups
            .iter()
            .map(|&g| named_group_display(g))
            .collect();
        parts.push(format!("offered({})", offered.join(",")));
    } else {
        parts.push("-".to_string());
    }
    if obs.hrr_triggered {
        parts.push("[HRR]".to_string());
    }
    if obs.pqc_downgrade {
        parts.push("[DOWNGRADE!]".to_string());
    }
    if obs.draft_pqc {
        parts.push("[DRAFT-PQC]".to_string());
    }
    parts.join(" ")
}

fn format_cert_and_sc081(obs: &TlsCryptoObservation) -> String {
    let Some(ref cert) = obs.leaf_cert else {
        return "-".to_string();
    };
    let cn = cert
        .subject_cn
        .as_deref()
        .or_else(|| cert.san_dns.first().map(|s| s.as_str()))
        .unwrap_or("(no CN)");
    let sc_str = match obs.sc081.as_ref().map(|s| &s.status) {
        Some(Sc081Status::Compliant47d) => {
            let d = obs
                .sc081
                .as_ref()
                .and_then(|s| s.validity_days_ceil)
                .unwrap_or(0);
            format!("{d}d SC081-OK")
        }
        Some(Sc081Status::FutureReadinessWarning { exceeds_limit_days }) => {
            let d = obs
                .sc081
                .as_ref()
                .and_then(|s| s.validity_days_ceil)
                .unwrap_or(0);
            format!("{d}d >{exceeds_limit_days}d-WARN")
        }
        Some(Sc081Status::ActiveViolation { active_limit_days }) => {
            let d = obs
                .sc081
                .as_ref()
                .and_then(|s| s.validity_days_ceil)
                .unwrap_or(0);
            format!("{d}d >{active_limit_days}d-VIOLATION!")
        }
        Some(Sc081Status::NotApplicableCa) => "CA/non-leaf (SC-081 N/A)".to_string(),
        Some(Sc081Status::InvalidDates) => "INVALID-DATES".to_string(),
        None => "-".to_string(),
    };
    let vfy = match obs.cert_verify_ret {
        Some(1) => "vfy=ok",
        Some(0) => "vfy=FAIL",
        Some(_) => "vfy=err",
        None => "",
    };
    let scope_tag = match obs.sc081.as_ref().map(|s| s.trust_scope) {
        Some(CertTrustScope::SelfSigned) => " [self-signed]",
        Some(CertTrustScope::LikelyPrivatePki) => " [private-pki]",
        Some(CertTrustScope::PublicTrusted) | None => "",
    };
    if vfy.is_empty() {
        format!("{cn} ({}, {sc_str}){scope_tag}", cert.pubkey_alg_name)
    } else {
        format!(
            "{cn} ({}, {sc_str}, {vfy}){scope_tag}",
            cert.pubkey_alg_name
        )
    }
}

pub fn render_observations_table(observations: &[TlsCryptoObservation]) -> String {
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec![
            Cell::new("PID / COMM").add_attribute(Attribute::Bold),
            Cell::new("SNI / ENDPOINT").add_attribute(Attribute::Bold),
            Cell::new("TLS").add_attribute(Attribute::Bold),
            Cell::new("KEY EXCHANGE / PQC").add_attribute(Attribute::Bold),
            Cell::new("LEAF CERT / SC-081").add_attribute(Attribute::Bold),
            Cell::new("RISK").add_attribute(Attribute::Bold),
        ]);

    for obs in observations {
        let proc_str = match &obs.container_id {
            Some(cid) => format!("{}/{} [{}]", obs.pid, obs.comm, cid),
            None => format!("{}/{}", obs.pid, obs.comm),
        };
        let base_target = match &obs.sni {
            Some(sni) => format!("{sni} ({})", obs.endpoint_display()),
            None => obs.endpoint_display(),
        };
        let target = if obs.ech_offered {
            format!("{base_target} [ECH]")
        } else {
            base_target
        };
        let base_tls = obs.tls_version.map(tls_version_name).unwrap_or("unknown");
        let tls_str = match obs.transport {
            Transport::Tcp => base_tls.to_string(),
            Transport::Quic => format!("{base_tls} (QUIC)"),
        };

        table.add_row(vec![
            Cell::new(proc_str),
            Cell::new(target),
            Cell::new(tls_str),
            Cell::new(format_kex(obs)),
            Cell::new(format_cert_and_sc081(obs)),
            risk_cell(obs.risk_level),
        ]);
    }

    table.to_string()
}

pub fn render_observations_jsonl(
    observations: &[TlsCryptoObservation],
) -> serde_json::Result<String> {
    let mut out = String::new();
    for obs in observations {
        out.push_str(&serde_json::to_string(obs)?);
        out.push('\n');
    }
    Ok(out)
}

pub fn render_summary(observations: &[TlsCryptoObservation], stats: &ProbeStats) -> String {
    let total = observations.len();
    let crit = observations
        .iter()
        .filter(|o| o.risk_level == RiskLevel::Critical)
        .count();
    let high = observations
        .iter()
        .filter(|o| o.risk_level == RiskLevel::HighPqcVulnerable)
        .count();
    let med = observations
        .iter()
        .filter(|o| o.risk_level == RiskLevel::MediumHybridPartial)
        .count();
    let safe = observations
        .iter()
        .filter(|o| o.risk_level == RiskLevel::QuantumSafe)
        .count();
    let downgrades = observations.iter().filter(|o| o.pqc_downgrade).count();
    let hrrs = observations.iter().filter(|o| o.hrr_triggered).count();
    let ech_count = observations.iter().filter(|o| o.ech_offered).count();

    format!(
        "Summary: total={total} | CRITICAL={crit} HIGH(PQC-VULN)={high} MEDIUM(HYBRID)={med} QUANTUM-SAFE={safe} | pqc_downgrades={downgrades} hrr={hrrs} ech={ech_count}\n\
         Kernel eBPF telemetry: hotpath_skipped={} non_tls_done={} appdata_0x17_done={} tls_emitted={} der_emitted={} drops(l1={},l2={}) fail_closed={}",
        stats.hotpath_skipped,
        stats.non_tls_done,
        stats.appdata_0x17_done,
        stats.tls_events_emitted,
        stats.der_events_emitted,
        stats.ringbuf_drops_l1,
        stats.ringbuf_drops_l2,
        stats.fail_closed_errors,
    )
}

pub fn check_fail_threshold(
    observations: &[TlsCryptoObservation],
    threshold: FailThreshold,
) -> bool {
    observations.iter().any(|o| match threshold {
        FailThreshold::Critical => o.risk_level == RiskLevel::Critical,
        FailThreshold::High => matches!(
            o.risk_level,
            RiskLevel::Critical | RiskLevel::HighPqcVulnerable
        ),
    })
}
