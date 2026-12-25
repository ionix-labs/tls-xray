use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::Serialize;

use crate::events::ProbeStats;
use crate::model::{RiskLevel, TlsCryptoObservation};
use crate::probe::discovery::uprobe_capacity_rejection_count;
use crate::x509::{days_until_sc081_100d_milestone, Sc081Status};

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(20);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_HTTP_REQ_BYTES: usize = 2048;
const MAX_CONCURRENT_HTTP_CONNS: usize = 16;

/// Point-in-time snapshot of observed TLS/PQC/SC-081 posture and kernel eBPF probe counters.
#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct MetricsSnapshot {
    pub total_connections: u64,
    pub critical: u64,
    pub high_pqc_vulnerable: u64,
    pub medium_hybrid_partial: u64,
    pub quantum_safe: u64,
    pub pqc_downgrades: u64,
    pub hrr_triggered: u64,
    pub ech_offered: u64,
    pub sc081_active_violations: u64,
    pub sc081_future_warnings: u64,
    pub sc081_100d_at_risk: u64,
    pub sc081_private_pki_advisories: u64,
    pub sc081_100d_countdown_days: i64,
    pub probe_stats: ProbeStats,
}

impl MetricsSnapshot {
    /// Aggregate metrics from a slice of correlated observations and kernel eBPF probe stats.
    pub fn from_observations(
        observations: &[TlsCryptoObservation],
        probe_stats: ProbeStats,
    ) -> Self {
        let countdown = observations
            .iter()
            .find_map(|o| o.sc081.as_ref().map(|s| s.days_until_100d_milestone))
            .unwrap_or_else(|| days_until_sc081_100d_milestone(Utc::now()));
        let mut snap = Self {
            total_connections: observations.len() as u64,
            sc081_100d_countdown_days: countdown,
            probe_stats,
            ..Self::default()
        };

        for obs in observations {
            match obs.risk_level {
                RiskLevel::Critical => snap.critical += 1,
                RiskLevel::HighPqcVulnerable => snap.high_pqc_vulnerable += 1,
                RiskLevel::MediumHybridPartial => snap.medium_hybrid_partial += 1,
                RiskLevel::QuantumSafe => snap.quantum_safe += 1,
            }
            if obs.pqc_downgrade {
                snap.pqc_downgrades += 1;
            }
            if obs.hrr_triggered {
                snap.hrr_triggered += 1;
            }
            if obs.ech_offered {
                snap.ech_offered += 1;
            }
            if let Some(ref sc) = obs.sc081 {
                if sc.is_public_active_violation() {
                    snap.sc081_active_violations += 1;
                } else if sc.is_private_pki_advisory() {
                    snap.sc081_private_pki_advisories += 1;
                } else if matches!(sc.status, Sc081Status::FutureReadinessWarning { .. }) {
                    snap.sc081_future_warnings += 1;
                }
                if sc.exceeds_100d_limit {
                    snap.sc081_100d_at_risk += 1;
                }
            }
        }

        snap
    }
}

/// Render a `MetricsSnapshot` in strict Prometheus text exposition format 0.0.4.
pub fn render_prometheus_metrics(snap: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(2048);
    let s = &snap.probe_stats;

    let _ = writeln!(
        out,
        "# HELP tls_xray_connections_observed Number of observed TLS connections by risk level."
    );
    let _ = writeln!(out, "# TYPE tls_xray_connections_observed gauge");
    let _ = writeln!(
        out,
        "tls_xray_connections_observed{{risk=\"critical\"}} {}",
        snap.critical
    );
    let _ = writeln!(
        out,
        "tls_xray_connections_observed{{risk=\"high_pqc_vulnerable\"}} {}",
        snap.high_pqc_vulnerable
    );
    let _ = writeln!(
        out,
        "tls_xray_connections_observed{{risk=\"medium_hybrid_partial\"}} {}",
        snap.medium_hybrid_partial
    );
    let _ = writeln!(
        out,
        "tls_xray_connections_observed{{risk=\"quantum_safe\"}} {}",
        snap.quantum_safe
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_pqc_downgrades Observed TLS connections in active window exhibiting silent PQC key-exchange downgrade."
    );
    let _ = writeln!(out, "# TYPE tls_xray_pqc_downgrades gauge");
    let _ = writeln!(out, "tls_xray_pqc_downgrades {}", snap.pqc_downgrades);

    let _ = writeln!(
        out,
        "# HELP tls_xray_hrr Observed TLS 1.3 handshakes in active window that triggered HelloRetryRequest."
    );
    let _ = writeln!(out, "# TYPE tls_xray_hrr gauge");
    let _ = writeln!(out, "tls_xray_hrr {}", snap.hrr_triggered);

    let _ = writeln!(
        out,
        "# HELP tls_xray_ech_offered Observed TLS 1.3 handshakes in active window offering Encrypted Client Hello (RFC 9849)."
    );
    let _ = writeln!(out, "# TYPE tls_xray_ech_offered gauge");
    let _ = writeln!(out, "tls_xray_ech_offered {}", snap.ech_offered);

    let _ = writeln!(
        out,
        "# HELP tls_xray_sc081_violations Observed publicly trusted leaf certificates violating active CA/B SC-081v3 limits or having invalid validity dates."
    );
    let _ = writeln!(out, "# TYPE tls_xray_sc081_violations gauge");
    let _ = writeln!(
        out,
        "tls_xray_sc081_violations {}",
        snap.sc081_active_violations
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_sc081_future_warnings Observed leaf certificates in active window exceeding upcoming CA/B SC-081v3 milestone limits."
    );
    let _ = writeln!(out, "# TYPE tls_xray_sc081_future_warnings gauge");
    let _ = writeln!(
        out,
        "tls_xray_sc081_future_warnings {}",
        snap.sc081_future_warnings
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_sc081_100d_at_risk Observed leaf certificates in active window exceeding the CA/B SC-081v3 100-day maximum validity limit."
    );
    let _ = writeln!(out, "# TYPE tls_xray_sc081_100d_at_risk gauge");
    let _ = writeln!(
        out,
        "tls_xray_sc081_100d_at_risk {}",
        snap.sc081_100d_at_risk
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_sc081_private_pki_advisories Observed self-signed or private PKI leaf certificates exceeding active CA/B SC-081v3 public CA limits (advisory)."
    );
    let _ = writeln!(out, "# TYPE tls_xray_sc081_private_pki_advisories gauge");
    let _ = writeln!(
        out,
        "tls_xray_sc081_private_pki_advisories {}",
        snap.sc081_private_pki_advisories
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_sc081_100d_countdown_days Days remaining until the CA/B SC-081v3 100-day maximum validity milestone (2027-03-15T00:00:00Z)."
    );
    let _ = writeln!(out, "# TYPE tls_xray_sc081_100d_countdown_days gauge");
    let _ = writeln!(
        out,
        "tls_xray_sc081_100d_countdown_days {}",
        snap.sc081_100d_countdown_days
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_ebpf_hotpath_skipped_total Kernel eBPF fast-path skips for sockets already marked DONE."
    );
    let _ = writeln!(out, "# TYPE tls_xray_ebpf_hotpath_skipped_total counter");
    let _ = writeln!(
        out,
        "tls_xray_ebpf_hotpath_skipped_total {}",
        s.hotpath_skipped
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_ebpf_non_tls_done_total Kernel eBPF sockets classified as non-TLS and permanently bypassed."
    );
    let _ = writeln!(out, "# TYPE tls_xray_ebpf_non_tls_done_total counter");
    let _ = writeln!(out, "tls_xray_ebpf_non_tls_done_total {}", s.non_tls_done);

    let _ = writeln!(
        out,
        "# HELP tls_xray_ebpf_appdata_0x17_done_total Kernel eBPF TLS sockets permanently bypassed at 0x17 Application Data boundary."
    );
    let _ = writeln!(out, "# TYPE tls_xray_ebpf_appdata_0x17_done_total counter");
    let _ = writeln!(
        out,
        "tls_xray_ebpf_appdata_0x17_done_total {}",
        s.appdata_0x17_done
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_ebpf_tls_events_emitted_total Total Layer-1 TLS handshake events emitted to the RingBuf."
    );
    let _ = writeln!(out, "# TYPE tls_xray_ebpf_tls_events_emitted_total counter");
    let _ = writeln!(
        out,
        "tls_xray_ebpf_tls_events_emitted_total {}",
        s.tls_events_emitted
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_ebpf_der_events_emitted_total Total Layer-2 X.509 DER events emitted to the RingBuf."
    );
    let _ = writeln!(out, "# TYPE tls_xray_ebpf_der_events_emitted_total counter");
    let _ = writeln!(
        out,
        "tls_xray_ebpf_der_events_emitted_total {}",
        s.der_events_emitted
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_ebpf_ringbuf_drops_total Total eBPF RingBuf reservation drops by capture layer."
    );
    let _ = writeln!(out, "# TYPE tls_xray_ebpf_ringbuf_drops_total counter");
    let _ = writeln!(
        out,
        "tls_xray_ebpf_ringbuf_drops_total{{layer=\"l1\"}} {}",
        s.ringbuf_drops_l1
    );
    let _ = writeln!(
        out,
        "tls_xray_ebpf_ringbuf_drops_total{{layer=\"l2\"}} {}",
        s.ringbuf_drops_l2
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_ebpf_fail_closed_errors_total Total eBPF fail-closed errors encountered during probe execution."
    );
    let _ = writeln!(out, "# TYPE tls_xray_ebpf_fail_closed_errors_total counter");
    let _ = writeln!(
        out,
        "tls_xray_ebpf_fail_closed_errors_total {}",
        s.fail_closed_errors
    );

    let _ = writeln!(
        out,
        "# HELP tls_xray_uprobe_capacity_rejections_total Total unique inodes skipped because the bounded uprobe link registry was full."
    );
    let _ = writeln!(
        out,
        "# TYPE tls_xray_uprobe_capacity_rejections_total counter"
    );
    let _ = writeln!(
        out,
        "tls_xray_uprobe_capacity_rejections_total {}",
        uprobe_capacity_rejection_count()
    );

    out
}

/// Zero-dependency, stdlib-only Prometheus HTTP `/metrics` and `/healthz` exporter.
pub struct MetricsServer {
    local_addr: SocketAddr,
    snapshot: Arc<RwLock<MetricsSnapshot>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MetricsServer {
    /// Bind a non-blocking TCP listener on `addr` and spawn a lightweight background responder thread.
    pub fn start(addr: SocketAddr) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let snapshot = Arc::new(RwLock::new(MetricsSnapshot::default()));
        let stop = Arc::new(AtomicBool::new(false));

        let thread_snap = Arc::clone(&snapshot);
        let thread_stop = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("tls-xray-metrics".to_string())
            .spawn(move || serve_loop(listener, thread_snap, thread_stop))?;

        Ok(Self {
            local_addr,
            snapshot,
            stop,
            handle: Some(handle),
        })
    }

    /// Actual bound socket address (useful when binding to port `0`).
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Atomically replace the published metrics snapshot served on `/metrics`.
    pub fn update(&self, snap: MetricsSnapshot) {
        let mut guard = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
        *guard = snap;
    }

    /// Shared handle to the snapshot lock for callers that prefer direct updates.
    #[inline]
    pub fn shared_snapshot(&self) -> Arc<RwLock<MetricsSnapshot>> {
        Arc::clone(&self.snapshot)
    }

    /// Signal the background server thread to stop and wait for clean exit.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MetricsServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ConnSlotGuard(Arc<AtomicUsize>);
impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn_slot(active: &Arc<AtomicUsize>) -> Option<ConnSlotGuard> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_HTTP_CONNS {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ConnSlotGuard(Arc::clone(active))),
            Err(next) => cur = next,
        }
    }
}

fn serve_loop(
    listener: TcpListener,
    snapshot: Arc<RwLock<MetricsSnapshot>>,
    stop: Arc<AtomicBool>,
) {
    let active_conns = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                if let Some(guard) = try_acquire_conn_slot(&active_conns) {
                    let snap_ref = Arc::clone(&snapshot);
                    if thread::Builder::new()
                        .name("tls-xray-metrics-req".to_string())
                        .spawn(move || {
                            let _slot = guard;
                            handle_client(stream, &snap_ref);
                        })
                        .is_err()
                    {
                        // Thread spawn failed; slot guard drops automatically.
                    }
                } else {
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
                    let _ = write_http_response(
                        &mut stream,
                        "503 Service Unavailable",
                        "text/plain; charset=utf-8",
                        b"busy\n",
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(_) => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
        }
    }
}

fn handle_client(mut stream: TcpStream, snapshot: &RwLock<MetricsSnapshot>) {
    let _ = stream.set_nonblocking(false);
    let deadline = Instant::now() + CLIENT_IO_TIMEOUT;
    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));

    let mut req_buf = [0u8; MAX_HTTP_REQ_BYTES];
    let mut total = 0usize;
    while total < req_buf.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut req_buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if req_buf[..total].contains(&b'\n') {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let (method, path) = parse_request_line(&req_buf[..total]);
    match (method, path) {
        ("GET", "/metrics") => {
            let snap = *snapshot.read().unwrap_or_else(|e| e.into_inner());
            let body = render_prometheus_metrics(&snap);
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                body.as_bytes(),
            );
        }
        ("GET", "/healthz") => {
            let _ =
                write_http_response(&mut stream, "200 OK", "text/plain; charset=utf-8", b"ok\n");
        }
        _ => {
            let _ = write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"not found\n",
            );
        }
    }
}

fn parse_request_line(buf: &[u8]) -> (&str, &str) {
    let line_end = buf
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(buf.len());
    let Ok(line) = std::str::from_utf8(&buf[..line_end]) else {
        return ("", "");
    };
    let mut parts = line.split_ascii_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let path = raw_target.split('?').next().unwrap_or(raw_target);
    (method, path)
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}
