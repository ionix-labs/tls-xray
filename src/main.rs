use std::process::ExitCode;

use clap::Parser;
use tls_xray::cli::{Cli, Commands, ScanArgs};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => match run_scan(args) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("tls-xray error: {err:#}");
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(target_os = "linux")]
fn run_scan(args: ScanArgs) -> anyhow::Result<ExitCode> {
    use std::mem::MaybeUninit;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use anyhow::Context;

    use tls_xray::cli::{
        check_fail_threshold, render_observations_jsonl, render_observations_table, render_summary,
        OutputFormat,
    };
    use tls_xray::correlator::Correlator;
    use tls_xray::metrics::MetricsServer;
    use tls_xray::probe::cgroup::CgroupResolver;
    use tls_xray::probe::{LoopEvent, ProbeConfig, TlsProbe};

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop_flag = Arc::clone(&stop);
        ctrlc::set_handler(move || {
            stop_flag.store(true, Ordering::SeqCst);
        })
        .context("install Ctrl-C/SIGTERM handler")?;
    }

    let metrics_srv = match args.metrics_addr {
        Some(addr) => {
            let srv = MetricsServer::start(addr)
                .with_context(|| format!("start Prometheus /metrics server on {addr}"))?;
            if !args.quiet {
                eprintln!(
                    "Prometheus /metrics listening on http://{}/metrics",
                    srv.local_addr()
                );
            }
            Some(srv)
        }
        None => None,
    };

    let mut open_obj = MaybeUninit::uninit();
    let cfg = ProbeConfig {
        extra_libs: args.extra_libs.clone(),
        enable_uprobes: !args.no_uprobes,
        enable_quic: !args.no_quic,
        ..ProbeConfig::default()
    };

    let mut probe = TlsProbe::start(&mut open_obj, cfg)?;
    if !args.quiet {
        eprintln!(
            "tls-xray attached (zero-plaintext mode) | uprobes attached to {} libraries",
            probe.attached_libraries().len()
        );
        for lib in probe.attached_libraries() {
            eprintln!("  - {}", lib.display());
        }
        match args.duration {
            Some(d) => eprintln!(
                "Scanning for {} (press Ctrl-C to stop early)...",
                humantime::format_duration(d)
            ),
            None => eprintln!("Scanning live TLS traffic (press Ctrl-C to stop)..."),
        }
    }

    let start = Instant::now();
    let mut last_cbom_flush = Instant::now();
    let mut correlator = Correlator::new();
    let mut cgroup_resolver = CgroupResolver::new();

    let stats = probe.run_loop_ref(
        |loop_ev| match loop_ev {
            LoopEvent::Kernel(ev) => {
                if ev.cgroup_id != 0 && ev.pid != 0 {
                    if let Some(meta) = cgroup_resolver.resolve(ev.cgroup_id, ev.pid) {
                        correlator.attach_container_meta(
                            ev.cgroup_id,
                            &meta.container_id,
                            meta.pod_uid.as_deref(),
                        );
                    }
                }
                correlator.ingest_ref(ev);
            }
            LoopEvent::Tick(live_stats) => {
                correlator.evict_expired_tick();
                if let Some(ref srv) = metrics_srv {
                    srv.update(correlator.metrics_snapshot(live_stats));
                }
                if let (Some(ref cbom_path), Some(interval)) = (&args.cbom, args.cbom_interval) {
                    if last_cbom_flush.elapsed() >= interval {
                        let obs = correlator.observations();
                        if let Err(err) = tls_xray::cbom::write_cbom_atomic_with_spec(
                            cbom_path,
                            &obs,
                            args.cbom_spec,
                        ) {
                            eprintln!(
                                "tls-xray warning: periodic CBOM write to {} failed: {err:#}",
                                cbom_path.display()
                            );
                        }
                        last_cbom_flush = Instant::now();
                    }
                }
            }
        },
        || {
            if stop.load(Ordering::SeqCst) {
                return true;
            }
            if let Some(d) = args.duration {
                if start.elapsed() >= d {
                    return true;
                }
            }
            false
        },
    )?;

    let observations = correlator.observations();
    match args.format {
        OutputFormat::Table => {
            if observations.is_empty() {
                println!("No TLS handshakes observed during scan window.");
            } else {
                println!("{}", render_observations_table(&observations));
            }
            if !args.quiet {
                println!("{}", render_summary(&observations, &stats));
            }
        }
        OutputFormat::Jsonl => {
            let jsonl =
                render_observations_jsonl(&observations).context("serialize observations JSONL")?;
            print!("{jsonl}");
            if !args.quiet {
                eprintln!("{}", render_summary(&observations, &stats));
            }
        }
    }

    if let Some(cbom_path) = &args.cbom {
        tls_xray::cbom::write_cbom_atomic_with_spec(cbom_path, &observations, args.cbom_spec)?;
        if !args.quiet {
            eprintln!(
                "Wrote CycloneDX {} CBOM JSON to {}",
                args.cbom_spec,
                cbom_path.display()
            );
        }
    }

    if let Some(json_path) = &args.json {
        let raw =
            serde_json::to_string_pretty(&observations).context("serialize observations JSON")?;
        tls_xray::cbom::write_bytes_atomic(json_path, raw.as_bytes()).with_context(|| {
            format!(
                "atomically write observations JSON to {}",
                json_path.display()
            )
        })?;
        if !args.quiet {
            eprintln!("Wrote observations JSON to {}", json_path.display());
        }
    }

    if let Some(threshold) = args.fail_on {
        if check_fail_threshold(&observations, threshold) {
            return Ok(ExitCode::from(2));
        }
    }

    Ok(ExitCode::SUCCESS)
}

#[cfg(not(target_os = "linux"))]
fn run_scan(_args: ScanArgs) -> anyhow::Result<ExitCode> {
    anyhow::bail!(
        "tls-xray live eBPF scanning requires Linux (x86_64 >= 5.15 or RHEL 9.4+ / EL9 with tracing bpf_spin_lock backport, or aarch64 >= 5.18 with BTF)"
    )
}
