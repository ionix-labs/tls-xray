pub mod cgroup;
pub mod discovery;
pub mod gopclntab;

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Context, Result};
    use libbpf_rs::skel::{OpenSkel, SkelBuilder};
    use libbpf_rs::{Link, MapCore, MapFlags, OpenObject, RingBufferBuilder};

    use crate::events::{
        decode_ringbuf_event_ref, EventKind, KernelEvent, KernelEventRef, ProbeStats, STAT_COUNT,
    };
    use crate::probe::discovery::{
        collect_candidates_for_pid, collect_discovery_candidates, inspect_candidate,
        process_discovery_candidates, DiscoveryCache, LibraryTarget, UprobeLinkRegistry,
        EVICT_AFTER_MISSED_ROUNDS, MAX_ATTACHED_INODES,
    };

    mod skel {
        include!(concat!(env!("OUT_DIR"), "/tls_xray.skel.rs"));
    }
    use skel::{TlsXraySkel, TlsXraySkelBuilder};

    const MAX_SCANNED_PIDS: usize = 4_096;

    /// Probe whether the running kernel supports `bpf_spin_lock` inside `BPF_PROG_TYPE_TRACING`
    /// (`fentry`/`fexit` trampolines). Upstream Linux added this in 5.15; RHEL 9.4+ / EL9 backports
    /// it onto 5.14-el9, while vanilla 5.14 and early unbackported EL9 kernels reject it.
    fn probe_tracing_spin_lock_support() -> Result<()> {
        let supported = unsafe {
            libbpf_rs::libbpf_sys::libbpf_probe_bpf_helper(
                libbpf_rs::libbpf_sys::BPF_PROG_TYPE_TRACING,
                libbpf_rs::libbpf_sys::BPF_FUNC_spin_lock,
                std::ptr::null(),
            )
        };
        if supported == 0 {
            bail!(
                "kernel does not support bpf_spin_lock in BPF_PROG_TYPE_TRACING (fentry/fexit); \
                 tls-xray requires Linux >= 5.15 (x86_64) / >= 5.18 (aarch64) or an RHEL 9.4+ / EL9 \
                 kernel with the tracing bpf_spin_lock backport"
            );
        }
        Ok(())
    }

    /// Inspect `/sys/kernel/btf/vmlinux` to determine exact parameter count (`vlen`) of a kernel function.
    /// Returns `Ok(None)` if the function is absent (e.g. `udpv6_recvmsg` when IPv6 is disabled).
    fn detect_btf_func_vlen(func_name: &str) -> Result<Option<u16>> {
        unsafe {
            let btf = libbpf_rs::libbpf_sys::btf__load_vmlinux_btf();
            if btf.is_null() {
                bail!("failed to load /sys/kernel/btf/vmlinux BTF; ensure CONFIG_DEBUG_INFO_BTF=y");
            }
            let name = CString::new(func_name).expect("valid cstr");
            let func_id = libbpf_rs::libbpf_sys::btf__find_by_name_kind(
                btf,
                name.as_ptr(),
                libbpf_rs::libbpf_sys::BTF_KIND_FUNC,
            );
            if func_id <= 0 {
                libbpf_rs::libbpf_sys::btf__free(btf);
                return Ok(None);
            }
            let func_t = libbpf_rs::libbpf_sys::btf__type_by_id(btf, func_id as u32);
            if func_t.is_null() {
                libbpf_rs::libbpf_sys::btf__free(btf);
                bail!("failed to resolve BTF_KIND_FUNC type for {func_name}");
            }
            let proto_id = (*func_t).__bindgen_anon_1.type_;
            let proto_t = libbpf_rs::libbpf_sys::btf__type_by_id(btf, proto_id);
            if proto_t.is_null() {
                libbpf_rs::libbpf_sys::btf__free(btf);
                bail!("failed to resolve BTF_KIND_FUNC_PROTO for {func_name}");
            }
            let vlen = ((*proto_t).info & 0xffff) as u16;
            libbpf_rs::libbpf_sys::btf__free(btf);
            Ok(Some(vlen))
        }
    }

    pub struct ProbeConfig {
        pub extra_libs: Vec<PathBuf>,
        pub enable_uprobes: bool,
        pub enable_quic: bool,
        pub rescan_interval: Duration,
    }

    impl Default for ProbeConfig {
        fn default() -> Self {
            Self {
                extra_libs: Vec::new(),
                enable_uprobes: true,
                enable_quic: true,
                rescan_interval: Duration::from_secs(3),
            }
        }
    }

    pub enum LoopEvent<'a> {
        Kernel(KernelEventRef<'a>),
        Tick(ProbeStats),
    }

    pub struct TlsProbe<'obj> {
        skel: TlsXraySkel<'obj>,
        /// Global Layer-1 kernel fentry/fexit links (TCP + QUIC UDP).
        #[allow(dead_code)]
        kernel_links: Vec<Link>,
        /// Bounded per-inode Layer-2 uprobe link registry with liveness eviction.
        uprobe_registry: UprobeLinkRegistry<Link>,
        discovery_cache: DiscoveryCache,
        scanned_pids: HashSet<(u32, u64)>,
        attached_libs: Vec<PathBuf>,
        cfg: ProbeConfig,
        last_rescan: Instant,
    }

    impl<'obj> TlsProbe<'obj> {
        pub fn start(
            open_obj: &'obj mut MaybeUninit<OpenObject>,
            cfg: ProbeConfig,
        ) -> Result<Self> {
            probe_tracing_spin_lock_support()?;

            let tcp_vlen = detect_btf_func_vlen("tcp_recvmsg")?
                .ok_or_else(|| anyhow!("BTF symbol `tcp_recvmsg` not found in vmlinux BTF"))?;
            if tcp_vlen != 5 && tcp_vlen != 6 {
                bail!("unsupported tcp_recvmsg BTF parameter count: {tcp_vlen} (expected 5 or 6)");
            }

            let udp_vlen = if cfg.enable_quic {
                detect_btf_func_vlen("udp_recvmsg")?
            } else {
                None
            };
            let udpv6_send_exists = if cfg.enable_quic {
                detect_btf_func_vlen("udpv6_sendmsg")?.is_some()
            } else {
                false
            };
            let udpv6_vlen = if cfg.enable_quic && udpv6_send_exists {
                detect_btf_func_vlen("udpv6_recvmsg")?
            } else {
                None
            };

            let builder = TlsXraySkelBuilder::default();
            let mut open_skel = builder
                .open(open_obj)
                .context("failed to open embedded tls_xray eBPF skeleton")?;

            // TCP recvmsg variant selection
            let tcp_v515 = tcp_vlen == 6;
            open_skel.progs.tcp_recvmsg_enter_v515.set_autoload(tcp_v515);
            open_skel.progs.tcp_recvmsg_exit_v515.set_autoload(tcp_v515);
            open_skel.progs.tcp_recvmsg_enter_v519.set_autoload(!tcp_v515);
            open_skel.progs.tcp_recvmsg_exit_v519.set_autoload(!tcp_v515);

            // QUIC UDP v4/v6 autoload selection (fentry + fexit for both sendmsg and recvmsg)
            open_skel.progs.udp_sendmsg_enter.set_autoload(cfg.enable_quic);
            open_skel.progs.udp_sendmsg_exit.set_autoload(cfg.enable_quic);
            open_skel
                .progs
                .udpv6_sendmsg_enter
                .set_autoload(cfg.enable_quic && udpv6_send_exists);
            open_skel
                .progs
                .udpv6_sendmsg_exit
                .set_autoload(cfg.enable_quic && udpv6_send_exists);

            open_skel
                .progs
                .udp_recvmsg_enter_v515
                .set_autoload(udp_vlen == Some(6));
            open_skel
                .progs
                .udp_recvmsg_exit_v515
                .set_autoload(udp_vlen == Some(6));
            open_skel
                .progs
                .udp_recvmsg_enter_v519
                .set_autoload(udp_vlen == Some(5));
            open_skel
                .progs
                .udp_recvmsg_exit_v519
                .set_autoload(udp_vlen == Some(5));

            open_skel
                .progs
                .udpv6_recvmsg_enter_v515
                .set_autoload(udpv6_vlen == Some(6));
            open_skel
                .progs
                .udpv6_recvmsg_exit_v515
                .set_autoload(udpv6_vlen == Some(6));
            open_skel
                .progs
                .udpv6_recvmsg_enter_v519
                .set_autoload(udpv6_vlen == Some(5));
            open_skel
                .progs
                .udpv6_recvmsg_exit_v519
                .set_autoload(udpv6_vlen == Some(5));

            let skel = open_skel.load().context(
                "failed to load eBPF programs (check CAP_BPF + CAP_PERFMON or root privileges)",
            )?;

            let mut links = Vec::new();
            let attach_req = |res: libbpf_rs::Result<Link>, name: &str| -> Result<Link> {
                res.map_err(|e| {
                    anyhow!(
                        "failed to attach fentry/fexit `{name}`: {e} (requires x86_64 >= 5.15 or RHEL 9.4+ / EL9 with tracing bpf_spin_lock backport, or aarch64 >= 5.18)"
                    )
                })
            };

            // Layer 1A: TCP
            links.push(attach_req(
                skel.progs.tcp_sendmsg_enter.attach(),
                "tcp_sendmsg_enter",
            )?);
            links.push(attach_req(
                skel.progs.tcp_sendmsg_exit.attach(),
                "tcp_sendmsg_exit",
            )?);
            if tcp_v515 {
                links.push(attach_req(
                    skel.progs.tcp_recvmsg_enter_v515.attach(),
                    "tcp_recvmsg_enter_v515",
                )?);
                links.push(attach_req(
                    skel.progs.tcp_recvmsg_exit_v515.attach(),
                    "tcp_recvmsg_exit_v515",
                )?);
            } else {
                links.push(attach_req(
                    skel.progs.tcp_recvmsg_enter_v519.attach(),
                    "tcp_recvmsg_enter_v519",
                )?);
                links.push(attach_req(
                    skel.progs.tcp_recvmsg_exit_v519.attach(),
                    "tcp_recvmsg_exit_v519",
                )?);
            }

            // Layer 1B: QUIC UDP v4/v6 (best-effort with explicit stderr warnings on attach failure)
            if cfg.enable_quic {
                match (
                    skel.progs.udp_sendmsg_enter.attach(),
                    skel.progs.udp_sendmsg_exit.attach(),
                ) {
                    (Ok(l1), Ok(l2)) => {
                        links.push(l1);
                        links.push(l2);
                    }
                    (r1, r2) => {
                        eprintln!(
                            "tls-xray: warning: failed to attach QUIC udp_sendmsg fentry/fexit (enter={:?}, exit={:?})",
                            r1.err(),
                            r2.err()
                        );
                    }
                }
                if udpv6_send_exists {
                    match (
                        skel.progs.udpv6_sendmsg_enter.attach(),
                        skel.progs.udpv6_sendmsg_exit.attach(),
                    ) {
                        (Ok(l1), Ok(l2)) => {
                            links.push(l1);
                            links.push(l2);
                        }
                        (r1, r2) => {
                            eprintln!(
                                "tls-xray: warning: failed to attach QUIC udpv6_sendmsg fentry/fexit (enter={:?}, exit={:?})",
                                r1.err(),
                                r2.err()
                            );
                        }
                    }
                } else {
                    eprintln!(
                        "tls-xray: warning: kernel BTF symbol `udpv6_sendmsg` not found (IPv6 module or CONFIG_IPV6=m); IPv6 QUIC capture disabled"
                    );
                }
                if udp_vlen == Some(6) {
                    match (
                        skel.progs.udp_recvmsg_enter_v515.attach(),
                        skel.progs.udp_recvmsg_exit_v515.attach(),
                    ) {
                        (Ok(l1), Ok(l2)) => {
                            links.push(l1);
                            links.push(l2);
                        }
                        (r1, r2) => {
                            eprintln!(
                                "tls-xray: warning: failed to attach QUIC udp_recvmsg(v515) (enter={:?}, exit={:?})",
                                r1.err(),
                                r2.err()
                            );
                        }
                    }
                } else if udp_vlen == Some(5) {
                    match (
                        skel.progs.udp_recvmsg_enter_v519.attach(),
                        skel.progs.udp_recvmsg_exit_v519.attach(),
                    ) {
                        (Ok(l1), Ok(l2)) => {
                            links.push(l1);
                            links.push(l2);
                        }
                        (r1, r2) => {
                            eprintln!(
                                "tls-xray: warning: failed to attach QUIC udp_recvmsg(v519) (enter={:?}, exit={:?})",
                                r1.err(),
                                r2.err()
                            );
                        }
                    }
                } else {
                    eprintln!(
                        "tls-xray: warning: unsupported or missing `udp_recvmsg` BTF signature ({udp_vlen:?}); IPv4 QUIC RX disabled"
                    );
                }
                if udpv6_vlen == Some(6) {
                    match (
                        skel.progs.udpv6_recvmsg_enter_v515.attach(),
                        skel.progs.udpv6_recvmsg_exit_v515.attach(),
                    ) {
                        (Ok(l1), Ok(l2)) => {
                            links.push(l1);
                            links.push(l2);
                        }
                        (r1, r2) => {
                            eprintln!(
                                "tls-xray: warning: failed to attach QUIC udpv6_recvmsg(v515) (enter={:?}, exit={:?})",
                                r1.err(),
                                r2.err()
                            );
                        }
                    }
                } else if udpv6_vlen == Some(5) {
                    match (
                        skel.progs.udpv6_recvmsg_enter_v519.attach(),
                        skel.progs.udpv6_recvmsg_exit_v519.attach(),
                    ) {
                        (Ok(l1), Ok(l2)) => {
                            links.push(l1);
                            links.push(l2);
                        }
                        (r1, r2) => {
                            eprintln!(
                                "tls-xray: warning: failed to attach QUIC udpv6_recvmsg(v519) (enter={:?}, exit={:?})",
                                r1.err(),
                                r2.err()
                            );
                        }
                    }
                }
            }

            let mut probe = Self {
                skel,
                kernel_links: links,
                uprobe_registry: UprobeLinkRegistry::new(
                    MAX_ATTACHED_INODES,
                    EVICT_AFTER_MISSED_ROUNDS,
                ),
                discovery_cache: DiscoveryCache::new(),
                scanned_pids: HashSet::new(),
                attached_libs: Vec::new(),
                cfg,
                last_rescan: Instant::now(),
            };

            if probe.cfg.enable_uprobes {
                probe.attach_discovered_uprobes(true);
            }

            Ok(probe)
        }

        pub fn attached_libraries(&self) -> &[PathBuf] {
            &self.attached_libs
        }

        fn attach_target_to_progs(
            progs: &mut skel::TlsXrayProgs<'_>,
            registry: &mut UprobeLinkRegistry<Link>,
            target: &LibraryTarget,
        ) -> bool {
            let key = (target.dev, target.ino);
            if !registry.can_attach(&key) {
                return false;
            }
            let mut target_links = Vec::new();
            let p = &target.path;

            // OpenSSL / BoringSSL atomic (uprobe, uretprobe) pairs
            for hs_sym in ["SSL_do_handshake", "SSL_connect", "SSL_accept"] {
                if let Some(&off) = target.openssl_symbols.get(hs_sym) {
                    if let (Ok(l_en), Ok(l_ex)) = (
                        progs
                            .on_ssl_handshake_enter
                            .attach_uprobe(false, -1, p, off as usize),
                        progs
                            .on_ssl_handshake_exit
                            .attach_uprobe(true, -1, p, off as usize),
                    ) {
                        target_links.push(l_en);
                        target_links.push(l_ex);
                    }
                }
            }

            for cleanup_sym in ["SSL_free", "SSL_clear"] {
                if let Some(&off) = target.openssl_symbols.get(cleanup_sym) {
                    if let Ok(l) = progs.on_ssl_free.attach_uprobe(false, -1, p, off as usize) {
                        target_links.push(l);
                    }
                }
            }

            if let Some(&off) = target.openssl_symbols.get("d2i_X509") {
                if let (Ok(l_en), Ok(l_ex)) = (
                    progs
                        .on_d2i_x509_enter
                        .attach_uprobe(false, -1, p, off as usize),
                    progs
                        .on_d2i_x509_exit
                        .attach_uprobe(true, -1, p, off as usize),
                ) {
                    target_links.push(l_en);
                    target_links.push(l_ex);
                }
            }

            if let Some(&off) = target.openssl_symbols.get("i2d_X509") {
                if let (Ok(l_en), Ok(l_ex)) = (
                    progs
                        .on_i2d_x509_enter
                        .attach_uprobe(false, -1, p, off as usize),
                    progs
                        .on_i2d_x509_exit
                        .attach_uprobe(true, -1, p, off as usize),
                ) {
                    target_links.push(l_en);
                    target_links.push(l_ex);
                }
            }

            if let Some(&off) = target.openssl_symbols.get("X509_verify_cert") {
                if let (Ok(l_en), Ok(l_ex)) = (
                    progs
                        .on_x509_verify_enter
                        .attach_uprobe(false, -1, p, off as usize),
                    progs
                        .on_x509_verify_exit
                        .attach_uprobe(true, -1, p, off as usize),
                ) {
                    target_links.push(l_en);
                    target_links.push(l_ex);
                }
            }

            // Go >= 1.18 entry-only uprobe (NEVER uretprobe on Go!)
            if let Some(go_off) = target.go_parse_cert_offset {
                if let Ok(l) = progs
                    .on_go_x509_parse_cert
                    .attach_uprobe(false, -1, p, go_off as usize)
                {
                    target_links.push(l);
                }
            }

            if target_links.is_empty() {
                return false;
            }
            registry.insert(key, target.path.clone(), target.is_system, target_links)
        }

        pub fn attach_discovered_uprobes(&mut self, include_system_dirs: bool) {
            let scan = collect_discovery_candidates(
                &self.cfg.extra_libs,
                &self.discovery_cache,
                include_system_dirs,
            );
            let live_opt = (!include_system_dirs).then_some(&scan.live_inodes);
            let progs = &mut self.skel.progs;
            let _ = process_discovery_candidates(
                &scan.candidates,
                live_opt,
                &mut self.uprobe_registry,
                &mut self.discovery_cache,
                true,
                inspect_candidate,
                |registry, target| Self::attach_target_to_progs(progs, registry, target),
            );
            self.attached_libs = self.uprobe_registry.attached_paths();
            if include_system_dirs && !self.cfg.extra_libs.is_empty() {
                use std::os::unix::fs::MetadataExt;
                for extra in &self.cfg.extra_libs {
                    let attached = match std::fs::metadata(extra) {
                        Ok(meta) => self
                            .uprobe_registry
                            .contains(&(meta.dev(), meta.ino())),
                        Err(_) => false,
                    };
                    if !attached {
                        eprintln!(
                            "tls-xray: warning: --lib {} could not be attached (missing file, unsupported ELF/arch, registry full, or no OpenSSL/Go TLS symbols)",
                            extra.display()
                        );
                    }
                }
            }
            self.last_rescan = Instant::now();
        }

        pub fn read_stats(&self) -> ProbeStats {
            Self::read_stats_from_map(&self.skel.maps.stats_map)
        }

        fn read_stats_from_map(stats_map: &libbpf_rs::Map<'_>) -> ProbeStats {
            let mut totals = [0u64; STAT_COUNT];
            for (idx, total) in totals.iter_mut().enumerate() {
                let key = (idx as u32).to_ne_bytes();
                if let Ok(Some(per_cpu)) = stats_map.lookup_percpu(&key, MapFlags::ANY) {
                    let sum: u64 = per_cpu
                        .iter()
                        .filter_map(|v| v.get(0..8))
                        .map(|b| u64::from_ne_bytes(b.try_into().unwrap()))
                        .sum();
                    *total = sum;
                }
            }
            ProbeStats::from_counters(&totals)
        }

        /// Zero-copy RingBuf event loop with event-driven on-demand uprobe attachment for
        /// newly spawned ephemeral containers (< 0.5 ms before WAN ServerHello returns!).
        pub fn run_loop_ref<F, S>(
            &mut self,
            on_event: F,
            mut should_stop: S,
        ) -> Result<ProbeStats>
        where
            F: FnMut(LoopEvent<'_>),
            S: FnMut() -> bool,
        {
            let on_event = RefCell::new(on_event);
            let pending_pids: RefCell<Vec<(u32, u64)>> = RefCell::new(Vec::new());
            let enable_uprobes = self.cfg.enable_uprobes;

            let mut rb_builder = RingBufferBuilder::new();
            rb_builder
                .add(&self.skel.maps.events, |data: &[u8]| {
                    if let Some(ev) = decode_ringbuf_event_ref(data) {
                        if enable_uprobes
                            && ev.pid != 0
                            && matches!(
                                ev.kind,
                                EventKind::TlsTx
                                    | EventKind::TlsRx
                                    | EventKind::QuicTx
                                    | EventKind::QuicRx
                            )
                        {
                            let key = (ev.pid, ev.cgroup_id);
                            let mut q = pending_pids.borrow_mut();
                            if q.len() < 64 && !q.contains(&key) {
                                q.push(key);
                            }
                        }
                        (on_event.borrow_mut())(LoopEvent::Kernel(ev));
                    }
                    0
                })
                .context("register RingBuffer callback")?;
            let rb = rb_builder.build().context("build RingBuffer")?;

            let mut last_tick = Instant::now();
            while !should_stop() {
                if let Err(err) = rb.poll(Duration::from_millis(25)) {
                    if err.kind() != libbpf_rs::ErrorKind::Interrupted {
                        eprintln!("tls-xray: warning: RingBuf poll failed: {err}");
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }

                // Event-driven on-demand attachment for newly seen container/CLI PIDs!
                if enable_uprobes {
                    let pids: Vec<(u32, u64)> = pending_pids.borrow_mut().drain(..).collect();
                    for (pid, cgroup_id) in pids {
                        if self.scanned_pids.len() >= MAX_SCANNED_PIDS {
                            self.scanned_pids.clear();
                        }
                        if self.scanned_pids.insert((pid, cgroup_id)) {
                            let candidates =
                                collect_candidates_for_pid(pid, &self.discovery_cache);
                            let progs = &mut self.skel.progs;
                            let newly_attached = process_discovery_candidates(
                                &candidates,
                                None,
                                &mut self.uprobe_registry,
                                &mut self.discovery_cache,
                                true,
                                inspect_candidate,
                                |registry, target| {
                                    Self::attach_target_to_progs(progs, registry, target)
                                },
                            );
                            if newly_attached > 0 {
                                self.attached_libs = self.uprobe_registry.attached_paths();
                            }
                        }
                    }

                    if self.last_rescan.elapsed() >= self.cfg.rescan_interval {
                        self.scanned_pids.clear();
                        self.attach_discovered_uprobes(false);
                    }
                }

                if last_tick.elapsed() >= Duration::from_secs(1) {
                    let stats = Self::read_stats_from_map(&self.skel.maps.stats_map);
                    (on_event.borrow_mut())(LoopEvent::Tick(stats));
                    last_tick = Instant::now();
                }
            }
            let _ = rb.poll(Duration::from_millis(20));
            drop(rb);
            let final_stats = self.read_stats();
            (on_event.borrow_mut())(LoopEvent::Tick(final_stats));
            Ok(final_stats)
        }

        pub fn run_loop<F, S>(
            &mut self,
            mut on_event: F,
            should_stop: S,
        ) -> Result<ProbeStats>
        where
            F: FnMut(KernelEvent),
            S: FnMut() -> bool,
        {
            self.run_loop_ref(
                |ev| {
                    if let LoopEvent::Kernel(ev_ref) = ev {
                        on_event(ev_ref.to_owned_event());
                    }
                },
                should_stop,
            )
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{LoopEvent, ProbeConfig, TlsProbe};
