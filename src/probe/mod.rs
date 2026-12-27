pub mod cgroup;
pub mod discovery;
pub mod gopclntab;

/// Categorized root cause of an eBPF skeleton load failure for actionable operator diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfLoadFailureKind {
    PermissionDenied,
    MissingBtf,
    KernelTracingSpinLockUnsupported,
    Other,
}

const MIN_KERNEL_REQUIREMENT_MSG: &str =
    "x86_64 Linux >= 5.15 (or RHEL 9.4+ / EL9 kernels with the tracing bpf_spin_lock backport, \
     e.g. 5.14.0-427.el9+) or aarch64 Linux >= 5.18 with CONFIG_DEBUG_INFO_BTF=y";

/// Parse an OS `errno` value embedded by `std::io::Error` formatting (e.g. `(os error 22)`).
pub fn parse_os_error_from_display(err_msg: &str) -> Option<i32> {
    let marker = "(os error ";
    let idx = err_msg.rfind(marker)?;
    let rest = &err_msg[idx + marker.len()..];
    let digits_end = rest.find(')')?;
    rest[..digits_end].trim().parse::<i32>().ok()
}

/// Returns `true` when `kernel_release` (from `uname -r`) is known to lack `bpf_spin_lock` (#93)
/// inside `BPF_PROG_TYPE_TRACING` (`fentry`/`fexit`):
/// - `aarch64`: Linux < 5.18 (lacks arm64 fentry/fexit BPF trampolines)
/// - `x86_64` / other: Linux < 5.14, vanilla 5.14.x (non-EL9), or early RHEL 9.0–9.3 (`5.14.0-<427.el9`)
pub fn is_likely_unbackported_kernel(kernel_release: &str, arch: &str) -> bool {
    let mut parts = kernel_release.trim().split('.');
    let Ok(major) = parts.next().unwrap_or_default().parse::<u32>() else {
        return false;
    };
    let minor_raw = parts.next().unwrap_or_default();
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let Ok(minor) = minor_digits.parse::<u32>() else {
        return false;
    };

    if arch == "aarch64" {
        return (major, minor) < (5, 18);
    }

    if (major, minor) < (5, 14) {
        return true;
    }
    if (major, minor) == (5, 14) {
        if kernel_release.contains(".el9") {
            // RHEL 9.4 (5.14.0-427.el9+) backported bpf_spin_lock support for BPF_PROG_TYPE_TRACING.
            let rev = kernel_release.split_once('-').and_then(|(_, after_dash)| {
                let digits: String = after_dash
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                digits.parse::<u32>().ok()
            });
            return rev.is_some_and(|r| r < 427);
        }
        // Vanilla upstream Linux 5.14 does not allow bpf_spin_lock in BPF_PROG_TYPE_TRACING.
        return true;
    }
    false
}

/// Produce a categorized, actionable diagnostic message for `open_skel.load()` failures using
/// the underlying error text, OS `errno`, `uname -r` kernel release, CPU architecture, and BTF presence.
pub fn diagnose_bpf_load_error(
    err_msg: &str,
    raw_os_error: Option<i32>,
    kernel_release: Option<&str>,
    arch: &str,
    btf_present: Option<bool>,
) -> (BpfLoadFailureKind, String) {
    const ERRNO_EPERM: i32 = 1;
    const ERRNO_ENOENT: i32 = 2;
    const ERRNO_EACCES: i32 = 13;
    const ERRNO_EINVAL: i32 = 22;
    const ERRNO_EOPNOTSUPP: i32 = 95;

    let errno = raw_os_error.or_else(|| parse_os_error_from_display(err_msg));
    let low = err_msg.to_ascii_lowercase();
    let kernel_str = kernel_release
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");

    // 1. Permission errors: never misdiagnose privilege failures as kernel incompatibility.
    if matches!(errno, Some(ERRNO_EPERM | ERRNO_EACCES))
        || low.contains("operation not permitted")
        || low.contains("permission denied")
    {
        return (
            BpfLoadFailureKind::PermissionDenied,
            format!(
                "failed to load eBPF programs on kernel {kernel_str} ({arch}): insufficient privileges \
                 (errno={errno:?}). Grant CAP_BPF + CAP_PERFMON (or CAP_SYS_ADMIN / root) and verify \
                 container seccomp/AppArmor policy. Underlying error: {err_msg}"
            ),
        );
    }

    // 2. Missing kernel BTF (/sys/kernel/btf/vmlinux).
    if btf_present == Some(false)
        || errno == Some(ERRNO_ENOENT)
        || (low.contains("btf") && (low.contains("no such file") || low.contains("vmlinux")))
    {
        return (
            BpfLoadFailureKind::MissingBtf,
            format!(
                "failed to load eBPF programs on kernel {kernel_str} ({arch}): kernel BTF \
                 (/sys/kernel/btf/vmlinux) is unavailable (errno={errno:?}). Enable \
                 CONFIG_DEBUG_INFO_BTF=y and mount host /sys/kernel/btf/vmlinux. Underlying error: {err_msg}"
            ),
        );
    }

    // 3. Kernel lacks BPF_PROG_TYPE_TRACING bpf_spin_lock (#93) / fentry trampoline support.
    let explicit_spin_lock_err = low.contains("bpf_spin_lock")
        || low.contains("spin_lock")
        || low.contains("helper #93")
        || low.contains("unknown func bpf_spin_lock");
    let unbackported_kernel =
        kernel_release.is_some_and(|kr| is_likely_unbackported_kernel(kr, arch));
    let is_eopnotsupp = errno == Some(ERRNO_EOPNOTSUPP) || low.contains("operation not supported");
    let is_einval =
        errno == Some(ERRNO_EINVAL) || low.contains("invalid argument") || low.contains("verifier");

    if explicit_spin_lock_err || is_eopnotsupp || (is_einval && unbackported_kernel) {
        return (
            BpfLoadFailureKind::KernelTracingSpinLockUnsupported,
            format!(
                "failed to load eBPF programs on kernel {kernel_str} ({arch}): kernel rejected \
                 BPF_PROG_TYPE_TRACING / bpf_spin_lock (#93) (errno={errno:?}). tls-xray requires \
                 {MIN_KERNEL_REQUIREMENT_MSG}. Underlying error: {err_msg}"
            ),
        );
    }

    // 4. Other / unknown load error: preserve full original error, kernel release, and requirement hint.
    (
        BpfLoadFailureKind::Other,
        format!(
            "failed to load eBPF programs on kernel {kernel_str} ({arch}) (errno={errno:?}; \
             requires {MIN_KERNEL_REQUIREMENT_MSG}). Underlying error: {err_msg}"
        ),
    )
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr::NonNull;
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Context, Result};
    use libbpf_rs::skel::{OpenSkel, SkelBuilder};
    use libbpf_rs::{
        AsRawLibbpf, ErrorKind, Link, MapCore, MapFlags, OpenObject, RingBufferBuilder,
    };

    use crate::events::{
        decode_ringbuf_event_ref, EventKind, KernelEvent, KernelEventRef, ProbeStats, STAT_COUNT,
    };
    use crate::probe::discovery::{
        collect_candidates_for_pid, collect_discovery_candidates, inspect_candidate,
        process_discovery_candidates, DiscoveryCache, LibraryTarget, UprobeLinkRegistry,
        EVICT_AFTER_MISSED_ROUNDS, MAX_ATTACHED_INODES,
    };
    use crate::probe::{diagnose_bpf_load_error, parse_os_error_from_display};

    mod skel {
        include!(concat!(env!("OUT_DIR"), "/tls_xray.skel.rs"));
    }
    use skel::{TlsXraySkel, TlsXraySkelBuilder};

    const MAX_SCANNED_PIDS: usize = 4_096;

    fn read_kernel_release() -> Option<String> {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn extract_libbpf_errno(err: &libbpf_rs::Error, err_chain: &str) -> Option<i32> {
        parse_os_error_from_display(err_chain).or_else(|| match err.kind() {
            ErrorKind::PermissionDenied => Some(libc::EPERM),
            ErrorKind::NotFound => Some(libc::ENOENT),
            ErrorKind::InvalidInput => Some(libc::EINVAL),
            ErrorKind::Unsupported => Some(libc::EOPNOTSUPP),
            _ => None,
        })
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

    /// Attach an entry-only uprobe via `BPF_TRACE_UPROBE_MULTI` (`sys_bpf(BPF_LINK_CREATE)`),
    /// which requires only `CAP_BPF + CAP_PERFMON` (zero `CAP_SYS_ADMIN`, even on Linux 7.0 where
    /// `perf_uprobe_event_init()` was hardened to require `CAP_SYS_ADMIN`).
    fn attach_uprobe_multi_entry(
        prog: &libbpf_rs::ProgramMut<'_>,
        path: &Path,
        offset: usize,
    ) -> libbpf_rs::Result<Link> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| libbpf_rs::Error::from_raw_os_error(libc::EINVAL))?;
        let off = offset as std::os::raw::c_ulong;
        let opts = libbpf_rs::libbpf_sys::bpf_uprobe_multi_opts {
            sz: std::mem::size_of::<libbpf_rs::libbpf_sys::bpf_uprobe_multi_opts>()
                as libbpf_rs::libbpf_sys::size_t,
            offsets: &off as *const _,
            cnt: 1,
            retprobe: false,
            ..Default::default()
        };
        // SAFETY: `prog.as_libbpf_object()` is a valid loaded `bpf_program*`, `c_path` is a valid
        // NUL-terminated path, and `opts` borrows `off` strictly for the synchronous FFI call.
        let ptr = unsafe {
            libbpf_rs::libbpf_sys::bpf_program__attach_uprobe_multi(
                prog.as_libbpf_object().as_ptr(),
                -1,
                c_path.as_ptr(),
                std::ptr::null(),
                &opts as *const _,
            )
        };
        let Some(nn) = NonNull::new(ptr) else {
            return Err(libbpf_rs::Error::from_raw_os_error(
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL),
            ));
        };
        // SAFETY: `nn` is a newly allocated, non-null `bpf_link*` returned by libbpf.
        Ok(unsafe { Link::from_ptr(nn) })
    }

    /// Attach an audited allowlisted uretprobe via `BPF_TRACE_UPROBE_MULTI` (`retprobe: true`).
    /// Must ONLY be called on audited non-Go, non-GnuTLS-import exit programs (enforced by CI gate).
    fn attach_uprobe_multi_ret(
        prog: &libbpf_rs::ProgramMut<'_>,
        path: &Path,
        offset: usize,
    ) -> libbpf_rs::Result<Link> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| libbpf_rs::Error::from_raw_os_error(libc::EINVAL))?;
        let off = offset as std::os::raw::c_ulong;
        let opts = libbpf_rs::libbpf_sys::bpf_uprobe_multi_opts {
            sz: std::mem::size_of::<libbpf_rs::libbpf_sys::bpf_uprobe_multi_opts>()
                as libbpf_rs::libbpf_sys::size_t,
            offsets: &off as *const _,
            cnt: 1,
            retprobe: true,
            ..Default::default()
        };
        // SAFETY: `prog.as_libbpf_object()` is a valid loaded `bpf_program*`, `c_path` is a valid
        // NUL-terminated path, and `opts` borrows `off` strictly for the synchronous FFI call.
        let ptr = unsafe {
            libbpf_rs::libbpf_sys::bpf_program__attach_uprobe_multi(
                prog.as_libbpf_object().as_ptr(),
                -1,
                c_path.as_ptr(),
                std::ptr::null(),
                &opts as *const _,
            )
        };
        let Some(nn) = NonNull::new(ptr) else {
            return Err(libbpf_rs::Error::from_raw_os_error(
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL),
            ));
        };
        // SAFETY: `nn` is a newly allocated, non-null `bpf_link*` returned by libbpf.
        Ok(unsafe { Link::from_ptr(nn) })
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
        use_uprobe_multi: bool,
        cfg: ProbeConfig,
        last_rescan: Instant,
    }

    impl<'obj> TlsProbe<'obj> {
        pub fn start(
            open_obj: &'obj mut MaybeUninit<OpenObject>,
            cfg: ProbeConfig,
        ) -> Result<Self> {
            let tcp_vlen = detect_btf_func_vlen("tcp_recvmsg")?
                .ok_or_else(|| anyhow!("BTF symbol `tcp_recvmsg` not found in vmlinux BTF"))?;
            if tcp_vlen != 4 && tcp_vlen != 5 && tcp_vlen != 6 {
                bail!(
                    "unsupported tcp_recvmsg BTF parameter count: {tcp_vlen} (expected 4, 5, or 6)"
                );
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

            // TCP recvmsg variant selection (v515: 6 args, v519: 5 args, v619/7.0+: 4 args)
            open_skel
                .progs
                .tcp_recvmsg_enter_v515
                .set_autoload(tcp_vlen == 6);
            open_skel
                .progs
                .tcp_recvmsg_exit_v515
                .set_autoload(tcp_vlen == 6);
            open_skel
                .progs
                .tcp_recvmsg_enter_v519
                .set_autoload(tcp_vlen == 5);
            open_skel
                .progs
                .tcp_recvmsg_exit_v519
                .set_autoload(tcp_vlen == 5);
            open_skel
                .progs
                .tcp_recvmsg_enter_v619
                .set_autoload(tcp_vlen == 4);
            open_skel
                .progs
                .tcp_recvmsg_exit_v619
                .set_autoload(tcp_vlen == 4);

            // QUIC UDP v4/v6 autoload selection (fentry + fexit for both sendmsg and recvmsg)
            open_skel
                .progs
                .udp_sendmsg_enter
                .set_autoload(cfg.enable_quic);
            open_skel
                .progs
                .udp_sendmsg_exit
                .set_autoload(cfg.enable_quic);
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
                .udp_recvmsg_enter_v619
                .set_autoload(udp_vlen == Some(4));
            open_skel
                .progs
                .udp_recvmsg_exit_v619
                .set_autoload(udp_vlen == Some(4));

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
            open_skel
                .progs
                .udpv6_recvmsg_enter_v619
                .set_autoload(udpv6_vlen == Some(4));
            open_skel
                .progs
                .udpv6_recvmsg_exit_v619
                .set_autoload(udpv6_vlen == Some(4));

            // Prefer BPF_TRACE_UPROBE_MULTI on Linux >= 6.6 (detected via vmlinux BTF) so Layer-2
            // uprobe attachment uses sys_bpf(BPF_LINK_CREATE) with CAP_BPF + CAP_PERFMON only and
            // never requires CAP_SYS_ADMIN even on Linux 7.0+ (where perf_uprobe_event_init does).
            let use_uprobe_multi = detect_btf_func_vlen("bpf_uprobe_multi_link_attach")?.is_some();
            if use_uprobe_multi {
                let set_multi = |prog: &mut libbpf_rs::OpenProgramMut<'_>| {
                    // SAFETY: `prog.as_libbpf_object()` is a valid non-null `bpf_program*` owned by `open_skel`.
                    unsafe {
                        libbpf_rs::libbpf_sys::bpf_program__set_expected_attach_type(
                            prog.as_libbpf_object().as_ptr(),
                            libbpf_rs::libbpf_sys::BPF_TRACE_UPROBE_MULTI,
                        );
                    }
                };
                set_multi(&mut open_skel.progs.on_ssl_handshake_enter);
                set_multi(&mut open_skel.progs.on_ssl_handshake_exit);
                set_multi(&mut open_skel.progs.on_ssl_free);
                set_multi(&mut open_skel.progs.on_d2i_x509_enter);
                set_multi(&mut open_skel.progs.on_d2i_x509_exit);
                set_multi(&mut open_skel.progs.on_i2d_x509_enter);
                set_multi(&mut open_skel.progs.on_i2d_x509_exit);
                set_multi(&mut open_skel.progs.on_x509_verify_enter);
                set_multi(&mut open_skel.progs.on_x509_verify_exit);
                set_multi(&mut open_skel.progs.on_gnutls_handshake_exit);
                set_multi(&mut open_skel.progs.on_gnutls_x509_crt_import);
                set_multi(&mut open_skel.progs.on_gnutls_vfy_enter);
                set_multi(&mut open_skel.progs.on_gnutls_vfy3_enter);
                set_multi(&mut open_skel.progs.on_gnutls_vfy2_enter);
                set_multi(&mut open_skel.progs.on_gnutls_vfy_exit);
                set_multi(&mut open_skel.progs.on_go_x509_parse_cert);
            }

            let skel = open_skel.load().map_err(|err| {
                let kernel_rel = read_kernel_release();
                let btf_present = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
                let err_chain = format!("{err:#}");
                let raw_errno = extract_libbpf_errno(&err, &err_chain);
                let (_, diag) = diagnose_bpf_load_error(
                    &err_chain,
                    raw_errno,
                    kernel_rel.as_deref(),
                    std::env::consts::ARCH,
                    Some(btf_present),
                );
                anyhow!("{diag}")
            })?;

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
            if tcp_vlen == 6 {
                links.push(attach_req(
                    skel.progs.tcp_recvmsg_enter_v515.attach(),
                    "tcp_recvmsg_enter_v515",
                )?);
                links.push(attach_req(
                    skel.progs.tcp_recvmsg_exit_v515.attach(),
                    "tcp_recvmsg_exit_v515",
                )?);
            } else if tcp_vlen == 5 {
                links.push(attach_req(
                    skel.progs.tcp_recvmsg_enter_v519.attach(),
                    "tcp_recvmsg_enter_v519",
                )?);
                links.push(attach_req(
                    skel.progs.tcp_recvmsg_exit_v519.attach(),
                    "tcp_recvmsg_exit_v519",
                )?);
            } else {
                links.push(attach_req(
                    skel.progs.tcp_recvmsg_enter_v619.attach(),
                    "tcp_recvmsg_enter_v619",
                )?);
                links.push(attach_req(
                    skel.progs.tcp_recvmsg_exit_v619.attach(),
                    "tcp_recvmsg_exit_v619",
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
                } else if udp_vlen == Some(4) {
                    match (
                        skel.progs.udp_recvmsg_enter_v619.attach(),
                        skel.progs.udp_recvmsg_exit_v619.attach(),
                    ) {
                        (Ok(l1), Ok(l2)) => {
                            links.push(l1);
                            links.push(l2);
                        }
                        (r1, r2) => {
                            eprintln!(
                                "tls-xray: warning: failed to attach QUIC udp_recvmsg(v619) (enter={:?}, exit={:?})",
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
                } else if udpv6_vlen == Some(4) {
                    match (
                        skel.progs.udpv6_recvmsg_enter_v619.attach(),
                        skel.progs.udpv6_recvmsg_exit_v619.attach(),
                    ) {
                        (Ok(l1), Ok(l2)) => {
                            links.push(l1);
                            links.push(l2);
                        }
                        (r1, r2) => {
                            eprintln!(
                                "tls-xray: warning: failed to attach QUIC udpv6_recvmsg(v619) (enter={:?}, exit={:?})",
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
                use_uprobe_multi,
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
            use_uprobe_multi: bool,
        ) -> bool {
            let key = (target.dev, target.ino);
            if !registry.can_attach(&key) {
                return false;
            }
            let mut target_links = Vec::new();
            let p = &target.path;
            let attach_entry = |prog: &libbpf_rs::ProgramMut<'_>, off: u64| {
                if use_uprobe_multi {
                    attach_uprobe_multi_entry(prog, p, off as usize)
                } else {
                    prog.attach_uprobe(false, -1, p, off as usize)
                }
            };

            // OpenSSL / BoringSSL atomic (uprobe, uretprobe) pairs
            for hs_sym in ["SSL_do_handshake", "SSL_connect", "SSL_accept"] {
                if let Some(&off) = target.openssl_symbols.get(hs_sym) {
                    let l_ex = if use_uprobe_multi {
                        attach_uprobe_multi_ret(&progs.on_ssl_handshake_exit, p, off as usize)
                    } else {
                        progs
                            .on_ssl_handshake_exit
                            .attach_uprobe(true, -1, p, off as usize)
                    };
                    if let (Ok(l_en), Ok(l_ex)) =
                        (attach_entry(&progs.on_ssl_handshake_enter, off), l_ex)
                    {
                        target_links.push(l_en);
                        target_links.push(l_ex);
                    }
                }
            }

            for cleanup_sym in ["SSL_free", "SSL_clear"] {
                if let Some(&off) = target.openssl_symbols.get(cleanup_sym) {
                    if let Ok(l) = attach_entry(&progs.on_ssl_free, off) {
                        target_links.push(l);
                    }
                }
            }

            if let Some(&off) = target.openssl_symbols.get("d2i_X509") {
                let l_ex = if use_uprobe_multi {
                    attach_uprobe_multi_ret(&progs.on_d2i_x509_exit, p, off as usize)
                } else {
                    progs
                        .on_d2i_x509_exit
                        .attach_uprobe(true, -1, p, off as usize)
                };
                if let (Ok(l_en), Ok(l_ex)) = (attach_entry(&progs.on_d2i_x509_enter, off), l_ex) {
                    target_links.push(l_en);
                    target_links.push(l_ex);
                }
            }

            if let Some(&off) = target.openssl_symbols.get("i2d_X509") {
                let l_ex = if use_uprobe_multi {
                    attach_uprobe_multi_ret(&progs.on_i2d_x509_exit, p, off as usize)
                } else {
                    progs
                        .on_i2d_x509_exit
                        .attach_uprobe(true, -1, p, off as usize)
                };
                if let (Ok(l_en), Ok(l_ex)) = (attach_entry(&progs.on_i2d_x509_enter, off), l_ex) {
                    target_links.push(l_en);
                    target_links.push(l_ex);
                }
            }

            if let Some(&off) = target.openssl_symbols.get("X509_verify_cert") {
                let l_ex = if use_uprobe_multi {
                    attach_uprobe_multi_ret(&progs.on_x509_verify_exit, p, off as usize)
                } else {
                    progs
                        .on_x509_verify_exit
                        .attach_uprobe(true, -1, p, off as usize)
                };
                if let (Ok(l_en), Ok(l_ex)) = (attach_entry(&progs.on_x509_verify_enter, off), l_ex)
                {
                    target_links.push(l_en);
                    target_links.push(l_ex);
                }
            }

            // Layer 2C: GnuTLS public X.509 DER & verify peers probes (zero record plaintext hooks)
            if let Some(&off) = target.gnutls_symbols.get("gnutls_handshake") {
                let l_ex = if use_uprobe_multi {
                    attach_uprobe_multi_ret(&progs.on_gnutls_handshake_exit, p, off as usize)
                } else {
                    progs
                        .on_gnutls_handshake_exit
                        .attach_uprobe(true, -1, p, off as usize)
                };
                if let (Ok(l_en), Ok(l_ex)) =
                    (attach_entry(&progs.on_ssl_handshake_enter, off), l_ex)
                {
                    target_links.push(l_en);
                    target_links.push(l_ex);
                }
            }

            if let Some(&off) = target.gnutls_symbols.get("gnutls_deinit") {
                if let Ok(l) = attach_entry(&progs.on_ssl_free, off) {
                    target_links.push(l);
                }
            }

            // Entry-only uprobe on gnutls_x509_crt_import (ZERO uretprobe)
            if let Some(&off) = target.gnutls_symbols.get("gnutls_x509_crt_import") {
                if let Ok(l) = attach_entry(&progs.on_gnutls_x509_crt_import, off) {
                    target_links.push(l);
                }
            }

            if let Some(&off) = target.gnutls_symbols.get("gnutls_certificate_verify_peers") {
                let l_ex = if use_uprobe_multi {
                    attach_uprobe_multi_ret(&progs.on_gnutls_vfy_exit, p, off as usize)
                } else {
                    progs
                        .on_gnutls_vfy_exit
                        .attach_uprobe(true, -1, p, off as usize)
                };
                if let (Ok(l_en), Ok(l_ex)) = (attach_entry(&progs.on_gnutls_vfy_enter, off), l_ex)
                {
                    target_links.push(l_en);
                    target_links.push(l_ex);
                }
            }

            if let Some(&off) = target
                .gnutls_symbols
                .get("gnutls_certificate_verify_peers3")
            {
                let l_ex = if use_uprobe_multi {
                    attach_uprobe_multi_ret(&progs.on_gnutls_vfy_exit, p, off as usize)
                } else {
                    progs
                        .on_gnutls_vfy_exit
                        .attach_uprobe(true, -1, p, off as usize)
                };
                if let (Ok(l_en), Ok(l_ex)) = (attach_entry(&progs.on_gnutls_vfy3_enter, off), l_ex)
                {
                    target_links.push(l_en);
                    target_links.push(l_ex);
                }
            }

            if let Some(&off) = target
                .gnutls_symbols
                .get("gnutls_certificate_verify_peers2")
            {
                let l_ex = if use_uprobe_multi {
                    attach_uprobe_multi_ret(&progs.on_gnutls_vfy_exit, p, off as usize)
                } else {
                    progs
                        .on_gnutls_vfy_exit
                        .attach_uprobe(true, -1, p, off as usize)
                };
                if let (Ok(l_en), Ok(l_ex)) = (attach_entry(&progs.on_gnutls_vfy2_enter, off), l_ex)
                {
                    target_links.push(l_en);
                    target_links.push(l_ex);
                }
            }

            // Go >= 1.18 entry-only uprobe (NEVER uretprobe on Go!)
            if let Some(go_off) = target.go_parse_cert_offset {
                if let Ok(l) = attach_entry(&progs.on_go_x509_parse_cert, go_off) {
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
            let use_uprobe_multi = self.use_uprobe_multi;
            let _ = process_discovery_candidates(
                &scan.candidates,
                live_opt,
                &mut self.uprobe_registry,
                &mut self.discovery_cache,
                true,
                inspect_candidate,
                |registry, target| {
                    Self::attach_target_to_progs(progs, registry, target, use_uprobe_multi)
                },
            );
            self.attached_libs = self.uprobe_registry.attached_paths();
            if include_system_dirs && !self.cfg.extra_libs.is_empty() {
                use std::os::unix::fs::MetadataExt;
                for extra in &self.cfg.extra_libs {
                    let attached = match std::fs::metadata(extra) {
                        Ok(meta) => self.uprobe_registry.contains(&(meta.dev(), meta.ino())),
                        Err(_) => false,
                    };
                    if !attached {
                        eprintln!(
                            "tls-xray: warning: --lib {} could not be attached (missing file, unsupported ELF/arch, registry full, or no OpenSSL/GnuTLS/Go TLS symbols)",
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
        pub fn run_loop_ref<F, S>(&mut self, on_event: F, mut should_stop: S) -> Result<ProbeStats>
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
                            let candidates = collect_candidates_for_pid(pid, &self.discovery_cache);
                            let progs = &mut self.skel.progs;
                            let use_uprobe_multi = self.use_uprobe_multi;
                            let newly_attached = process_discovery_candidates(
                                &candidates,
                                None,
                                &mut self.uprobe_registry,
                                &mut self.discovery_cache,
                                true,
                                inspect_candidate,
                                |registry, target| {
                                    Self::attach_target_to_progs(
                                        progs,
                                        registry,
                                        target,
                                        use_uprobe_multi,
                                    )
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

        pub fn run_loop<F, S>(&mut self, mut on_event: F, should_stop: S) -> Result<ProbeStats>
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
