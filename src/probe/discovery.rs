use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::fs::{self, File, OpenOptions};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{bail, Result};
#[cfg(target_os = "linux")]
use object::elf::{
    FileHeader64, ProgramHeader64, Rela64, SectionHeader64, Sym64, PF_X, PT_INTERP, PT_LOAD,
    R_AARCH64_RELATIVE, R_X86_64_RELATIVE, SHT_DYNSYM, SHT_RELA, SHT_SYMTAB, STT_FUNC,
};
#[cfg(target_os = "linux")]
use object::read::elf::{ProgramHeader, Rela, SectionHeader, Sym};
#[cfg(target_os = "linux")]
use object::Endianness;

#[cfg(target_os = "linux")]
use crate::probe::gopclntab::{
    find_go_func_vaddr_with_override, gopclntab_text_start_field_offset, read_bounded_section,
};

pub const MAX_SECTION_READ_BYTES: u64 = 32 * 1024 * 1024;
/// Cumulative byte read budget per ELF inspection (prevents multi-section ~96 MiB peak RSS).
pub const MAX_ELF_TOTAL_READ_BYTES: u64 = 48 * 1024 * 1024;
pub const ELF_MACHINE_X86_64: u16 = 62;
pub const ELF_MACHINE_AARCH64: u16 = 183;

/// Cumulative per-ELF byte budget tracker to prevent OOM when inspecting huge/hostile binaries.
#[derive(Debug, Clone, Copy)]
pub struct ElfReadBudget {
    remaining: u64,
}

impl ElfReadBudget {
    pub const fn new(limit: u64) -> Self {
        Self { remaining: limit }
    }

    pub const fn remaining(&self) -> u64 {
        self.remaining
    }

    pub fn consume(&mut self, size: u64) -> Result<()> {
        if size == 0 || size > MAX_SECTION_READ_BYTES {
            bail!("ELF section size {size} exceeds safe per-section read cap");
        }
        if size > self.remaining {
            bail!(
                "ELF cumulative read budget exceeded (requested {size}B, remaining {}B)",
                self.remaining
            );
        }
        self.remaining -= size;
        Ok(())
    }
}

/// Validate ELF64 magic, class, endianness (`EI_DATA`), and architecture (`e_machine`) against host.
pub fn validate_elf_host_header(
    ehdr_bytes: &[u8; 64],
    expected_machine: u16,
    expected_little_endian: bool,
) -> Result<()> {
    if &ehdr_bytes[0..4] != b"\x7fELF" || ehdr_bytes[4] != 2 {
        bail!("not a 64-bit ELF");
    }
    let is_le = match ehdr_bytes[5] {
        1 => true,
        2 => false,
        other => bail!("unknown ELF endianness: {other}"),
    };
    if is_le != expected_little_endian {
        bail!("ELF endianness mismatch (file_le={is_le}, host_le={expected_little_endian})");
    }
    let e_machine = if is_le {
        u16::from_le_bytes([ehdr_bytes[18], ehdr_bytes[19]])
    } else {
        u16::from_be_bytes([ehdr_bytes[18], ehdr_bytes[19]])
    };
    if e_machine != expected_machine {
        bail!("ELF e_machine mismatch (file={e_machine}, expected={expected_machine})");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
const fn host_elf_machine() -> u16 {
    #[cfg(target_arch = "x86_64")]
    {
        ELF_MACHINE_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        ELF_MACHINE_AARCH64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}
pub const MAX_NEGATIVE_INODES: usize = 8_192;
pub const MAX_ATTACHED_INODES: usize = 256;
pub const EVICT_AFTER_MISSED_ROUNDS: u32 = 3;
pub const MAX_CONFINED_SYMLINK_HOPS: usize = 16;

/// Mount-namespace-scoped canonical file identity used to deduplicate overlayfs `(dev, ino)`
/// mismatches between `stat(2)` on container/host system paths and `/proc/[pid]/maps` backing inodes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalFileKey {
    pub mnt_ns_dev: u64,
    pub mnt_ns_ino: u64,
    pub logical_path: PathBuf,
}

#[derive(Debug, Clone)]
enum PathStep {
    Root,
    Parent,
    Normal(OsString),
}

fn path_to_steps(path: &Path) -> Vec<PathStep> {
    let mut steps = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::Prefix(_) => steps.push(PathStep::Root),
            Component::CurDir => {}
            Component::ParentDir => steps.push(PathStep::Parent),
            Component::Normal(seg) => steps.push(PathStep::Normal(seg.to_os_string())),
        }
    }
    steps
}

fn join_under_root(root: &Path, parts: &[OsString]) -> PathBuf {
    let mut out = root.to_path_buf();
    for part in parts {
        out.push(part);
    }
    out
}

fn build_logical_path(parts: &[OsString]) -> PathBuf {
    let mut out = PathBuf::from("/");
    for part in parts {
        out.push(part);
    }
    out
}

/// Resolve `logical_path` confined strictly inside `root` (e.g. `/proc/1/root`), following both
/// relative and absolute symlinks relative to `root` without ever escaping `root`, using a
/// caller-supplied `read_link_fn` (`Ok(Some(target))` for symlinks, `Ok(None)` for regular files/dirs).
pub fn resolve_confined_root_with<F>(
    root: &Path,
    logical_path: &Path,
    mut read_link_fn: F,
) -> Result<(PathBuf, PathBuf)>
where
    F: FnMut(&Path) -> Result<Option<PathBuf>>,
{
    let mut queue: VecDeque<PathStep> = path_to_steps(logical_path).into();
    let mut resolved: Vec<OsString> = Vec::new();
    let mut hops: usize = 0;

    while let Some(step) = queue.pop_front() {
        match step {
            PathStep::Root => resolved.clear(),
            PathStep::Parent => {
                resolved.pop();
            }
            PathStep::Normal(seg) => {
                resolved.push(seg);
                let current = join_under_root(root, &resolved);
                if let Some(target) = read_link_fn(&current)? {
                    hops += 1;
                    if hops > MAX_CONFINED_SYMLINK_HOPS {
                        bail!(
                            "symlink resolution exceeded {MAX_CONFINED_SYMLINK_HOPS} hops under {}",
                            root.display()
                        );
                    }
                    if target.is_absolute() {
                        resolved.clear();
                    } else {
                        resolved.pop();
                    }
                    let target_steps = path_to_steps(&target);
                    for s in target_steps.into_iter().rev() {
                        queue.push_front(s);
                    }
                }
            }
        }
    }

    Ok((
        join_under_root(root, &resolved),
        build_logical_path(&resolved),
    ))
}

/// Resolve `logical_path` confined strictly under `root` on the real filesystem, ensuring absolute
/// symlinks inside `/proc/1/root` (or `/proc/[pid]/root`) resolve relative to `root` rather than
/// escaping back to the container's own `/`.
pub fn resolve_confined_root_path(root: &Path, logical_path: &Path) -> Result<(PathBuf, PathBuf)> {
    resolve_confined_root_with(root, logical_path, |candidate| {
        let meta = std::fs::symlink_metadata(candidate)?;
        if meta.file_type().is_symlink() {
            Ok(Some(std::fs::read_link(candidate)?))
        } else {
            Ok(None)
        }
    })
}

static UPROBE_CAPACITY_REJECTIONS: AtomicU64 = AtomicU64::new(0);

/// Total number of unique inodes skipped because `UprobeLinkRegistry` was at its hard capacity cap.
pub fn uprobe_capacity_rejection_count() -> u64 {
    UPROBE_CAPACITY_REJECTIONS.load(Ordering::Relaxed)
}

pub const L2_OPENSSL_SYMBOLS: &[&str] = &[
    "SSL_do_handshake",
    "SSL_connect",
    "SSL_accept",
    "SSL_free",
    "SSL_clear",
    "d2i_X509",
    "i2d_X509",
    "X509_verify_cert",
];

pub const L2_GNUTLS_SYMBOLS: &[&str] = &[
    "gnutls_handshake",
    "gnutls_deinit",
    "gnutls_x509_crt_import",
    "gnutls_certificate_verify_peers",
    "gnutls_certificate_verify_peers3",
    "gnutls_certificate_verify_peers2",
];

pub const GO_PARSE_CERT_SYMBOL: &str = "crypto/x509.ParseCertificate";

/// Strip ELF GNU symbol version suffix (e.g. `SSL_do_handshake@@OPENSSL_4.0.0` -> `SSL_do_handshake`).
#[inline]
pub fn strip_elf_symbol_version(raw_name: &str) -> &str {
    raw_name.split('@').next().unwrap_or(raw_name)
}

/// Match shared library filenames known to export OpenSSL/BoringSSL/AWS-LC/Netty/CPython TLS symbols.
pub fn is_tls_lib_name(name: &str) -> bool {
    fn has_so_suffix(s: &str) -> bool {
        s == ".so" || s.starts_with(".so.")
    }

    fn matches_so_with_sep(name: &str, base: &str) -> bool {
        let Some(rest) = name.strip_prefix(base) else {
            return false;
        };
        if has_so_suffix(rest) {
            return true;
        }
        if let Some(after_dash) = rest.strip_prefix('-') {
            if let Some(pos) = after_dash.find(".so") {
                return pos > 0 && has_so_suffix(&after_dash[pos..]);
            }
        }
        false
    }

    if matches_so_with_sep(name, "libssl")
        || matches_so_with_sep(name, "libcrypto")
        || matches_so_with_sep(name, "libboringssl")
        || matches_so_with_sep(name, "libaws-lc")
        || name == "libgnutls.so"
        || name.starts_with("libgnutls.so.")
    {
        return true;
    }

    if let Some(rest) = name.strip_prefix("libnetty_tcnative_") {
        if let Some(pos) = rest.find(".so") {
            return pos > 0 && has_so_suffix(&rest[pos..]);
        }
    }

    name.starts_with("_ssl.cpython-") && name.ends_with(".so")
}

/// Cross-platform check for TLS shared library filenames from a filesystem path.
pub fn is_tls_lib_filename(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    is_tls_lib_name(name)
}

#[derive(Debug, Default)]
pub struct DiscoveryCache {
    /// Backing `(dev, ino)` inodes that currently have uprobes attached.
    pub attached_inodes: HashSet<(u64, u64)>,
    /// Secondary `(dev, ino)` aliases (overlayfs `stat(2)` inode vs `/proc/*/maps` backing inode) -> primary attached key.
    pub attached_inode_aliases: HashMap<(u64, u64), (u64, u64)>,
    /// Canonical `(mnt_ns, logical_path)` keys -> primary attached key.
    pub attached_canonical_keys: HashMap<CanonicalFileKey, (u64, u64)>,
    /// Backing `(dev, ino)` inodes inspected with 0 matching TLS/Go symbols.
    pub negative_inodes: HashSet<(u64, u64)>,
    /// Backing `(dev, ino)` inodes skipped while `UprobeLinkRegistry` is full (prevents 3s ELF parse storms).
    pub capacity_rejected_inodes: HashSet<(u64, u64)>,
    capacity_rejections: u64,
}

impl DiscoveryCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_known(&self, key: &(u64, u64)) -> bool {
        self.attached_inodes.contains(key)
            || self
                .attached_inode_aliases
                .get(key)
                .is_some_and(|primary| primary.0 != key.0)
            || self.negative_inodes.contains(key)
            || self.capacity_rejected_inodes.contains(key)
    }

    /// Return `true` only if `alt` is already attached on a different `st_dev` than `primary_inode`
    /// (directly or via a cross-device alias pointing to a primary on a different `st_dev`).
    /// Never merges two distinct inodes sharing the same `st_dev`.
    pub fn is_known_cross_device_alias(&self, primary_inode: (u64, u64), alt: (u64, u64)) -> bool {
        if alt.0 == primary_inode.0 {
            return false;
        }
        if self.attached_inodes.contains(&alt) {
            return true;
        }
        if let Some(&existing) = self.attached_inode_aliases.get(&alt) {
            return existing.0 != primary_inode.0;
        }
        false
    }

    /// Shared canonical-key merge guard used by both `is_known_candidate` and
    /// `attached_primary_for_alias` so they never diverge on overlayfs upgrades:
    /// 1. Reject same-device primaries (`existing.0 == inode.0`).
    /// 2. Reject if `alt_inode` shares `existing.0` with a different `st_ino` (`stat`-first upgrade).
    /// 3. Reject if ANY recorded alias of `existing` shares `st_dev` with `inode` or `alt_inode`
    ///    with a different `st_ino` (`maps`-first or lowerdir->upperdir copy-up upgrade).
    fn can_merge_canonical_alias(
        &self,
        existing: (u64, u64),
        inode: (u64, u64),
        alt_inode: Option<(u64, u64)>,
    ) -> bool {
        if existing.0 == inode.0 {
            return false;
        }
        if alt_inode.is_some_and(|alt| alt.0 == existing.0 && alt.1 != existing.1) {
            return false;
        }
        for (&alias, &primary) in &self.attached_inode_aliases {
            if primary != existing {
                continue;
            }
            if alias.0 == inode.0 && alias.1 != inode.1 {
                return false;
            }
            if alt_inode.is_some_and(|alt| alias.0 == alt.0 && alias.1 != alt.1) {
                return false;
            }
        }
        true
    }

    pub fn is_known_candidate(&self, cand: &DiscoveryCandidate) -> bool {
        let primary = (cand.dev, cand.ino);
        if self.is_known(&primary) {
            return true;
        }
        if let Some(alt) = cand.alt_inode {
            if self.is_known_cross_device_alias(primary, alt) {
                return true;
            }
        }
        if let Some(ref ck) = cand.canonical_key {
            if let Some(&existing) = self.attached_canonical_keys.get(ck) {
                if self.can_merge_canonical_alias(existing, primary, cand.alt_inode) {
                    return true;
                }
            }
        }
        false
    }

    pub fn mark_attached(&mut self, key: (u64, u64)) {
        self.negative_inodes.remove(&key);
        self.capacity_rejected_inodes.remove(&key);
        self.attached_inodes.insert(key);
    }

    /// Mark a candidate as attached and record any cross-device alias and canonical-key mapping.
    /// Returns `Some(old_primary)` when `cand.canonical_key` supersedes a different prior primary
    /// generation so the caller can demote `is_system` on `old_primary` for natural eviction.
    pub fn mark_attached_candidate(&mut self, cand: &DiscoveryCandidate) -> Option<(u64, u64)> {
        let primary = (cand.dev, cand.ino);
        self.mark_attached(primary);
        if let Some(alt) = cand.alt_inode {
            // Only record cross-device overlayfs aliases; never alias two distinct inodes on the same st_dev.
            if alt.0 != primary.0 {
                self.negative_inodes.remove(&alt);
                self.capacity_rejected_inodes.remove(&alt);
                self.attached_inode_aliases.insert(alt, primary);
            }
        }
        let mut superseded = None;
        if let Some(ref ck) = cand.canonical_key {
            if let Some(old_primary) = self.attached_canonical_keys.insert(ck.clone(), primary) {
                if old_primary != primary {
                    superseded = Some(old_primary);
                }
            }
        }
        superseded
    }

    /// Resolve a cross-device secondary inode alias or canonical path back to its primary attached `(dev, ino)` key.
    /// Same-device distinct inodes (`primary.0 == inode.0 && primary.1 != inode.1`) and overlayfs
    /// upgrades with mismatched `(dev, ino)` across any recorded alias are never merged so atomic
    /// hot-swaps (`mv server.new server` or `apt upgrade libssl3`) attach cleanly and do not keep dead inodes alive.
    pub fn attached_primary_for_alias(
        &self,
        inode: (u64, u64),
        alt_inode: Option<(u64, u64)>,
        canonical_key: Option<&CanonicalFileKey>,
    ) -> Option<(u64, u64)> {
        if self.attached_inodes.contains(&inode) {
            return Some(inode);
        }
        if let Some(&primary) = self.attached_inode_aliases.get(&inode) {
            if primary.0 != inode.0 {
                return Some(primary);
            }
        }
        if let Some(alt) = alt_inode {
            if alt.0 != inode.0 {
                if self.attached_inodes.contains(&alt) {
                    return Some(alt);
                }
                if let Some(&primary) = self.attached_inode_aliases.get(&alt) {
                    if primary.0 != inode.0 {
                        return Some(primary);
                    }
                }
            }
        }
        if let Some(ck) = canonical_key {
            if let Some(&primary) = self.attached_canonical_keys.get(ck) {
                if self.can_merge_canonical_alias(primary, inode, alt_inode) {
                    return Some(primary);
                }
            }
        }
        None
    }

    pub fn mark_negative(&mut self, key: (u64, u64)) {
        if self.attached_inodes.contains(&key) || self.attached_inode_aliases.contains_key(&key) {
            return;
        }
        if self.negative_inodes.len() >= MAX_NEGATIVE_INODES {
            self.negative_inodes.clear();
        }
        self.negative_inodes.insert(key);
    }

    /// Record an inode skipped because the uprobe registry reached its hard cap.
    /// Returns `true` the first time `key` is rejected in the current full-capacity window.
    pub fn mark_capacity_rejected(&mut self, key: (u64, u64)) -> bool {
        if self.attached_inodes.contains(&key)
            || self.attached_inode_aliases.contains_key(&key)
            || self.capacity_rejected_inodes.contains(&key)
        {
            return false;
        }
        if self.capacity_rejected_inodes.len() >= MAX_NEGATIVE_INODES {
            self.capacity_rejected_inodes.clear();
        }
        self.capacity_rejected_inodes.insert(key);
        self.capacity_rejections = self.capacity_rejections.saturating_add(1);
        true
    }

    /// Total capacity-rejection events recorded on this cache instance.
    #[inline]
    pub fn capacity_rejections(&self) -> u64 {
        self.capacity_rejections
    }

    /// Clear deferred full-capacity inodes once registry slots become available again.
    pub fn clear_capacity_rejected(&mut self) {
        self.capacity_rejected_inodes.clear();
    }

    /// Remove evicted inodes from `attached_inodes`, clear deferred capacity-rejected inodes when
    /// slots were freed, and prune stale non-live `negative_inodes`.
    pub fn evict_inodes(&mut self, evicted: &[(u64, u64)], live_inodes: &HashSet<(u64, u64)>) {
        if !evicted.is_empty() {
            let evicted_set: HashSet<(u64, u64)> = evicted.iter().copied().collect();
            for key in &evicted_set {
                self.attached_inodes.remove(key);
                self.negative_inodes.remove(key);
                self.capacity_rejected_inodes.remove(key);
            }
            self.attached_inode_aliases
                .retain(|_, primary| !evicted_set.contains(primary));
            // Only remove a canonical_key entry when it still points to an evicted primary;
            // if a same-device atomic hot-swap already re-pointed `ck` to `new_primary`, preserve it.
            self.attached_canonical_keys
                .retain(|_, primary| !evicted_set.contains(primary));
            self.capacity_rejected_inodes.clear();
        } else if !live_inodes.is_empty() && !self.capacity_rejected_inodes.is_empty() {
            // Reclaim exited processes' overflow inodes on every scan round so sustained full-cap
            // operation never accumulates stale entries in `capacity_rejected_inodes`.
            self.capacity_rejected_inodes
                .retain(|k| live_inodes.contains(k));
        }
        if !live_inodes.is_empty() && self.negative_inodes.len() > MAX_NEGATIVE_INODES / 2 {
            self.negative_inodes.retain(|k| live_inodes.contains(k));
        }
    }
}

/// Candidate ELF binary/shared-library discovered before expensive ELF symbol inspection.
#[derive(Debug, Clone)]
pub struct DiscoveryCandidate {
    pub path: PathBuf,
    pub fallback_path: Option<PathBuf>,
    pub dev: u64,
    pub ino: u64,
    pub alt_inode: Option<(u64, u64)>,
    pub canonical_key: Option<CanonicalFileKey>,
    pub check_go: bool,
    pub is_system: bool,
}

/// Outcome of inspecting a single candidate ELF before attempting attachment.
#[derive(Debug)]
pub enum CandidateInspection<T> {
    Target(T),
    NoSymbols,
    TransientError,
}

/// Record a registry-capacity rejection, optionally updating the process-wide Prometheus counter
/// and emitting a power-of-two throttled stderr warning.
pub fn record_capacity_rejection(
    cache: &mut DiscoveryCache,
    key: (u64, u64),
    path: &Path,
    max_inodes: usize,
    record_global_metric: bool,
) -> bool {
    if !cache.mark_capacity_rejected(key) {
        return false;
    }
    if record_global_metric {
        let count = UPROBE_CAPACITY_REJECTIONS.fetch_add(1, Ordering::Relaxed) + 1;
        if count <= 5 || count.is_power_of_two() {
            eprintln!(
                "tls-xray: warning: uprobe link registry full ({max_inodes}/{max_inodes}); skipping ELF inspection and attach for {} (rejections={count})",
                path.display()
            );
        }
    }
    true
}

/// Evict stale inodes BEFORE inspecting/attaching new candidates (P2-7) and gate ELF inspection
/// on registry capacity (P1-4) so a full 256-slot registry never triggers 3s ELF parse storms.
pub fn process_discovery_candidates<L, T, FInspect, FAttach>(
    candidates: &[DiscoveryCandidate],
    live_inodes: Option<&HashSet<(u64, u64)>>,
    registry: &mut UprobeLinkRegistry<L>,
    cache: &mut DiscoveryCache,
    record_global_metric: bool,
    mut inspect: FInspect,
    mut attach: FAttach,
) -> usize
where
    FInspect: FnMut(&DiscoveryCandidate) -> CandidateInspection<T>,
    FAttach: FnMut(&mut UprobeLinkRegistry<L>, &T) -> bool,
{
    if let Some(live) = live_inodes {
        let mut expanded_live: Option<HashSet<(u64, u64)>> = None;
        if !cache.attached_inode_aliases.is_empty() {
            for (alias, &primary) in &cache.attached_inode_aliases {
                if alias.0 != primary.0 && live.contains(alias) && !live.contains(&primary) {
                    expanded_live
                        .get_or_insert_with(|| live.clone())
                        .insert(primary);
                }
            }
        }
        let effective_live = expanded_live.as_ref().unwrap_or(live);
        let evicted = registry.record_scan_round(effective_live);
        cache.evict_inodes(&evicted, effective_live);
    }
    if !registry.is_full() && !cache.capacity_rejected_inodes.is_empty() {
        cache.clear_capacity_rejected();
    }

    let mut attached_count = 0usize;
    let max_inodes = registry.max_inodes();

    for cand in candidates {
        let key = (cand.dev, cand.ino);
        if cache.is_known_candidate(cand) {
            continue;
        }
        if !registry.can_attach(&key) {
            record_capacity_rejection(cache, key, &cand.path, max_inodes, record_global_metric);
            continue;
        }
        match inspect(cand) {
            CandidateInspection::Target(target) => {
                if attach(registry, &target) {
                    if let Some(superseded) = cache.mark_attached_candidate(cand) {
                        registry.demote_system(&superseded);
                    }
                    attached_count += 1;
                } else if !registry.can_attach(&key) {
                    record_capacity_rejection(
                        cache,
                        key,
                        &cand.path,
                        max_inodes,
                        record_global_metric,
                    );
                }
            }
            CandidateInspection::NoSymbols => {
                cache.mark_negative(key);
            }
            CandidateInspection::TransientError => {}
        }
    }
    attached_count
}

#[derive(Debug)]
struct AttachedInodeEntry<L> {
    path: PathBuf,
    is_system: bool,
    #[allow(dead_code)]
    links: Vec<L>,
    missed_rounds: u32,
}

/// Bounded per-inode uprobe `Link` registry with automatic liveness eviction for ephemeral containers.
/// Dropping evicted entries closes the underlying kernel `bpf_link` FDs to prevent EMFILE/OOM.
#[derive(Debug)]
pub struct UprobeLinkRegistry<L> {
    entries: HashMap<(u64, u64), AttachedInodeEntry<L>>,
    max_inodes: usize,
    evict_after_missed: u32,
}

impl<L> UprobeLinkRegistry<L> {
    pub fn new(max_inodes: usize, evict_after_missed: u32) -> Self {
        Self {
            entries: HashMap::new(),
            max_inodes: max_inodes.max(1),
            evict_after_missed: evict_after_missed.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn max_inodes(&self) -> usize {
        self.max_inodes
    }

    pub fn available_slots(&self) -> usize {
        self.max_inodes.saturating_sub(self.entries.len())
    }

    pub fn is_full(&self) -> bool {
        self.entries.len() >= self.max_inodes
    }

    pub fn contains(&self, key: &(u64, u64)) -> bool {
        self.entries.contains_key(key)
    }

    pub fn can_attach(&self, key: &(u64, u64)) -> bool {
        self.entries.contains_key(key) || self.entries.len() < self.max_inodes
    }

    /// Insert or refresh an inode's uprobe links. Returns `false` if the hard cap is reached.
    pub fn insert(
        &mut self,
        key: (u64, u64),
        path: PathBuf,
        is_system: bool,
        links: Vec<L>,
    ) -> bool {
        if links.is_empty() {
            return false;
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_inodes {
            return false;
        }
        self.entries.insert(
            key,
            AttachedInodeEntry {
                path,
                is_system,
                links,
                missed_rounds: 0,
            },
        );
        true
    }

    /// Demote a superseded system-library generation (`is_system = false`) so it evicts naturally
    /// after `evict_after_missed` dead rounds instead of permanently consuming a registry slot.
    pub fn demote_system(&mut self, key: &(u64, u64)) -> bool {
        if let Some(entry) = self.entries.get_mut(key) {
            let was_system = entry.is_system;
            entry.is_system = false;
            was_system
        } else {
            false
        }
    }

    /// Reconcile attached non-system inodes against the set of inodes observed in `/proc/*/maps`.
    /// Any non-system inode absent for `evict_after_missed` consecutive rounds is evicted and its
    /// `Vec<L>` links are dropped immediately.
    pub fn record_scan_round(&mut self, live_inodes: &HashSet<(u64, u64)>) -> Vec<(u64, u64)> {
        let mut to_evict = Vec::new();
        for (&key, entry) in &mut self.entries {
            if entry.is_system || live_inodes.contains(&key) {
                entry.missed_rounds = 0;
            } else {
                entry.missed_rounds = entry.missed_rounds.saturating_add(1);
                if entry.missed_rounds >= self.evict_after_missed {
                    to_evict.push(key);
                }
            }
        }
        for &key in &to_evict {
            self.entries.remove(&key);
        }
        to_evict
    }

    pub fn attached_paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self.entries.values().map(|e| e.path.clone()).collect();
        paths.sort();
        paths
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct LibraryTarget {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub is_system: bool,
    pub openssl_symbols: HashMap<String, u64>,
    pub gnutls_symbols: HashMap<String, u64>,
    pub go_parse_cert_offset: Option<u64>,
}

#[cfg(target_os = "linux")]
fn read_exact_bounded(
    file: &File,
    offset: u64,
    size: u64,
    budget: &mut ElfReadBudget,
) -> Result<Vec<u8>> {
    budget.consume(size)?;
    let mut buf = vec![0u8; size as usize];
    file.read_exact_at(&mut buf, offset)?;
    Ok(buf)
}

#[cfg(target_os = "linux")]
fn vaddr_to_exec_file_offset(
    vaddr: u64,
    exec_loads: &[(u64, u64, u64)],
    file_len: u64,
) -> Option<u64> {
    if vaddr == 0 {
        return None;
    }
    let &(seg_vaddr, _, seg_off) = exec_loads
        .iter()
        .find(|&&(sv, sf, _)| vaddr >= sv && vaddr < sv.saturating_add(sf))?;
    let file_off = (vaddr - seg_vaddr).checked_add(seg_off)?;
    if file_off < file_len {
        Some(file_off)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn cstr_at(strtab: &[u8], off: usize) -> Option<&str> {
    let rest = strtab.get(off..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&rest[..end]).ok()
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone)]
pub struct ElfInspectionResult {
    pub openssl_symbols: HashMap<String, u64>,
    pub gnutls_symbols: HashMap<String, u64>,
    pub go_parse_cert_offset: Option<u64>,
}

/// Streaming `pread`-based ELF64 symbol resolver:
/// - Reads ONLY headers, `PT_LOAD` (`PF_X`), `.dynsym`/`.symtab`, and `.gopclntab` (safe on 500 MiB binaries,
///   no full-file `fs::read()` OOM and no `memmap2` SIGBUS on truncated container files).
/// - Strictly filters symbols to `STT_FUNC` inside `PF_X` `PT_LOAD` segments (`p_filesz`).
/// - Resolves OpenSSL/BoringSSL C symbols, GnuTLS public X.509/handshake symbols, AND Go 1.18–1.25+ `.gopclntab` `crypto/x509.ParseCertificate`.
#[cfg(target_os = "linux")]
pub fn inspect_elf_streaming(path: &Path, check_go: bool) -> Result<ElfInspectionResult> {
    // P2-2: Open with O_NONBLOCK and verify fstat regular file to defeat FIFO/pipe blocking TOCTOU.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open ELF {}", path.display()))?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let file_len = meta.len();
    if file_len < std::mem::size_of::<FileHeader64<Endianness>>() as u64 {
        bail!("file too small for ELF64 header");
    }

    let mut ehdr_bytes = [0u8; 64];
    file.read_exact_at(&mut ehdr_bytes, 0)?;
    let expected_machine = host_elf_machine();
    if expected_machine != 0 {
        validate_elf_host_header(
            &ehdr_bytes,
            expected_machine,
            cfg!(target_endian = "little"),
        )?;
    } else if &ehdr_bytes[0..4] != b"\x7fELF" || ehdr_bytes[4] != 2 {
        bail!("not a 64-bit ELF");
    }
    let endian = match ehdr_bytes[5] {
        1 => Endianness::Little,
        2 => Endianness::Big,
        _ => bail!("unknown ELF endianness"),
    };
    let ehdr: &FileHeader64<Endianness> = object::from_bytes(&ehdr_bytes)
        .map_err(|_| anyhow::anyhow!("invalid ELF64 header"))?
        .0;

    let mut budget = ElfReadBudget::new(MAX_ELF_TOTAL_READ_BYTES);

    // 1. Read Program Headers -> collect executable (`PF_X`) PT_LOAD segments, then drop ph_bytes.
    let phoff = ehdr.e_phoff.get(endian);
    let phentsize = ehdr.e_phentsize.get(endian) as u64;
    let phnum = ehdr.e_phnum.get(endian) as u64;
    if phentsize != std::mem::size_of::<ProgramHeader64<Endianness>>() as u64 || phnum > 1024 {
        bail!("unsupported ELF program header layout");
    }
    let mut exec_loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut has_pt_interp = false;
    {
        let ph_bytes = read_exact_bounded(&file, phoff, phnum * phentsize, &mut budget)?;
        let pheaders: &[ProgramHeader64<Endianness>] =
            object::slice_from_bytes(&ph_bytes, phnum as usize)
                .map_err(|_| anyhow::anyhow!("invalid program headers"))?
                .0;
        for ph in pheaders {
            let ptype = ph.p_type(endian);
            if ptype == PT_INTERP {
                has_pt_interp = true;
            } else if ptype == PT_LOAD && (ph.p_flags(endian) & PF_X) != 0 {
                let filesz = ph.p_filesz(endian);
                if filesz > 0 {
                    exec_loads.push((ph.p_vaddr(endian), filesz, ph.p_offset(endian)));
                }
            }
        }
    }
    if exec_loads.is_empty() {
        return Ok(ElfInspectionResult::default());
    }

    // 2. Read Section Headers (small table); drop shstrtab immediately after locating .text/.gopclntab.
    let shoff = ehdr.e_shoff.get(endian);
    let shentsize = ehdr.e_shentsize.get(endian) as u64;
    let shnum = ehdr.e_shnum.get(endian) as u64;
    let shstrndx = ehdr.e_shstrndx.get(endian) as usize;
    if shoff == 0
        || shnum == 0
        || shnum > 4096
        || shentsize != std::mem::size_of::<SectionHeader64<Endianness>>() as u64
    {
        return Ok(ElfInspectionResult::default());
    }
    let sh_bytes = read_exact_bounded(&file, shoff, shnum * shentsize, &mut budget)?;
    let sheaders: &[SectionHeader64<Endianness>] =
        object::slice_from_bytes(&sh_bytes, shnum as usize)
            .map_err(|_| anyhow::anyhow!("invalid section headers"))?
            .0;

    let mut text_sh_addr = 0u64;
    let mut gopclntab_sh_idx: Option<usize> = None;
    let mut has_sht_rela = false;
    {
        let shstrtab = sheaders
            .get(shstrndx)
            .and_then(|sh| {
                read_exact_bounded(&file, sh.sh_offset(endian), sh.sh_size(endian), &mut budget)
                    .ok()
            })
            .unwrap_or_default();
        for (idx, sh) in sheaders.iter().enumerate() {
            if sh.sh_type(endian) == SHT_RELA {
                has_sht_rela = true;
            }
            if check_go {
                if let Some(name) = cstr_at(&shstrtab, sh.sh_name(endian) as usize) {
                    if name == ".text" {
                        text_sh_addr = sh.sh_addr(endian);
                    } else if name == ".gopclntab" {
                        gopclntab_sh_idx = Some(idx);
                    }
                }
            }
        }
    }

    // 3. Scan .dynsym (and .symtab if needed) one section at a time (immediately dropping each buffer).
    let wanted_openssl: HashSet<&str> = L2_OPENSSL_SYMBOLS.iter().copied().collect();
    let wanted_gnutls: HashSet<&str> = L2_GNUTLS_SYMBOLS.iter().copied().collect();
    let mut openssl_syms: HashMap<String, u64> = HashMap::new();
    let mut gnutls_syms: HashMap<String, u64> = HashMap::new();
    let mut go_symtab_offset: Option<u64> = None;

    let mut scan_symtab_section = |sym_sh: &SectionHeader64<Endianness>,
                                   out_openssl: &mut HashMap<String, u64>,
                                   out_gnutls: &mut HashMap<String, u64>,
                                   out_go: &mut Option<u64>,
                                   want_go_sym: bool| {
        let link_idx = sym_sh.sh_link(endian) as usize;
        let Some(str_sh) = sheaders.get(link_idx) else {
            return;
        };
        let sym_sz = sym_sh.sh_size(endian);
        let str_sz = str_sh.sh_size(endian);
        let entsize = sym_sh.sh_entsize(endian);
        if entsize != std::mem::size_of::<Sym64<Endianness>>() as u64
            || sym_sz == 0
            || sym_sz > MAX_SECTION_READ_BYTES
            || str_sz > MAX_SECTION_READ_BYTES
        {
            return;
        }
        let Ok(sym_buf) = read_exact_bounded(&file, sym_sh.sh_offset(endian), sym_sz, &mut budget)
        else {
            return;
        };
        let Ok(str_buf) = read_exact_bounded(&file, str_sh.sh_offset(endian), str_sz, &mut budget)
        else {
            return;
        };
        let count = (sym_sz / entsize) as usize;
        let Ok((syms, _)) = object::slice_from_bytes::<Sym64<Endianness>>(&sym_buf, count) else {
            return;
        };
        for sym in syms {
            if sym.st_type() != STT_FUNC || sym.st_shndx(endian) == 0 {
                continue;
            }
            let Some(raw_name) = cstr_at(&str_buf, sym.st_name(endian) as usize) else {
                continue;
            };
            if want_go_sym && out_go.is_none() && raw_name == GO_PARSE_CERT_SYMBOL {
                if let Some(off) =
                    vaddr_to_exec_file_offset(sym.st_value(endian), &exec_loads, file_len)
                {
                    *out_go = Some(off);
                }
                continue;
            }
            let clean = strip_elf_symbol_version(raw_name);
            if wanted_openssl.contains(clean) && !out_openssl.contains_key(clean) {
                if let Some(off) =
                    vaddr_to_exec_file_offset(sym.st_value(endian), &exec_loads, file_len)
                {
                    out_openssl.insert(clean.to_string(), off);
                }
            } else if wanted_gnutls.contains(clean) && !out_gnutls.contains_key(clean) {
                if let Some(off) =
                    vaddr_to_exec_file_offset(sym.st_value(endian), &exec_loads, file_len)
                {
                    out_gnutls.insert(clean.to_string(), off);
                }
            }
        }
    };

    for sh in sheaders {
        if sh.sh_type(endian) == SHT_DYNSYM {
            scan_symtab_section(
                sh,
                &mut openssl_syms,
                &mut gnutls_syms,
                &mut go_symtab_offset,
                false,
            );
        }
    }
    if (openssl_syms.len() < wanted_openssl.len() && gnutls_syms.len() < wanted_gnutls.len())
        || check_go
    {
        for sh in sheaders {
            if sh.sh_type(endian) == SHT_SYMTAB {
                scan_symtab_section(
                    sh,
                    &mut openssl_syms,
                    &mut gnutls_syms,
                    &mut go_symtab_offset,
                    check_go,
                );
            }
        }
    }

    // 4. Optional Go >= 1.18 .gopclntab resolution for `crypto/x509.ParseCertificate`
    let mut go_parse_cert_offset = None;
    if check_go {
        if let Some(pcln_sh) = gopclntab_sh_idx.and_then(|i| sheaders.get(i)) {
            let pcln_sz = pcln_sh.sh_size(endian);
            if budget.consume(pcln_sz).is_ok() {
                if let Ok(pcln_bytes) =
                    read_bounded_section(&file, pcln_sh.sh_offset(endian), pcln_sz)
                {
                    if let Some(field_off) = gopclntab_text_start_field_offset(&pcln_bytes) {
                        if let Some(sym_off) = go_symtab_offset {
                            go_parse_cert_offset = Some(sym_off);
                        } else {
                            let target_rela_off = pcln_sh.sh_addr(endian).checked_add(field_off);
                            let mut rela_text_start: Option<u64> = None;
                            if let Some(wanted_r_offset) = target_rela_off {
                                for sh in sheaders {
                                    if sh.sh_type(endian) != SHT_RELA {
                                        continue;
                                    }
                                    let entsize = sh.sh_entsize(endian);
                                    let sz = sh.sh_size(endian);
                                    if entsize != std::mem::size_of::<Rela64<Endianness>>() as u64
                                        || sz == 0
                                        || sz > MAX_SECTION_READ_BYTES
                                    {
                                        continue;
                                    }
                                    let Ok(rbuf) = read_exact_bounded(
                                        &file,
                                        sh.sh_offset(endian),
                                        sz,
                                        &mut budget,
                                    ) else {
                                        continue;
                                    };
                                    let cnt = (sz / entsize) as usize;
                                    let Ok((relas, _)) =
                                        object::slice_from_bytes::<Rela64<Endianness>>(&rbuf, cnt)
                                    else {
                                        continue;
                                    };
                                    for rela in relas {
                                        let rtype = rela.r_type(endian, false);
                                        if (rtype == R_X86_64_RELATIVE
                                            || rtype == R_AARCH64_RELATIVE)
                                            && rela.r_offset(endian) == wanted_r_offset
                                        {
                                            let addend = rela.r_addend(endian);
                                            if addend > 0 {
                                                rela_text_start = Some(addend as u64);
                                                break;
                                            }
                                        }
                                    }
                                    if rela_text_start.is_some() {
                                        break;
                                    }
                                }
                            }

                            let pie_override = rela_text_start.or(
                                if !has_pt_interp && !has_sht_rela && text_sh_addr != 0 {
                                    Some(text_sh_addr)
                                } else {
                                    None
                                },
                            );
                            if let Some(vaddr) = find_go_func_vaddr_with_override(
                                &pcln_bytes,
                                pie_override,
                                GO_PARSE_CERT_SYMBOL,
                            ) {
                                go_parse_cert_offset =
                                    vaddr_to_exec_file_offset(vaddr, &exec_loads, file_len);
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(ElfInspectionResult {
        openssl_symbols: openssl_syms,
        gnutls_symbols: gnutls_syms,
        go_parse_cert_offset,
    })
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct CandidateScanResult {
    pub candidates: Vec<DiscoveryCandidate>,
    pub live_inodes: HashSet<(u64, u64)>,
}

/// Inspect a single `DiscoveryCandidate` via streaming `pread` ELF64 parsing (trying fallback path
/// if the primary `/proc/[pid]/root/...` path fails transiently).
#[cfg(target_os = "linux")]
pub fn inspect_candidate(cand: &DiscoveryCandidate) -> CandidateInspection<LibraryTarget> {
    let try_path = |p: &Path| -> Result<Option<LibraryTarget>> {
        let meta = fs::metadata(p)?;
        if !meta.is_file() || meta.len() < 64 {
            return Ok(None);
        }
        let ElfInspectionResult {
            openssl_symbols,
            gnutls_symbols,
            go_parse_cert_offset,
        } = inspect_elf_streaming(p, cand.check_go)?;
        if !openssl_symbols.is_empty()
            || !gnutls_symbols.is_empty()
            || go_parse_cert_offset.is_some()
        {
            Ok(Some(LibraryTarget {
                path: p.to_path_buf(),
                dev: cand.dev,
                ino: cand.ino,
                is_system: cand.is_system,
                openssl_symbols,
                gnutls_symbols,
                go_parse_cert_offset,
            }))
        } else {
            Ok(None)
        }
    };

    match try_path(&cand.path) {
        Ok(Some(target)) => return CandidateInspection::Target(target),
        Ok(None) => return CandidateInspection::NoSymbols,
        Err(_) => {}
    }

    if let Some(ref fallback) = cand.fallback_path {
        match try_path(fallback) {
            Ok(Some(target)) => return CandidateInspection::Target(target),
            Ok(None) => return CandidateInspection::NoSymbols,
            Err(_) => {}
        }
    }

    CandidateInspection::TransientError
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn collect_candidate_for_path(
    path: &Path,
    canonical_key: Option<CanonicalFileKey>,
    check_go: bool,
    is_system: bool,
    cache: &DiscoveryCache,
    batch_seen: &mut HashSet<(u64, u64)>,
    batch_seen_canonical: &mut HashMap<CanonicalFileKey, (u64, u64)>,
    live_inodes: &mut HashSet<(u64, u64)>,
    out: &mut Vec<DiscoveryCandidate>,
) {
    let Ok(meta) = fs::metadata(path) else { return };
    if !meta.is_file() || meta.len() < 64 {
        return;
    }
    let key = (meta.dev(), meta.ino());
    live_inodes.insert(key);
    if let Some(primary) = cache.attached_primary_for_alias(key, None, canonical_key.as_ref()) {
        live_inodes.insert(primary);
        return;
    }
    if cache.is_known(&key) || !batch_seen.insert(key) {
        return;
    }
    if let Some(ref ck) = canonical_key {
        if let Some(&seen) = batch_seen_canonical.get(ck) {
            if seen.0 != key.0 {
                return;
            }
        }
        batch_seen_canonical.insert(ck.clone(), key);
    }
    out.push(DiscoveryCandidate {
        path: path.to_path_buf(),
        fallback_path: None,
        dev: key.0,
        ino: key.1,
        alt_inode: None,
        canonical_key,
        check_go,
        is_system,
    });
}

#[cfg(target_os = "linux")]
fn collect_candidates_for_pid_with_seen(
    pid: u32,
    cache: &DiscoveryCache,
    batch_seen: &mut HashSet<(u64, u64)>,
    batch_seen_canonical: &mut HashMap<CanonicalFileKey, (u64, u64)>,
    live_inodes: &mut HashSet<(u64, u64)>,
    out: &mut Vec<DiscoveryCandidate>,
) {
    let maps_path = format!("/proc/{pid}/maps");
    let Ok(maps) = fs::read_to_string(&maps_path) else {
        return;
    };

    let exe_target = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .filter(|s| s.starts_with('/') && !s.ends_with(" (deleted)"));
    let pid_mnt_ns = mnt_ns_id(Some(pid));
    let allow_host_fallback = pid_mnt_ns.is_some() && pid_mnt_ns == mnt_ns_id(None);
    let proc_root = PathBuf::from(format!("/proc/{pid}/root"));

    for line in maps.lines() {
        let Some((dev, ino, mapped)) = parse_maps_exec_entry(line) else {
            continue;
        };
        let is_ssl_so = is_tls_lib_filename(Path::new(mapped));
        let is_main_exe = exe_target.as_deref() == Some(mapped);
        if !is_ssl_so && !is_main_exe {
            continue;
        }
        let backing_key = (dev, ino);
        live_inodes.insert(backing_key);

        let (resolved_proc_path, logical_path) =
            resolve_confined_root_path(&proc_root, Path::new(mapped)).unwrap_or_else(|_| {
                (
                    PathBuf::from(format!("/proc/{pid}/root{mapped}")),
                    PathBuf::from(mapped),
                )
            });
        // Only treat stat(2) as an overlayfs alias when it lives on a different st_dev than
        // `/proc/<pid>/maps` backing_key (never merge same-device atomic replacements).
        let stat_inode = fs::metadata(&resolved_proc_path)
            .ok()
            .map(|m| (m.dev(), m.ino()))
            .filter(|&k| k.0 != backing_key.0);
        if let Some(alt) = stat_inode {
            live_inodes.insert(alt);
        }
        let canonical_key = pid_mnt_ns.map(|(mnt_ns_dev, mnt_ns_ino)| CanonicalFileKey {
            mnt_ns_dev,
            mnt_ns_ino,
            logical_path: logical_path.clone(),
        });

        if let Some(primary) =
            cache.attached_primary_for_alias(backing_key, stat_inode, canonical_key.as_ref())
        {
            live_inodes.insert(primary);
            continue;
        }
        if cache.is_known(&backing_key)
            || stat_inode.is_some_and(|alt| cache.is_known_cross_device_alias(backing_key, alt))
            || !batch_seen.insert(backing_key)
        {
            continue;
        }
        if let Some(alt) = stat_inode {
            if !batch_seen.insert(alt) {
                continue;
            }
        }
        if let Some(ref ck) = canonical_key {
            if let Some(&seen) = batch_seen_canonical.get(ck) {
                if seen.0 != backing_key.0 {
                    continue;
                }
            }
            batch_seen_canonical.insert(ck.clone(), backing_key);
        }

        out.push(DiscoveryCandidate {
            path: resolved_proc_path,
            fallback_path: allow_host_fallback.then_some(logical_path),
            dev,
            ino,
            alt_inode: stat_inode,
            canonical_key,
            check_go: is_main_exe,
            is_system: false,
        });
    }
}

/// Collect uncached ELF candidates for a single PID without performing ELF parsing yet.
#[cfg(target_os = "linux")]
pub fn collect_candidates_for_pid(pid: u32, cache: &DiscoveryCache) -> Vec<DiscoveryCandidate> {
    let mut candidates = Vec::new();
    let mut batch_seen = HashSet::new();
    let mut batch_seen_canonical = HashMap::new();
    let mut live_inodes = HashSet::new();
    collect_candidates_for_pid_with_seen(
        pid,
        cache,
        &mut batch_seen,
        &mut batch_seen_canonical,
        &mut live_inodes,
        &mut candidates,
    );
    candidates
}

/// Collect live inodes and uncached ELF candidates across explicit paths, system dirs, and `/proc`
/// without performing expensive ELF parsing (so eviction & capacity checks execute FIRST).
#[cfg(target_os = "linux")]
pub fn collect_discovery_candidates(
    explicit_paths: &[PathBuf],
    cache: &DiscoveryCache,
    include_system_dirs: bool,
) -> CandidateScanResult {
    let mut candidates = Vec::new();
    let mut batch_seen = HashSet::new();
    let mut batch_seen_canonical = HashMap::new();
    let mut live_inodes = HashSet::new();
    let self_mnt_ns = mnt_ns_id(None);

    for p in explicit_paths {
        let (resolved_path, canonical_key) = if p.is_absolute() {
            match resolve_confined_root_path(Path::new("/"), p) {
                Ok((full, logical)) => (
                    full,
                    self_mnt_ns.map(|(mnt_ns_dev, mnt_ns_ino)| CanonicalFileKey {
                        mnt_ns_dev,
                        mnt_ns_ino,
                        logical_path: logical,
                    }),
                ),
                Err(_) => (p.clone(), None),
            }
        } else {
            (p.clone(), None)
        };
        collect_candidate_for_path(
            &resolved_path,
            canonical_key,
            true,
            true,
            cache,
            &mut batch_seen,
            &mut batch_seen_canonical,
            &mut live_inodes,
            &mut candidates,
        );
    }

    if include_system_dirs {
        const SYS_DIRS: &[&str] = &[
            "/usr/lib/x86_64-linux-gnu",
            "/lib/x86_64-linux-gnu",
            "/usr/lib64",
            "/lib64",
            "/usr/lib/aarch64-linux-gnu",
            "/lib/aarch64-linux-gnu",
            "/usr/local/lib",
            "/usr/local/lib64",
            "/opt/openssl-3.5/lib64",
            "/opt/openssl-4.0/lib64",
            "/opt/openssl-4.0/lib",
            "/opt/openssl/lib64",
            "/opt/openssl/lib",
        ];
        let scan_sys_dir_confined =
            |root: &Path,
             dir: &str,
             mnt_ns: Option<(u64, u64)>,
             cache: &DiscoveryCache,
             batch_seen: &mut HashSet<(u64, u64)>,
             batch_seen_canonical: &mut HashMap<CanonicalFileKey, (u64, u64)>,
             live_inodes: &mut HashSet<(u64, u64)>,
             candidates: &mut Vec<DiscoveryCandidate>| {
                let Ok((resolved_dir, logical_dir)) =
                    resolve_confined_root_path(root, Path::new(dir))
                else {
                    return;
                };
                let Ok(entries) = fs::read_dir(&resolved_dir) else {
                    return;
                };
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    if !is_tls_lib_filename(Path::new(&fname)) {
                        continue;
                    }
                    let entry_logical = logical_dir.join(&fname);
                    let Ok((resolved_file, canonical_logical)) =
                        resolve_confined_root_path(root, &entry_logical)
                    else {
                        continue;
                    };
                    let canonical_key = mnt_ns.map(|(mnt_ns_dev, mnt_ns_ino)| CanonicalFileKey {
                        mnt_ns_dev,
                        mnt_ns_ino,
                        logical_path: canonical_logical,
                    });
                    collect_candidate_for_path(
                        &resolved_file,
                        canonical_key,
                        false,
                        true,
                        cache,
                        batch_seen,
                        batch_seen_canonical,
                        live_inodes,
                        candidates,
                    );
                }
            };
        let pid1_mnt_ns = mnt_ns_id(Some(1));
        let host_root_differs = pid1_mnt_ns.is_some() && pid1_mnt_ns != self_mnt_ns;
        let host_root = Path::new("/proc/1/root");
        for dir in SYS_DIRS {
            scan_sys_dir_confined(
                Path::new("/"),
                dir,
                self_mnt_ns,
                cache,
                &mut batch_seen,
                &mut batch_seen_canonical,
                &mut live_inodes,
                &mut candidates,
            );
            if host_root_differs {
                // Inside `--pid=host` containers (Docker/Podman/Kubernetes DaemonSet), pre-attach
                // host system TLS libraries (e.g. libgnutls.so.30, /opt/openssl-4.0/lib64/libssl.so.4)
                // via `/proc/1/root` with confined symlink resolution so absolute symlinks never
                // escape back to the container rootfs.
                scan_sys_dir_confined(
                    host_root,
                    dir,
                    pid1_mnt_ns,
                    cache,
                    &mut batch_seen,
                    &mut batch_seen_canonical,
                    &mut live_inodes,
                    &mut candidates,
                );
            }
        }
    }

    if let Ok(proc_entries) = fs::read_dir("/proc") {
        for entry in proc_entries.flatten() {
            let fname = entry.file_name();
            let pid_str = fname.to_string_lossy();
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            collect_candidates_for_pid_with_seen(
                pid,
                cache,
                &mut batch_seen,
                &mut batch_seen_canonical,
                &mut live_inodes,
                &mut candidates,
            );
        }
    }

    CandidateScanResult {
        candidates,
        live_inodes,
    }
}

#[cfg(target_os = "linux")]
fn mnt_ns_id(pid: Option<u32>) -> Option<(u64, u64)> {
    let path = match pid {
        Some(p) => format!("/proc/{p}/ns/mnt"),
        None => "/proc/self/ns/mnt".to_string(),
    };
    let meta = fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

#[cfg(target_os = "linux")]
fn parse_hex_dev(dev_str: &str) -> Option<u64> {
    let (maj_s, min_s) = dev_str.split_once(':')?;
    let maj = u32::from_str_radix(maj_s, 16).ok()?;
    let min = u32::from_str_radix(min_s, 16).ok()?;
    Some(libc::makedev(maj, min) as u64)
}

/// Parse `/proc/[pid]/maps` executable mapping into `(backing_dev, backing_ino, pathname)`.
#[cfg(target_os = "linux")]
fn parse_maps_exec_entry(line: &str) -> Option<(u64, u64, &str)> {
    let mut fields = line.splitn(6, char::is_whitespace);
    let _addr = fields.next()?;
    let perms = fields.next()?;
    if !perms.contains('x') {
        return None;
    }
    let _off = fields.next()?;
    let dev = parse_hex_dev(fields.next()?)?;
    let ino: u64 = fields.next()?.parse().ok()?;
    if ino == 0 {
        return None;
    }
    let raw_path = fields.next()?.trim();
    if !raw_path.starts_with('/') || raw_path.ends_with(" (deleted)") {
        return None;
    }
    Some((dev, ino, raw_path))
}
