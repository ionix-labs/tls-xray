use std::collections::{HashMap, HashSet};
#[cfg(target_os = "linux")]
use std::fs::{self, File, OpenOptions};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Result};
#[cfg(target_os = "linux")]
use anyhow::Context;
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
        bail!(
            "ELF endianness mismatch (file_le={is_le}, host_le={expected_little_endian})"
        );
    }
    let e_machine = if is_le {
        u16::from_le_bytes([ehdr_bytes[18], ehdr_bytes[19]])
    } else {
        u16::from_be_bytes([ehdr_bytes[18], ehdr_bytes[19]])
    };
    if e_machine != expected_machine {
        bail!(
            "ELF e_machine mismatch (file={e_machine}, expected={expected_machine})"
        );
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

pub const GO_PARSE_CERT_SYMBOL: &str = "crypto/x509.ParseCertificate";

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
            || self.negative_inodes.contains(key)
            || self.capacity_rejected_inodes.contains(key)
    }

    pub fn mark_attached(&mut self, key: (u64, u64)) {
        self.negative_inodes.remove(&key);
        self.capacity_rejected_inodes.remove(&key);
        self.attached_inodes.insert(key);
    }

    pub fn mark_negative(&mut self, key: (u64, u64)) {
        if self.attached_inodes.contains(&key) {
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
        if self.attached_inodes.contains(&key) || self.capacity_rejected_inodes.contains(&key) {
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
        for key in evicted {
            self.attached_inodes.remove(key);
            self.negative_inodes.remove(key);
            self.capacity_rejected_inodes.remove(key);
        }
        if !evicted.is_empty() {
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
        let evicted = registry.record_scan_round(live);
        cache.evict_inodes(&evicted, live);
    }
    if !registry.is_full() && !cache.capacity_rejected_inodes.is_empty() {
        cache.clear_capacity_rejected();
    }

    let mut attached_count = 0usize;
    let max_inodes = registry.max_inodes();

    for cand in candidates {
        let key = (cand.dev, cand.ino);
        if cache.is_known(&key) {
            continue;
        }
        if !registry.can_attach(&key) {
            record_capacity_rejection(cache, key, &cand.path, max_inodes, record_global_metric);
            continue;
        }
        match inspect(cand) {
            CandidateInspection::Target(target) => {
                if attach(registry, &target) {
                    cache.mark_attached(key);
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
    pub go_parse_cert_offset: Option<u64>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct DiscoveryScanResult {
    pub targets: Vec<LibraryTarget>,
    pub live_inodes: HashSet<(u64, u64)>,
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

/// Streaming `pread`-based ELF64 symbol resolver:
/// - Reads ONLY headers, `PT_LOAD` (`PF_X`), `.dynsym`/`.symtab`, and `.gopclntab` (safe on 500 MiB binaries,
///   no full-file `fs::read()` OOM and no `memmap2` SIGBUS on truncated container files).
/// - Strictly filters symbols to `STT_FUNC` inside `PF_X` `PT_LOAD` segments (`p_filesz`).
/// - Resolves OpenSSL/BoringSSL C symbols AND Go 1.18–1.25+ `.gopclntab` `crypto/x509.ParseCertificate`.
#[cfg(target_os = "linux")]
pub fn inspect_elf_streaming(
    path: &Path,
    check_go: bool,
) -> Result<(HashMap<String, u64>, Option<u64>)> {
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
        return Ok((HashMap::new(), None));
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
        return Ok((HashMap::new(), None));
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
    let wanted_set: HashSet<&str> = L2_OPENSSL_SYMBOLS.iter().copied().collect();
    let mut openssl_syms: HashMap<String, u64> = HashMap::new();
    let mut go_symtab_offset: Option<u64> = None;

    let mut scan_symtab_section = |sym_sh: &SectionHeader64<Endianness>,
                                   out_syms: &mut HashMap<String, u64>,
                                   out_go: &mut Option<u64>,
                                   want_go_sym: bool| {
        let link_idx = sym_sh.sh_link(endian) as usize;
        let Some(str_sh) = sheaders.get(link_idx) else { return };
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
            let clean = raw_name.split('@').next().unwrap_or(raw_name);
            if !wanted_set.contains(clean) || out_syms.contains_key(clean) {
                continue;
            }
            if let Some(off) =
                vaddr_to_exec_file_offset(sym.st_value(endian), &exec_loads, file_len)
            {
                out_syms.insert(clean.to_string(), off);
            }
        }
    };

    for sh in sheaders {
        if sh.sh_type(endian) == SHT_DYNSYM {
            scan_symtab_section(sh, &mut openssl_syms, &mut go_symtab_offset, false);
        }
    }
    if openssl_syms.len() < wanted_set.len() || check_go {
        for sh in sheaders {
            if sh.sh_type(endian) == SHT_SYMTAB {
                scan_symtab_section(sh, &mut openssl_syms, &mut go_symtab_offset, check_go);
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

    Ok((openssl_syms, go_parse_cert_offset))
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
        let (openssl_symbols, go_parse_cert_offset) = inspect_elf_streaming(p, cand.check_go)?;
        if !openssl_symbols.is_empty() || go_parse_cert_offset.is_some() {
            Ok(Some(LibraryTarget {
                path: p.to_path_buf(),
                dev: cand.dev,
                ino: cand.ino,
                is_system: cand.is_system,
                openssl_symbols,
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
fn collect_candidate_for_path(
    path: &Path,
    check_go: bool,
    is_system: bool,
    cache: &DiscoveryCache,
    batch_seen: &mut HashSet<(u64, u64)>,
    live_inodes: &mut HashSet<(u64, u64)>,
    out: &mut Vec<DiscoveryCandidate>,
) {
    let Ok(meta) = fs::metadata(path) else { return };
    if !meta.is_file() || meta.len() < 64 {
        return;
    }
    let key = (meta.dev(), meta.ino());
    live_inodes.insert(key);
    if cache.attached_inodes.contains(&key)
        || cache.negative_inodes.contains(&key)
        || !batch_seen.insert(key)
    {
        return;
    }
    out.push(DiscoveryCandidate {
        path: path.to_path_buf(),
        fallback_path: None,
        dev: key.0,
        ino: key.1,
        check_go,
        is_system,
    });
}

#[cfg(target_os = "linux")]
fn collect_candidates_for_pid_with_seen(
    pid: u32,
    cache: &DiscoveryCache,
    batch_seen: &mut HashSet<(u64, u64)>,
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
    let allow_host_fallback = same_mnt_ns(pid);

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
        if cache.attached_inodes.contains(&backing_key)
            || cache.negative_inodes.contains(&backing_key)
            || !batch_seen.insert(backing_key)
        {
            continue;
        }
        out.push(DiscoveryCandidate {
            path: PathBuf::from(format!("/proc/{pid}/root{mapped}")),
            fallback_path: allow_host_fallback.then(|| PathBuf::from(mapped)),
            dev,
            ino,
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
    let mut live_inodes = HashSet::new();
    collect_candidates_for_pid_with_seen(
        pid,
        cache,
        &mut batch_seen,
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
    let mut live_inodes = HashSet::new();

    for p in explicit_paths {
        collect_candidate_for_path(
            p,
            true,
            true,
            cache,
            &mut batch_seen,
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
        ];
        for dir in SYS_DIRS {
            let Ok(entries) = fs::read_dir(dir) else { continue };
            for entry in entries.flatten() {
                let p = entry.path();
                if is_tls_lib_filename(&p) {
                    collect_candidate_for_path(
                        &p,
                        false,
                        true,
                        cache,
                        &mut batch_seen,
                        &mut live_inodes,
                        &mut candidates,
                    );
                }
            }
        }
    }

    if let Ok(proc_entries) = fs::read_dir("/proc") {
        for entry in proc_entries.flatten() {
            let fname = entry.file_name();
            let pid_str = fname.to_string_lossy();
            let Ok(pid) = pid_str.parse::<u32>() else { continue };
            collect_candidates_for_pid_with_seen(
                pid,
                cache,
                &mut batch_seen,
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
fn try_collect_target(
    path: &Path,
    override_key: Option<(u64, u64)>,
    check_go: bool,
    is_system: bool,
    cache: &mut DiscoveryCache,
    batch_seen: &mut HashSet<(u64, u64)>,
    out: &mut Vec<LibraryTarget>,
) -> bool {
    let Ok(meta) = fs::metadata(path) else { return false };
    if !meta.is_file() || meta.len() < 64 {
        return false;
    }
    let key = override_key.unwrap_or((meta.dev(), meta.ino()));
    if cache.is_known(&key) || !batch_seen.insert(key) {
        return true;
    }
    match inspect_elf_streaming(path, check_go) {
        Ok((openssl_symbols, go_parse_cert_offset)) => {
            if !openssl_symbols.is_empty() || go_parse_cert_offset.is_some() {
                out.push(LibraryTarget {
                    path: path.to_path_buf(),
                    dev: key.0,
                    ino: key.1,
                    is_system,
                    openssl_symbols,
                    go_parse_cert_offset,
                });
            } else {
                cache.mark_negative(key);
            }
            true
        }
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
fn same_mnt_ns(pid: u32) -> bool {
    let Ok(self_ns) = fs::metadata("/proc/self/ns/mnt") else {
        return false;
    };
    let Ok(pid_ns) = fs::metadata(format!("/proc/{pid}/ns/mnt")) else {
        return false;
    };
    self_ns.dev() == pid_ns.dev() && self_ns.ino() == pid_ns.ino()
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

/// Targeted `< 0.5 ms` discovery for a single PID (used both by full `/proc` scans and
/// event-driven on-demand attachment when a brand-new ephemeral container emits its first TLS/QUIC event).
#[cfg(target_os = "linux")]
fn discover_targets_for_pid_with_seen(
    pid: u32,
    cache: &mut DiscoveryCache,
    batch_seen: &mut HashSet<(u64, u64)>,
    live_inodes: &mut HashSet<(u64, u64)>,
    out: &mut Vec<LibraryTarget>,
) {
    let maps_path = format!("/proc/{pid}/maps");
    let Ok(maps) = fs::read_to_string(&maps_path) else {
        return;
    };

    // Identify the process's main executable for static OpenSSL/BoringSSL and Go binary inspection
    let exe_target = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .filter(|s| s.starts_with('/') && !s.ends_with(" (deleted)"));
    let allow_host_fallback = same_mnt_ns(pid);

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
        if cache.is_known(&backing_key) || batch_seen.contains(&backing_key) {
            continue;
        }
        let proc_root = PathBuf::from(format!("/proc/{pid}/root{mapped}"));
        if !try_collect_target(
            &proc_root,
            Some(backing_key),
            is_main_exe,
            false,
            cache,
            batch_seen,
            out,
        ) && allow_host_fallback
        {
            try_collect_target(
                Path::new(mapped),
                Some(backing_key),
                is_main_exe,
                false,
                cache,
                batch_seen,
                out,
            );
        }
    }
}

#[cfg(target_os = "linux")]
pub fn discover_targets_for_pid(pid: u32, cache: &mut DiscoveryCache) -> Vec<LibraryTarget> {
    let mut found = Vec::new();
    let mut batch_seen = HashSet::new();
    let mut live_inodes = HashSet::new();
    discover_targets_for_pid_with_seen(pid, cache, &mut batch_seen, &mut live_inodes, &mut found);
    found
}

#[cfg(target_os = "linux")]
pub fn discover_targets(
    explicit_paths: &[PathBuf],
    cache: &mut DiscoveryCache,
    include_system_dirs: bool,
) -> DiscoveryScanResult {
    let mut found = Vec::new();
    let mut batch_seen = HashSet::new();
    let mut live_inodes = HashSet::new();

    for p in explicit_paths {
        if let Ok(meta) = fs::metadata(p) {
            live_inodes.insert((meta.dev(), meta.ino()));
        }
        try_collect_target(p, None, true, true, cache, &mut batch_seen, &mut found);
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
        ];
        for dir in SYS_DIRS {
            let Ok(entries) = fs::read_dir(dir) else { continue };
            for entry in entries.flatten() {
                let p = entry.path();
                if is_tls_lib_filename(&p) {
                    if let Ok(meta) = fs::metadata(&p) {
                        live_inodes.insert((meta.dev(), meta.ino()));
                    }
                    try_collect_target(&p, None, false, true, cache, &mut batch_seen, &mut found);
                }
            }
        }
    }

    if let Ok(proc_entries) = fs::read_dir("/proc") {
        for entry in proc_entries.flatten() {
            let fname = entry.file_name();
            let pid_str = fname.to_string_lossy();
            let Ok(pid) = pid_str.parse::<u32>() else { continue };
            discover_targets_for_pid_with_seen(
                pid,
                cache,
                &mut batch_seen,
                &mut live_inodes,
                &mut found,
            );
        }
    }

    DiscoveryScanResult {
        targets: found,
        live_inodes,
    }
}
