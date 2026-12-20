#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::unix::fs::FileExt;

const GOPCLNTAB_MAGIC_118: u32 = 0xffff_fff0; // Go 1.18 - 1.19 (ABIInternal on x86_64 & arm64)
const GOPCLNTAB_MAGIC_120: u32 = 0xffff_fff1; // Go 1.20 - 1.25+
const MAX_GOPCLNTAB_NFUNC: usize = 500_000;
#[cfg(unix)]
const MAX_GOPCLNTAB_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoPclntabVersion {
    Go118,
    Go120Plus,
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

#[inline]
fn read_usize_le(buf: &[u8], off: usize, ptr_size: usize) -> Option<usize> {
    match ptr_size {
        8 => usize::try_from(read_u64_le(buf, off)?).ok(),
        4 => Some(read_u32_le(buf, off)? as usize),
        _ => None,
    }
}

/// Detect Go `.gopclntab` version from its 4-byte little-endian magic.
/// Returns `None` for Go < 1.18 (`0xfffffffa` / `0xfffffffe`) so register-ABI uprobes
/// are NEVER attached to legacy ABI0 stack-argument Go binaries.
pub fn detect_gopclntab_version(data: &[u8]) -> Option<GoPclntabVersion> {
    let magic = read_u32_le(data, 0)?;
    match magic {
        GOPCLNTAB_MAGIC_118 => Some(GoPclntabVersion::Go118),
        GOPCLNTAB_MAGIC_120 => Some(GoPclntabVersion::Go120Plus),
        _ => None,
    }
}

/// Return the byte offset of `pcHeader.textStart` inside `.gopclntab` (`8 + 2 * ptrSize`)
/// for ELF64 `.rela.dyn` `R_*_RELATIVE` relocation lookup in cgo PIE Go binaries.
pub fn gopclntab_text_start_field_offset(gopclntab: &[u8]) -> Option<u64> {
    let _ver = detect_gopclntab_version(gopclntab)?;
    let ptr_size = *gopclntab.get(7)? as u64;
    if ptr_size != 8 && ptr_size != 4 {
        return None;
    }
    Some(8 + 2 * ptr_size)
}

/// Parse a Go 1.18–1.25+ `.gopclntab` section (even in `-s -w` stripped Go binaries!)
/// and return the virtual address (`vaddr`) of `target_func` (e.g. `"crypto/x509.ParseCertificate"`).
///
/// When `pcHeader.textStart == 0` (PIE ELF), uses `pie_text_start_override` (resolved from `.rela.dyn`
/// `R_*_RELATIVE` for cgo PIE or `.text` `sh_addr` for pure static Go); fails closed (`None`) if
/// `pie_text_start_override` is `None`.
pub fn find_go_func_vaddr_with_override(
    gopclntab: &[u8],
    pie_text_start_override: Option<u64>,
    target_func: &str,
) -> Option<u64> {
    let _ver = detect_gopclntab_version(gopclntab)?;
    // Go 1.18+ pcHeader layout (little-endian):
    // 0: magic (4), 4: pad1 (1), 5: pad2 (1), 6: minLC (1), 7: ptrSize (1)
    // 8 + 0*ptr: nfunc
    // 8 + 1*ptr: nfiles
    // 8 + 2*ptr: textStart (0 in PIE binaries -> resolved via .rela.dyn or static .text sh_addr)
    // 8 + 3*ptr: funcnameOffset
    // 8 + 4*ptr: cuOffset
    // 8 + 5*ptr: filetabOffset
    // 8 + 6*ptr: pctabOffset
    // 8 + 7*ptr: pclnOffset (ftab begins here)
    let pad1 = *gopclntab.get(4)?;
    let pad2 = *gopclntab.get(5)?;
    let ptr_size = *gopclntab.get(7)? as usize;
    if pad1 != 0 || pad2 != 0 || (ptr_size != 8 && ptr_size != 4) {
        return None;
    }

    let nfunc = read_usize_le(gopclntab, 8, ptr_size)?;
    if nfunc == 0 || nfunc > MAX_GOPCLNTAB_NFUNC {
        return None;
    }
    let raw_text_start = match ptr_size {
        8 => read_u64_le(gopclntab, 8 + 2 * ptr_size)?,
        4 => read_u32_le(gopclntab, 8 + 2 * ptr_size)? as u64,
        _ => return None,
    };
    let text_start = if raw_text_start == 0 {
        pie_text_start_override?
    } else {
        raw_text_start
    };

    let funcname_off = read_usize_le(gopclntab, 8 + 3 * ptr_size, ptr_size)?;
    let pcln_off = read_usize_le(gopclntab, 8 + 7 * ptr_size, ptr_size)?;
    if funcname_off >= gopclntab.len() || pcln_off >= gopclntab.len() {
        return None;
    }

    let target_bytes = target_func.as_bytes();
    let funcnames = gopclntab.get(funcname_off..)?;
    let pcln = gopclntab.get(pcln_off..)?;

    // ftab has `nfunc` entries of `{ entryOff: u32, funcOff: u32 }` (8 bytes each) in Go 1.18+
    for i in 0..nfunc {
        let entry_pos = i.checked_mul(8)?;
        let entry_off = read_u32_le(pcln, entry_pos)? as u64;
        let func_off = read_u32_le(pcln, entry_pos.checked_add(4)?)? as usize;

        // _func layout starts with `{ entryOff: u32, nameOff: i32, ... }`
        let name_off_raw = read_u32_le(pcln, func_off.checked_add(4)?)? as i32;
        if name_off_raw < 0 {
            continue;
        }
        let name_off = name_off_raw as usize;
        let rest = match funcnames.get(name_off..) {
            Some(r) => r,
            None => continue,
        };
        if rest.len() > target_bytes.len()
            && rest.get(..target_bytes.len()) == Some(target_bytes)
            && rest.get(target_bytes.len()) == Some(&0)
        {
            return text_start.checked_add(entry_off);
        }
    }

    None
}

/// Convenience wrapper for pure-Go PIE binaries where `.text` `sh_addr` equals `runtime.text`.
pub fn find_go_func_vaddr(
    gopclntab: &[u8],
    text_sh_addr: u64,
    target_func: &str,
) -> Option<u64> {
    find_go_func_vaddr_with_override(gopclntab, Some(text_sh_addr), target_func)
}

/// Bounded pread helper for reading an ELF section safely without `fs::read()` OOM or `mmap` SIGBUS.
#[cfg(unix)]
pub fn read_bounded_section(file: &File, offset: u64, size: u64) -> io::Result<Vec<u8>> {
    if size == 0 || size > MAX_GOPCLNTAB_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "section size out of safe bounds",
        ));
    }
    let mut buf = vec![0u8; size as usize];
    file.read_exact_at(&mut buf, offset)?;
    Ok(buf)
}
