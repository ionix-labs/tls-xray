#!/usr/bin/env python3
"""
Objective zero-plaintext, Go uretprobe-ban, BPF ELF section, and release version-parity gates.

Used identically by `.github/workflows/ci.yml` (x86_64 + aarch64) and `.github/workflows/release.yml`:
  - `--static`:      Lexer-safe comment stripping over ALL `bpf/` and `src/` files (preserves string
                     literals containing `//`, defeats same-line `/* ... */` bypasses).
  - `--bpf-elf`:     Extracts the exact compiled BPF ELF embedded in `tls_xray.skel.rs` (or an explicit
                     `--bpf-obj`) and inspects sections & symbols with `readelf -SW` / `readelf -sW`.
  - `--version-tag`: Verifies Git tag == `Cargo.toml` version == `Chart.yaml` version & appVersion.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys
import tempfile


def strip_c_rust_comments(src: str, is_rust: bool) -> str:
    """State-machine comment stripper that preserves string/raw-string/char literals."""
    out: list[str] = []
    i = 0
    n = len(src)

    while i < n:
        ch = src[i]

        # Line comment // ...
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # Block comment /* ... */ (supports Rust nested block comments)
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if is_rust and src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue

        # Rust raw string literal: r"...", r#"..."#, br#"..."#
        if is_rust and (ch == "r" or (ch == "b" and i + 1 < n and src[i + 1] == "r")):
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                start = i
                j += 1
                closing = '"' + ("#" * hashes)
                end_pos = src.find(closing, j)
                if end_pos == -1:
                    out.append(src[start:])
                    break
                end_pos += len(closing)
                out.append(src[start:end_pos])
                i = end_pos
                continue

        # Normal double-quoted string literal "..."
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                elif src[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append(src[start:i])
            continue

        # C char literal '...' (in Rust, single quotes are also lifetimes like `'a`, so only skip
        # explicit char literals `'x'` or `'\x'` to avoid misparsing lifetimes).
        if ch == "'":
            if not is_rust:
                start = i
                i += 1
                while i < n:
                    if src[i] == "\\" and i + 1 < n:
                        i += 2
                    elif src[i] == "'":
                        i += 1
                        break
                    else:
                        i += 1
                out.append(src[start:i])
                continue
            if i + 2 < n and src[i + 1] != "\\" and src[i + 2] == "'":
                out.append(src[i : i + 3])
                i += 3
                continue
            if i + 3 < n and src[i + 1] == "\\" and src[i + 3] == "'":
                out.append(src[i : i + 4])
                i += 4
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def run_static_gate(repo_root: pathlib.Path) -> list[str]:
    errors: list[str] = []

    bpf_files = sorted(
        p for p in (repo_root / "bpf").rglob("*") if p.is_file() and p.suffix in (".c", ".h")
    )
    src_files = sorted(
        p for p in (repo_root / "src").rglob("*.rs") if p.is_file()
    )

    if not bpf_files or not src_files:
        errors.append("Static gate misconfigured: expected bpf/* and src/**/*.rs files")
        return errors

    ssl_rw_re = re.compile(r"\b(SSL_read|SSL_write)\b")
    go_uret_c_re = re.compile(
        r'SEC\(\s*"(uretprobe[^"]*)"\s*\)\s*(?:static\s+)?int\s+'
        r'(?:(?:BPF_KRETPROBE|BPF_PROG)\s*\(\s*)?([A-Za-z0-9_]+)',
        re.DOTALL,
    )
    go_attach_rs_re = re.compile(
        r"(?:on_)?go[A-Za-z0-9_]*\s*\.\s*attach_uprobe\s*\(\s*true\b",
        re.DOTALL,
    )
    go_attach_opts_rs_re = re.compile(
        r"(?:on_)?go[A-Za-z0-9_]*\s*\.\s*attach_uprobe_with_opts\s*\([^;]*\bretprobe\s*:\s*true\b",
        re.DOTALL,
    )

    for p in bpf_files:
        code = strip_c_rust_comments(p.read_text(encoding="utf-8"), is_rust=False)
        for m in ssl_rw_re.finditer(code):
            errors.append(f"{p.relative_to(repo_root)}: forbidden '{m.group(1)}' reference in BPF code")
        for m in go_uret_c_re.finditer(code):
            sec, fn = m.group(1).lower(), m.group(2).lower()
            if any(k in sec or k in fn for k in ("go_", "golang", "crypto/x509")) or fn.startswith("go"):
                errors.append(
                    f"{p.relative_to(repo_root)}: forbidden Go uretprobe '{m.group(2)}' in SEC(\"{m.group(1)}\")"
                )

    for p in src_files:
        code = strip_c_rust_comments(p.read_text(encoding="utf-8"), is_rust=True)
        for m in ssl_rw_re.finditer(code):
            errors.append(f"{p.relative_to(repo_root)}: forbidden '{m.group(1)}' reference in Rust source")
        for _ in go_attach_rs_re.finditer(code):
            errors.append(f"{p.relative_to(repo_root)}: forbidden attach_uprobe(true, ...) on Go probe")
        for _ in go_attach_opts_rs_re.finditer(code):
            errors.append(
                f"{p.relative_to(repo_root)}: forbidden attach_uprobe_with_opts(retprobe: true) on Go probe"
            )

    return errors


def extract_bpf_elf_from_skel(skel_path: pathlib.Path, out_path: pathlib.Path) -> None:
    text = skel_path.read_text(encoding="utf-8")
    m = re.search(r"const\s+DATA\s*:\s*&\[u8\]\s*=\s*&\[(.*?)\];", text, re.DOTALL)
    if not m:
        raise RuntimeError(f"Could not locate embedded `const DATA: &[u8]` in {skel_path}")
    nums = [int(tok) for tok in re.findall(r"\b\d+\b", m.group(1))]
    raw = bytes(nums)
    if not raw.startswith(b"\x7fELF"):
        raise RuntimeError(f"Extracted skeleton DATA from {skel_path} is not a valid ELF object")
    out_path.write_bytes(raw)


def run_bpf_elf_gate(repo_root: pathlib.Path, explicit_obj: str | None) -> list[str]:
    errors: list[str] = []
    tmp_path: pathlib.Path | None = None

    try:
        if explicit_obj:
            elf_path = pathlib.Path(explicit_obj)
        else:
            candidates = sorted(
                (repo_root / "target").rglob("tls_xray.skel.rs"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            if not candidates:
                return ["BPF ELF gate: no compiled tls_xray.skel.rs found under target/ (run cargo build first)"]
            fd, tmp_name = tempfile.mkstemp(prefix="tls_xray_gate_", suffix=".bpf.o")
            os.close(fd)
            tmp_path = pathlib.Path(tmp_name)
            extract_bpf_elf_from_skel(candidates[0], tmp_path)
            elf_path = tmp_path

        sec_out = subprocess.check_output(
            ["readelf", "-SW", str(elf_path)], text=True, stderr=subprocess.DEVNULL
        )
        sym_out = subprocess.check_output(
            ["readelf", "-sW", str(elf_path)], text=True, stderr=subprocess.DEVNULL
        )

        # Parse section index -> section name
        sections: dict[str, str] = {}
        for line in sec_out.splitlines():
            m = re.match(r"^\s*\[\s*(\d+)\]\s+(\S+)", line)
            if m:
                sections[m.group(1)] = m.group(2)

        if not sections:
            errors.append(f"BPF ELF gate: failed to parse ELF sections from {elf_path}")
            return errors

        # Check all sections for forbidden names
        for idx, name in sections.items():
            low = name.lower()
            if "ssl_read" in low or "ssl_write" in low:
                errors.append(f"BPF ELF section [{idx}] '{name}' references forbidden SSL_read/SSL_write")
            if low.startswith("uretprobe") and any(k in low for k in ("go_", "golang", "crypto/x509")):
                errors.append(f"BPF ELF section [{idx}] '{name}' is a forbidden Go uretprobe")

        # Parse symbol table and verify Go probes are NEVER in uretprobe sections & zero SSL_read/SSL_write
        saw_go_uprobe = False
        for line in sym_out.splitlines():
            parts = line.split()
            if len(parts) < 8 or not parts[0].endswith(":"):
                continue
            sym_type = parts[3]
            ndx = parts[6]
            sym_name = parts[7]
            sec_name = sections.get(ndx, "")

            if "SSL_read" in sym_name or "SSL_write" in sym_name:
                errors.append(f"BPF ELF symbol '{sym_name}' (section '{sec_name}') references forbidden SSL_read/SSL_write")

            low_sym = sym_name.lower()
            is_go_sym = low_sym.startswith("on_go") or "go_x509" in low_sym or "golang" in low_sym
            if is_go_sym and sym_type == "FUNC":
                if sec_name.lower().startswith("uretprobe"):
                    errors.append(
                        f"BPF ELF Go function '{sym_name}' is illegally placed in uretprobe section '{sec_name}'"
                    )
                elif sec_name == "uprobe":
                    saw_go_uprobe = True

        if not saw_go_uprobe:
            errors.append("BPF ELF gate: expected Go entry-only uprobe `on_go_x509_parse_cert` in section `uprobe`")

        # Raw byte scan of the ELF string tables/sections for accidental SSL_read/SSL_write
        raw_elf = elf_path.read_bytes()
        for forbidden in (b"SSL_read", b"SSL_write"):
            if forbidden in raw_elf:
                errors.append(f"BPF ELF binary contains forbidden string '{forbidden.decode()}'")

        if not errors:
            print(
                f"BPF ELF gate passed ({len(sections)} sections inspected, "
                f"on_go_x509_parse_cert verified in 'uprobe' section, zero SSL_read/SSL_write)."
            )
    finally:
        if tmp_path and tmp_path.exists():
            tmp_path.unlink()

    return errors


def run_version_parity_gate(repo_root: pathlib.Path, git_tag: str) -> list[str]:
    errors: list[str] = []
    expected = git_tag.lstrip("v")

    cargo_txt = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    m_cargo = re.search(r'(?m)^\[package\].*?^version\s*=\s*"([^"]+)"', cargo_txt, re.DOTALL)
    cargo_ver = m_cargo.group(1) if m_cargo else None

    chart_txt = (repo_root / "deploy/helm/tls-xray/Chart.yaml").read_text(encoding="utf-8")
    m_cver = re.search(r'(?m)^version\s*:\s*["\']?([^"\'\s]+)["\']?', chart_txt)
    m_aver = re.search(r'(?m)^appVersion\s*:\s*["\']?([^"\'\s]+)["\']?', chart_txt)
    chart_ver = m_cver.group(1) if m_cver else None
    app_ver = m_aver.group(1) if m_aver else None

    if cargo_ver != expected:
        errors.append(f"Version mismatch: tag '{git_tag}' ({expected}) != Cargo.toml version '{cargo_ver}'")
    if chart_ver != expected:
        errors.append(f"Version mismatch: tag '{git_tag}' ({expected}) != Chart.yaml version '{chart_ver}'")
    if app_ver != expected:
        errors.append(f"Version mismatch: tag '{git_tag}' ({expected}) != Chart.yaml appVersion '{app_ver}'")

    if not errors:
        print(f"Release version parity passed: tag={git_tag} == Cargo.toml={cargo_ver} == Chart.yaml={chart_ver}/{app_ver}.")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="tls-xray static, BPF ELF, and version parity security gates")
    parser.add_argument("--static", action="store_true", help="Run lexer-safe static zero-plaintext & Go uretprobe gate")
    parser.add_argument("--bpf-elf", action="store_true", help="Inspect compiled BPF ELF sections/symbols via readelf")
    parser.add_argument("--bpf-obj", default=None, help="Optional explicit .bpf.o path (default: extract from tls_xray.skel.rs)")
    parser.add_argument("--version-tag", default=None, help="Verify Git tag matches Cargo.toml and Helm Chart.yaml")
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    errors: list[str] = []

    if args.static:
        errs = run_static_gate(repo_root)
        if not errs:
            print("Static zero-plaintext & Go uretprobe gate passed across bpf/ and src/.")
        errors.extend(errs)

    if args.bpf_elf:
        errors.extend(run_bpf_elf_gate(repo_root, args.bpf_obj))

    if args.version_tag:
        errors.extend(run_version_parity_gate(repo_root, args.version_tag))

    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
