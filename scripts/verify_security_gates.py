#!/usr/bin/env python3
"""
Objective zero-plaintext, Go uretprobe-ban, BPF ELF section, and release version-parity gates.

Used identically by `.github/workflows/ci.yml` (x86_64 + aarch64) and `.github/workflows/release.yml`:
  - `--static`:      Lexer-safe comment stripping (with C backslash-newline splicing and `##`
                     token-pasting checks) over ALL `bpf/` and `src/` files.
  - `--bpf-elf`:     Extracts ALL compiled BPF ELFs embedded in `tls_xray.skel.rs` under
                     `CARGO_TARGET_DIR` (default: `target/`) or an explicit `--bpf-obj`, and
                     inspects sections, symbols, and raw strings via `readelf -SW` / `readelf -sW`.
  - `--version-tag`: Verifies Git tag == `Cargo.toml` version == `Chart.yaml` version & appVersion
                     == `deploy/daemonset.yaml` tag == `SECURITY.md` supported version table.
  - `--hygiene`:     Scans all Git-tracked files for CJK characters, personal absolute paths,
                     credential/key patterns, old placeholders, and `docs/site/` XSS/CDN violations.
  - `--self-test`:   Runs built-in positive/negative adversarial regression checks.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys
import tempfile


FORBIDDEN_SSL_API_RE = re.compile(r"\b(SSL_(?:read|write|peek)(?:_ex|_early_data)?)\b")
FORBIDDEN_GNUTLS_API_RE = re.compile(
    r"\b(gnutls_record_(?:recv|send|cork|uncork)[A-Za-z0-9_]*)\b"
)
GNUTLS_IMPORT_IDENT_RE = re.compile(r"(?:on_gnutls_x509_crt_import|gnutls_x509_crt_import)")
GO_URET_SEC_C_RE = re.compile(
    r'SEC\s*\(\s*"(uretprobe[^"]*)"\s*\)([^{;]+)',
    re.DOTALL,
)
GO_BPF_URETPROBE_C_RE = re.compile(
    r"\bBPF_URETPROBE\s*\(\s*([A-Za-z0-9_]+)",
    re.DOTALL,
)
RS_ATTACH_UPROBE_RE = re.compile(r"\.\s*(attach_uprobe(?:_with_opts)?)\s*\(")


def fold_c_line_continuations(src: str) -> str:
    """Apply C translation phase 2: splice backslash-newline continuations."""
    return re.sub(r"\\\r?\n", "", src)


def strip_c_rust_comments(src: str, is_rust: bool) -> str:
    """State-machine comment stripper that preserves string/raw-string/char literals."""
    if not is_rust:
        src = fold_c_line_continuations(src)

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


GO_IDENT_WORD_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:on_go|go_|golang|go(?![A-Za-z0-9_]))[A-Za-z0-9_]*"
)


def _is_go_identifier(text: str) -> bool:
    low = text.lower()
    if "crypto/x509" in low:
        return True
    return bool(GO_IDENT_WORD_RE.search(low))


def _extract_balanced_parens(code: str, open_paren_idx: int) -> str | None:
    """Return text inside matching parentheses starting at `open_paren_idx`."""
    depth = 0
    i = open_paren_idx
    n = len(code)
    in_str = False
    while i < n:
        ch = code[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return code[open_paren_idx + 1 : i]
        i += 1
    return None


def _split_first_arg(arg_list: str) -> str:
    """Return the first top-level comma-separated argument from a Rust call argument list."""
    depth_paren = 0
    depth_brace = 0
    depth_bracket = 0
    in_str = False
    i = 0
    n = len(arg_list)
    while i < n:
        ch = arg_list[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren -= 1
        elif ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace -= 1
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket -= 1
        elif ch == "," and depth_paren == 0 and depth_brace == 0 and depth_bracket == 0:
            return arg_list[:i].strip()
        i += 1
    return arg_list.strip()


def _extract_rust_receiver(code: str, dot_idx: int) -> str:
    """Extract the receiver expression immediately preceding `.attach_uprobe(...)`."""
    i = dot_idx - 1
    while i >= 0 and code[i] not in ";{}=":
        i -= 1
    return code[i + 1 : dot_idx]


def _receiver_targets_go_probe(receiver: str) -> bool:
    return _is_go_identifier(receiver)


def scan_c_source(rel_label: str, raw_text: str) -> list[str]:
    errors: list[str] = []
    code = strip_c_rust_comments(raw_text, is_rust=False)
    # Also scan with C preprocessor token-pasting (`##`) collapsed to defeat `SSL_##read` bypasses.
    pasted = re.sub(r"\s*##\s*", "", code)

    seen_ssl: set[str] = set()
    for view in (code, pasted):
        for m in FORBIDDEN_SSL_API_RE.finditer(view):
            sym = m.group(1)
            if sym not in seen_ssl:
                seen_ssl.add(sym)
                errors.append(f"{rel_label}: forbidden '{sym}' reference in BPF code")
        for m in FORBIDDEN_GNUTLS_API_RE.finditer(view):
            sym = m.group(1)
            if sym not in seen_ssl:
                seen_ssl.add(sym)
                errors.append(f"{rel_label}: forbidden '{sym}' reference in BPF code")

    seen_uret: set[tuple[str, str]] = set()
    for view in (code, pasted):
        for m in GO_URET_SEC_C_RE.finditer(view):
            sec, decl = m.group(1), m.group(2)
            if _is_go_identifier(sec) or _is_go_identifier(decl):
                key = ("sec", sec)
                if key not in seen_uret:
                    seen_uret.add(key)
                    errors.append(
                        f"{rel_label}: forbidden Go uretprobe in SEC(\"{sec}\") declaration"
                    )
            if GNUTLS_IMPORT_IDENT_RE.search(sec) or GNUTLS_IMPORT_IDENT_RE.search(decl):
                key = ("gnutls_import_sec", sec)
                if key not in seen_uret:
                    seen_uret.add(key)
                    errors.append(
                        f"{rel_label}: forbidden GnuTLS x509_crt_import uretprobe in SEC(\"{sec}\")"
                    )

        for m in GO_BPF_URETPROBE_C_RE.finditer(view):
            fn = m.group(1)
            if _is_go_identifier(fn):
                key = ("bpf_uretprobe", fn)
                if key not in seen_uret:
                    seen_uret.add(key)
                    errors.append(
                        f"{rel_label}: forbidden Go BPF_URETPROBE('{fn}')"
                    )
            if GNUTLS_IMPORT_IDENT_RE.search(fn):
                key = ("gnutls_import_uretprobe", fn)
                if key not in seen_uret:
                    seen_uret.add(key)
                    errors.append(
                        f"{rel_label}: forbidden GnuTLS x509_crt_import BPF_URETPROBE('{fn}')"
                    )

    return errors


def scan_rust_source(rel_label: str, raw_text: str) -> list[str]:
    errors: list[str] = []
    code = strip_c_rust_comments(raw_text, is_rust=True)

    for m in FORBIDDEN_SSL_API_RE.finditer(code):
        errors.append(f"{rel_label}: forbidden '{m.group(1)}' reference in Rust source")
    for m in FORBIDDEN_GNUTLS_API_RE.finditer(code):
        errors.append(f"{rel_label}: forbidden '{m.group(1)}' reference in Rust source")

    for m in RS_ATTACH_UPROBE_RE.finditer(code):
        method = m.group(1)
        receiver = _extract_rust_receiver(code, m.start())
        is_go = _receiver_targets_go_probe(receiver)
        is_gnutls_import = bool(GNUTLS_IMPORT_IDENT_RE.search(receiver))
        if not is_go and not is_gnutls_import:
            continue
        label = "Go probe" if is_go else "GnuTLS x509_crt_import probe"
        open_paren = m.end() - 1
        arg_list = _extract_balanced_parens(code, open_paren)
        if arg_list is None:
            errors.append(f"{rel_label}: unclosed '{method}(' call on {label}")
            continue

        if method == "attach_uprobe":
            first_arg = _split_first_arg(arg_list)
            if first_arg != "false":
                errors.append(
                    f"{rel_label}: {label} `{method}` must pass literal `false` as retprobe flag (found `{first_arg}`)"
                )
        else:
            # Fail closed on attach_uprobe_with_opts unless literal `retprobe: false` is explicit
            # and no `retprobe: <non-false>` appears.
            retprobe_vals = re.findall(r"\bretprobe\s*:\s*([^,}\s]+)", arg_list)
            if not retprobe_vals or any(v != "false" for v in retprobe_vals):
                errors.append(
                    f"{rel_label}: {label} `{method}` must explicitly set literal `retprobe: false`"
                )

    return errors


def run_static_gate(repo_root: pathlib.Path) -> list[str]:
    errors: list[str] = []

    bpf_dir = repo_root / "bpf"
    src_dir = repo_root / "src"
    bpf_files = sorted(
        p for p in bpf_dir.rglob("*") if p.is_file() and p.suffix in (".c", ".h")
    ) if bpf_dir.is_dir() else []
    src_files = sorted(
        p for p in src_dir.rglob("*.rs") if p.is_file()
    ) if src_dir.is_dir() else []

    if not bpf_files or not src_files:
        errors.append("Static gate misconfigured: expected bpf/* and src/**/*.rs files")
        return errors

    for p in bpf_files:
        errors.extend(scan_c_source(str(p.relative_to(repo_root)), p.read_text(encoding="utf-8")))

    for p in src_files:
        errors.extend(scan_rust_source(str(p.relative_to(repo_root)), p.read_text(encoding="utf-8")))

    return errors


def resolve_cargo_target_dir(
    repo_root: pathlib.Path, env: dict[str, str] | None = None
) -> pathlib.Path:
    env_map = os.environ if env is None else env
    override = env_map.get("CARGO_TARGET_DIR", "").strip()
    if override:
        p = pathlib.Path(override)
        return p if p.is_absolute() else (repo_root / p)
    return repo_root / "target"


def discover_bpf_skel_candidates(
    repo_root: pathlib.Path, env: dict[str, str] | None = None
) -> list[pathlib.Path]:
    target_dir = resolve_cargo_target_dir(repo_root, env=env)
    if not target_dir.is_dir():
        return []
    return sorted(
        (p for p in target_dir.rglob("tls_xray.skel.rs") if p.is_file()),
        key=lambda p: str(p),
    )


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


def inspect_single_bpf_elf(elf_path: pathlib.Path, label: str) -> tuple[list[str], int]:
    errors: list[str] = []

    sec_out = subprocess.check_output(
        ["readelf", "-SW", str(elf_path)], text=True, stderr=subprocess.DEVNULL
    )
    sym_out = subprocess.check_output(
        ["readelf", "-sW", str(elf_path)], text=True, stderr=subprocess.DEVNULL
    )

    sections: dict[str, str] = {}
    for line in sec_out.splitlines():
        m = re.match(r"^\s*\[\s*(\d+)\]\s+(\S+)", line)
        if m:
            sections[m.group(1)] = m.group(2)

    if not sections:
        errors.append(f"BPF ELF gate ({label}): failed to parse ELF sections from {elf_path}")
        return errors, 0

    for idx, name in sections.items():
        low = name.lower()
        if any(
            tok in low
            for tok in (
                "ssl_read",
                "ssl_write",
                "ssl_peek",
                "gnutls_record_recv",
                "gnutls_record_send",
                "gnutls_record_cork",
                "gnutls_record_uncork",
            )
        ):
            errors.append(
                f"BPF ELF ({label}) section [{idx}] '{name}' references forbidden plaintext TLS API"
            )
        if low.startswith("uretprobe") and _is_go_identifier(name):
            errors.append(
                f"BPF ELF ({label}) section [{idx}] '{name}' is a forbidden Go uretprobe"
            )
        if low.startswith("uretprobe") and GNUTLS_IMPORT_IDENT_RE.search(low):
            errors.append(
                f"BPF ELF ({label}) section [{idx}] '{name}' is a forbidden GnuTLS x509_crt_import uretprobe"
            )

    saw_go_uprobe = False
    saw_gnutls_import_uprobe = False
    for line in sym_out.splitlines():
        parts = line.split()
        if len(parts) < 8 or not parts[0].endswith(":"):
            continue
        sym_type = parts[3]
        ndx = parts[6]
        sym_name = parts[7]
        sec_name = sections.get(ndx, "")

        if any(tok in sym_name for tok in ("SSL_read", "SSL_write", "SSL_peek")) or FORBIDDEN_GNUTLS_API_RE.search(sym_name):
            errors.append(
                f"BPF ELF ({label}) symbol '{sym_name}' (section '{sec_name}') references forbidden plaintext TLS API"
            )

        is_go_sym = _is_go_identifier(sym_name)
        if is_go_sym and sym_type == "FUNC":
            if sec_name.lower().startswith("uretprobe"):
                errors.append(
                    f"BPF ELF ({label}) Go function '{sym_name}' is illegally placed in uretprobe section '{sec_name}'"
                )
            elif sec_name == "uprobe":
                saw_go_uprobe = True

        if sym_name == "on_gnutls_x509_crt_import" and sym_type == "FUNC":
            if sec_name.lower().startswith("uretprobe"):
                errors.append(
                    f"BPF ELF ({label}) GnuTLS function '{sym_name}' is illegally placed in uretprobe section '{sec_name}'"
                )
            elif sec_name == "uprobe":
                saw_gnutls_import_uprobe = True

    if not saw_go_uprobe:
        errors.append(
            f"BPF ELF gate ({label}): expected Go entry-only uprobe `on_go_x509_parse_cert` in section `uprobe`"
        )
    if not saw_gnutls_import_uprobe:
        errors.append(
            f"BPF ELF gate ({label}): expected GnuTLS entry-only uprobe `on_gnutls_x509_crt_import` in section `uprobe`"
        )

    raw_elf = elf_path.read_bytes()
    for forbidden in (
        b"SSL_read",
        b"SSL_write",
        b"SSL_peek",
        b"gnutls_record_recv",
        b"gnutls_record_send",
        b"gnutls_record_cork",
        b"gnutls_record_uncork",
    ):
        if forbidden in raw_elf:
            errors.append(
                f"BPF ELF ({label}) binary contains forbidden string '{forbidden.decode()}'"
            )

    return errors, len(sections)


def run_bpf_elf_gate(repo_root: pathlib.Path, explicit_obj: str | None) -> list[str]:
    errors: list[str] = []

    if explicit_obj:
        elf_path = pathlib.Path(explicit_obj)
        errs, sec_cnt = inspect_single_bpf_elf(elf_path, str(elf_path))
        errors.extend(errs)
        if not errs:
            print(
                f"BPF ELF gate passed for {elf_path} ({sec_cnt} sections inspected, "
                f"on_go_x509_parse_cert & on_gnutls_x509_crt_import verified in 'uprobe' section, "
                f"zero SSL/GnuTLS plaintext record hooks)."
            )
        return errors

    target_dir = resolve_cargo_target_dir(repo_root)
    candidates = discover_bpf_skel_candidates(repo_root)
    if not candidates:
        return [
            f"BPF ELF gate: no compiled tls_xray.skel.rs found under {target_dir} (run cargo build first)"
        ]

    total_sections = 0
    for skel_path in candidates:
        tmp_path: pathlib.Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix="tls_xray_gate_", suffix=".bpf.o")
            os.close(fd)
            tmp_path = pathlib.Path(tmp_name)
            extract_bpf_elf_from_skel(skel_path, tmp_path)
            errs, sec_cnt = inspect_single_bpf_elf(tmp_path, str(skel_path))
            total_sections += sec_cnt
            errors.extend(errs)
        except Exception as exc:
            errors.append(f"BPF ELF gate ({skel_path}): {exc}")
        finally:
            if tmp_path and tmp_path.exists():
                tmp_path.unlink()

    if not errors:
        print(
            f"BPF ELF gate passed across {len(candidates)} skeleton(s) under {target_dir} "
            f"({total_sections} total sections inspected, on_go_x509_parse_cert & "
            f"on_gnutls_x509_crt_import verified in 'uprobe', zero SSL/GnuTLS plaintext record hooks)."
        )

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

    ds_txt = (repo_root / "deploy/daemonset.yaml").read_text(encoding="utf-8")
    m_ds = re.search(r"(?m)^\s*image\s*:\s*\S+:(v[^\s\"']+)", ds_txt)
    ds_tag = m_ds.group(1) if m_ds else None
    expected_tag = f"v{expected}"

    sec_txt = (repo_root / "SECURITY.md").read_text(encoding="utf-8")
    ver_parts = expected.split(".")
    minor_branch = f"{ver_parts[0]}.{ver_parts[1]}.x" if len(ver_parts) >= 2 else f"{expected}.x"
    sec_yes_ok = bool(
        re.search(rf"(?m)^\|\s*`{re.escape(minor_branch)}`\s*\|\s*Yes\s*\|", sec_txt)
    )
    sec_no_ok = bool(
        re.search(rf"(?m)^\|\s*`<\s*{re.escape(expected)}`\s*\|\s*No\s*\|", sec_txt)
    )

    if cargo_ver != expected:
        errors.append(f"Version mismatch: tag '{git_tag}' ({expected}) != Cargo.toml version '{cargo_ver}'")
    if chart_ver != expected:
        errors.append(f"Version mismatch: tag '{git_tag}' ({expected}) != Chart.yaml version '{chart_ver}'")
    if app_ver != expected:
        errors.append(f"Version mismatch: tag '{git_tag}' ({expected}) != Chart.yaml appVersion '{app_ver}'")
    if ds_tag != expected_tag:
        errors.append(f"Version mismatch: tag '{git_tag}' ({expected_tag}) != deploy/daemonset.yaml image tag '{ds_tag}'")
    if not sec_yes_ok or not sec_no_ok:
        errors.append(
            f"Version mismatch: SECURITY.md supported versions table missing `{minor_branch}` (Yes) / `< {expected}` (No)"
        )

    if not errors:
        print(
            f"Release version parity passed: tag={git_tag} == Cargo.toml={cargo_ver} == "
            f"Chart.yaml={chart_ver}/{app_ver} == daemonset.yaml={ds_tag} == SECURITY.md={minor_branch}."
        )
    return errors


CJK_CHAR_RE = re.compile(r"[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uff00-\uffef]")
PERSONAL_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[/\\](?:Users|my_work)[/\\][^\s\"'<>`]+|/(?:Users|home)/[A-Za-z0-9._-]+/[^\s\"'<>`]*|/mnt/[c-z]/(?:Users|my_work)/[^\s\"'<>`]*)"
)
OLD_PLACEHOLDER_RE = re.compile(
    r"(?:\byour-org/tls-xray\b|\bYOUR_ORG\b|\bREPLACE_ME_TOKEN\b|\bTODO_PLACEHOLDER\b)"
)
SECRET_KEY_HDR_RE = re.compile(
    r"-----BEGIN\s+(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE" + r" KEY-----"
)
SECRET_TOKEN_RE = re.compile(
    r"(?:\bgh" + r"[po]_[A-Za-z0-9]{20,}\b|\bgithub_" + r"pat_[A-Za-z0-9_]{20,}\b|\bAK" + r"IA[0-9A-Z]{16}\b)"
)
SITE_XSS_RE = re.compile(
    r"(?:\.\s*(?:innerHTML|outerHTML)\b|\binsertAdjacentHTML\s*\(|\bdocument\s*\.\s*write\s*\(|\beval\s*\(|\bnew\s+Function\s*\()"
)
SITE_INLINE_HANDLER_RE = re.compile(
    r"(?i)<[^>]+\bon(?:click|load|error|mouseover|focus|blur|input|change|submit|keydown|keyup)\s*="
)
SITE_UNSAFE_INLINE_RE = re.compile(r"(?i)'unsafe-inline'")
SITE_EXTERNAL_ASSET_RE = re.compile(
    r"(?i)(?:<script[^>]+src\s*=\s*[\"']https?://|<link[^>]+href\s*=\s*[\"']https?://|url\(\s*[\"']?https?://|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|fonts\.googleapis\.com|fonts\.gstatic\.com|ajax\.googleapis\.com|code\.jquery\.com)"
)
SITE_HREF_RE = re.compile(r'(?i)<a\b[^>]*\bhref\s*=\s*"(https?://[^"]+)"')


def scan_hygiene_text(rel_label: str, text: str) -> list[str]:
    errors: list[str] = []
    norm_label = rel_label.replace("\\", "/")

    # Skip self-test regex fixture patterns inside this gate script itself when checking
    # personal-path/placeholder literals, while still enforcing CJK & real secret checks.
    is_gate_script = norm_label == "scripts/verify_security_gates.py"

    if CJK_CHAR_RE.search(text):
        errors.append(f"{norm_label}: contains CJK/non-English characters")

    if SECRET_KEY_HDR_RE.search(text):
        errors.append(f"{norm_label}: contains private key header material")

    if SECRET_TOKEN_RE.search(text):
        errors.append(f"{norm_label}: contains hardcoded credential/token pattern")

    if not is_gate_script:
        if PERSONAL_PATH_RE.search(text):
            errors.append(f"{norm_label}: contains personal/machine-specific absolute path")
        if OLD_PLACEHOLDER_RE.search(text):
            errors.append(f"{norm_label}: contains forbidden legacy placeholder")

    if norm_label.startswith("docs/site/"):
        if SITE_XSS_RE.search(text):
            errors.append(f"{norm_label}: forbidden DOM XSS sink (innerHTML/insertAdjacentHTML/eval)")
        if SITE_UNSAFE_INLINE_RE.search(text):
            errors.append(f"{norm_label}: forbidden 'unsafe-inline' in CSP")
        if norm_label.endswith(".html") and SITE_INLINE_HANDLER_RE.search(text):
            errors.append(f"{norm_label}: forbidden inline HTML event handler")
        if SITE_EXTERNAL_ASSET_RE.search(text):
            errors.append(f"{norm_label}: forbidden external script/stylesheet/CDN asset")
        if norm_label.endswith(".html"):
            for m in SITE_HREF_RE.finditer(text):
                url = m.group(1)
                if not url.startswith("https://github.com/ionix-labs/tls-xray"):
                    errors.append(f"{norm_label}: unexpected external link '{url}'")

    return errors


def run_hygiene_gate(repo_root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    try:
        tracked = subprocess.check_output(
            ["git", "-C", str(repo_root), "ls-files"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).splitlines()
    except Exception:
        tracked = [
            str(p.relative_to(repo_root)).replace("\\", "/")
            for p in sorted(repo_root.rglob("*"))
            if p.is_file() and ".git" not in p.parts and "target" not in p.parts
        ]

    if not tracked:
        return ["Hygiene gate: no tracked files discovered"]

    scanned = 0
    for rel in tracked:
        p = repo_root / rel
        if not p.is_file():
            continue
        raw = p.read_bytes()
        if b"\x00" in raw:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"{rel}: non-UTF-8 text file")
            continue
        scanned += 1
        errors.extend(scan_hygiene_text(rel, text))

    if not errors:
        print(
            f"Open-source hygiene gate passed across {scanned} Git-tracked files "
            f"(zero CJK, zero secrets, zero personal paths, zero legacy placeholders, zero docs/site XSS/CDN)."
        )
    return errors


def run_self_test() -> list[str]:
    errors: list[str] = []

    def expect_reject(name: str, errs: list[str]) -> None:
        if not errs:
            errors.append(f"self-test FAILED: expected rejection for `{name}`")

    def expect_pass(name: str, errs: list[str]) -> None:
        if errs:
            errors.append(f"self-test FAILED: unexpected rejection for `{name}`: {errs}")

    # 1. Plaintext OpenSSL & GnuTLS API variants (C & Rust)
    for api in (
        "SSL_read",
        "SSL_write",
        "SSL_read_ex",
        "SSL_write_ex",
        "SSL_peek",
        "SSL_peek_ex",
        "SSL_read_early_data",
        "SSL_write_early_data",
        "gnutls_record_recv",
        "gnutls_record_send",
        "gnutls_record_send2",
        "gnutls_record_recv_seq",
        "gnutls_record_recv_packet",
        "gnutls_record_cork",
        "gnutls_record_uncork",
    ):
        expect_reject(f"C {api}", scan_c_source("test.c", f'SEC("uprobe/{api}") int hook(void) {{ return 0; }}'))
        expect_reject(f"Rust {api}", scan_rust_source("test.rs", f'const SYM: &str = "{api}";'))

    # 2. C backslash-newline continuation & preprocessor token-pasting bypass attempts
    expect_reject("C line continuation SSL_\\nread", scan_c_source("cont.c", "int f() { return SSL_\\\nread(0); }"))
    expect_reject("C CRLF continuation SSL_\\r\\nwrite_ex", scan_c_source("cont2.c", "int f() { return SSL_\\\r\nwrite_ex(0); }"))
    expect_reject("C token paste SSL_##read", scan_c_source("paste1.c", "#define H(x) SSL_##read\n"))
    expect_reject("C token paste SSL_ ## write", scan_c_source("paste2.c", "#define H(x) SSL_ ## write\n"))
    expect_reject("C token paste SSL_##peek", scan_c_source("paste3.c", "#define H(x) SSL_##peek\n"))
    expect_reject("C line continuation gnutls_record_\\nrecv", scan_c_source("gcont.c", "int f() { return gnutls_record_\\\nrecv(0); }"))
    expect_reject("C token paste gnutls_record_##send", scan_c_source("gpaste.c", "#define G(x) gnutls_record_##send\n"))
    expect_reject(
        "C GnuTLS import uretprobe SEC",
        scan_c_source("guret.c", 'SEC("uretprobe") int BPF_KRETPROBE(on_gnutls_x509_crt_import, int ret) { return 0; }'),
    )
    expect_reject(
        "Rust GnuTLS import attach_uprobe(true)",
        scan_rust_source("rguret.rs", "progs.on_gnutls_x509_crt_import.attach_uprobe(true, -1, p, off);"),
    )
    expect_pass(
        "Rust valid GnuTLS import attach_uprobe(false)",
        scan_rust_source("rgok.rs", "progs.on_gnutls_x509_crt_import.attach_uprobe(false, -1, p, off);"),
    )

    # 3. Legitimate comments mentioning SSL_read / SSL_write must still pass
    expect_pass(
        "C/Rust comments only",
        scan_c_source("doc.c", "// Zero hooks on SSL_read / SSL_write / SSL_peek_ex\n/* SSL_read_early_data */\nint ok() { return 0; }")
        + scan_rust_source("doc.rs", "// Never hook SSL_read_ex or SSL_peek\nfn ok() {}"),
    )

    # 4. Go uretprobe C variants (BPF_URETPROBE, BPF_##URETPROBE, static __noinline, SEC("uretprobe/..."))
    expect_reject(
        "C BPF_URETPROBE(on_go_x509)",
        scan_c_source("go1.c", "int BPF_URETPROBE(on_go_x509_parse_cert, int ret) { return 0; }"),
    )
    expect_reject(
        "C token paste BPF_##URETPROBE(on_go_x509)",
        scan_c_source("go_paste1.c", "#define MK(f) BPF_##URETPROBE(on_go_x509_parse_cert, int ret)\n"),
    )
    expect_reject(
        "C spaced token paste BPF_ ## URETPROBE(on_go_x509)",
        scan_c_source("go_paste2.c", "int BPF_ ## URETPROBE(on_go_x509_parse_cert, int ret) { return 0; }"),
    )
    expect_reject(
        "C BPF_URETPROBE(go_custom_parse)",
        scan_c_source("go_custom.c", "int BPF_URETPROBE(go_custom_parse, int ret) { return 0; }"),
    )
    expect_reject(
        "Rust go_custom_parse attach_uprobe(true)",
        scan_rust_source("r_go_custom.rs", "progs.go_custom_parse.attach_uprobe(true, -1, p, off);"),
    )
    expect_reject(
        "C static __noinline SEC(uretprobe)",
        scan_c_source(
            "go2.c",
            'SEC("uretprobe/crypto/x509.ParseCertificate")\nstatic __noinline int BPF_KRETPROBE(on_go_parse, int ret) { return 0; }',
        ),
    )
    expect_pass(
        "C non-Go uretprobe with algo_id parameter (no substring false positive)",
        scan_c_source(
            "algo_ok.c",
            'SEC("uretprobe")\nint BPF_KRETPROBE(on_ssl_cipher_exit, int algo_id) { return algo_id; }',
        ),
    )
    expect_pass(
        "C valid Go entry uprobe",
        scan_c_source("go_ok.c", 'SEC("uprobe")\nint on_go_x509_parse_cert(struct pt_regs *ctx) { return 0; }'),
    )
    expect_pass(
        "C valid OpenSSL uretprobe",
        scan_c_source("ssl_ok.c", 'SEC("uretprobe")\nint BPF_KRETPROBE(on_d2i_x509_exit, void *ret) { return 0; }'),
    )

    # 5. Rust multi-line / single-line / variable Go attach_uprobe variants
    expect_reject(
        "Rust single-line attach_uprobe(true)",
        scan_rust_source("r1.rs", "progs.on_go_x509_parse_cert.attach_uprobe(true, -1, p, off);"),
    )
    expect_reject(
        "Rust multi-line attach_uprobe(true)",
        scan_rust_source(
            "r2.rs",
            "let _ = progs\n    .on_go_x509_parse_cert\n    .attach_uprobe(true, -1, p, go_off as usize);",
        ),
    )
    expect_reject(
        "Rust variable retprobe flag on Go",
        scan_rust_source(
            "r3.rs",
            "let is_ret = true;\nlet _ = progs\n    .on_go_x509_parse_cert\n    .attach_uprobe(is_ret, -1, p, go_off as usize);",
        ),
    )
    expect_reject(
        "Rust attach_uprobe_with_opts retprobe: true",
        scan_rust_source(
            "r4.rs",
            "progs.on_go_x509_parse_cert.attach_uprobe_with_opts(-1, p, off, UprobeOpts { retprobe: true, ..Default::default() });",
        ),
    )
    expect_reject(
        "Rust attach_uprobe_with_opts variable opts",
        scan_rust_source(
            "r5.rs",
            "progs.on_go_x509_parse_cert.attach_uprobe_with_opts(-1, p, off, custom_opts);",
        ),
    )
    expect_pass(
        "Rust valid multi-line Go attach_uprobe(false)",
        scan_rust_source(
            "r_ok.rs",
            "if let Ok(l) = progs\n    .on_go_x509_parse_cert\n    .attach_uprobe(false, -1, p, go_off as usize)\n{}",
        ),
    )
    expect_pass(
        "Rust valid OpenSSL attach_uprobe(true)",
        scan_rust_source("r_ssl.rs", "progs.on_d2i_x509_exit.attach_uprobe(true, -1, p, off);"),
    )

    # 6. CARGO_TARGET_DIR resolution & multi-skeleton discovery
    with tempfile.TemporaryDirectory(prefix="tls_xray_selftest_") as tmpdir:
        tmp_root = pathlib.Path(tmpdir)
        custom_target = tmp_root / "custom-target"
        skel_a = custom_target / "debug/build/tls-xray-aaa/out/tls_xray.skel.rs"
        skel_b = custom_target / "release/build/tls-xray-bbb/out/tls_xray.skel.rs"
        skel_a.parent.mkdir(parents=True, exist_ok=True)
        skel_b.parent.mkdir(parents=True, exist_ok=True)
        skel_a.write_text("const DATA: &[u8] = &[];", encoding="utf-8")
        skel_b.write_text("const DATA: &[u8] = &[];", encoding="utf-8")

        found = discover_bpf_skel_candidates(tmp_root, env={"CARGO_TARGET_DIR": str(custom_target)})
        if len(found) != 2 or skel_a not in found or skel_b not in found:
            errors.append(
                f"self-test FAILED: expected 2 skels under CARGO_TARGET_DIR, got {found}"
            )

        found_rel = discover_bpf_skel_candidates(tmp_root, env={"CARGO_TARGET_DIR": "custom-target"})
        if len(found_rel) != 2:
            errors.append(
                f"self-test FAILED: relative CARGO_TARGET_DIR resolution failed, got {found_rel}"
            )

    # 7. Hygiene gate red-team tests (CJK, personal paths, secrets, placeholders, docs/site XSS/CDN)
    expect_reject("Hygiene CJK char", scan_hygiene_text("README.md", "hello \u4e2d\u6587 world"))
    expect_reject("Hygiene Win path", scan_hygiene_text("README.md", "path C:\\Users\\alice\\repo"))
    expect_reject("Hygiene Unix home", scan_hygiene_text("README.md", "path /home/alice/work"))
    expect_reject("Hygiene WSL path", scan_hygiene_text("README.md", "path /mnt/e/my_work/repo"))
    expect_reject(
        "Hygiene private key",
        scan_hygiene_text("doc.md", "-----BEGIN EC PRIVATE" + " KEY-----\n"),
    )
    expect_reject(
        "Hygiene token",
        scan_hygiene_text("doc.md", "token = gh" + "p_1234567890abcdef1234567890"),
    )
    expect_reject("Hygiene placeholder", scan_hygiene_text("README.md", "https://github.com/your-org/tls-xray"))
    expect_reject("Hygiene site innerHTML", scan_hygiene_text("docs/site/app.js", "el.innerHTML = x;"))
    expect_reject("Hygiene site insertAdjacentHTML", scan_hygiene_text("docs/site/app.js", "el.insertAdjacentHTML('beforeend', x);"))
    expect_reject("Hygiene site inline onclick", scan_hygiene_text("docs/site/index.html", '<button onclick="run()">x</button>'))
    expect_reject("Hygiene site unsafe-inline CSP", scan_hygiene_text("docs/site/index.html", "script-src 'self' 'unsafe-inline'"))
    expect_reject("Hygiene site external CDN script", scan_hygiene_text("docs/site/index.html", '<script src="https://cdn.jsdelivr.net/npm/x"></script>'))
    expect_reject("Hygiene site unexpected external link", scan_hygiene_text("docs/site/index.html", '<a href="https://evil.example/x">x</a>'))
    expect_pass(
        "Hygiene clean docs/site",
        scan_hygiene_text(
            "docs/site/index.html",
            '<a href="https://github.com/ionix-labs/tls-xray">repo</a><script src="./app.js"></script>',
        )
        + scan_hygiene_text("docs/site/app.js", "const el = document.createElement('div'); el.textContent = 'ok';"),
    )

    # 8. No-argument invocation must fail closed (non-zero exit)
    proc = subprocess.run(
        [sys.executable, str(pathlib.Path(__file__).resolve())],
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        errors.append("self-test FAILED: no-argument invocation exited 0 (fail-open)")

    if not errors:
        print(
            "Security gate self-test passed (SSL/GnuTLS record APIs, C line continuation, "
            "C ## token pasting, BPF_URETPROBE, static __noinline, Rust multi-line/var Go & GnuTLS uprobe, "
            "CARGO_TARGET_DIR multi-skel discovery, open-source hygiene/XSS/CDN red-team checks, "
            "and fail-closed no-arg exit)."
        )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="tls-xray static, BPF ELF, version parity, and self-test security gates"
    )
    parser.add_argument(
        "--static",
        action="store_true",
        help="Run lexer-safe static zero-plaintext & Go uretprobe gate",
    )
    parser.add_argument(
        "--bpf-elf",
        action="store_true",
        help="Inspect compiled BPF ELF sections/symbols via readelf",
    )
    parser.add_argument(
        "--bpf-obj",
        default=None,
        help="Optional explicit .bpf.o path (default: extract all tls_xray.skel.rs under CARGO_TARGET_DIR)",
    )
    parser.add_argument(
        "--version-tag",
        default=None,
        help="Verify Git tag matches Cargo.toml, Helm Chart.yaml, daemonset.yaml, and SECURITY.md",
    )
    parser.add_argument(
        "--hygiene",
        action="store_true",
        help="Run international open-source hygiene & docs/site XSS/CDN gate across all git-tracked files",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in adversarial positive/negative regression self-tests",
    )
    args = parser.parse_args()

    if not (args.static or args.bpf_elf or args.version_tag or args.hygiene or args.self_test):
        parser.error(
            "at least one gate flag (--static, --bpf-elf, --version-tag, --hygiene, or --self-test) is required"
        )

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    errors: list[str] = []

    if args.self_test:
        errors.extend(run_self_test())

    if args.static:
        errs = run_static_gate(repo_root)
        if not errs:
            print("Static zero-plaintext & Go uretprobe gate passed across bpf/ and src/.")
        errors.extend(errs)

    if args.hygiene:
        errors.extend(run_hygiene_gate(repo_root))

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
