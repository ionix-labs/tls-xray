#!/usr/bin/env python3
"""
Objective zero-plaintext, Go/GnuTLS uretprobe allowlist, BPF ELF section, and release version-parity gates.

Used identically by `.github/workflows/ci.yml` (x86_64 + aarch64) and `.github/workflows/release.yml`:
  - `--static`:      Lexer-safe comment stripping + anti-obfuscation normalization (C line splicing,
                     adjacent string folding, hex/octal escapes, token-paste macro expansion; Rust
                     string continuation/hex/unicode escapes, `concat!` expansion) + strict Rust
                     `attach_uprobe` / `attach_uprobe_with_opts` (method & UFCS) retprobe allowlist
                     over ALL `bpf/` and `src/` files.
  - `--bpf-elf`:     Extracts ALL compiled BPF ELFs embedded in `tls_xray.skel.rs` under
                     `CARGO_TARGET_DIR` (default: `target/`) or an explicit `--bpf-obj`, and
                     enforces an exact allowlist over ALL `uretprobe*` sections/functions plus
                     zero plaintext TLS record hooks via `readelf -SW` / `readelf -sW`.
  - `--version-tag`: Verifies Git tag == `Cargo.toml` version == `Chart.yaml` version & appVersion
                     == `deploy/daemonset.yaml` tag == `SECURITY.md` supported version table
                     == `docs/site/index.html` version & quickstart image tag.
  - `--hygiene`:     Scans all Git-tracked files (or workspace files when `.git` is absent) for CJK
                     characters, personal absolute paths, credential/key patterns, test hostnames,
                     old placeholders, and strict HTMLParser/JS `docs/site/` XSS/CDN/CSP checks.
  - `--self-test`:   Runs built-in positive/negative adversarial regression checks.
"""

from __future__ import annotations

import argparse
from html.parser import HTMLParser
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

# Exact audited allowlist of legitimate Layer-2 uretprobe functions in `bpf/tls_xray.bpf.c`.
# Go (`on_go_x509_parse_cert`) and GnuTLS import (`on_gnutls_x509_crt_import`) are strictly
# entry-only uprobes and MUST NEVER appear here.
ALLOWED_BPF_URETPROBE_FUNCS = frozenset(
    {
        "on_ssl_handshake_exit",
        "on_d2i_x509_exit",
        "on_i2d_x509_exit",
        "on_x509_verify_exit",
        "on_gnutls_handshake_exit",
        "on_gnutls_vfy_exit",
    }
)

GO_URET_SEC_C_RE = re.compile(
    r'SEC\s*\(\s*"(uretprobe[^"]*)"\s*\)([^{;]+)',
    re.DOTALL,
)
GO_BPF_URETPROBE_C_RE = re.compile(
    r"\bBPF_URETPROBE\s*\(\s*([A-Za-z0-9_]+)",
    re.DOTALL,
)
RS_ATTACH_UPROBE_IDENT_RE = re.compile(r"\b(attach_uprobe(?:_with_opts)?)\b")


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


def _decode_c_string_body(body: str) -> str:
    """Decode C hex (\\xNN) and octal (\\NNN) escape sequences inside a string literal body."""
    out: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        if body[i] == "\\" and i + 1 < n:
            nxt = body[i + 1]
            if nxt == "x":
                j = i + 2
                while j < n and j < i + 4 and body[j] in "0123456789abcdefABCDEF":
                    j += 1
                if j > i + 2:
                    val = int(body[i + 2 : j], 16)
                    out.append(chr(val) if 32 <= val <= 126 else " ")
                    i = j
                    continue
            if nxt in "01234567":
                j = i + 1
                while j < n and j < i + 4 and body[j] in "01234567":
                    j += 1
                val = int(body[i + 1 : j], 8)
                out.append(chr(val) if 32 <= val <= 126 else " ")
                i = j
                continue
            out.append(body[i : i + 2])
            i += 2
            continue
        out.append(body[i])
        i += 1
    return "".join(out)


def _decode_rust_string_body(body: str) -> str:
    """Fold Rust string backslash-newline continuations and decode \\xNN and \\u{...} escapes."""
    body = re.sub(r"\\\r?\n[ \t]*", "", body)
    out: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        if body[i] == "\\" and i + 1 < n:
            nxt = body[i + 1]
            if nxt == "x" and i + 3 < n:
                hx = body[i + 2 : i + 4]
                if all(c in "0123456789abcdefABCDEF" for c in hx):
                    val = int(hx, 16)
                    out.append(chr(val) if 32 <= val <= 126 else " ")
                    i += 4
                    continue
            if nxt == "u" and i + 2 < n and body[i + 2] == "{":
                end = body.find("}", i + 3)
                if end != -1 and end - (i + 3) <= 8:
                    hx = body[i + 3 : end].replace("_", "")
                    if hx and all(c in "0123456789abcdefABCDEF" for c in hx):
                        val = int(hx, 16)
                        out.append(chr(val) if 32 <= val <= 126 else " ")
                        i = end + 1
                        continue
            out.append(body[i : i + 2])
            i += 2
            continue
        out.append(body[i])
        i += 1
    return "".join(out)


DOUBLE_QUOTED_STR_RE = re.compile(r'"((?:\\.|[^"\\])*)"', re.DOTALL)


def _fold_c_adjacent_strings(text: str) -> str:
    folded = text
    for _ in range(16):
        nxt = re.sub(r'"\s*"', "", folded)
        if nxt == folded:
            break
        folded = nxt
    return folded


def _replace_c_object_macros(text: str, obj_macros: dict[str, str]) -> str:
    """Substitute object-like C macros outside double-quoted string literals."""
    if not obj_macros:
        return text
    pat = re.compile(
        r'"(?:\\.|[^"\\])*"|\b('
        + "|".join(re.escape(k) for k in sorted(obj_macros.keys(), key=len, reverse=True))
        + r")\b"
    )

    def _sub(m: re.Match[str]) -> str:
        ident = m.group(1)
        if ident is None:
            return m.group(0)
        return obj_macros[ident]

    return pat.sub(_sub, text)


def _expand_c_func_macros_once(
    text: str, func_macros: dict[str, tuple[list[str], str]]
) -> tuple[str, bool]:
    """Expand one pass of function-like C macro invocations (skipping string literals)."""
    if not func_macros:
        return text, False
    out: list[str] = []
    i = 0
    n = len(text)
    changed = False
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            out.append(text[i:j])
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            ident = text[i:j]
            if ident in func_macros:
                k = j
                while k < n and text[k] in " \t":
                    k += 1
                if k < n and text[k] == "(":
                    arg_str = _extract_balanced_delim(text, k, "(", ")")
                    if arg_str is not None:
                        params, body = func_macros[ident]
                        args = _split_top_level_args(arg_str)
                        if len(args) == len(params):
                            inst = body
                            for pname, aval in zip(params, args):
                                inst = re.sub(
                                    rf"\b{re.escape(pname)}\b",
                                    lambda _m, v=aval.strip(): v,
                                    inst,
                                )
                            inst = re.sub(r"\s*##\s*", "", inst)
                            inst = _fold_c_adjacent_strings(inst)
                            out.append(inst)
                            i = k + len(arg_str) + 2
                            changed = True
                            continue
            out.append(ident)
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out), changed


def normalize_c_code(code: str) -> list[str]:
    """Return anti-obfuscation normalized C views: decoded escapes, folded adjacent strings,
    collapsed `##`, and multi-level expanded object-like & function-like C macros."""
    decoded = DOUBLE_QUOTED_STR_RE.sub(
        lambda m: '"' + _decode_c_string_body(m.group(1)) + '"', code
    )
    folded = _fold_c_adjacent_strings(decoded)
    pasted = re.sub(r"\s*##\s*", "", folded)

    # Parse single-line function-like (`#define M(a,b) ...`) and object-like (`#define M ...`) macros.
    func_macros: dict[str, tuple[list[str], str]] = {}
    obj_macros: dict[str, str] = {}
    for line in folded.splitlines():
        mf = re.match(
            r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)[ \t]*([^\n]*)$",
            line,
        )
        if mf:
            mname = mf.group(1)
            params = [p.strip() for p in mf.group(2).split(",") if p.strip()]
            body = mf.group(3).strip()
            if params and body and not re.search(rf"\b{re.escape(mname)}\b", body):
                func_macros[mname] = (params, body)
            continue
        mo = re.match(
            r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)[ \t]+([^\n]+)$",
            line,
        )
        if mo:
            mname = mo.group(1)
            body = mo.group(2).strip()
            # Keep non-self-referential object macros (skip pure numeric constants to avoid churn).
            if (
                body
                and not re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)[uUlL]*", body)
                and not re.search(rf"\b{re.escape(mname)}\b", body)
            ):
                obj_macros[mname] = body

    expanded_view: str | None = None
    if func_macros or obj_macros:
        non_define = "\n".join(
            line
            for line in folded.splitlines()
            if not re.match(r"^\s*#\s*define\b", line)
        )
        cur = non_define
        max_len = max(len(folded) * 4, 262_144)
        for _ in range(8):
            nxt = _replace_c_object_macros(cur, obj_macros)
            nxt, f_changed = _expand_c_func_macros_once(nxt, func_macros)
            nxt = re.sub(r"\s*##\s*", "", nxt)
            nxt = _fold_c_adjacent_strings(nxt)
            if len(nxt) > max_len:
                break
            if nxt == cur and not f_changed:
                break
            cur = nxt
        if cur != non_define:
            expanded_view = cur

    views = [code, folded, pasted]
    if expanded_view is not None:
        views.append(expanded_view)
    return views


def _extract_balanced_delim(
    code: str, open_idx: int, open_ch: str = "(", close_ch: str = ")"
) -> str | None:
    """Return text inside matching delimiters starting at `open_idx`."""
    depth = 0
    i = open_idx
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
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return code[open_idx + 1 : i]
        i += 1
    return None


def _extract_balanced_parens(code: str, open_paren_idx: int) -> str | None:
    return _extract_balanced_delim(code, open_paren_idx, "(", ")")


def _split_top_level_args(arg_list: str) -> list[str]:
    """Split a comma-separated argument list at top-level delimiter depth 0."""
    args: list[str] = []
    depth_paren = 0
    depth_brace = 0
    depth_bracket = 0
    in_str = False
    start = 0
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
            args.append(arg_list[start:i].strip())
            start = i + 1
        i += 1
    tail = arg_list[start:].strip()
    if tail:
        args.append(tail)
    return args


def _unquote_rust_literal(tok: str) -> str | None:
    """Decode a Rust normal or raw string literal token into its plain string value."""
    s = tok.strip()
    if not s:
        return None
    # Raw string: r"...", r#"..."#, br#"..."#
    m_raw = re.match(r'^b?r(#*)"(.*)"\1$', s, re.DOTALL)
    if m_raw:
        return m_raw.group(2)
    # Normal/byte string: "..." or b"..."
    if (s.startswith('"') or s.startswith('b"')) and s.endswith('"'):
        inner = s[2:-1] if s.startswith('b"') else s[1:-1]
        return _decode_rust_string_body(inner)
    return None


RUST_CONCAT_RE = re.compile(r"\bconcat!\s*([(\[{])")


def normalize_rust_code(code: str) -> str:
    """Decode Rust string continuations/hex/unicode escapes and recursively fold `concat!(...)`."""
    # 1. Normalize double-quoted string literals (skipping raw strings by checking prefix).
    out: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        # Preserve raw string literals intact
        if ch == "r" or (ch == "b" and i + 1 < n and code[i + 1] == "r"):
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and code[j] == "#":
                hashes += 1
                j += 1
            if j < n and code[j] == '"':
                closing = '"' + ("#" * hashes)
                end_pos = code.find(closing, j + 1)
                if end_pos != -1:
                    end_pos += len(closing)
                    out.append(code[i:end_pos])
                    i = end_pos
                    continue
        if ch == '"':
            j = i + 1
            while j < n:
                if code[j] == "\\" and j + 1 < n:
                    j += 2
                elif code[j] == '"':
                    break
                else:
                    j += 1
            if j < n and code[j] == '"':
                out.append('"' + _decode_rust_string_body(code[i + 1 : j]) + '"')
                i = j + 1
                continue
        out.append(ch)
        i += 1
    normalized = "".join(out)

    # 2. Iteratively fold `concat!(...)` (including nested calls across whitespace/newlines).
    close_map = {"(": ")", "[": "]", "{": "}"}
    for _ in range(16):
        changed = False
        rebuilt: list[str] = []
        pos = 0
        for m in RUST_CONCAT_RE.finditer(normalized):
            if m.start() < pos:
                continue
            open_ch = m.group(1)
            close_ch = close_map[open_ch]
            open_idx = m.end() - 1
            inner = _extract_balanced_delim(normalized, open_idx, open_ch, close_ch)
            if inner is None:
                continue
            end_idx = open_idx + len(inner) + 2
            args = _split_top_level_args(inner)
            parts: list[str] = []
            all_literals = bool(args)
            for arg in args:
                val = _unquote_rust_literal(arg)
                if val is None:
                    all_literals = False
                    break
                parts.append(val)
            if all_literals:
                rebuilt.append(normalized[pos : m.start()])
                rebuilt.append('"' + "".join(parts) + '"')
                pos = end_idx
                changed = True
        if not changed:
            break
        rebuilt.append(normalized[pos:])
        normalized = "".join(rebuilt)

    return normalized


GO_IDENT_WORD_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:on_go|go_|golang|go(?![A-Za-z0-9_]))[A-Za-z0-9_]*"
)


def _is_go_identifier(text: str) -> bool:
    low = text.lower()
    if "crypto/x509" in low:
        return True
    return bool(GO_IDENT_WORD_RE.search(low))


def _extract_rust_receiver(code: str, dot_idx: int) -> str:
    """Extract the receiver expression immediately preceding `.attach_uprobe(...)`."""
    i = dot_idx - 1
    while i >= 0 and code[i] not in ";{}=(,":
        i -= 1
    return code[i + 1 : dot_idx].strip()


def _extract_allowlisted_prog_field(expr: str) -> str | None:
    """Return the allowlisted BPF uretprobe program field name ONLY if `expr` directly names
    `.<allowlisted_prog>` (rejecting alias variables like `h`, Go probes, GnuTLS import probes,
    and any unlisted program fields)."""
    cleaned = expr.strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1].strip()
    cleaned = re.sub(r"^(?:&\s*mut\s+|&\s*)+", "", cleaned).strip()
    m = re.search(r"\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*$", cleaned)
    if not m:
        return None
    field = m.group(1)
    return field if field in ALLOWED_BPF_URETPROBE_FUNCS else None


def _extract_balanced_angles(s: str, open_idx: int) -> int | None:
    """Return index of matching `>` for `s[open_idx] == '<'`, handling nested `<>`, `()`,
    `[]`, `{}`, and `->` arrows inside generic type parameters (e.g. `::<&(str)>`)."""
    if open_idx >= len(s) or s[open_idx] != "<":
        return None
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    i = open_idx
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            if paren_depth == 0:
                return None
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth == 0:
                return None
            bracket_depth -= 1
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            if brace_depth == 0:
                return None
            brace_depth -= 1
        elif paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            if ch == "<":
                angle_depth += 1
            elif ch == ">":
                if i > open_idx and s[i - 1] == "-":
                    i += 1
                    continue
                angle_depth -= 1
                if angle_depth == 0:
                    return i
        i += 1
    return None


def _strip_rust_struct_type_prefix(expr: str) -> str | None:
    """Extract the inner `{...}` body of a Rust struct literal (with optional path & balanced turbofish)."""
    s = expr.strip()
    if not s.endswith("}"):
        return None
    i = 0
    n = len(s)
    if i < n and s[i] == "{":
        return s[1:-1]
    # Parse optional type path with optional balanced `::<...>` segments before `{`.
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i < n and s[i] == "{":
            return s[i + 1 : -1]
        if s[i : i + 2] == "::":
            i += 2
            while i < n and s[i].isspace():
                i += 1
            if i < n and s[i] == "<":
                close_idx = _extract_balanced_angles(s, i)
                if close_idx is None:
                    return None
                i = close_idx + 1
                continue
        m_id = re.match(r"[A-Za-z_][A-Za-z0-9_]*", s[i:])
        if not m_id:
            return None
        i += m_id.end()
    return None


def _strip_rust_string_literals(expr: str) -> str:
    """Replace Rust normal, byte, raw, and char literals with empty placeholders so literal
    contents (e.g., `"retprobe: false "` or `"attach_uprobe"`) can never spoof Rust checks."""
    out: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        # Raw string literal: r"...", r#"..."#, br#"..."#
        if ch == "r" or (ch == "b" and i + 1 < n and expr[i + 1] == "r"):
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and expr[j] == "#":
                hashes += 1
                j += 1
            if j < n and expr[j] == '"':
                closing = '"' + ("#" * hashes)
                end_pos = expr.find(closing, j + 1)
                if end_pos != -1:
                    out.append('""')
                    i = end_pos + len(closing)
                    continue
        # Normal/byte double-quoted string literal
        if ch == '"' or (ch == "b" and i + 1 < n and expr[i + 1] == '"'):
            j = i + (2 if ch == "b" else 1)
            while j < n:
                if expr[j] == "\\" and j + 1 < n:
                    j += 2
                elif expr[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            out.append('""')
            i = j
            continue
        # Explicit Rust char / byte-char literal (`'x'`, `'\n'`, `b'('`), leaving lifetimes (`'a`) intact.
        if ch == "'" or (ch == "b" and i + 1 < n and expr[i + 1] == "'"):
            start_q = i + (1 if ch == "b" else 0)
            m_char = re.match(
                r"'(?:\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]+\}|.)|[^'\\])'",
                expr[start_q:],
            )
            if m_char:
                out.append("''")
                i = start_q + m_char.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_c_uretprobe_func_name(decl: str) -> str | None:
    """Extract BPF uretprobe function name from a declaration following `SEC("uretprobe...")`."""
    m_macro = re.search(r"\bBPF_(?:KRETPROBE|URETPROBE)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)", decl)
    if m_macro:
        return m_macro.group(1)
    m_fn = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", decl)
    if m_fn:
        return m_fn.group(1)
    return None


def scan_c_source(rel_label: str, raw_text: str) -> list[str]:
    errors: list[str] = []
    code = strip_c_rust_comments(raw_text, is_rust=False)
    views = normalize_c_code(code)

    seen_ssl: set[str] = set()
    for view in views:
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
    for view in views:
        for m in GO_URET_SEC_C_RE.finditer(view):
            sec, decl = m.group(1), m.group(2)
            fn_name = _extract_c_uretprobe_func_name(decl)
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
            if sec != "uretprobe":
                key = ("unlisted_sec", sec)
                if key not in seen_uret:
                    seen_uret.add(key)
                    errors.append(
                        f"{rel_label}: unlisted uretprobe section SEC(\"{sec}\") (only exact SEC(\"uretprobe\") allowlist permitted)"
                    )
            if fn_name is None or fn_name not in ALLOWED_BPF_URETPROBE_FUNCS:
                key = ("unlisted_fn", fn_name or "<unknown>")
                if key not in seen_uret:
                    seen_uret.add(key)
                    errors.append(
                        f"{rel_label}: unlisted SEC(\"{sec}\") uretprobe function '{fn_name or '<unknown>'}' "
                        f"(not in strict ALLOWED_BPF_URETPROBE_FUNCS allowlist)"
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
            if fn not in ALLOWED_BPF_URETPROBE_FUNCS:
                key = ("unlisted_bpf_uretprobe", fn)
                if key not in seen_uret:
                    seen_uret.add(key)
                    errors.append(
                        f"{rel_label}: unlisted BPF_URETPROBE('{fn}') (not in strict ALLOWED_BPF_URETPROBE_FUNCS allowlist)"
                    )

    return errors


def scan_rust_source(rel_label: str, raw_text: str) -> list[str]:
    errors: list[str] = []
    code = strip_c_rust_comments(raw_text, is_rust=True)
    normalized = normalize_rust_code(code)

    seen_api: set[str] = set()
    for view in (code, normalized):
        for m in FORBIDDEN_SSL_API_RE.finditer(view):
            sym = m.group(1)
            if sym not in seen_api:
                seen_api.add(sym)
                errors.append(f"{rel_label}: forbidden '{sym}' reference in Rust source")
        for m in FORBIDDEN_GNUTLS_API_RE.finditer(view):
            sym = m.group(1)
            if sym not in seen_api:
                seen_api.add(sym)
                errors.append(f"{rel_label}: forbidden '{sym}' reference in Rust source")

    # Enforce strict uretprobe allowlist across EVERY occurrence of `attach_uprobe` and
    # `attach_uprobe_with_opts` in comment-and-string-stripped Rust source. Fail closed on bare
    # function-item bindings (`let f = ProgramMut::attach_uprobe::<&str>;`), parenthesized callees
    # (`(ProgramMut::attach_uprobe)(...)`), and arbitrary balanced turbofish (`::<&(str)>`).
    code_no_strings = _strip_rust_string_literals(code)
    n_code = len(code_no_strings)
    for m in RS_ATTACH_UPROBE_IDENT_RE.finditer(code_no_strings):
        method = m.group(1)

        # Locate preceding `.` or `::` separator (skipping whitespace).
        prev_i = m.start() - 1
        while prev_i >= 0 and code_no_strings[prev_i].isspace():
            prev_i -= 1
        if prev_i >= 1 and code_no_strings[prev_i - 1 : prev_i + 1] == "::":
            sep = "::"
            sep_start = prev_i - 1
        elif prev_i >= 0 and code_no_strings[prev_i] == ".":
            sep = "."
            sep_start = prev_i
        else:
            errors.append(
                f"{rel_label}: unvalidated `{method}` reference without direct `.` or `::` call receiver"
            )
            continue

        # Parse optional balanced turbofish `::<...>` after method name.
        p = m.end()
        while p < n_code and code_no_strings[p].isspace():
            p += 1
        if p + 1 < n_code and code_no_strings[p : p + 2] == "::":
            p += 2
            while p < n_code and code_no_strings[p].isspace():
                p += 1
            if p >= n_code or code_no_strings[p] != "<":
                errors.append(
                    f"{rel_label}: malformed turbofish after `{method}`"
                )
                continue
            close_angle = _extract_balanced_angles(code_no_strings, p)
            if close_angle is None:
                errors.append(
                    f"{rel_label}: unclosed generic turbofish `<...>` on `{method}`"
                )
                continue
            p = close_angle + 1
            while p < n_code and code_no_strings[p].isspace():
                p += 1

        # Fail closed unless immediately followed by `(` (blocks bare fn-item bindings & parenthesized callees).
        if p >= n_code or code_no_strings[p] != "(":
            errors.append(
                f"{rel_label}: unvalidated non-call `{method}` reference "
                f"(bare function-item bindings and parenthesized callees are forbidden)"
            )
            continue

        arg_list = _extract_balanced_parens(code_no_strings, p)
        if arg_list is None:
            errors.append(f"{rel_label}: unclosed '{method}(' call")
            continue

        args = _split_top_level_args(arg_list)
        if sep == ".":
            target_expr = _extract_rust_receiver(code_no_strings, sep_start)
            call_args = args
        else:
            if not args:
                errors.append(f"{rel_label}: UFCS `{method}` missing receiver argument")
                continue
            target_expr = args[0]
            call_args = args[1:]

        allowlisted_prog = _extract_allowlisted_prog_field(target_expr)

        if method == "attach_uprobe":
            retprobe_arg = call_args[0] if call_args else ""
            if retprobe_arg == "false":
                continue
            if retprobe_arg == "true" and allowlisted_prog is not None:
                continue
            errors.append(
                f"{rel_label}: unallowlisted `{method}` retprobe attachment on `{target_expr}` "
                f"(retprobe=`{retprobe_arg}`; non-`false` retprobe is restricted to audited allowlist)"
            )
        else:
            # `attach_uprobe_with_opts(pid, binary_path, func_offset, opts)` -> exact 4th arg (`opts`).
            # Enforce an explicit struct literal with a literal boolean `retprobe` field so path
            # literals like `"/tmp/retprobe: false "` or opaque vars fail closed.
            if len(call_args) >= 4:
                opts_body = _strip_rust_struct_type_prefix(call_args[3])
                if opts_body is not None:
                    fields = _split_top_level_args(opts_body)
                    retprobe_vals: list[str] = []
                    for field in fields:
                        mf = re.match(r"^retprobe\s*:\s*(.+)$", field.strip(), re.DOTALL)
                        if mf:
                            retprobe_vals.append(mf.group(1).strip())
                    if len(retprobe_vals) == 1 and retprobe_vals[0] == "false":
                        continue
                    if (
                        len(retprobe_vals) == 1
                        and retprobe_vals[0] == "true"
                        and allowlisted_prog is not None
                    ):
                        continue
            errors.append(
                f"{rel_label}: unallowlisted `{method}` on `{target_expr}` "
                f"(4th `opts` argument must be an explicit struct literal with literal `retprobe: false`, "
                f"or `retprobe: true` on audited allowlist)"
            )

    # Enforce the same strict retprobe allowlist on `attach_uprobe_multi_ret(...)` calls
    # (ignoring its own `fn attach_uprobe_multi_ret(` definition).
    for m in re.finditer(r"\battach_uprobe_multi_ret\b", code_no_strings):
        prefix_before = code_no_strings[max(0, m.start() - 16) : m.start()]
        if re.search(r"\bfn\s+$", prefix_before):
            continue
        p = m.end()
        while p < n_code and code_no_strings[p].isspace():
            p += 1
        if p >= n_code or code_no_strings[p] != "(":
            errors.append(f"{rel_label}: unvalidated non-call `attach_uprobe_multi_ret` reference")
            continue
        arg_list = _extract_balanced_parens(code_no_strings, p)
        if arg_list is None:
            errors.append(f"{rel_label}: unclosed `attach_uprobe_multi_ret(` call")
            continue
        args = _split_top_level_args(arg_list)
        target_expr = args[0] if args else ""
        if _extract_allowlisted_prog_field(target_expr) is None:
            errors.append(
                f"{rel_label}: unallowlisted `attach_uprobe_multi_ret` target `{target_expr}` "
                f"(non-allowlisted programs such as Go/GnuTLS-import must never attach as uretprobe)"
            )

    return errors


def run_static_gate(repo_root: pathlib.Path) -> list[str]:
    errors: list[str] = []

    bpf_dir = repo_root / "bpf"
    src_dir = repo_root / "src"
    bpf_files = (
        sorted(p for p in bpf_dir.rglob("*") if p.is_file() and p.suffix in (".c", ".h"))
        if bpf_dir.is_dir()
        else []
    )
    src_files = (
        sorted(p for p in src_dir.rglob("*.rs") if p.is_file())
        if src_dir.is_dir()
        else []
    )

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


def inspect_readelf_outputs(
    sec_out: str, sym_out: str, raw_elf: bytes, label: str
) -> tuple[list[str], int]:
    """Pure verifier over `readelf -SW`, `readelf -sW`, and raw ELF bytes (unit-testable)."""
    errors: list[str] = []

    sections: dict[str, str] = {}
    for line in sec_out.splitlines():
        m = re.match(r"^\s*\[\s*(\d+)\]\s+(\S+)", line)
        if m:
            sections[m.group(1)] = m.group(2)

    if not sections:
        errors.append(f"BPF ELF gate ({label}): failed to parse ELF sections")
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
        # Reject custom uretprobe/* target sections (only exact audited `uretprobe` section is permitted)
        if low.startswith("uretprobe") and name != "uretprobe" and not low.startswith(".rel"):
            errors.append(
                f"BPF ELF ({label}) section [{idx}] '{name}' is an unlisted uretprobe section"
            )

    saw_go_uprobe = False
    saw_gnutls_import_uprobe = False
    found_uretprobe_funcs: set[str] = set()

    for line in sym_out.splitlines():
        parts = line.split()
        if len(parts) < 8 or not parts[0].endswith(":"):
            continue
        sym_type = parts[3]
        ndx = parts[6]
        sym_name = parts[7]
        sec_name = sections.get(ndx, "")

        if (
            any(tok in sym_name for tok in ("SSL_read", "SSL_write", "SSL_peek"))
            or FORBIDDEN_GNUTLS_API_RE.search(sym_name)
        ):
            errors.append(
                f"BPF ELF ({label}) symbol '{sym_name}' (section '{sec_name}') references forbidden plaintext TLS API"
            )

        if sym_type == "FUNC" and sec_name.lower().startswith("uretprobe"):
            found_uretprobe_funcs.add(sym_name)
            if sym_name not in ALLOWED_BPF_URETPROBE_FUNCS:
                errors.append(
                    f"BPF ELF ({label}) unlisted uretprobe function '{sym_name}' in section '{sec_name}' "
                    f"(not in strict uretprobe allowlist)"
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


def inspect_single_bpf_elf(elf_path: pathlib.Path, label: str) -> tuple[list[str], int]:
    sec_out = subprocess.check_output(
        ["readelf", "-SW", str(elf_path)], text=True, stderr=subprocess.DEVNULL
    )
    sym_out = subprocess.check_output(
        ["readelf", "-sW", str(elf_path)], text=True, stderr=subprocess.DEVNULL
    )
    raw_elf = elf_path.read_bytes()
    return inspect_readelf_outputs(sec_out, sym_out, raw_elf, label)


def run_bpf_elf_gate(repo_root: pathlib.Path, explicit_obj: str | None) -> list[str]:
    errors: list[str] = []

    if explicit_obj:
        elf_path = pathlib.Path(explicit_obj)
        errs, sec_cnt = inspect_single_bpf_elf(elf_path, str(elf_path))
        errors.extend(errs)
        if not errs:
            print(
                f"BPF ELF gate passed for {elf_path} ({sec_cnt} sections inspected, "
                f"strict {len(ALLOWED_BPF_URETPROBE_FUNCS)}-entry uretprobe allowlist enforced, "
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
            f"({total_sections} total sections inspected, strict {len(ALLOWED_BPF_URETPROBE_FUNCS)}-entry "
            f"uretprobe allowlist enforced, on_go_x509_parse_cert & on_gnutls_x509_crt_import "
            f"verified in 'uprobe', zero SSL/GnuTLS plaintext record hooks)."
        )

    return errors


def check_site_version_parity(site_html: str, expected_tag: str) -> list[str]:
    errors: list[str] = []
    m_pill = re.search(
        r'id\s*=\s*"site-version"[^>]*>\s*(v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?)\s*<',
        site_html,
    )
    pill_tag = m_pill.group(1) if m_pill else None
    if pill_tag != expected_tag:
        errors.append(
            f"Version mismatch: tag '{expected_tag}' != docs/site/index.html #site-version '{pill_tag}'"
        )

    m_img = re.search(r"ghcr\.io/ionix-labs/tls-xray:(v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?)", site_html)
    img_tag = m_img.group(1) if m_img else None
    if img_tag != expected_tag:
        errors.append(
            f"Version mismatch: tag '{expected_tag}' != docs/site/index.html container image tag '{img_tag}'"
        )
    return errors


def run_version_parity_gate(repo_root: pathlib.Path, git_tag: str) -> list[str]:
    errors: list[str] = []
    expected = git_tag.lstrip("v")
    expected_tag = f"v{expected}"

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

    sec_txt = (repo_root / "SECURITY.md").read_text(encoding="utf-8")
    ver_parts = expected.split(".")
    minor_branch = f"{ver_parts[0]}.{ver_parts[1]}.x" if len(ver_parts) >= 2 else f"{expected}.x"
    sec_yes_ok = bool(
        re.search(rf"(?m)^\|\s*`{re.escape(minor_branch)}`\s*\|\s*Yes\s*\|", sec_txt)
    )
    sec_no_ok = bool(
        re.search(rf"(?m)^\|\s*`<\s*{re.escape(expected)}`\s*\|\s*No\s*\|", sec_txt)
    )

    site_html = (repo_root / "docs/site/index.html").read_text(encoding="utf-8")
    errors.extend(check_site_version_parity(site_html, expected_tag))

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
            f"Chart.yaml={chart_ver}/{app_ver} == daemonset.yaml={ds_tag} == "
            f"SECURITY.md={minor_branch} == docs/site/index.html={expected_tag}."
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
    r"-----BEGIN\s+(?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE" + r" KEY-----"
)
SECRET_TOKEN_RE = re.compile(
    r"(?:"
    + r"\bgh" + r"[pos]_[A-Za-z0-9]{20,}\b"
    + r"|\bgithub_" + r"pat_[A-Za-z0-9_]{20,}\b"
    + r"|\bAK" + r"IA[0-9A-Z]{16}\b"
    + r"|\bsk" + r"-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"
    + r"|\bxox" + r"b-[A-Za-z0-9-]{10,}\b"
    + r")"
)
TEST_HOSTNAME_RE = re.compile(
    r"(?:\biZ[A-Za-z0-9]{8,}Z\b|\bip-\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}\b|\b(?:DESKTOP|LAPTOP)-[A-Z0-9]{7}\b)"
)
SITE_XSS_RE = re.compile(
    r"(?:"
    r"\.\s*(?:innerHTML|outerHTML)\b"
    r"|\[\s*['\"`](?:innerHTML|outerHTML|eval|Function)['\"`]\s*\]"
    r"|\binsertAdjacentHTML\s*\("
    r"|\bdocument\s*\.\s*write(?:ln)?\s*\("
    r"|\beval\b"
    r"|\bFunction\b"
    r")"
)
SITE_UNSAFE_CSP_RE = re.compile(r"(?i)'unsafe-(?:inline|eval)'")
SITE_EXTERNAL_CSS_URL_RE = re.compile(
    r"(?i)(?:url\(\s*[\"']?(?:https?:)?//|@import\s+[\"'](?:https?:)?//|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|fonts\.googleapis\.com|fonts\.gstatic\.com|ajax\.googleapis\.com|code\.jquery\.com)"
)
SITE_ALLOWED_REPO_HREF_RE = re.compile(r"^https://github\.com/ionix-labs/tls-xray(?:/|$)")
SITE_RESOURCE_TAGS = frozenset(
    {"img", "script", "link", "iframe", "object", "embed", "source", "audio", "video", "track"}
)
SITE_RESOURCE_ATTRS = frozenset({"src", "href", "data", "srcset", "poster"})
SITE_URL_ATTRS = frozenset({"href", "src", "action", "formaction"})
FORBIDDEN_NON_JS_URL_SCHEMES = ("data:", "vbscript:", "blob:")


def _is_external_or_proto_relative(url: str) -> bool:
    u = url.strip().lower()
    return u.startswith("http://") or u.startswith("https://") or u.startswith("//")


def _strip_ctrl_ws_lower(val: str) -> str:
    # Strip ASCII control characters and whitespace before checking scheme (browsers ignore them).
    return re.sub(r"[\x00-\x20]+", "", val).lower()


def _is_javascript_uri(val: str) -> bool:
    return _strip_ctrl_ws_lower(val).startswith("javascript:")


def _forbidden_url_scheme(val: str) -> str | None:
    compact = _strip_ctrl_ws_lower(val)
    for scheme in FORBIDDEN_NON_JS_URL_SCHEMES:
        if compact.startswith(scheme):
            return scheme
    return None


def _validate_csp_content(csp: str, rel_label: str) -> list[str]:
    """Parse semicolon-delimited CSP directives and enforce strong default-src + script-src."""
    errs: list[str] = []
    if SITE_UNSAFE_CSP_RE.search(csp):
        errs.append(
            f"{rel_label}: forbidden 'unsafe-inline' or 'unsafe-eval' in CSP meta tag"
        )

    directives: dict[str, list[str]] = {}
    for raw_part in csp.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        values = [t.lower() for t in tokens[1:]]
        if name not in directives:
            directives[name] = values

    def _disallowed_sources(values: list[str]) -> list[str]:
        bad: list[str] = []
        for tok in values:
            if (
                tok == "*"
                or "*" in tok
                or tok in ("'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'")
                or tok.startswith(("http:", "https:", "data:", "blob:", "//"))
            ):
                bad.append(tok)
        return bad

    for required_dir in ("default-src", "script-src"):
        vals = directives.get(required_dir)
        if not vals or "'self'" not in vals:
            errs.append(
                f"{rel_label}: CSP meta tag must include `{required_dir}` containing `'self'`"
            )
            continue
        bad = _disallowed_sources(vals)
        if bad:
            errs.append(
                f"{rel_label}: CSP `{required_dir}` contains disallowed source(s): {', '.join(bad)}"
            )

    return errs


def _extract_meta_refresh_url(content: str) -> str | None:
    """Extract redirect target URL from `<meta http-equiv="refresh" content="...">`."""
    m = re.match(r"^\s*\d+(?:\.\d+)?\s*[;,]\s*(.*)$", content, re.DOTALL)
    if not m:
        return None
    rest = m.group(1).strip()
    if not rest:
        return None
    m_url = re.match(r"(?i)^url\s*=\s*(.*)$", rest, re.DOTALL)
    if m_url:
        rest = m_url.group(1).strip()
    if len(rest) >= 2 and rest[0] == rest[-1] and rest[0] in ("'", '"'):
        rest = rest[1:-1].strip()
    return rest or None


class SiteHtmlValidator(HTMLParser):
    """Strict HTMLParser validator for `docs/site/*.html`."""

    def __init__(self, rel_label: str) -> None:
        super().__init__(convert_charrefs=True)
        self.rel_label = rel_label
        self.errors: list[str] = []
        self._has_csp = False
        self._in_script = False
        self._script_body: list[str] = []
        self._in_style = False
        self._style_body: list[str] = []

    def _validate_tag(self, tag: str, attrs: list[tuple[str, str | None]], self_closing: bool) -> None:
        tag_low = tag.lower()
        attr_map: dict[str, str] = {}
        rel_values: list[str] = []
        for raw_name, raw_val in attrs:
            name = raw_name.lower()
            val = "" if raw_val is None else raw_val
            if name not in attr_map:
                attr_map[name] = val
            if name == "rel":
                rel_values.append(val.strip().lower())

        is_exact_icon_link = tag_low == "link" and len(rel_values) == 1 and rel_values[0] == "icon"

        # 0. Ban `<base>` tags completely (prevents base-URL hijacking of relative assets/scripts).
        if tag_low == "base":
            self.errors.append(f"{self.rel_label}: forbidden <base> tag in docs/site HTML")

        for raw_name, raw_val in attrs:
            name = raw_name.lower()
            val = "" if raw_val is None else raw_val

            # 1. Reject ALL `on*` inline event handler attributes.
            if name.startswith("on"):
                self.errors.append(
                    f"{self.rel_label}: forbidden inline HTML event handler attribute '{raw_name}' on <{tag_low}>"
                )

            # 2. Reject any `javascript:` URI in any attribute.
            if _is_javascript_uri(val):
                self.errors.append(
                    f"{self.rel_label}: forbidden javascript: URI in attribute '{raw_name}' on <{tag_low}>"
                )

            # 2b. Reject `data:`, `vbscript:`, and `blob:` across ALL href/src/action/formaction
            #     attributes on ANY tag (exempting ONLY exact `<link rel="icon" href="data:,">`).
            if name in SITE_URL_ATTRS:
                bad_scheme = _forbidden_url_scheme(val)
                if bad_scheme is not None:
                    if not (
                        bad_scheme == "data:"
                        and is_exact_icon_link
                        and name == "href"
                        and val.strip() == "data:,"
                    ):
                        self.errors.append(
                            f"{self.rel_label}: forbidden {bad_scheme} URI '{val.strip()}' in attribute '{raw_name}' on <{tag_low}>"
                        )

            # 3. Reject external CSS url(...) / @import inside inline style attribute.
            if name == "style" and SITE_EXTERNAL_CSS_URL_RE.search(val):
                self.errors.append(
                    f"{self.rel_label}: forbidden external asset URL in style attribute on <{tag_low}>"
                )

            # 4. Reject external, protocol-relative, or forbidden scheme URLs on resource tags
            #    (parsing EVERY comma-separated candidate URL in `srcset`).
            if tag_low in SITE_RESOURCE_TAGS and name in SITE_RESOURCE_ATTRS:
                if name == "srcset":
                    for raw_entry in val.split(","):
                        entry = raw_entry.strip()
                        if not entry:
                            continue
                        cand_url = entry.split()[0]
                        if _is_external_or_proto_relative(cand_url):
                            self.errors.append(
                                f"{self.rel_label}: forbidden external/protocol-relative srcset URL '{cand_url}' on <{tag_low}>"
                            )
                        elif _is_javascript_uri(cand_url):
                            self.errors.append(
                                f"{self.rel_label}: forbidden javascript: srcset URL '{cand_url}' on <{tag_low}>"
                            )
                        elif _forbidden_url_scheme(cand_url) is not None:
                            self.errors.append(
                                f"{self.rel_label}: forbidden {_forbidden_url_scheme(cand_url)} srcset URL '{cand_url}' on <{tag_low}>"
                            )
                else:
                    trimmed = val.strip()
                    if _is_external_or_proto_relative(trimmed):
                        self.errors.append(
                            f"{self.rel_label}: forbidden external/protocol-relative URL '{trimmed}' on <{tag_low} {name}>"
                        )
                    elif name not in SITE_URL_ATTRS:
                        bad_scheme = _forbidden_url_scheme(val)
                        if bad_scheme is not None:
                            self.errors.append(
                                f"{self.rel_label}: forbidden {bad_scheme} URI '{trimmed}' on <{tag_low} {name}>"
                            )

        # 5. `<script>` must specify a local relative `src` (never inline or external).
        if tag_low == "script":
            src = attr_map.get("src", "").strip()
            if not src:
                self.errors.append(
                    f"{self.rel_label}: forbidden inline <script> tag without local relative src"
                )
            elif (
                _is_external_or_proto_relative(src)
                or _is_javascript_uri(src)
                or _forbidden_url_scheme(src) is not None
                or src.startswith("/")
            ):
                self.errors.append(
                    f"{self.rel_label}: <script src='{src}'> must be a local relative path"
                )
            if not self_closing:
                self._in_script = True
                self._script_body = []

        # 6. Enforce strong `<meta http-equiv="Content-Security-Policy">` directives and block
        #    external/dangerous `<meta http-equiv="refresh">` redirects.
        if tag_low == "meta":
            http_equiv = attr_map.get("http-equiv", "").strip().lower()
            if http_equiv == "content-security-policy":
                csp = attr_map.get("content", "")
                if csp.strip():
                    self._has_csp = True
                    self.errors.extend(_validate_csp_content(csp, self.rel_label))
            elif http_equiv == "refresh":
                refresh_url = _extract_meta_refresh_url(attr_map.get("content", ""))
                if refresh_url is not None and (
                    _is_external_or_proto_relative(refresh_url)
                    or _is_javascript_uri(refresh_url)
                    or _forbidden_url_scheme(refresh_url) is not None
                ):
                    self.errors.append(
                        f"{self.rel_label}: forbidden external/dangerous meta refresh redirect '{refresh_url}'"
                    )

        # 7. Tighten `<a href>` external links to exact repo regex.
        if tag_low == "a" and "href" in attr_map:
            href = attr_map["href"].strip()
            if _is_external_or_proto_relative(href):
                if not SITE_ALLOWED_REPO_HREF_RE.match(href):
                    self.errors.append(
                        f"{self.rel_label}: disallowed external <a href='{href}'> "
                        f"(must match ^https://github.com/ionix-labs/tls-xray(?:/|$))"
                    )

        if tag_low == "style" and not self_closing:
            self._in_style = True
            self._style_body = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._validate_tag(tag, attrs, self_closing=False)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._validate_tag(tag, attrs, self_closing=True)

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_body.append(data)
        if self._in_style:
            self._style_body.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_low = tag.lower()
        if tag_low == "script" and self._in_script:
            if "".join(self._script_body).strip():
                self.errors.append(
                    f"{self.rel_label}: forbidden non-empty inline <script> body"
                )
            self._in_script = False
            self._script_body = []
        elif tag_low == "style" and self._in_style:
            if SITE_EXTERNAL_CSS_URL_RE.search("".join(self._style_body)):
                self.errors.append(
                    f"{self.rel_label}: forbidden external asset URL inside <style>"
                )
            self._in_style = False
            self._style_body = []


def scan_site_html(rel_label: str, html_text: str) -> list[str]:
    validator = SiteHtmlValidator(rel_label)
    validator.feed(html_text)
    validator.close()
    if not validator._has_csp:
        validator.errors.append(
            f'{rel_label}: missing required non-empty <meta http-equiv="Content-Security-Policy" content="..."> tag'
        )
    return validator.errors


def scan_hygiene_text(rel_label: str, text: str) -> list[str]:
    errors: list[str] = []
    norm_label = rel_label.replace("\\", "/")

    # Skip self-test regex fixture patterns inside this gate script itself when checking
    # personal-path/placeholder/hostname literals, while still enforcing CJK & real secret checks.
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
        if TEST_HOSTNAME_RE.search(text):
            errors.append(f"{norm_label}: contains internal test machine hostname")

    if norm_label.startswith("docs/site/"):
        if SITE_UNSAFE_CSP_RE.search(text):
            errors.append(f"{norm_label}: forbidden 'unsafe-inline' or 'unsafe-eval' in CSP")
        if norm_label.endswith(".js"):
            if SITE_XSS_RE.search(text):
                errors.append(
                    f"{norm_label}: forbidden DOM XSS/eval sink "
                    f"(innerHTML/outerHTML/insertAdjacentHTML/document.write*/eval/Function)"
                )
            if SITE_EXTERNAL_CSS_URL_RE.search(text):
                errors.append(f"{norm_label}: forbidden external CDN asset URL")
        elif norm_label.endswith(".css"):
            if SITE_EXTERNAL_CSS_URL_RE.search(text):
                errors.append(f"{norm_label}: forbidden external stylesheet/font/CDN asset URL")
        elif norm_label.endswith(".html"):
            errors.extend(scan_site_html(norm_label, text))

    return errors


def run_hygiene_gate(repo_root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    used_git = False
    try:
        tracked = subprocess.check_output(
            ["git", "-C", str(repo_root), "ls-files"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).splitlines()
        if tracked:
            used_git = True
    except Exception:
        tracked = []

    if not used_git:
        tracked = [
            str(p.relative_to(repo_root)).replace("\\", "/")
            for p in sorted(repo_root.rglob("*"))
            if p.is_file() and ".git" not in p.parts and "target" not in p.parts
        ]

    if not tracked:
        return ["Hygiene gate: no files discovered"]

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
        scope_label = "Git-tracked files" if used_git else "workspace files (non-Git directory)"
        print(
            f"Open-source hygiene gate passed across {scanned} {scope_label} "
            f"(zero CJK, zero secrets, zero personal paths, zero test hostnames, "
            f"zero legacy placeholders, zero docs/site XSS/CDN/CSP violations)."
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

    # 2. C anti-obfuscation: continuations, token-paste, adjacent string literals, hex/octal escapes, macros
    expect_reject("C line continuation SSL_\\nread", scan_c_source("cont.c", "int f() { return SSL_\\\nread(0); }"))
    expect_reject("C CRLF continuation SSL_\\r\\nwrite_ex", scan_c_source("cont2.c", "int f() { return SSL_\\\r\nwrite_ex(0); }"))
    expect_reject("C token paste SSL_##read", scan_c_source("paste1.c", "#define H(x) SSL_##read\n"))
    expect_reject("C token paste SSL_ ## write", scan_c_source("paste2.c", "#define H(x) SSL_ ## write\n"))
    expect_reject("C token paste SSL_##peek", scan_c_source("paste3.c", "#define H(x) SSL_##peek\n"))
    expect_reject("C adjacent string literal", scan_c_source("adj.c", 'const char *s = "SSL_" "read";'))
    expect_reject("C hex escape string", scan_c_source("hex.c", r'const char *s = "\x53\x53\x4c_read";'))
    expect_reject("C octal escape string", scan_c_source("oct.c", r'const char *s = "\123SL_write";'))
    expect_reject(
        "C paste macro #define P(a,b) a##b",
        scan_c_source("mac.c", "#define P(a,b) a##b\nint f() { return P(SSL_, read)(0); }\n"),
    )
    expect_reject(
        "C object macro #define PFX \"SSL_\" + adjacent string",
        scan_c_source("mac_obj.c", '#define PFX "SSL_"\nconst char *s = PFX "read";\n'),
    )
    expect_reject(
        "C multi-level nested token-paste macros",
        scan_c_source(
            "mac_nested.c",
            "#define CAT(a,b) a##b\n#define XCAT(a,b) CAT(a,b)\n#define PFX SSL_\nint f() { return XCAT(PFX, write)(0); }\n",
        ),
    )
    expect_reject(
        "C unlisted SEC(uretprobe) function",
        scan_c_source(
            "uret_unlisted.c",
            'SEC("uretprobe")\nint BPF_KRETPROBE(on_unlisted_exit, int ret) { return ret; }\n',
        ),
    )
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

    # 3. Rust anti-obfuscation: concat!, hex/unicode escapes, string continuation
    expect_reject("Rust concat! SSL_read", scan_rust_source("rc1.rs", 'const S: &str = concat!("SSL_", "read");'))
    expect_reject("Rust nested concat! gnutls_record_recv", scan_rust_source("rc2.rs", 'const S: &str = concat!(concat!("gnutls_", "record_"),\n "recv");'))
    expect_reject("Rust hex escape SSL_read", scan_rust_source("rc3.rs", r'const S: &str = "\x53SL_read";'))
    expect_reject("Rust unicode escape SSL_write", scan_rust_source("rc4.rs", r'const S: &str = "\u{53}SL_write";'))
    expect_reject("Rust string continuation SSL_peek", scan_rust_source("rc5.rs", 'const S: &str = "SSL_\\\n    peek";'))

    # 4. Legitimate comments mentioning SSL_read / SSL_write must still pass
    expect_pass(
        "C/Rust comments only",
        scan_c_source("doc.c", "// Zero hooks on SSL_read / SSL_write / SSL_peek_ex\n/* SSL_read_early_data */\nint ok() { return 0; }")
        + scan_rust_source("doc.rs", "// Never hook SSL_read_ex or SSL_peek\nfn ok() {}"),
    )

    # 5. Go uretprobe C variants (BPF_URETPROBE, BPF_##URETPROBE, static __noinline, SEC("uretprobe/..."))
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
        "C static __noinline SEC(uretprobe)",
        scan_c_source(
            "go2.c",
            'SEC("uretprobe/crypto/x509.ParseCertificate")\nstatic __noinline int BPF_KRETPROBE(on_go_parse, int ret) { return 0; }',
        ),
    )
    expect_pass(
        "C non-Go allowlisted uretprobe with algo_id parameter (no substring false positive)",
        scan_c_source(
            "algo_ok.c",
            'SEC("uretprobe")\nint BPF_KRETPROBE(on_ssl_handshake_exit, int algo_id) { return algo_id; }',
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

    # 6. Rust strict uretprobe allowlist: aliased receiver, UFCS, unlisted prog, variable flag, opts
    expect_reject(
        "Rust single-line Go attach_uprobe(true)",
        scan_rust_source("r1.rs", "progs.on_go_x509_parse_cert.attach_uprobe(true, -1, p, off);"),
    )
    expect_reject(
        "Rust multi-line Go attach_uprobe(true)",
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
        "Rust aliased receiver attach_uprobe(true)",
        scan_rust_source(
            "r_alias.rs",
            "let h = &progs.on_go_x509_parse_cert;\nh.attach_uprobe(true, -1, p, off);",
        ),
    )
    expect_reject(
        "Rust UFCS Program::attach_uprobe(&progs.on_go_..., true)",
        scan_rust_source(
            "r_ufcs1.rs",
            "Program::attach_uprobe(&progs.on_go_x509_parse_cert, true, -1, p, off);",
        ),
    )
    expect_reject(
        "Rust UFCS aliased receiver attach_uprobe(h, true)",
        scan_rust_source(
            "r_ufcs2.rs",
            "libbpf_rs::Program::attach_uprobe(h, true, -1, p, off);",
        ),
    )
    expect_reject(
        "Rust unlisted prog attach_uprobe(true)",
        scan_rust_source(
            "r_unlisted.rs",
            "progs.on_helper_exit.attach_uprobe(true, -1, p, off);",
        ),
    )
    expect_reject(
        "Rust go_custom_parse attach_uprobe(true)",
        scan_rust_source("r_go_custom.rs", "progs.go_custom_parse.attach_uprobe(true, -1, p, off);"),
    )
    expect_reject(
        "Rust attach_uprobe_with_opts retprobe: true on Go",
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
    expect_reject(
        "Rust Turbofish attach_uprobe::<&str>(true)",
        scan_rust_source(
            "r_turbofish.rs",
            "progs.on_go_x509_parse_cert.attach_uprobe::<&str>(true, -1, p, off);",
        ),
    )
    expect_reject(
        "Rust Turbofish with parens attach_uprobe::<&(str)>(true)",
        scan_rust_source(
            "r_turbofish_paren.rs",
            "progs.on_go_x509_parse_cert.attach_uprobe::<&(str)>(true, -1, p, off);",
        ),
    )
    expect_reject(
        "Rust nested generic Turbofish attach_uprobe::<Vec<Option<&(str)>>>(true)",
        scan_rust_source(
            "r_turbofish_nested.rs",
            "progs.on_go_x509_parse_cert.attach_uprobe::<Vec<Option<&(str)>>>(true, -1, p, off);",
        ),
    )
    expect_reject(
        "Rust bare function-item binding let f = ProgramMut::attach_uprobe::<&str>;",
        scan_rust_source(
            "r_fn_item.rs",
            "let f = ProgramMut::attach_uprobe::<&str>;",
        ),
    )
    expect_reject(
        "Rust parenthesized callee (ProgramMut::attach_uprobe)(...)",
        scan_rust_source(
            "r_paren_callee.rs",
            "(ProgramMut::attach_uprobe)(&progs.on_go_x509_parse_cert, true, -1, p, off);",
        ),
    )
    expect_reject(
        "Rust parenthesized turbofish callee (ProgramMut::attach_uprobe::<&(str)>)(...)",
        scan_rust_source(
            "r_paren_turbo_callee.rs",
            "(ProgramMut::attach_uprobe::<&(str)>)(&progs.on_go_x509_parse_cert, true, -1, p, off);",
        ),
    )
    expect_pass(
        "Rust valid allowlisted Turbofish attach_uprobe::<&(str)>(true)",
        scan_rust_source(
            "r_turbofish_ok.rs",
            "progs.on_d2i_x509_exit.attach_uprobe::<&(str)>(true, -1, p, off);",
        ),
    )
    expect_reject(
        "Rust attach_uprobe_with_opts path-literal retprobe:false spoofing",
        scan_rust_source(
            "r_spoof_path.rs",
            'progs.on_go_x509_parse_cert.attach_uprobe_with_opts(-1, "/tmp/retprobe: false ", off, evil_opts);',
        ),
    )
    expect_reject(
        "Rust attach_uprobe_with_opts struct string-literal spoofing",
        scan_rust_source(
            "r_spoof_field.rs",
            'progs.on_go_x509_parse_cert.attach_uprobe_with_opts::<&str>(-1, p, off, UprobeOpts { func_name: "retprobe: false ".into(), ..evil_opts });',
        ),
    )
    expect_pass(
        "Rust valid attach_uprobe_with_opts explicit retprobe: false",
        scan_rust_source(
            "r_opts_ok_false.rs",
            "progs.on_go_x509_parse_cert.attach_uprobe_with_opts(-1, p, off, UprobeOpts { retprobe: false, ..Default::default() });",
        ),
    )
    expect_pass(
        "Rust valid allowlisted attach_uprobe_with_opts explicit retprobe: true",
        scan_rust_source(
            "r_opts_ok_true.rs",
            "progs.on_d2i_x509_exit.attach_uprobe_with_opts(-1, p, off, UprobeOpts { retprobe: true, ..Default::default() });",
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
        "Rust valid allowlisted OpenSSL attach_uprobe(true)",
        scan_rust_source("r_ssl.rs", "progs.on_d2i_x509_exit.attach_uprobe(true, -1, p, off);"),
    )
    expect_pass(
        "Rust valid allowlisted UFCS attach_uprobe(true)",
        scan_rust_source("r_ufcs_ok.rs", "Program::attach_uprobe(&progs.on_gnutls_vfy_exit, true, -1, p, off);"),
    )

    # 7. BPF ELF strict uretprobe allowlist red-team test (synthetic readelf output)
    base_sec = (
        "  [ 1] uprobe            PROGBITS        0000000000000000 000040 000100 00  AX  0   0  8\n"
        "  [ 2] uretprobe         PROGBITS        0000000000000000 000140 000100 00  AX  0   0  8\n"
    )
    good_sym = (
        "    1: 0000000000000000    64 FUNC    GLOBAL DEFAULT    1 on_go_x509_parse_cert\n"
        "    2: 0000000000000040    64 FUNC    GLOBAL DEFAULT    1 on_gnutls_x509_crt_import\n"
        "    3: 0000000000000000    64 FUNC    GLOBAL DEFAULT    2 on_d2i_x509_exit\n"
    )
    bad_renamed_uret_sym = (
        good_sym
        + "    4: 0000000000000040    64 FUNC    GLOBAL DEFAULT    2 on_helper_exit\n"
    )
    expect_pass(
        "BPF ELF valid allowlisted uretprobe",
        inspect_readelf_outputs(base_sec, good_sym, b"\x7fELF", "selftest-good")[0],
    )
    expect_reject(
        "BPF ELF renamed unlisted uretprobe on_helper_exit",
        inspect_readelf_outputs(base_sec, bad_renamed_uret_sym, b"\x7fELF", "selftest-bad")[0],
    )

    # 8. CARGO_TARGET_DIR resolution & multi-skeleton discovery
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

    # 9. Hygiene & docs/site HTMLParser/JS red-team tests
    expect_reject("Hygiene CJK char", scan_hygiene_text("README.md", "hello \u4e2d\u6587 world"))
    expect_reject("Hygiene Win path", scan_hygiene_text("README.md", "path C:\\Users\\alice\\repo"))
    expect_reject("Hygiene Unix home", scan_hygiene_text("README.md", "path /home/alice/work"))
    expect_reject("Hygiene WSL path", scan_hygiene_text("README.md", "path /mnt/e/my_work/repo"))
    expect_reject(
        "Hygiene EC private key",
        scan_hygiene_text("doc.md", "-----BEGIN EC PRIVATE" + " KEY-----\n"),
    )
    expect_reject(
        "Hygiene ENCRYPTED private key",
        scan_hygiene_text("doc.md", "-----BEGIN ENCRYPTED PRIVATE" + " KEY-----\n"),
    )
    expect_reject(
        "Hygiene ghp token",
        scan_hygiene_text("doc.md", "token = gh" + "p_1234567890abcdef1234567890"),
    )
    expect_reject(
        "Hygiene ghs token",
        scan_hygiene_text("doc.md", "token = gh" + "s_1234567890abcdef1234567890"),
    )
    expect_reject(
        "Hygiene sk- token",
        scan_hygiene_text("doc.md", "key = sk" + "-1234567890abcdefghij123456"),
    )
    expect_reject(
        "Hygiene xoxb- token",
        scan_hygiene_text("doc.md", "slack = xox" + "b-1234567890-abcdef"),
    )
    expect_reject(
        "Hygiene internal ECS hostname",
        scan_hygiene_text("doc.md", "host iZ2ze12345abcdeZ ran bench"),
    )
    expect_reject("Hygiene placeholder", scan_hygiene_text("README.md", "https://github.com/your-org/tls-xray"))
    expect_reject("Hygiene site .innerHTML", scan_hygiene_text("docs/site/app.js", "el.innerHTML = x;"))
    expect_reject("Hygiene site ['innerHTML']", scan_hygiene_text("docs/site/app.js", "el['innerHTML'] = x;"))
    expect_reject("Hygiene site [\"outerHTML\"]", scan_hygiene_text("docs/site/app.js", 'el["outerHTML"] = x;'))
    expect_reject("Hygiene site insertAdjacentHTML", scan_hygiene_text("docs/site/app.js", "el.insertAdjacentHTML('beforeend', x);"))
    expect_reject("Hygiene site document.writeln", scan_hygiene_text("docs/site/app.js", "document.writeln(x);"))
    expect_reject("Hygiene site Function(", scan_hygiene_text("docs/site/app.js", "const f = Function('return 1');"))
    expect_reject("Hygiene site eval(", scan_hygiene_text("docs/site/app.js", "eval('1+1');"))
    expect_reject("Hygiene site bare eval ref", scan_hygiene_text("docs/site/app.js", "const e = eval; e('1+1');"))
    expect_reject("Hygiene site window.eval ref", scan_hygiene_text("docs/site/app.js", "window.eval('1+1');"))
    expect_reject("Hygiene site globalThis.Function ref", scan_hygiene_text("docs/site/app.js", "const F = globalThis.Function;"))
    expect_reject("Hygiene site CSS @import https", scan_hygiene_text("docs/site/style.css", '@import "https://evil.example/a.css";'))
    expect_reject("Hygiene site CSS @import proto-rel", scan_hygiene_text("docs/site/style.css", "@import '//evil.example/a.css';"))
    expect_reject(
        "Hygiene site missing CSP meta tag",
        scan_site_html(
            "docs/site/index.html",
            '<link rel="icon" href="data:,"><script src="./app.js"></script>',
        ),
    )
    expect_reject(
        "Hygiene site empty CSP meta tag",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="   "><script src="./app.js"></script>',
        ),
    )
    expect_reject(
        "Hygiene site multi-candidate srcset external URL",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<img srcset="./local-1x.png 1x, https://evil.example/2x.png 2x">',
        ),
    )
    expect_reject(
        "Hygiene site forbidden <base> tag",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<base href="https://evil.example/">',
        ),
    )
    expect_reject(
        "Hygiene site <a href=\"data:text/html,...\">",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<a href="data:text/html,<script>alert(1)</script>">x</a>',
        ),
    )
    expect_reject(
        "Hygiene site control-char obfuscated DaTa: href",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<a href=" \t\x01DaTa:text/html,hi">x</a>',
        ),
    )
    expect_reject(
        "Hygiene site vbscript: in formaction",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<button formaction="vbscript:msgbox(1)">go</button>',
        ),
    )
    expect_reject(
        "Hygiene site blob: in form action",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<form action="blob:https://example.com/abc"></form>',
        ),
    )
    expect_reject(
        "Hygiene site non-icon <link rel=\"stylesheet\" href=\"data:,\">",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<link rel="stylesheet" href="data:,">',
        ),
    )
    expect_reject(
        "Hygiene site non-empty icon <link rel=\"icon\" href=\"data:image/svg+xml,...\">",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<link rel="icon" href="data:image/svg+xml,<svg/>">',
        ),
    )
    expect_reject(
        "Hygiene site weak CSP default-src *",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src *; script-src \'self\'">',
        ),
    )
    expect_reject(
        "Hygiene site weak CSP upgrade-insecure-requests only",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">',
        ),
    )
    expect_reject(
        "Hygiene site weak CSP missing script-src",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">',
        ),
    )
    expect_reject(
        "Hygiene site weak CSP script-src https:",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' https:">',
        ),
    )
    expect_reject(
        "Hygiene site weak CSP script-src data:",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' data:">',
        ),
    )
    expect_reject(
        "Hygiene site weak CSP default-src blob:",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\' blob:; script-src \'self\'">',
        ),
    )
    expect_reject(
        "Hygiene site meta refresh external https URL",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<meta http-equiv="refresh" content="0; url=https://evil.example/phish">',
        ),
    )
    expect_reject(
        "Hygiene site meta refresh protocol-relative URL",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<meta http-equiv="refresh" content="0; url=//evil.example/phish">',
        ),
    )
    expect_reject(
        "Hygiene site meta refresh javascript: URL",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<meta http-equiv="refresh" content="0; url=javascript:alert(1)">',
        ),
    )
    expect_reject(
        "Hygiene site meta refresh data: URL",
        scan_site_html(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<meta http-equiv="refresh" content="0; url=data:text/html,<script>alert(1)</script>">',
        ),
    )
    expect_reject("Hygiene site inline <script>", scan_hygiene_text("docs/site/index.html", "<script>alert(1)</script>"))
    expect_reject("Hygiene site <script src> with inline body", scan_hygiene_text("docs/site/index.html", '<script src="./app.js">alert(1)</script>'))
    expect_reject("Hygiene site inline onclick", scan_hygiene_text("docs/site/index.html", '<button onclick="run()">x</button>'))
    expect_reject("Hygiene site inline ontoggle", scan_hygiene_text("docs/site/index.html", '<details ontoggle="run()"></details>'))
    expect_reject("Hygiene site javascript: URI", scan_hygiene_text("docs/site/index.html", '<a href="javascript:alert(1)">x</a>'))
    expect_reject("Hygiene site unsafe-inline CSP", scan_hygiene_text("docs/site/index.html", '<meta http-equiv="Content-Security-Policy" content="script-src \'self\' \'unsafe-inline\'">'))
    expect_reject("Hygiene site unsafe-eval CSP", scan_hygiene_text("docs/site/index.html", '<meta http-equiv="Content-Security-Policy" content="script-src \'self\' \'unsafe-eval\'">'))
    expect_reject("Hygiene site external CDN script", scan_hygiene_text("docs/site/index.html", '<script src="https://cdn.jsdelivr.net/npm/x"></script>'))
    expect_reject("Hygiene site protocol-relative img", scan_hygiene_text("docs/site/index.html", '<img src="//evil.example/a.png">'))
    expect_reject("Hygiene site evil repo prefix spoof", scan_hygiene_text("docs/site/index.html", '<a href="https://github.com/ionix-labs/tls-xray.evil.com">x</a>'))
    expect_reject("Hygiene site unexpected external link", scan_hygiene_text("docs/site/index.html", '<a href="https://evil.example/x">x</a>'))
    expect_pass(
        "Hygiene clean docs/site",
        scan_hygiene_text(
            "docs/site/index.html",
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'">'
            '<link rel="icon" href="data:,"><img srcset="./a-1x.png 1x, ./a-2x.png 2x">'
            '<a href="https://github.com/ionix-labs/tls-xray">repo</a>'
            '<a href="https://github.com/ionix-labs/tls-xray/releases">rel</a><script src="./app.js"></script>',
        )
        + scan_hygiene_text("docs/site/app.js", "const el = document.createElement('div'); el.textContent = 'ok';"),
    )

    # 10. Site version parity check
    expect_reject(
        "Site version parity mismatch",
        check_site_version_parity(
            '<span id="site-version">v0.4.0</span><code>ghcr.io/ionix-labs/tls-xray:v0.5.0</code>',
            "v0.5.0",
        ),
    )
    expect_pass(
        "Site version parity match",
        check_site_version_parity(
            '<span id="site-version">v0.5.0</span><code>ghcr.io/ionix-labs/tls-xray:v0.5.0</code>',
            "v0.5.0",
        ),
    )

    # 11. No-argument invocation must fail closed (rc == 2)
    proc = subprocess.run(
        [sys.executable, str(pathlib.Path(__file__).resolve())],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 2:
        errors.append(f"self-test FAILED: no-argument invocation exited {proc.returncode} (expected 2)")

    if not errors:
        print(
            "Security gate self-test passed (SSL/GnuTLS record APIs, C continuations/token-paste/"
            "adjacent-strings/escapes/macros, Rust concat!/escapes/aliased-receiver/UFCS/strict-uretprobe-allowlist, "
            "BPF ELF strict uretprobe allowlist, CARGO_TARGET_DIR multi-skel discovery, HTMLParser/JS "
            "docs/site XSS/CDN/CSP/spoofed-URL checks, encrypted-key/token/hostname hygiene, "
            "site version parity, and fail-closed rc=2 no-arg exit)."
        )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="tls-xray static, BPF ELF, version parity, and self-test security gates"
    )
    parser.add_argument(
        "--static",
        action="store_true",
        help="Run lexer-safe static zero-plaintext & strict uretprobe allowlist gate",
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
        help="Verify Git tag matches Cargo.toml, Helm Chart.yaml, daemonset.yaml, SECURITY.md, and docs/site/index.html",
    )
    parser.add_argument(
        "--hygiene",
        action="store_true",
        help="Run international open-source hygiene & docs/site HTMLParser/JS XSS/CDN gate",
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
            print("Static zero-plaintext & strict uretprobe allowlist gate passed across bpf/ and src/.")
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
