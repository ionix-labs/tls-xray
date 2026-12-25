# Contributing to tls-xray

Thank you for your interest in contributing to **tls-xray**. This guide outlines the development environment, engineering invariants, and verification gates required for pull requests.

## Core Engineering Invariants

All changes must preserve these non-negotiable guarantees:

1. **Zero-Plaintext Iron Law**: Never hook `SSL_read*`, `SSL_write*`, `SSL_peek*`, `gnutls_record_*`, or emit TLS `0x17` Application Data, ECH `enc`/`payload`, or private key material to userspace or ring buffers.
2. **Zero Go / GnuTLS-Import `uretprobe`**: Never attach `uretprobe` to Go binaries (goroutine stack growth invalidates return trampolines) or `gnutls_x509_crt_import`. Entry-only `uprobe` is mandatory, and all `uretprobe` attachments are gated by a strict allowlist.
3. **Bounded Resources & Verifier Budget**: Keep all eBPF programs well within Linux 5.14/5.15 BPF verifier limits (`< 5,000` verified instructions per program across Clang 14 through Clang 23) and enforce hard memory/map caps in both kernel and userspace.
4. **Zero Secrets in Repository**: Never commit private keys, API tokens, passwords, or machine-specific absolute paths.

## Development Prerequisites

### Cross-Platform Unit Testing (Linux, macOS, Windows)

- Rust toolchain `>= 1.87` (MSRV) with `rustfmt` and `clippy`
- Python `>= 3.10` (for security gate and report scripts)

### Linux eBPF CO-RE Build & Live Verification

- Linux kernel `>= 5.15` (or RHEL/CentOS Stream 9 `>= 5.14.0-763.el9` with backported `BPF_FUNC_spin_lock` for `BPF_PROG_TYPE_TRACING` and BTF at `/sys/kernel/btf/vmlinux`)
- `clang` (`>= 14`), `llvm-strip`, `pkg-config`, `libelf-dev` / `elfutils-libelf-devel`, `zlib1g-dev` / `zlib-devel`
- Optional for container/Kubernetes validation: `docker` or `podman`, `helm` (`>= 3.14`), `jq`

## Running Local Checks

Run all mandatory gates before opening a pull request:

```bash
# 1. Formatting
cargo fmt --all -- --check

# 2. Linting (zero warnings)
cargo clippy --locked --all-targets -- -D warnings

# 3. Unit & integration tests (includes official CycloneDX 1.6 & 1.7 JSON Schema validation)
cargo test --locked

# 4. Static zero-plaintext & zero-Go-uretprobe security gate
python3 scripts/verify_security_gates.py --self-test --static
```

On Linux after building the eBPF skeleton, also validate the compiled BPF ELF sections and symbols:

```bash
cargo build --locked --release
python3 scripts/verify_security_gates.py --self-test --static --bpf-elf
```

If you modify Helm charts or dashboards:

```bash
jq . deploy/grafana-dashboard.json > /dev/null
helm lint deploy/helm/tls-xray
helm template tls-xray deploy/helm/tls-xray --set cbom.specVersion=1.7 > /dev/null
```

## Pull Request Guidelines

- Keep commits focused and descriptive (Conventional Commits style preferred, e.g., `fix(bpf): ...`, `feat(cbom): ...`, `docs: ...`).
- Update `Cargo.lock` whenever dependencies or workspace versions change (`cargo update --workspace`).
- Add unit tests for new protocol parsers, OIDs/codepoints, CBOM fields, or DoS edge cases in `tests/protocol_and_cbom.rs`.
- Document any changes to Prometheus metrics in both `src/metrics.rs` and `deploy/grafana-dashboard.json` (verified by unit tests).

## Licensing

By contributing to `tls-xray`, you agree that your contributions will be licensed under:

- **Userspace code** (`src/`, `tests/`, `scripts/`, `deploy/`, `bench/`): dual-licensed under `Apache-2.0 OR MIT`.
- **Kernel eBPF code** (`bpf/`): dual-licensed under `BSD-2-Clause OR GPL-2.0` (`SPDX-License-Identifier: Dual BSD/GPL`).
