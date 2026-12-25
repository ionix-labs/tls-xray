# Changelog

All notable changes to `tls-xray` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-25

### Added

- **Layer-2C Zero-Plaintext GnuTLS Public X.509 Capture**:
  - Added ABI-stable `gnutls_handshake`, `gnutls_deinit`, entry-only `gnutls_x509_crt_import` (`GNUTLS_X509_FMT_DER = 0` only, zero `uretprobe`, never hooking `gnutls_x509_crt_export*`), and reentrancy-safe `gnutls_certificate_verify_peers3`/`gnutls_certificate_verify_peers2` uprobes (`CERT_SRC_GNUTLS_X509 = 4`, preserving the 112-byte `RawEventHdr`).
  - Extended `scripts/verify_security_gates.py` to hard-ban `gnutls_record_(recv|send|cork|uncork)*` across BPF C, Rust, and compiled BPF ELF sections/symbols/strings and verify `on_gnutls_x509_crt_import` is strictly in section `uprobe`.
- **OpenSSL 4.0 (`curveSM2MLKEM768`) & RFC 8998 Codepoints + CBOM 1.7 Mapping**:
  - Registered `0x11EE` (`curveSM2MLKEM768`, HybridPqc L3), `0x0029` (`curveSM2`), `0x00C6` (`TLS_SM4_GCM_SM3`), `0x00C7` (`TLS_SM4_CCM_SM3`), `0x0708` (`sm2sig_sm3`), and X.509 OIDs `1.2.156.10197.1.501` (`SM2-SM3`) / `1.2.156.10197.1.301` (`SM2`) with CycloneDX 1.7 `algorithmFamily` (`ML-KEM`, `SM2`, `SM3`, `SM4`) and `ellipticCurve` (`oscaa/SM2`).
- **CycloneDX 1.7 Root-Level `citations` & CA/B SC-081v3 100-Day Countdown / Trust Scope**:
  - Emits root-level `citations` (RFC 6901 `pointers` covering 100% of `components[]` attributed to `tool:tls-xray:ebpf-probe`) strictly for `--cbom-spec 1.7` while keeping 1.6 output isolated with zero `citations` leakage.
  - Added `CertTrustScope` (`PublicTrusted`, `SelfSigned`, `LikelyPrivatePki`), `days_until_100d_milestone` (`2027-03-15`), `exceeds_100d_limit`, CLI `[self-signed]`/`[private-pki]` tags, and 3 zero-high-cardinality Prometheus gauges (`tls_xray_sc081_100d_at_risk`, `tls_xray_sc081_private_pki_advisories`, `tls_xray_sc081_100d_countdown_days`) with 100% Grafana dashboard parity.
- **Dual-Arch Live Kernel Smoke CI, Hygiene Gate & Zero-Dependency Top-50 Scorecard**:
  - Added `scripts/ci_live_smoke.sh` (4 zero-external-network loopback scenarios covering OpenSSL, stripped Go 1.24+ `X25519MLKEM768`, UDP QUIC v1 Initial with coalesced 1-RTT canary truncation, and GnuTLS `gnutls-cli` under least-privilege `setpriv` with `CAP_SYS_ADMIN=0`) wired into x86_64 and aarch64 CI.
  - Added zero-dependency GitHub Pages Top-50 PQC & SC-081v3 Scorecard (`docs/site/`, `.github/workflows/pages.yml`) with dual-mode zero-404 dataset routing and `--hygiene` + `SECURITY.md` `--version-tag` checks in `scripts/verify_security_gates.py`.

### Verified

- **3-Compiler Dual-Kernel BPF Verifier**: Verified all 28/28 active BPF programs load cleanly (`rc=0`, all `< 5,000` insns) across WSL2 `5.15` (`Ubuntu clang 14.0.0`, max `3,492` insns; `on_go_x509_parse_cert=1,955`; `on_gnutls_x509_crt_import=2,440`), Dockerfile `Debian clang 14.0.6` (max `3,456` insns; `1,778` / `2,326`), and EL9 `5.14` (`clang 23.1.3`, max `4,477` insns; `1,756` / `2,215`), alongside 70/70 Rust integration tests and a `2.49 MiB` (`2,613,488`-byte) EL9 CO-RE release binary.
- **Official OpenSSL 4.0.4 & GnuTLS 3.8.10 Live Proofs**: Verified automatic OpenSSL 4.0.4 discovery (`/opt/openssl-4.0/lib64/libssl.so.4` & `libcrypto.so.4` without `--lib`) on live `X25519MLKEM768` (`0x11EC`) and `curveSM2MLKEM768` (`0x11EE`, CycloneDX 1.7 `alg:kem:curvesm2mlkem768` schema valid), and real `gnutls-cli` (`libgnutls.so.30`) trusted (`cert_verify_ret=1`) and untrusted self-signed (`cert_verify_ret=0`) captures with `CANARY_LEAKS=0` and `drops=0`.
- **Tri-Mode Live Kernel Smoke**: Verified `scripts/ci_live_smoke.sh --strict` across `native`, `least-priv` (`CAP_SYS_ADMIN=0`), and non-privileged Podman `container` (`NoNewPrivs=1`, `CAP_SYS_ADMIN=0`, `CANARY_LEAKS=0`, `drops(l1=0,l2=0)`, `fail_closed=0`, `cbom16_components > 0`).

## [0.4.0] - 2026-12-21

### Added

- **CycloneDX 1.7 (ECMA-424 2nd Edition) Dual-Version CBOM**:
  - Added `--cbom-spec 1.6|1.7` CLI flag (default `1.6` for backwards compatibility) and `cbom.specVersion` Helm value.
  - Strictly isolated 1.6 and 1.7 serialization schemas: 1.7 emits typed `relatedCryptographicAssets` and official closed-set `ellipticCurve` / `algorithmFamily` values with zero deprecated 1.6 keys.
  - Bundled official OWASP CycloneDX 1.7 JSON Schema suite (`tests/fixtures/cyclonedx-1.7/`) with positive and negative tamper tests under `FormatChecker`.
- **RFC 9849 Encrypted Client Hello (ECH, `0xFE0D`)**:
  - Zero-copy, zero-allocation outer ECH extension parsing (`skip_vec_u16`) preserving the zero-plaintext boundary.
  - `Correlator` single-ECH orphan matching with concurrent-ECH fail-closed protection.
  - CLI `[ECH]` tagging, CBOM properties, low-cardinality `tls_xray_ech_offered` Prometheus gauge, and Grafana Dashboard Panel 10.
- **Expanded Post-Quantum Cryptography (PQC) Registries**:
  - Registered all 18 RFC 10073 Composite ML-DSA X.509 OIDs (`1.3.6.1.5.5.7.6.37`–`.54`).
  - Registered all 12 IANA-assigned SLH-DSA TLS `SignatureScheme` codepoints (`0x0911`–`0x091C`) and `EXT_SIGNATURE_ALGORITHMS_CERT` (`0x0032`).
- **OpenSSL 4.0 Preparation**:
  - Extended uprobe discovery for `libssl.so.4` / `libcrypto.so.4`, multi-distro `SYS_DIRS`, and `@@OPENSSL_4.0.0` versioned symbols.
- **Open-Source Release Polish**:
  - Added `LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-BSD-2-Clause`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and international English engineering docs (`docs/ARCHITECTURE_ADR.md`, `docs/SPEC.md`).
  - Updated repository, Helm Chart, DaemonSet, and GHCR container coordinates to `ionix-labs/tls-xray`.

### Fixed

- **Clang 14 BPF Verifier `-E2BIG` on `on_go_x509_parse_cert`**: Refactored `tls_xray_der_is_self_signed` into 4 pure-scalar global `__noinline` BPF subprograms (`tls_xray_der_read_tl`, `tls_xray_der_cmp8`, `tls_xray_der_dn_equal`, `tls_xray_der_is_self_signed`), reducing verified instructions from `1,000,001` (`-E2BIG`) down to `1,756`–`1,955` across Clang 14.0.0, Clang 14.0.6, and Clang 23.1.3.
- **Non-Privileged Container Seccomp `perf_event_open` `-EPERM`**: Added `seccompProfile: { type: Unconfined }` to `deploy/daemonset.yaml` and Helm Chart while maintaining `privileged: false` and zero `CAP_SYS_ADMIN`.
- **CI & Formatting Enforcement**: Added `cargo fmt --all -- --check` across CI (`x86_64` and `aarch64`) and Release workflows; tightened `verify_security_gates.py` with unified `_is_go_identifier()` and DaemonSet image version verification.

## [0.3.0] - 2026-12-20

### Added

- **Production Packaging & Observability**:
  - Multi-stage, multi-architecture `Dockerfile` (`linux/amd64`, `linux/arm64`), Kubernetes `DaemonSet`, Helm Chart (`deploy/helm/tls-xray/`), Prometheus `/metrics` & `/healthz` server, and Grafana dashboard (`deploy/grafana-dashboard.json`).
  - Multi-round A/B EL9 benchmark harness (`bench/tls_bench_harness.c`, `bench/run_benchmark.sh`, `bench/results_el9.json`).
  - Top 50 official container image PQC & SC-081v3 empirical study (`reports/TOP50_CONTAINER_PQC_SC081_REPORT.md`).
  - Official OWASP CycloneDX 1.6 JSON Schema validation suite (`tests/fixtures/cyclonedx-1.6/`).

### Security & Hardening

- Hardened Layer-1 kernel state machine with `bpf_spin_lock`, monotonic `STATE_DONE` invariant, TCP `MSG_TRUNC` rejection, TCP stream-start validation, per-CPU `in_use` CAS preemption guard, and fail-closed LRU eviction handling.
- Hardened QUIC RFC 9001/9369 correlator against unauthenticated Initial DoS, Retry CID flooding, `NEW_TOKEN` hijacking, and 0-byte SCID concurrency races.
- Added bounded `UprobeLinkRegistry` (256-inode cap with eviction), OpenSSL `SSL_clear` hook, and `scripts/verify_security_gates.py` automated zero-plaintext / zero-Go-uretprobe CI gate.

## [0.2.0] - 2026-12-19

### Added

- QUIC v1/v2 (RFC 9001 / RFC 9369) header protection removal and Initial AEAD decryption for HTTP/3 ClientHello & ServerHello visibility.
- Go stripped binary `.gopclntab` symbol discovery and entry-only `uprobe` on `crypto/x509.ParseCertificate` with dual-bucket self-signed CA budget.
- Cgroup v2 container ID resolution, SC-081v3 short-lived certificate compliance evaluation (200d / 100d / 47d milestones), and CycloneDX 1.6 CBOM generation.

## [0.1.0] - 2026-12-18

### Added

- Initial eBPF CO-RE (`libbpf-rs`) Layer-1 TCP handshake observer and Layer-2A OpenSSL/BoringSSL uprobe metadata engine.
- TLS 1.2/1.3 record reassembly, PQC hybrid key-exchange (`X25519MLKEM768` `0x11EC`, `SecP256r1MLKEM768` `0x11EB`, `SecP384r1MLKEM1024` `0x11ED`) and HelloRetryRequest (HRR) downgrade detection.
