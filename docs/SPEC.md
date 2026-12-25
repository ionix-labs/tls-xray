# Specification & Architectural Boundaries (`tls-xray v0.5.0`)

> **Mission**: Zero-plaintext, read-only, cloud-native eBPF observability engine for runtime TLS, QUIC/HTTP3, Encrypted Client Hello (RFC 9849), CA/B Forum SC-081v3 short-lived certificate compliance, and Post-Quantum Cryptography (PQC).  
> **Architecture Details**: See [ARCHITECTURE_ADR.md](ARCHITECTURE_ADR.md).  
> **Scope Decision**: Single-binary read-only observability probe covering TCP + QUIC/HTTP3 + ECH + OpenSSL 1.1/3.x/4.0 / BoringSSL / AWS-LC + GnuTLS + Go 1.18+ with CycloneDX 1.6 & 1.7 dual-version CBOM output. Inline transparent PQC upgrade proxies (TPROXY / `sockmap` MITM) are explicitly out of scope.

---

## 1. Delivered Capabilities & Permanent Non-Goals

### Delivered Capabilities (`v0.5.0`)

1. **Layer 1A (TCP + RFC 9849 ECH)**:
   - `fentry/fexit tcp_sendmsg` and BTF-adaptive dual-signature `fentry/fexit tcp_recvmsg` (`v515` 6-arg / `v519+` 5-arg) backed by `BPF_MAP_TYPE_SK_STORAGE` (`bpf_spin_lock`, monotonic `STATE_DONE`, and `seq` concurrency versioning), per-CPU atomic busy bits (`-mcpu=v3` preemption protection), and `BPF_MAP_TYPE_RINGBUF`.
   - `open_skel.load()` failure diagnostics inspect `/proc/sys/kernel/osrelease` (`uname -r`), OS `errno`, BTF availability, and verifier logs (minimum requirement: x86_64 Linux >= 5.15 or RHEL 9.4+ / EL9 with backported tracing `bpf_spin_lock`; aarch64 >= 5.18).
   - Enforces TCP stream-start validation (`bytes_sent`/`bytes_received`) and handshake byte 6 (`0x01`/`0x02`), rejects TCP `MSG_TRUNC (0x20)`, extracts real IPv4 addresses from dual-stack `::ffff:a.b.c.d`, captures only `ContentType 0x16` (`<= 8 KiB` per direction), and transitions fail-closed to `STATE_DONE` on `0x17` Application Data or any anomaly.
   - Zero-copy userspace parsing of **RFC 9849 ECH** (`0xFE0D`, `skip_vec_u16` — never storing `enc`/`payload`, never decrypting, never inferring `ech_accepted`) and `signature_algorithms_cert` (`0x0032`).
2. **Layer 1B (QUIC/HTTP3)**:
   - `fentry/fexit udp_sendmsg`/`udpv6_sendmsg` (`fexit` validates `ret >= 24`) and dual-signature `udp_recvmsg`/`udpv6_recvmsg`, multi-`iovec` scatter-gather linearization, and 1-byte rejection of 1-RTT Short Headers.
   - Userspace RFC 9001/9369 Initial header-protection removal & AEAD decryption, pre-authenticated table insertion, immediate return on `!out.authenticated`, single-Retry resets, CID-isolated connection keys, 64-segment `QuicCryptoBuffer` coalescing, and bounded 256-slot early Server Initial caching.
3. **Layer 2A (OpenSSL 1.1/3.x/4.0 / BoringSSL / AWS-LC / Netty / CPython)**:
   - Tracks `SSL_do_handshake`, `SSL_connect`, `SSL_accept`, `SSL_clear`, and `SSL_free` (cleaning `hs_map[tid]`) alongside the Layer-1 `0x16` active window to gate `d2i_X509`, `i2d_X509` (up to **16 KiB** DER supporting ML-DSA-87 and RFC 10073 Composite ML-DSA; oversized DER increments `ringbuf_drops_l2`), and `X509_verify_cert`.
   - `O_NONBLOCK` streaming `pread` ELF64 parser validates host architecture/endianness, strips GNU symbol version suffixes (`@@OPENSSL_4.0.0`), covers `libssl.so.4`/`libcrypto.so.4` and `/opt/openssl-4.0/lib*`, enforces a 48 MiB cumulative read budget, and evicts idle container `bpf_link` FDs via a 256-inode bounded `UprobeLinkRegistry`.
4. **Layer 2B (Go 1.18–1.25+) & Layer 2C (GnuTLS)**:
   - **Go**: Locates `crypto/x509.ParseCertificate` in stripped binaries via `.gopclntab` + `.rela.dyn` and attaches **entry-only `uprobe` (never Go `uretprobe`)**, using underflow-safe cross-CPU timestamps, dual-bucket atomic token buckets, and 4 pure-scalar global `__noinline` BPF DER subprograms (`tls_xray_der_read_tl`, `tls_xray_der_cmp8`, `tls_xray_der_dn_equal`, `tls_xray_der_is_self_signed` + `der_byte_at` barrier).
   - **GnuTLS**: Discovers `libgnutls.so*` and attaches `gnutls_handshake`, `gnutls_deinit`, entry-only `gnutls_x509_crt_import` (`GNUTLS_X509_FMT_DER = 0`, zero `uretprobe`, never hooking `gnutls_x509_crt_export*` or `gnutls_record_*`), and `gnutls_certificate_verify_peers3`/`gnutls_certificate_verify_peers2`.
5. **Userspace Protocol, Compliance, CBOM & Operations Engine**:
   - Full `ClientHello`/`ServerHello`/HRR/ECH parser supporting RFC 10024 (`0x11EC`/`0x11EB`/`0x11ED`), OpenSSL 4.0 `curveSM2MLKEM768` (`0x11EE`), RFC 8998 (`0x0029`/`0x00C6`/`0x00C7`/`0x0708`), legacy draft `0x6399`, ML-DSA (`0x0904`–`0x0906`), and all 12 IANA SLH-DSA TLS `SignatureScheme` values (`0x0911`–`0x091C`).
   - `x509-parser` supporting all 18 RFC 10073 Composite ML-DSA OIDs (`1.3.6.1.5.5.7.6.37`–`.54`), SM2/SM2-SM3 OIDs (`1.2.156.10197.1.301`/`.501`), and inclusive-second CA/B Forum SC-081v3 compliance evaluation with `CertTrustScope` (`PublicTrusted`/`SelfSigned`/`LikelyPrivatePki`) and 100-day milestone countdown (`2027-03-15`).
   - Dual-version **CycloneDX 1.6 & 1.7 (ECMA-424 2nd Edition)** CBOM export (`--cbom-spec 1.6|1.7`, with 1.7 root-level `citations`) validated offline against official OWASP JSON Schemas with `FormatChecker`.
   - Bounded-concurrency Prometheus `/metrics` (100% matched with `deploy/grafana-dashboard.json`) & `/healthz`, least-privilege Kubernetes DaemonSet/Helm Chart, multi-arch `Dockerfile`, dual-arch live kernel CI smoke (`scripts/ci_live_smoke.sh`), and zero-dependency Top-50 Scorecard (`docs/site/`).

### Permanent Redlines (Prohibited by Policy & CI Gates)

- Inline MITM / transparent PQC upgrade proxies (TPROXY / `sockmap`).
- Any hook on `SSL_read*`, `SSL_write*`, `SSL_peek*`, or `gnutls_record_(recv|send|cork|uncork)*` plaintext buffers, `gnutls_x509_crt_export*`, or any persistence/decryption of ECH `enc`/`payload` (blocked by static & BPF ELF CI gates).
- Any Go `uretprobe` attachment (prevents goroutine stack-growth corruption; blocked by static & BPF ELF CI gates).
- Hardcoding unassigned IANA draft codepoints (`draft-ietf-tls-composite-mldsa-00` `TBD1`–`TBD16`, `draft-beck-tls-hybrid-codepoints-00` `TBD1`–`TBD6`).

---

## 2. Operational Boundaries & Prerequisites

| Boundary | Root Cause & Runtime Behavior | Mitigation / Operator Guidance |
| :--- | :--- | :--- |
| **Non-Privileged Container Seccomp** | Without `CAP_SYS_ADMIN`, container runtime `RuntimeDefault` seccomp profiles block `bpf(2)` and/or `perf_event_open(2)` with `-EPERM` (Podman 5.8.5 blocks `perf_event_open(2)`, causing 0 Layer-2 uprobes). | `deploy/daemonset.yaml` and the Helm Chart set `seccompProfile: { type: Unconfined }` while keeping `privileged: false`, `readOnlyRootFilesystem: true`, and zero `CAP_SYS_ADMIN`. Strict clusters can substitute a custom `Localhost` profile allowing `bpf` and `perf_event_open`. |
| **Minimum Kernel (`bpf_spin_lock` in Tracing)** | Vanilla Linux 5.14 and unbackported early RHEL 9 kernels disallow `BPF_FUNC_spin_lock#93` in `BPF_PROG_TYPE_TRACING` programs. | Requires **x86_64 Linux >= 5.15** (or **RHEL 9.4+ / EL9** with backported tracing `bpf_spin_lock`, e.g., `5.14.0-763.el9`) or **aarch64 >= 5.18** with BTF. `open_skel.load()` emits actionable permission/BTF/kernel diagnostics on failure. |
| **`CONFIG_IPV6=m`** | Modular IPv6 kernels may omit `udpv6_sendmsg`/`udpv6_recvmsg` from `/sys/kernel/btf/vmlinux`. | Logs an explicit stderr warning and disables IPv6 QUIC capture; IPv4 TCP/QUIC and dual-stack `::ffff:` TCP continue normally. |
| **Oversized TLS 1.2 Chains & >16 KiB DER** | Layer-1 TCP handshake buffers are capped at 8 KiB per direction; Layer-2 DER capture is capped at 16 KiB per certificate. | Layer-2 `d2i_X509`/`i2d_X509` captures certificates individually up to 16 KiB; certificates >16 KiB (e.g., large SLH-DSA) fail closed and increment `ringbuf_drops_l2`. |
| **Oversized Go `.gopclntab` (> 32 MiB)** | Streaming ELF discovery enforces 32 MiB per-section and 48 MiB cumulative read budgets to prevent OOM. | Oversized binaries skip Layer-2 Go uprobe attachment while keeping 100% Layer-1 TCP/QUIC PQC visibility. |
| **Go Non-mTLS & Static BoringSSL Servers** | Go `crypto/x509.ParseCertificate` parses peer certificates only; static BoringSSL binaries (e.g., Envoy) omit exported `i2d_X509`. | Layer-1 still captures full TLS version, PQC negotiation, HRR, and silent downgrades; server-local leaf certs can be observed from client peers or external probes. |
| **Unconnected UDP QUIC & Ephemeral Containers** | Unconnected UDP lacks a dedicated per-peer `sock_cookie`; `< 0.5 ms` containers may exit before `/proc` uprobe attachment. | Unconnected QUIC correlates Layer-2 certs via PID + ±500 ms + SNI/SAN; Layer-1 always captures 100% of handshakes. |
| **Private CAs & SC-081v3** | CA/B Forum SC-081v3 applies legally to publicly trusted CAs. | Private/enterprise PKI leaves receive advisory evaluation against the same 200d/100d/47d thresholds; CA/non-leaf certificates report `NotApplicableCa`. |
| **OpenSSL 4.0 Live Uprobe Coverage** | Verified live against official **OpenSSL 4.0.4** (`libssl.so.4`/`libcrypto.so.4` auto-discovered under `/opt/openssl-4.0/lib64`, `@@OPENSSL_4.0.0` stripping, `0x11EC` & `0x11EE` live capture). | Custom OpenSSL 4.0 prefixes outside `SYS_DIRS` are attached via active `/proc/[pid]/maps` discovery or explicit `--lib`. |
| **Concurrent ECH Memory-BIO Fallback** | Outer `public_name` SNI intentionally differs from the inner leaf certificate CN/SAN. | `sock_cookie != 0` matches deterministically by kernel cookie; `sock_cookie == 0` falls back only when exactly 1 empty ECH candidate exists in the PID ±500 ms window (`>= 2` fail closed). |

---

## 3. Dual-Kernel Empirical Verification Record (`v0.5.0`)

> **Operational Security Note**: All eBPF kernel tests are executed in isolated test environments. Never debug unverified probes on production nodes, and never store credentials, private keys, tokens, or internal hostnames in the repository.

| Verification Suite | Acceptance Criteria | Empirical Result | Status |
| :--- | :--- | :--- | :---: |
| **1. Dual-Kernel 3-Compiler BPF Verifier** | Zero `-E2BIG` across WSL2 `5.15.167.4` (`Ubuntu clang 14.0.0-1ubuntu1.1`) and EL9 `5.14.0-763.el9` (Dockerfile `Debian clang 14.0.6` + host `clang 23.1.3`) loading all 28 active BPF programs with every program `< 5,000` insns | All **28/28** active programs loaded (`rc=0`): WSL2 `clang 14.0.0` max `3,492` insns (`on_go_x509_parse_cert=1,955`, `on_gnutls_x509_crt_import=2,440`); Dockerfile `Debian clang 14.0.6` max `3,456` insns (`1,778` / `2,326`); EL9 host `clang 23.1.3` max `4,477` insns (`1,756` / `2,215`); **67/67** Rust integration tests + `cargo fmt --check` + `clippy -D warnings` + `verify_security_gates.py --self-test --static --bpf-elf --hygiene --version-tag v0.5.0` passed (`2.49 MiB` / `2,611,248`-byte EL9 release binary) | [x] |
| **2. Official OpenSSL 4.0.4 & GnuTLS 3.8.10 Live Proofs** | Auto-attach `/opt/openssl-4.0/lib64/libssl.so.4` & `libcrypto.so.4` without `--lib` for `X25519MLKEM768` (`0x11EC`) and `curveSM2MLKEM768` (`0x11EE`) + CBOM 1.7 Schema; live `gnutls-cli` (`libgnutls.so.30`) trusted & untrusted self-signed | **OpenSSL 4.0.4**: `0x11EC` and `0x11EE` captured with `PeerD2i`, `cert_verify_ret=1`, `alg:kem:curvesm2mlkem768` (`algorithmFamily="ML-KEM"`), 0 CycloneDX 1.7 schema errors, `CANARY_LEAKS=0`, `appdata_0x17_done=8`, `drops(l1=0,l2=0)`. **GnuTLS 3.8.10**: trusted CA-signed (`GnuTlsX509`, `cert_verify_ret=1`) and untrusted self-signed (`GnuTlsX509`, `cert_verify_ret=0`) captured with `CANARY_LEAKS=0` and `drops_l2=0` | [x] |
| **3. Tri-Mode Live Smoke (`native`, `least-priv`, Podman `container`) & Scorecard** | `scripts/ci_live_smoke.sh --strict` across `native`, `least-priv` (`CAP_SYS_ADMIN=0`), and non-privileged Podman `container`; dual-mode zero-404 Scorecard (`docs/site/`) | All 3 modes passed (`rc=0`, `NoNewPrivs=1` in `container`, `CAP_SYS_ADMIN=0` in `least-priv`/`container`, `CANARY_LEAKS=0`, `drops(l1=0,l2=0)`, `fail_closed=0`, Scenarios A/B/C/D all `True`, `cbom16_components > 0`, CycloneDX 1.6 & 1.7 + `citations` schema valid). Dual-mode Scorecard verified zero HTTP 404s, strict CSP (no `'unsafe-inline'`, no external assets, no `innerHTML`), and exact filter counts (`50/45/25/5/4/9`) | [x] |
| **4. Preserved Multi-Round Cloud Benchmarks & Top-50 Study** | 5-round alternating A/B EL9 benchmark (`bulk >= 5s`) + Top 50 official container images study + Helm lint/template | Preserved verbatim in [bench/results_el9.json](../bench/results_el9.json) (`7,040 MiB` `0x17` `-6.32%` / `30 ms` CPU / `1,351,706` `hotpath_skipped`; 1,000-conn `VmRSS` `13.0 -> 25.1 MiB`; 4-thread burst QPS `-21.27%`, `drops=0`) and [reports/TOP50_CONTAINER_PQC_SC081_REPORT.md](../reports/TOP50_CONTAINER_PQC_SC081_REPORT.md) | [x] |
