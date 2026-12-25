# tls-xray

[![CI](https://github.com/ionix-labs/tls-xray/actions/workflows/ci.yml/badge.svg)](https://github.com/ionix-labs/tls-xray/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ionix-labs/tls-xray)](https://github.com/ionix-labs/tls-xray/releases/latest)
[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/License-Apache--2.0%20OR%20MIT-blue.svg)](LICENSE-APACHE)
[![BPF License: Dual BSD/GPL](https://img.shields.io/badge/eBPF%20Kernel-Dual%20BSD%2FGPL-green.svg)](bpf/tls_xray.bpf.c)

> **Zero-plaintext, least-privilege cloud-native runtime TLS, QUIC/HTTP3, ECH (RFC 9849), CA/B Forum SC-081v3, and Post-Quantum Cryptography (PQC) eBPF observability engine.**
>
> **Not to be confused with `eurecom-s3/x-ray-tls`**: `eurecom-s3/x-ray-tls` is an academic memory-forensics/decryption tool that extracts TLS session keys from process memory. **`tls-xray` is strictly zero-plaintext and read-only** — it **never** hooks `SSL_read` / `SSL_write` / `SSL_peek`, **never** extracts session keys or decrypts application traffic or ECH payloads, and observes only cleartext handshake metadata and public X.509 DER certificates.

`tls-xray` is a single-binary Rust + CO-RE eBPF read-only probe (`v0.5.0`) that inspects live TLS 1.2/1.3, QUIC/HTTP3 (RFC 9001/9369), Encrypted Client Hello (RFC 9849), OpenSSL 1.1/3.x/4.0, BoringSSL, AWS-LC, GnuTLS, and stripped Go 1.18–1.25+ X.509 certificates across host processes and containers — without decrypting application traffic, without hooking `SSL_read`/`SSL_write`/`SSL_peek` or `gnutls_record_*`, without attaching unsafe `uretprobe`s to Go binaries, and without fragile OpenSSL struct offsets.

![tls-xray v0.5.0 live zero-plaintext eBPF scan](docs/assets/demo-scan.svg)

### Try It in 30 Seconds (Read-Only Audit, No Cluster Changes)

Run a one-shot 30-second audit on any Linux `x86_64` or `arm64` host (`>= 5.15` or RHEL 9.4+ / EL9 with BTF) using the public multi-arch container image (`privileged: false`, zero `CAP_SYS_ADMIN`):

```bash
docker run --rm --pid=host --network=host \
  --cap-drop=ALL --cap-add=BPF --cap-add=PERFMON --cap-add=SYS_PTRACE --cap-add=DAC_READ_SEARCH \
  --security-opt seccomp=unconfined \
  -v /sys/kernel/btf/vmlinux:/sys/kernel/btf/vmlinux:ro \
  -v "$(pwd):/out" \
  ghcr.io/ionix-labs/tls-xray:v0.5.0 \
  scan --duration 30s --cbom-spec 1.7 --cbom /out/cbom.json
```

Or download a prebuilt single static-skeleton binary (`linux-x86_64` / `linux-aarch64`) from [GitHub Releases](https://github.com/ionix-labs/tls-xray/releases/latest):

```bash
curl -fsSLO https://github.com/ionix-labs/tls-xray/releases/download/v0.5.0/tls-xray-v0.5.0-linux-x86_64.tar.gz
tar -xzf tls-xray-v0.5.0-linux-x86_64.tar.gz
sudo ./tls-xray-v0.5.0-linux-x86_64/tls-xray scan --duration 30s --cbom-spec 1.7 --cbom cbom.json
```

---

## Key Capabilities (`v0.5.0`)

1. **TCP + QUIC/HTTP3 PQC & ECH Visibility (`RFC 10024` / `RFC 9849` / `RFC 9001` / `RFC 9369` / `RFC 10073` / `RFC 8998`)**:
   - **TCP Layer-1**: Kernel `fentry`/`fexit` on `tcp_sendmsg` & dual-variant (`vlen=5/6`) `tcp_recvmsg` with CO-RE `iov_iter` (`ITER_IOVEC` / `ITER_UBUF`, x86_64 Linux >= 5.15 or RHEL 9.4+ / EL9 kernels with tracing `bpf_spin_lock` backport, aarch64 >= 5.18, up to 6.12+), `BPF_MAP_TYPE_SK_STORAGE` + `bpf_spin_lock` monotonic `STATE_DONE` & sequence guard, stream-start (`bytes_sent`/`bytes_received`) & 6th-byte (`0x01`/`0x02`) validation, dual-stack `::ffff:a.b.c.d` IPv4-mapped address extraction, and >1.5 KB fragmented `X25519MLKEM768` (`0x11EC`) / `SecP256r1MLKEM768` (`0x11EB`) / OpenSSL 4.0 `curveSM2MLKEM768` (`0x11EE`) + RFC 8998 (`0x0029`/`0x00C6`/`0x00C7`/`0x0708`) `ClientHello` + **ML-DSA-44/65/87** (`0x0904`–`0x0906`) + **SLH-DSA** (`0x0911`–`0x091C`, 12 IANA schemes) + `signature_algorithms_cert` (`0x0032`) capture. *(Note: as of `2026-12-25`, `draft-ietf-tls-composite-mldsa-00` `TBD1`–`TBD16` and `draft-beck-tls-hybrid-codepoints-00` `TBD1`–`TBD6` remain `Unassigned` in IANA and are intentionally not hardcoded.)*
   - **Zero-Plaintext ECH (`RFC 9849`, `0xFE0D`)**: Strictly validates `outer(0)`/`inner(1)` wire structure and extracts `ech_offered` + `ech_config_id` without saving `enc`/`payload`, without decrypting ECH, and without inferring `ech_accepted`. Cookie-bound flows (`sock_cookie != 0`) preserve inner leaf certificates even when outer `public_name` SNI differs from leaf CN/SAN; Memory BIO fallback applies a fail-closed single-candidate rule (strictly skipped on `>= 2` concurrent ECH flows). Surfaced in CLI (`[ECH]`, `ech=N`), CBOM 1.6/1.7 (`tls-xray:ech_offered`, `tls-xray:sni_scope="ech_outer"`, `tls-xray:ech_config_id`), and zero-label Prometheus gauge `tls_xray_ech_offered` (Grafana Panel 10).
   - **QUIC/HTTP3 Layer-1B**: Kernel `fentry`/`fexit` on `udp_sendmsg`/`udpv6_sendmsg`/`udp_recvmsg`/`udpv6_recvmsg` (verifying `ret >= 24` on send exit, scatter-gather `iovec` linearization, and 1-byte Short Header 1-RTT rejection) + pure-Rust RFC 9001/9369 Initial key derivation, pre-authenticated flow creation, early unauthenticated rejection, bounded single-Retry RFC 9000 §8.1/§17.2.5 reset, and CID-scoped multi-connection tracking.
2. **ABI-Stable OpenSSL 1.1/3.x/4.0 / BoringSSL / AWS-LC, GnuTLS & Stripped Go Runtime Certificate Capture**:
   - **OpenSSL / BoringSSL / AWS-LC / Netty / CPython (Layer-2A)**: Captures raw RFC 5280 ASN.1 DER (up to **16 KiB** for **NIST FIPS 204 ML-DSA-87** and **RFC 10073** 18 Composite ML-DSA X.509 OIDs `1.3.6.1.5.5.7.6.37`–`.54`) at `d2i_X509`, `i2d_X509`, and `X509_verify_cert` (with `SSL_free`/`SSL_clear` state cleanup) via event-driven `/proc` discovery with streaming `O_NONBLOCK` `pread` ELF64 host-arch validation, `libssl.so.4`/`libcrypto.so.4` + `@@OPENSSL_4.0.0` symbol version stripping + `/opt/openssl-4.0/lib*` search paths, a 48 MiB per-ELF read budget, and a bounded 256-inode `bpf_link` registry with evict-before-attach liveness reclamation and capacity-gated ELF inspection.
   - **GnuTLS (Layer-2C)**: Discovers `libgnutls.so*` and attaches `gnutls_handshake`, `gnutls_deinit`, entry-only `gnutls_x509_crt_import` (`GNUTLS_X509_FMT_DER = 0` only, zero `uretprobe`, never hooking `gnutls_x509_crt_export*` or `gnutls_record_*`), and `gnutls_certificate_verify_peers3`/`gnutls_certificate_verify_peers2`.
   - **Go 1.18–1.25+ (`crypto/x509.ParseCertificate`, Layer-2B)**: Entry-only `uprobe` via `.gopclntab` + `.rela.dyn` `R_*_RELATIVE` PIE validation with an atomic two-bucket DER token bucket and verifier-friendly global `__noinline` ASN.1 DER self-signed classifier (`tls_xray_der_read_tl`, branchless `tls_xray_der_cmp8`, `tls_xray_der_dn_equal`, `tls_xray_der_is_self_signed`) so `SystemCertPool()` root CA loads never starve TLS 1.3 leaf certificates (**zero Go `uretprobe`** so `runtime.morestack` can never crash target services).
3. **Zero-Plaintext Iron Law**:
   - **Zero hooks** on `SSL_read*` / `SSL_write*` / `SSL_peek*` or `gnutls_record_(recv|send|cork|uncork)*` and **zero Go `uretprobe`** (enforced by CI static source, BPF ELF section, and live-kernel least-privilege smoke gates).
   - Fail-closed in-kernel TLS framing machine intercepts TCP `MSG_TRUNC (0x20)`, rejects mid-stream/non-TLS connections, and transitions `SK_STORAGE` monotonically to `STATE_DONE` before copying a single byte of `0x17` Application Data (`< 20 ns` post-handshake hot path).
4. **Cloud-Native Production Observability & Dual-Version CycloneDX CBOM**:
   - **CA/B Forum Ballot SC-081v3** inclusive-second validity evaluation (`200d` / `100d` / `47d`), 100-day milestone countdown (`2027-03-15`), and `CertTrustScope` (`PublicTrusted` vs `SelfSigned` / `LikelyPrivatePki` advisory distinction; CA/non-leaf certificates labeled `NotApplicableCa`).
   - **OWASP CycloneDX 1.6 & 1.7 (ECMA-424 2nd Edition) CBOM** JSON export (`--cbom`, `--cbom-spec 1.6|1.7` default `1.6`, atomic `--cbom-interval`, Helm `cbom.specVersion`) validated offline against official OWASP `bom-1.6.schema.json` and `bom-1.7.schema.json` + `cryptography-defs.schema.json` + `spdx.schema.json` + `jsf-0.82.schema.json` with strict schema isolation (1.7 root-level `citations` with RFC 6901 pointers, closed-enum `algorithmFamily`, namespaced `ellipticCurve`, typed `relatedCryptographicAssets`, `certificateFileExtension: "der"`; zero 1.7 leakage into 1.6).
   - **SIEM JSONL** (`--format jsonl`), atomic `--json`, bounded-concurrency **Prometheus `/metrics` & `/healthz`** (`--metrics-addr`), **Grafana v10+ dashboard** (`deploy/grafana-dashboard.json`, 100% metric parity), multi-arch **`Dockerfile`** (`linux/amd64` + `linux/arm64`), least-privilege **Kubernetes Helm Chart** (`deploy/helm/tls-xray/`), and zero-dependency **Top-50 Interactive Scorecard** (`docs/site/`).

---

## Top 50 Official Container Images Empirical Study

We scanned **50 unmodified official container images** across Base OSes, Language Runtimes, Web Servers/Proxies, Databases/Brokers, and Infra/CLI tools on `5.14.0-763.el9.x86_64` with Podman 5.8.5 and `tls-xray v0.3.0`. See the full data-driven report in [reports/TOP50_CONTAINER_PQC_SC081_REPORT.md](reports/TOP50_CONTAINER_PQC_SC081_REPORT.md) and raw dataset in [reports/data/top50_results.json](reports/data/top50_results.json):

- **45 / 50 images** executed live TLS handshakes (**28 component-runtime** + **17 base-image CLI**; `5 / 50` minimal Debian/Ubuntu base images ship no stock TLS CLI client).
- **25 / 45 (55.6%) overall** negotiated standardized RFC 10024 **`X25519MLKEM768`** out of the box — breaking down into **18 / 28 (64.3%) component-runtime** workloads (`golang:1.24-alpine`, `golang:alpine`, `node:22/24-alpine`, `python:3.11–3.13`, `ruby:3.4-alpine`, `php:8.4-cli-alpine`, `nginx:latest`, `caddy:2-alpine`, `haproxy:3.0/alpine`, `httpd:2.4-alpine`, `openresty/openresty:alpine`, `rabbitmq:4-alpine`, `curlimages/curl:latest`) and **7 / 17 (41.2%) base-image CLI** probes (`apk`/`openssl`/`curl` in `alpine:edge`, `postgres:16/17-alpine`, `redis:7-alpine`, `memcached:alpine`, `rust:slim`, `perl:5.40-slim` — not attributed to database daemons' native TLS listeners).
- **1 / 45 (2.2%)** (`golang:1.23-alpine`) negotiated deprecated draft **`X25519Kyber768Draft00` (`0x6399`)**.
- **19 / 45 (42.2%)** remained classical-only or silently downgraded PQC — including **4 major ingress/reverse proxy images** (`nginx:1.25-alpine`, `nginx:1.27-alpine`, `envoyproxy/envoy:v1.33-latest`, `traefik:v3.3`) that triggered both **`pqc_downgrade = true`** and an extra **1-RTT `HelloRetryRequest`**, plus **1 remote-endpoint downgrade** (`alpine/git:latest` → `github.com`).
- **Layer-2 leaf certificate capture**: **16 / 45 (35.6%)** scanned containers (other images use non-OpenSSL/non-Go stacks like JSSE/Erlang or exit faster than ephemeral `/proc` uprobe attach). Across outbound public endpoints, **9 / 9** leaf observations map to **3 / 3 unique upstream endpoints** (`cloudflare.com` 91d, `dl-cdn.alpinelinux.org` 90d, `github.com` 90d), all exceeding the **March 15, 2029 CA/B SC-081v3 47-day cap**.

---

## Cloud Performance Benchmark (Baseline, `5.14.0-763.el9.x86_64`, 2 vCPU Xeon Cascadelake, OpenSSL 3.5.10)

Reproducible 5-round alternating A/B results from `bench/run_benchmark.sh` + C11 harness `bench/tls_bench_harness.c` (full JSON with median/IQR/std/samples in [bench/results_el9.json](bench/results_el9.json), full TLS 1.3 `X25519MLKEM768` handshakes with `SSL_VERIFY_PEER`):

| Benchmark Metric | Baseline (No Probe) | With `tls-xray` Attached | Delta / Kernel Telemetry (Median across 5 A/B Rounds) |
| :--- | :---: | :---: | :--- |
| Single CO-RE binary size | — | **2.42 MiB** | Embedded BPF + QUIC + ECH + Go + CBOM 1.6/1.7 + Prometheus (`2,537,288` bytes) |
| Handshake latency `p50` (200 iters, client+server) | 967.17 µs (IQR 40.10) | 1213.75 µs (IQR 28.21) | `+246.58 µs` (`+25.50%`, ~123 µs/endpoint), **100% capture**, `drops=0` |
| Handshake latency `p95` (200 iters) | 1164.81 µs (IQR 236.60) | 1426.25 µs (IQR 212.92) | `+261.44 µs` (`+22.44%`) |
| Handshake latency `p99` (200 iters) | 1189.18 µs (IQR 214.84) | 1740.37 µs (IQR 361.46) | `+551.19 µs` (`+46.35%`) |
| Bulk **7,040 MiB** `0x17` AppData (~5.58s/run) | 1347.84 MB/s (IQR 99.58) | **1262.72 MB/s** (IQR 80.09) | `-6.32%` (shared-vCPU variance), `30.00 ms` probe CPU (~0.54% of 1 core), **`1,351,706` `hotpath_skipped`** |
| Sustained 1,000-conn `VmRSS` / `VmHWM` | — | **13.0 MiB → 25.1 MiB peak** | `13,352 kB → 25,712 kB`, `6,000` TLS + `2,000` DER, `drops(l1=0, l2=0)` |
| 4-Thread 5s burst QPS (2 vCPU) | 1718.49 QPS (IQR 62.69) | **1353.04 QPS** (IQR 43.12) | **`-365.45 QPS` (`-21.27%`)**, `6,767` conns, `drops(l1=0, l2=0)`, `fail_closed=0` |

> **Honest Burst Overhead Note**: Under synthetic maximum-rate back-to-back handshakes on a 2 vCPU node (both client and server instrumented in-process), Layer-2 OpenSSL `uprobe`/`uretprobe` traps reduce peak burst handshake QPS by `-21.27%` (`-365.45 QPS`). Post-handshake `0x17` bulk data transfer incurs near-zero probe CPU overhead (`30.00 ms` over `5.58 s`, `~0.54%` of 1 core). For extreme handshake-rate workloads where Layer-1 KEX visibility alone suffices, `--no-uprobes` eliminates uprobe trap cost.

---

## Empirical Verification Highlights (`v0.5.0`)

- **3-Compiler Dual-Kernel BPF Verifier (28/28 Active Programs, `< 5,000` Insns)**:
  - **WSL2 `5.15.167.4-microsoft-standard-WSL2` (`Ubuntu clang 14.0.0-1ubuntu1.1`)**: `28/28` loaded (`rc=0`), peak `3,492` insns (`tcp_sendmsg_exit`), `on_go_x509_parse_cert` `1,955` insns, `on_gnutls_x509_crt_import` `2,440` insns.
  - **Dockerfile Builder (`Debian clang 14.0.6`, verified on EL9 `5.14.0-763.el9`)**: `28/28` loaded (`rc=0`), peak `3,456` insns (`tcp_recvmsg_exit_v515`), `on_go_x509_parse_cert` `1,778` insns, `on_gnutls_x509_crt_import` `2,326` insns.
  - **EL9 Host (`5.14.0-763.el9.x86_64`, `clang 23.1.3`)**: `28/28` loaded (`rc=0`), peak `4,477` insns (`tcp_sendmsg_exit`), `on_go_x509_parse_cert` `1,756` insns, `on_gnutls_x509_crt_import` `2,215` insns; `67/67` Rust integration tests passing (`2.49 MiB` / `2,611,248`-byte EL9 CO-RE release binary).
- **Official OpenSSL 4.0.4 Live Auto-Discovery & PQC Proof (Without `--lib`)**: Automatically discovered `/opt/openssl-4.0/lib64/libssl.so.4` and `libcrypto.so.4` on EL9 and captured live TLS 1.3 `X25519MLKEM768` (`0x11EC`, `PeerD2i`, `cert_verify_ret=1`) and `curveSM2MLKEM768` (`0x11EE`, `PeerD2i`, `cert_verify_ret=1`, CycloneDX 1.7 `alg:kem:curvesm2mlkem768` with `algorithmFamily="ML-KEM"`, 0 schema errors, `CANARY_LEAKS=0`, `appdata_0x17_done > 0`).
- **Real GnuTLS 3.8.10 (`libgnutls.so.30`) Live Proof**: Captured trusted CA-signed (`cert_source="GnuTlsX509"`, `cert_verify_ret=1`) and untrusted self-signed (`cert_source="GnuTlsX509"`, `cert_verify_ret=0`) `gnutls-cli` handshakes with `CANARY_LEAKS=0` and `drops_l2=0`.
- **Least-Privilege & Non-Privileged Container Live Smoke (`scripts/ci_live_smoke.sh --strict`)**: Passed across `native`, `least-priv` (`CAP_SYS_ADMIN=0`), and non-privileged Podman `container` (`--read-only`, `--security-opt no-new-privileges:true` with `NoNewPrivs=1`, `--cap-drop=ALL`, `--cap-add=BPF --cap-add=PERFMON --cap-add=SYS_PTRACE --cap-add=DAC_READ_SEARCH`, `CAP_SYS_ADMIN=0`) exercising OpenSSL, stripped Go 1.24+ `X25519MLKEM768`, UDP QUIC v1 Initial with coalesced 1-RTT canary truncation, GnuTLS `gnutls-cli`, and offline CycloneDX 1.6 & 1.7 schema + `citations` validation (`CANARY_LEAKS=0`, `drops(l1=0,l2=0)`, `fail_closed=0`).

---

## Known Architectural Boundaries

- **OpenSSL 4.0 Live Probe Coverage**: Verified live against official **OpenSSL 4.0.4** (`libssl.so.4`/`libcrypto.so.4` automatic discovery under `/opt/openssl-4.0/lib64`, `@@OPENSSL_4.0.0` symbol-version stripping, `X25519MLKEM768` `0x11EC` & `curveSM2MLKEM768` `0x11EE`); custom installation prefixes outside `SYS_DIRS` are discovered via live `/proc/[pid]/maps` or explicit `--lib`.
- **Unassigned IANA PQC Draft Codepoints**: As of `2026-12-25`, `draft-ietf-tls-composite-mldsa-00` (`TBD1`–`TBD16`) and `draft-beck-tls-hybrid-codepoints-00` (`TBD1`–`TBD6`) remain `Unassigned` in IANA registries and are intentionally not hardcoded; RFC 10073 X.509 Composite ML-DSA (18 OIDs) and IANA SLH-DSA TLS `SignatureScheme` (`0x0911`–`0x091C`) are supported alongside `signature_algorithms_cert` (`0x0032`).
- **ECH Concurrent Memory BIO Fallback**: For `sock_cookie != 0` connections, ECH leaf certificates are correlated accurately by kernel socket cookie regardless of outer `public_name` SNI mismatch. For orphan Memory BIO / Go events (`sock_cookie == 0`), ECH fallback activates only when a single empty ECH candidate exists for that PID within `±500 ms`; `>= 2` concurrent ECH handshakes fail closed to prevent cross-connection certificate pollution. ECH payloads are never saved or decrypted, and `ech_accepted` is never inferred.
- **Non-Privileged Container Seccomp Requirement**: `tls-xray` never requires `privileged: true` or `CAP_SYS_ADMIN` — it runs read-only (`readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`) with `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`, and `CAP_DAC_READ_SEARCH`. However, default OCI/Kubernetes `RuntimeDefault` seccomp profiles block `bpf()` and/or `perf_event_open()` with `-EPERM` when `CAP_SYS_ADMIN` is dropped (empirically verified on Podman 5.8.5 / EL9 `5.14.0-763`, where default seccomp allows `bpf()` via `CAP_BPF` but rejects `perf_event_open()` with `-EPERM`, leaving `0` Layer-2 uprobes attached). `deploy/daemonset.yaml` and the Helm chart therefore set `securityContext.seccompProfile: { type: Unconfined }` by default; clusters enforcing seccomp can switch to a `Localhost` profile that explicitly permits `bpf` and `perf_event_open`.
- **Minimum Kernel Requirement (`bpf_spin_lock` in `BPF_PROG_TYPE_TRACING`)**: `tls-xray` requires `CONFIG_DEBUG_INFO_BTF=y` and kernel support for `bpf_spin_lock` inside `fentry`/`fexit` (`BPF_PROG_TYPE_TRACING`) — namely **x86_64 Linux >= 5.15** (or **RHEL 9.4+ / EL9 kernels with the tracing `bpf_spin_lock` backport**, e.g., `5.14.0-763.el9`) or **aarch64 Linux >= 5.18**. Vanilla upstream Linux 5.14 and early unbackported EL9 kernels reject `bpf_spin_lock` (#93) in tracing programs; on `open_skel.load()` failure, `tls-xray` diagnoses `uname -r`, OS `errno`, BTF availability, and verifier errors to surface an actionable privilege, BTF, or minimum-kernel diagnostic.
- **`CONFIG_IPV6=m` kernels**: When IPv6 is compiled as a loadable kernel module rather than built into vmlinux BTF, `udpv6_sendmsg`/`udpv6_recvmsg` may be absent from `/sys/kernel/btf/vmlinux`; IPv6 QUIC capture is gracefully disabled with a stderr warning while IPv4 TCP/QUIC and IPv4-mapped `::ffff:` dual-stack TCP continue operating normally.
- **Large TLS 1.2 certificate chains**: Layer-1 TCP handshake buffering is capped at 8 KiB per direction (`TLS_XRAY_MAX_HANDSHAKE_BYTES`), so exceptionally large TLS 1.2 Server `Certificate` chains may truncate before the final CA; Layer-2 `d2i_X509`/`i2d_X509` captures up to **16 KiB** per individual DER certificate (oversized DER such as large SLH-DSA certificates increments `ringbuf_drops_l2` and fails closed).
- **Large Go `.gopclntab` & ELF read budget**: Streaming ELF inspection enforces a 32 MiB per-section cap and a 48 MiB cumulative per-ELF read budget to prevent OOM on hostile or giant binaries; Go binaries whose `.gopclntab` exceeds 32 MiB remain Layer-1 visible without Go Layer-2 certificate uprobes.
- **Go non-mTLS servers & statically linked BoringSSL servers**: Go's `crypto/x509.ParseCertificate` runs when parsing peer certificates, so Go non-mTLS server-side leaf certs are not observed via that symbol; statically linked BoringSSL binaries without exported `i2d_X509` symbols (e.g., Envoy) provide full Layer-1 PQC/downgrade visibility without server-side Layer-2 DER capture.
- **Unconnected UDP QUIC & ephemeral containers**: Unconnected QUIC sockets correlate Layer-2 certificates via PID + ±500 ms + SNI/SAN matching; ultra-short-lived containers completing handshakes before on-demand `/proc/[pid]/maps` discovery (`< 0.5 ms`) still achieve 100% Layer-1 PQC/TLS capture.
- **Private / Enterprise PKI & SC-081v3**: CA/B Forum Ballot SC-081v3 legally governs publicly trusted TLS server subscriber certificates; private/internal PKI leaf certificates are evaluated against the same 200d/100d/47d milestones as an advisory posture signal, while CA/non-leaf certs are marked `NotApplicableCa`.

---

## Quick Start & Deployment

```bash
# Build single CO-RE release binary (embeds eBPF bytecode at compile time)
cargo build --release --locked

# Live 30s scan with ANSI table + CycloneDX 1.6 (default) or 1.7 CBOM JSON export
sudo ./target/release/tls-xray scan --duration 30s --cbom cbom.json
sudo ./target/release/tls-xray scan --duration 30s --cbom cbom-1.7.json --cbom-spec 1.7

# SIEM JSONL streaming + Prometheus /metrics + periodic atomic CBOM flush
sudo ./target/release/tls-xray scan --format jsonl --metrics-addr 0.0.0.0:9464 \
  --cbom /var/run/tls-xray/cbom.json --cbom-spec 1.7 --cbom-interval 60s

# CI security gate (exit code 2 if any CRITICAL finding is observed)
sudo ./target/release/tls-xray scan --duration 60s --cbom cbom.json --fail-on critical

# Deploy least-privilege Kubernetes DaemonSet via Helm (UID 0 + CAP_BPF/PERFMON/SYS_PTRACE/DAC_READ_SEARCH + seccompProfile=Unconfined, no CAP_SYS_ADMIN, limits.cpu=200m)
helm install tls-xray deploy/helm/tls-xray -n observability --create-namespace

# Non-privileged Podman/Docker live scan (zero --privileged, zero CAP_SYS_ADMIN)
podman run --rm --security-opt seccomp=unconfined \
  --cap-drop=ALL --cap-add=BPF --cap-add=PERFMON --cap-add=SYS_PTRACE --cap-add=DAC_READ_SEARCH \
  --pid=host --network=host --read-only --memory=128m \
  --tmpfs /var/run/tls-xray:rw,size=16m \
  -v /sys/kernel/btf/vmlinux:/sys/kernel/btf/vmlinux:ro \
  ghcr.io/ionix-labs/tls-xray:v0.5.0 scan --metrics-addr 0.0.0.0:9464 --cbom /var/run/tls-xray/cbom.json --cbom-spec 1.7
```

---

## Documentation & Community

- **Architecture & Decisions**: [docs/ARCHITECTURE_ADR.md](docs/ARCHITECTURE_ADR.md)
- **Specification & Verified Boundaries**: [docs/SPEC.md](docs/SPEC.md)
- **Top 50 Official Container Images PQC & SC-081v3 Report**: [reports/TOP50_CONTAINER_PQC_SC081_REPORT.md](reports/TOP50_CONTAINER_PQC_SC081_REPORT.md)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)

---

## Development, Benchmarks & Testing

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 scripts/verify_security_gates.py --self-test --static --bpf-elf --hygiene --version-tag v0.5.0
helm lint deploy/helm/tls-xray && helm template tls-xray deploy/helm/tls-xray >/dev/null
sudo ROUNDS=5 bash bench/run_benchmark.sh bench/results_el9.json
sudo python3 scripts/scan_top50_images.py
python3 scripts/generate_top50_report.py
```

---

## License

- **Userspace Rust code (`src/`, `tests/`, `scripts/`, `deploy/`, `bench/`)**: Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
- **Kernel eBPF C code (`bpf/`)**: Dual-licensed under [BSD-2-Clause](LICENSE-BSD-2-Clause) or GPL-2.0 (`SPDX-License-Identifier: Dual BSD/GPL`), required for compatibility with Linux kernel eBPF GPL helpers.
