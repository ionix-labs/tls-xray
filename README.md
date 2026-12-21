# tls-xray

> **Zero-plaintext, least-privilege cloud-native runtime TLS, QUIC/HTTP3, CA/B Forum SC-081v3, and Post-Quantum Cryptography (PQC) eBPF observability engine.**

`tls-xray` is a **2.31 MiB** single-binary Rust + CO-RE eBPF read-only probe (`v0.3.0`) that inspects live TLS 1.2/1.3, QUIC/HTTP3 (RFC 9001/9369), OpenSSL/BoringSSL/AWS-LC, and stripped Go 1.18–1.25+ X.509 certificates across host processes and containers — without decrypting application traffic, without hooking `SSL_read`/`SSL_write`, without attaching unsafe `uretprobe`s to Go binaries, and without fragile OpenSSL struct offsets.

---

## Key Capabilities (`v0.3.0`)

1. **TCP + QUIC/HTTP3 PQC Visibility (`RFC 10024` / `RFC 9001` / `RFC 9369`)**:
   - **TCP Layer-1**: Kernel `fentry`/`fexit` on `tcp_sendmsg` & dual-variant (`vlen=5/6`) `tcp_recvmsg` with CO-RE `iov_iter` (`ITER_IOVEC` / `ITER_UBUF`, x86_64 Linux >= 5.15 or RHEL 9.4+ / EL9 kernels with tracing `bpf_spin_lock` backport, aarch64 >= 5.18, up to 6.12+), `BPF_MAP_TYPE_SK_STORAGE` + `bpf_spin_lock` monotonic `STATE_DONE` & sequence guard, stream-start (`bytes_sent`/`bytes_received`) & 6th-byte (`0x01`/`0x02`) validation, dual-stack `::ffff:a.b.c.d` IPv4-mapped address extraction, and >1.5 KB fragmented `X25519MLKEM768` (`0x11EC`) / `SecP256r1MLKEM768` (`0x11EB`) `ClientHello` + ML-DSA-44/65/87 (`0x0904`–`0x0906`) `SignatureScheme` capture.
   - **QUIC/HTTP3 Layer-1B**: Kernel `fentry`/`fexit` on `udp_sendmsg`/`udpv6_sendmsg`/`udp_recvmsg`/`udpv6_recvmsg` (verifying `ret >= 24` on send exit, scatter-gather `iovec` linearization, and 1-byte Short Header 1-RTT rejection) + pure-Rust RFC 9001/9369 Initial key derivation, pre-authenticated flow creation, bounded single-Retry RFC 9000 §8.1/§17.2.5 reset, and CID-scoped multi-connection tracking.
2. **ABI-Stable OpenSSL/BoringSSL/AWS-LC & Stripped Go Runtime Certificate Capture**:
   - **OpenSSL / BoringSSL / AWS-LC / Netty / CPython**: Captures raw RFC 5280 ASN.1 DER (up to **16 KiB** for **NIST FIPS 204 ML-DSA-87**) at `d2i_X509`, `i2d_X509`, and `X509_verify_cert` (with `SSL_free`/`SSL_clear` state cleanup) via event-driven `/proc` discovery with streaming `O_NONBLOCK` `pread` ELF64 host-arch validation, a 48 MiB per-ELF read budget, and a bounded 256-inode `bpf_link` registry with evict-before-attach liveness reclamation and capacity-gated ELF inspection.
   - **Go 1.18–1.25+ (`crypto/x509.ParseCertificate`)**: Entry-only `uprobe` via `.gopclntab` + `.rela.dyn` `R_*_RELATIVE` PIE validation with an atomic two-bucket DER token bucket and verifier-friendly global `__noinline` ASN.1 DER self-signed classifier (`tls_xray_der_read_tl`, branchless `tls_xray_der_cmp8`, `tls_xray_der_dn_equal`, `tls_xray_der_is_self_signed` — `< 2,000` verifier insns across Clang 14.0.0 / 14.0.6 / 23.1.3 on Linux 5.14 EL9 & 5.15 WSL2) so `SystemCertPool()` root CA loads never starve TLS 1.3 leaf certificates (**zero Go `uretprobe`** so `runtime.morestack` can never crash target services).
3. **Zero-Plaintext Iron Law**:
   - **Zero hooks** on `SSL_read` / `SSL_write` and **zero Go `uretprobe`** (enforced by CI static source & BPF ELF section gates).
   - Fail-closed in-kernel TLS framing machine intercepts TCP `MSG_TRUNC (0x20)`, rejects mid-stream/non-TLS connections, and transitions `SK_STORAGE` monotonically to `STATE_DONE` before copying a single byte of `0x17` Application Data (`< 20 ns` post-handshake hot path).
4. **Cloud-Native Production Observability & Compliance**:
   - **CA/B Forum Ballot SC-081v3** inclusive-second validity evaluation (`200d` / `100d` / `47d`) strictly scoped to end-entity subscriber certificates (CA/non-leaf certificates labeled `NotApplicableCa`; private PKI leaves evaluated as advisory posture).
   - **OWASP CycloneDX 1.6 CBOM** JSON export (`--cbom`, atomic `--cbom-interval`) validated offline against the official OWASP `bom-1.6.schema.json` + `spdx.schema.json` + `jsf-0.82.schema.json` (`related-crypto-material` public-key references, ECDSA `curve`, NIST quantum levels `AES-256-GCM=5`, `ChaCha20-Poly1305=5`, `SHA-384=4`).
   - **SIEM JSONL** (`--format jsonl`), atomic `--json`, bounded-concurrency **Prometheus `/metrics` & `/healthz`** (`--metrics-addr`), **Grafana v10+ dashboard** (`deploy/grafana-dashboard.json`), multi-arch **`Dockerfile`** (`linux/amd64` + `linux/arm64`), and least-privilege **Kubernetes Helm Chart** (`deploy/helm/tls-xray/`).

---

## Top 50 Official Container Images Empirical Study

We scanned **50 unmodified official container images** across Base OSes, Language Runtimes, Web Servers/Proxies, Databases/Brokers, and Infra/CLI tools on `5.14.0-763.el9.x86_64` with Podman 5.8.5 and `tls-xray v0.3.0`. See the full data-driven report in [reports/TOP50_CONTAINER_PQC_SC081_REPORT.md](reports/TOP50_CONTAINER_PQC_SC081_REPORT.md) and raw dataset in [reports/data/top50_results.json](reports/data/top50_results.json):

- **45 / 50 images** executed live TLS handshakes (**28 component-runtime** + **17 base-image CLI**; `5 / 50` minimal Debian/Ubuntu base images ship no stock TLS CLI client).
- **25 / 45 (55.6%) overall** negotiated standardized RFC 10024 **`X25519MLKEM768`** out of the box — breaking down into **18 / 28 (64.3%) component-runtime** workloads (`golang:1.24-alpine`, `golang:alpine`, `node:22/24-alpine`, `python:3.11–3.13`, `ruby:3.4-alpine`, `php:8.4-cli-alpine`, `nginx:latest`, `caddy:2-alpine`, `haproxy:3.0/alpine`, `httpd:2.4-alpine`, `openresty/openresty:alpine`, `rabbitmq:4-alpine`, `curlimages/curl:latest`) and **7 / 17 (41.2%) base-image CLI** probes (`apk`/`openssl`/`curl` in `alpine:edge`, `postgres:16/17-alpine`, `redis:7-alpine`, `memcached:alpine`, `rust:slim`, `perl:5.40-slim` — not attributed to database daemons' native TLS listeners).
- **1 / 45 (2.2%)** (`golang:1.23-alpine`) negotiated deprecated draft **`X25519Kyber768Draft00` (`0x6399`)**.
- **19 / 45 (42.2%)** remained classical-only or silently downgraded PQC — including **4 major ingress/reverse proxy images** (`nginx:1.25-alpine`, `nginx:1.27-alpine`, `envoyproxy/envoy:v1.33-latest`, `traefik:v3.3`) that triggered both **`pqc_downgrade = true`** and an extra **1-RTT `HelloRetryRequest`**, plus **1 remote-endpoint downgrade** (`alpine/git:latest` → `github.com`).
- **Layer-2 leaf certificate capture**: **16 / 45 (35.6%)** scanned containers (other images use non-OpenSSL/non-Go stacks like JSSE/Erlang or exit faster than ephemeral `/proc` uprobe attach). Across outbound public endpoints, **9 / 9** leaf observations map to **3 / 3 unique upstream endpoints** (`cloudflare.com` 91d, `dl-cdn.alpinelinux.org` 90d, `github.com` 90d), all exceeding the **March 15, 2029 CA/B SC-081v3 47-day cap**.

---

## Cloud Performance Benchmark (`5.14.0-763.el9.x86_64`, 2 vCPU Xeon Cascadelake, OpenSSL 3.5.10)

Reproducible 5-round alternating A/B results from `bench/run_benchmark.sh` + C11 harness `bench/tls_bench_harness.c` (full JSON with median/IQR/std/samples in [bench/results_el9.json](bench/results_el9.json), full TLS 1.3 `X25519MLKEM768` handshakes with `SSL_VERIFY_PEER`):

| Benchmark Metric | Baseline (No Probe) | With `tls-xray` Attached | Delta / Kernel Telemetry (Median across 5 A/B Rounds) |
| :--- | :---: | :---: | :--- |
| Single CO-RE binary size | — | **2.31 MiB** | Embedded BPF + QUIC + Go + CBOM + Prometheus (`2,425,896` bytes) |
| Handshake latency `p50` (200 iters, client+server) | 978.60 µs (IQR 21.70) | 1216.88 µs (IQR 10.74) | `+238.28 µs` (`+24.35%`, ~119 µs/endpoint), **100% capture**, `drops=0` |
| Handshake latency `p95` (200 iters) | 1095.44 µs (IQR 187.80) | 1470.93 µs (IQR 476.77) | `+375.49 µs` (`+34.28%`) |
| Handshake latency `p99` (200 iters) | 1541.19 µs (IQR 518.97) | 1691.56 µs (IQR 315.79) | `+150.37 µs` (`+9.76%`) |
| Bulk **7,168 MiB** `0x17` AppData (~5.47s/run) | 1179.69 MB/s (IQR 192.06) | **1309.69 MB/s** (IQR 3.58) | `+11.02%` (zero regression), `20.0 ms` probe CPU (~0.37% of 1 core), **`1,376,280` `hotpath_skipped`** |
| Sustained 1,000-conn `VmRSS` / `VmHWM` | — | **12.9 MiB → 24.5 MiB peak** | `13,244 kB → 25,128 kB`, `6,000` TLS + `2,000` DER, `drops(l1=0, l2=0)` |
| 4-Thread 5s burst QPS (2 vCPU) | 1724.14 QPS (IQR 102.04) | **1351.02 QPS** (IQR 13.87) | **`-373.12 QPS` (`-21.64%`)**, `6,756` conns, `drops(l1=0, l2=0)`, `fail_closed=0` |

> **Honest Burst Overhead Note**: Under synthetic maximum-rate back-to-back handshakes on a 2 vCPU node (both client and server instrumented in-process), Layer-2 OpenSSL `uprobe`/`uretprobe` traps reduce peak burst handshake QPS by `-21.64%` (`-373.12 QPS`). Post-handshake `0x17` bulk data transfer incurs near-zero CPU overhead (`20.0 ms` over `5.47 s`, `~0.37%` of 1 core). For extreme handshake-rate workloads where Layer-1 KEX visibility alone suffices, `--no-uprobes` eliminates uprobe trap cost.

---

## Known Architectural Boundaries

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

# Live 30s scan with ANSI table + CycloneDX 1.6 CBOM JSON export
sudo ./target/release/tls-xray scan --duration 30s --cbom cbom.json

# SIEM JSONL streaming + Prometheus /metrics + periodic atomic CBOM flush
sudo ./target/release/tls-xray scan --format jsonl --metrics-addr 0.0.0.0:9464 \
  --cbom /var/run/tls-xray/cbom.json --cbom-interval 60s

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
  ghcr.io/tls-xray/tls-xray:v0.3.0 scan --metrics-addr 0.0.0.0:9464 --cbom /var/run/tls-xray/cbom.json
```

---

## Development, Benchmarks & Testing

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 scripts/verify_security_gates.py --self-test --static --bpf-elf --version-tag v0.3.0
helm lint deploy/helm/tls-xray && helm template tls-xray deploy/helm/tls-xray >/dev/null
sudo ROUNDS=5 bash bench/run_benchmark.sh bench/results_el9.json
sudo python3 scripts/scan_top50_images.py
python3 scripts/generate_top50_report.py
```
