# State of Post-Quantum TLS (RFC 10024) & CA/B SC-081v3 Across Top 50 Official Container Images

> **Empirical eBPF Runtime Study** | Measured with `tls-xray 0.3.0` (zero-plaintext CO-RE eBPF) on `Linux 5.14.0-763.el9.x86_64 x86_64` | `podman version 5.8.5` | Scan window: `2026-12-20T12:29:40Z` – `2026-12-20T12:30:35Z`

---

## 1. Executive Summary

We executed **unmodified stock workloads** across **50 popular official container images** (Base OSes, Language Runtimes, Web Servers/Reverse Proxies, Databases/Brokers, and Cloud-Native CLI/Infra tools) while observing every live TLS handshake from the host Linux kernel using `tls-xray` — without installing extra packages, without modifying container crypto policies, without injecting sidecar proxies, and without reading a single byte of `0x17` application plaintext.

### Headline Findings (Component-Runtime vs Base-Image CLI Separated)

| Metric | Observed Count | Share of Scanned TLS Images |
|---|---:|---:|
| Total official container images evaluated | **50** | 100.0% |
| Live TLS handshakes empirically observed (all scopes) | **45** (28 component-runtime + 17 base-image CLI) | 100.0% |
| Images shipping **no stock TLS CLI client** (minimal/stripped) | **5** | — |
| **Standard Hybrid PQC (`X25519MLKEM768` / RFC 10024) — All Scanned** | **25** | **55.6%** |
| ├─ Component-Runtime native TLS (`component_runtime`) | **18 / 28** | **64.3%** |
| └─ Base-Image Stock CLI (`base_image_cli`: `apk`/`openssl`/`curl`/`git`) | **7 / 17** | **41.2%** |
| **Legacy Draft PQC (`X25519Kyber768Draft00` / `0x6399`)** | **1** | **2.2%** |
| **Classical-Only / Silent PQC Downgrade (HNDL Vulnerable)** | **19** (4 inbound proxy downgrades + 1 remote-endpoint downgrade + 14 classical-only) | **42.2%** |
| Live X.509 leaf certificates captured via Layer-2 eBPF uprobes | **16 / 45** | **35.6%** |
| Outbound public leaf certs > **2029 SC-081v3 47-day cap** (observations / unique upstream endpoints) | **9 / 9** obs (**3 / 3** unique endpoints) | 100.0% obs / 100.0% unique |

### Key Empirical Takeaways

1. **Out-of-the-box RFC 10024 PQC (`X25519MLKEM768`) adoption**: **55.6% (25/45)** overall — comprising **18/28 (64.3%)** among component-runtime workloads and **7/17 (41.2%)** among base-image CLI probes (`alpine:edge`, `golang:1.24-alpine`, `golang:alpine`, `node:22-alpine`, `node:24-alpine`, `python:3.11-slim`, `python:3.12-slim`, `python:3.13-slim`, `python:3.13-alpine`, `ruby:3.4-alpine`, `php:8.4-cli-alpine`, `nginx:latest`, `caddy:2-alpine`, `haproxy:3.0-alpine`, `haproxy:alpine`, `httpd:2.4-alpine`, `openresty/openresty:alpine`, `postgres:16-alpine`, `postgres:17-alpine`, `redis:7-alpine`, `rabbitmq:4-alpine`, `memcached:alpine`, `curlimages/curl:latest`, `rust:slim`, `perl:5.40-slim`).
2. **Draft PQC fragmentation (`0x6399` Kyber768Draft00)**: `golang:1.23-alpine` still negotiates/offers pre-standard draft Kyber (`0x6399`), which modern RFC 10024 servers are deprecating.
3. **Ingress / Reverse Proxy Silent PQC Downgrade (`pqc_downgrade = true`)**: When probed by an `X25519MLKEM768:X25519` client, **4** reverse proxy / web server images silently downgraded the handshake to classical `X25519`: `nginx:1.25-alpine`, `nginx:1.27-alpine`, `envoyproxy/envoy:v1.33-latest`, `traefik:v3.3`.
4. **Remote Endpoint Downgrade Observed on PQC-Capable Client**: `alpine/git:latest` (target `github.com`) offered `X25519MLKEM768`, proving the container image itself is PQC-ready while the remote server downgraded the handshake to `X25519`.
5. **HelloRetryRequest (HRR) latency penalty observed**: 4 image(s) triggered an extra 1-RTT TLS 1.3 HRR (`nginx:1.25-alpine`, `nginx:1.27-alpine`, `envoyproxy/envoy:v1.33-latest`, `traefik:v3.3`).
6. **CA/B Forum SC-081v3 47-Day Readiness & Unique Endpoint Deduplication**: Layer-2 eBPF uprobes captured end-entity leaf certificates on **16/45 (35.6%)** scanned containers. Across outbound public endpoints, **9/9** container observations correspond to **3 unique public upstream certificate endpoint(s)** (`cloudflare.com` (`cloudflare.com`, 91d, n=6), `dl-cdn.alpinelinux.org` (`dl-cdn.alpinelinux.org`, 90d, n=2), `github.com` (`github.com`, 90d, n=1)), of which **3/3** exceed the March 15, 2029 47-day ceiling.

## 2. Breakdown by Ecosystem Category & Measurement Scope

> **Scope Disclosure**: For `Database / Broker`, only `rabbitmq:4-alpine` (`outbound_erlang`) measures the broker's native TLS runtime directly; `postgres`, `redis`, `mariadb`, `mongo`, and `memcached` use `base_image_cli` probes (`apk`/`openssl`/`curl`) reflecting the container's base-image TLS library, NOT the database daemon's native TLS listener.

| Category | Images | Scanned (Runtime / Base-CLI) | RFC 10024 PQC (`X25519MLKEM768`) | Runtime-Only PQC | Draft PQC (`0x6399`) | Classical / Downgrade | No Client | Other |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Base OS** | 12 | 7 (0 / 7) | 1 (14.3%) | — | 0 (0.0%) | 6 (85.7%) | 5 | 0 |
| **Language Runtime** | 15 | 15 (15 / 0) | 10 (66.7%) | 10/15 (66.7%) | 1 (6.7%) | 4 (26.7%) | 0 | 0 |
| **Web Server / Proxy** | 9 | 9 (9 / 0) | 6 (66.7%) | 6/9 (66.7%) | 0 (0.0%) | 3 (33.3%) | 0 | 0 |
| **Database / Broker** | 7 | 7 (1 / 6) | 5 (71.4%) | 1/1 (100.0%) | 0 (0.0%) | 2 (28.6%) | 0 | 0 |
| **Infra / CLI** | 7 | 7 (3 / 4) | 3 (42.9%) | 1/3 (33.3%) | 0 (0.0%) | 4 (57.1%) | 0 | 0 |

## 3. Methodology, Scope Separation & Measurement Boundaries

- **Zero-modification container policy**: Every container image was pulled verbatim from its official registry (`podman pull`) and executed without running `apt`/`apk`/`dnf` package installs and without overriding `/etc/crypto-policies` or `OPENSSL_CONF` inside the container.
- **Component-Runtime vs Base-Image CLI separation**: Workloads are explicitly tagged as `component_runtime` (language runtime stdlib TLS, inbound web server/proxy TLS listener, Erlang/OTP `ssl`, or dedicated `curlimages/curl`) versus `base_image_cli` (stock `curl`/`openssl s_client`/`apk`/`git` shipped in Base OS or database base images). Database daemon native TLS listeners (`postgres`, `redis`, `mariadb`, `mongo`, `memcached`) are NOT conflated with base-image CLI results.
- **Inbound Web Server / Proxy Probes**: Started each web server / reverse proxy (`nginx`, `caddy`, `haproxy`, `httpd`, `openresty`, `envoy`, `traefik`) with a minimal stock TLS listener (zero custom curve overrides) and probed it using host OpenSSL 3.5 (`OPENSSL_CONF=/dev/null openssl s_client -groups X25519MLKEM768:X25519`) to test whether the proxy negotiates hybrid PQC or triggers a silent `pqc_downgrade`.
- **Layer-2 Leaf Certificate Capture Rate & Ephemeral Container Boundary**: Layer-1 TCP/QUIC key-exchange capture is 100% kernel-resident (`fentry`/`fexit` with zero attach lag). Layer-2 X.509 leaf certificate capture achieved **16/45 (35.6%)** across scanned containers; missing leaf certs occur where (a) the runtime uses a non-OpenSSL/non-Go TLS stack (e.g., Java JSSE, Erlang/OTP `ssl`, GnuTLS), or (b) an ultra-short-lived ephemeral container completes its entire TLS handshake faster than on-demand `/proc/[pid]/maps` uprobe discovery (`< 0.5 ms` race window).
- **Container Isolation**: Observations were filtered strictly by kernel cgroup `container_id` (extracted from `/proc/[pid]/cgroup` via `bpf_get_current_cgroup_id()`) or explicit inbound test port `18443`, ensuring zero contamination from host traffic.
- **Full Reproducibility**: Re-run with `python3 scripts/scan_top50_images.py` and regenerate this report from `reports/data/top50_results.json` via `python3 scripts/generate_top50_report.py`.

## 4. Complete 50-Image Empirical Matrix

| # | Image | Category | Measurement Scope | Detected TLS Stack | TLS | Negotiated Group | PQC Verdict | Leaf Cert / SC-081 |
|---:|---|---|---|---|---|---|---|---|
| 1 | `ubuntu:22.04` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | — | - | - | N/A (No Stock TLS Client) | - |
| 2 | `ubuntu:24.04` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | — | - | - | N/A (No Stock TLS Client) | - |
| 3 | `ubuntu:25.04` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | — | - | - | N/A (No Stock TLS Client) | - |
| 4 | `debian:12-slim` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | — | - | - | N/A (No Stock TLS Client) | - |
| 5 | `debian:13-slim` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | — | - | - | N/A (No Stock TLS Client) | - |
| 6 | `alpine:3.19` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | apk (apk-tools 2.14.4, compiled for x86_64.) | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | - |
| 7 | `alpine:3.20` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | apk (apk-tools 2.14.4, compiled for x86_64.) | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | - |
| 8 | `alpine:3.21` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | apk (apk-tools 2.14.13, compiled for x86_64.) | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | - |
| 9 | `alpine:edge` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | apk (apk-tools 3.0.11-r0, compiled for x86_64.) | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | `dl-cdn.alpinelinux.org` (RSA-2048, 90d) |
| 10 | `fedora:41` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | curl 8.9.1 (x86_64-redhat-linux-gnu) libcurl/8.9.1 OpenSSL/3.2.6 zlib/1.3.1.… | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | - |
| 11 | `rockylinux:9` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026); Python 3.9.2… | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | - |
| 12 | `amazonlinux:2023` | Base OS | Base-Image CLI (`apk`/`openssl`/`curl`) | Python 3.9.25 / OpenSSL 3.5.8 25 Aug 2026; curl 8.21.0 (x86_64-amazon-linux-… | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | `cloudflare.com` (ECDSA-P-256, 91d) |
| 13 | `golang:1.22-alpine` | Language Runtime | Component Runtime (Outbound) | go version go1.22.12 linux/amd64; | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | - |
| 14 | `golang:1.23-alpine` | Language Runtime | Component Runtime (Outbound) | go version go1.23.12 linux/amd64; | TLS 1.3 | `X25519Kyber768Draft00` | Draft PQC (`0x6399`) | - |
| 15 | `golang:1.24-alpine` | Language Runtime | Component Runtime (Outbound) | go version go1.24.13 linux/amd64; | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 16 | `golang:alpine` | Language Runtime | Component Runtime (Outbound) | go version go1.27.5 linux/amd64; | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 17 | `node:20-alpine` | Language Runtime | Component Runtime (Outbound) | node v20.20.2 openssl 3.0.19; | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | - |
| 18 | `node:22-alpine` | Language Runtime | Component Runtime (Outbound) | node v22.24.0 openssl 3.5.10; | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 19 | `node:24-alpine` | Language Runtime | Component Runtime (Outbound) | node v24.24.0 openssl 3.5.10; | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 20 | `python:3.11-slim` | Language Runtime | Component Runtime (Outbound) | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026); Python 3.11.… | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 21 | `python:3.12-slim` | Language Runtime | Component Runtime (Outbound) | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026); Python 3.12.… | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 22 | `python:3.13-slim` | Language Runtime | Component Runtime (Outbound) | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026); Python 3.13.… | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 23 | `python:3.13-alpine` | Language Runtime | Component Runtime (Outbound) | Python 3.13.18 / OpenSSL 3.5.10 1 Dec 2026; | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 24 | `eclipse-temurin:17-jre` | Language Runtime | Component Runtime (Outbound) | OpenJDK 17.0.21.1 (JSSE) | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | - |
| 25 | `eclipse-temurin:21-jre` | Language Runtime | Component Runtime (Outbound) | OpenJDK 21.0.13.1 (JSSE) | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | - |
| 26 | `ruby:3.4-alpine` | Language Runtime | Component Runtime (Outbound) | Ruby 3.4.13 / OpenSSL 3.5.10 1 Dec 2026; | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 27 | `php:8.4-cli-alpine` | Language Runtime | Component Runtime (Outbound) | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026); PHP 8.4.29 /… | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 28 | `nginx:1.25-alpine` | Web Server / Proxy | Component Runtime (Inbound Server) | nginx/1.25.5 (OpenSSL 3.1.4) | TLS 1.3 | `X25519` `[HRR]` | **PQC Downgrade (Classical)** | `localhost` (ECDSA-P-256, 31d) |
| 29 | `nginx:1.27-alpine` | Web Server / Proxy | Component Runtime (Inbound Server) | nginx/1.27.5 (OpenSSL 3.3.3) | TLS 1.3 | `X25519` `[HRR]` | **PQC Downgrade (Classical)** | `localhost` (ECDSA-P-256, 31d) |
| 30 | `nginx:latest` | Web Server / Proxy | Component Runtime (Inbound Server) | nginx/1.31.11 (OpenSSL 3.5.7) | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | `localhost` (ECDSA-P-256, 31d) |
| 31 | `caddy:2-alpine` | Web Server / Proxy | Component Runtime (Inbound Server) | Caddy v2.11.9 (Go crypto/tls) | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | `localhost` (ECDSA-P-256, 31d) |
| 32 | `haproxy:3.0-alpine` | Web Server / Proxy | Component Runtime (Inbound Server) | HAProxy version 3.0.33-ef7812a 2026/12/17 - https://haproxy.org/ Built with … | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 33 | `haproxy:alpine` | Web Server / Proxy | Component Runtime (Inbound Server) | HAProxy version 3.5.1-22fed85 2026/12/17 - https://haproxy.org/ Built with S… | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 34 | `httpd:2.4-alpine` | Web Server / Proxy | Component Runtime (Inbound Server) | Apache/2.4.72 | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | `localhost` (ECDSA-P-256, 31d) |
| 35 | `openresty/openresty:alpine` | Web Server / Proxy | Component Runtime (Inbound Server) | openresty/1.31.9.1 (OpenSSL 3.5.10) | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 36 | `envoyproxy/envoy:v1.33-latest` | Web Server / Proxy | Component Runtime (Inbound Server) | Envoy 1.33.14 (BoringSSL) | TLS 1.3 | `X25519` `[HRR]` | **PQC Downgrade (Classical)** | `localhost` (ECDSA-P-256, 31d) |
| 37 | `postgres:16-alpine` | Database / Broker | Base-Image CLI (`apk`/`openssl`/`curl`) | apk (apk-tools 3.0.12-r0, compiled for x86_64.) | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | — *(CA store only)* |
| 38 | `postgres:17-alpine` | Database / Broker | Base-Image CLI (`apk`/`openssl`/`curl`) | apk (apk-tools 3.0.12-r0, compiled for x86_64.) | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | — *(CA store only)* |
| 39 | `redis:7-alpine` | Database / Broker | Base-Image CLI (`apk`/`openssl`/`curl`) | apk (apk-tools 2.14.13, compiled for x86_64.) | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | `dl-cdn.alpinelinux.org` (RSA-2048, 90d) |
| 40 | `mariadb:11` | Database / Broker | Base-Image CLI (`apk`/`openssl`/`curl`) | OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024); | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | `cloudflare.com` (ECDSA-P-256, 91d) |
| 41 | `mongo:8` | Database / Broker | Base-Image CLI (`apk`/`openssl`/`curl`) | OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024); | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | - |
| 42 | `rabbitmq:4-alpine` | Database / Broker | Component Runtime (Outbound) | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026); OTP 29; | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 43 | `memcached:alpine` | Database / Broker | Base-Image CLI (`apk`/`openssl`/`curl`) | apk (apk-tools 3.0.12-r0, compiled for x86_64.) | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | — *(CA store only)* |
| 44 | `curlimages/curl:latest` | Infra / CLI | Component Runtime (Outbound) | curl 8.24.0 (x86_64-pc-linux-musl) libcurl/8.24.0 OpenSSL/3.5.10 zlib/1.4 br… | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | `cloudflare.com` (ECDSA-P-256, 91d) |
| 45 | `curlimages/curl:8.10.1` | Infra / CLI | Component Runtime (Outbound) | curl 8.10.1 (x86_64-pc-linux-musl) libcurl/8.10.1 OpenSSL/3.3.2 zlib/1.3.1 b… | TLS 1.3 | `X25519` | Classical Only (HNDL Vulnerable) | `cloudflare.com` (ECDSA-P-256, 91d) |
| 46 | `alpine/git:latest` | Infra / CLI | Base-Image CLI (`apk`/`openssl`/`curl`) | git version 2.56.1 | TLS 1.3 | `X25519` | **PQC Downgrade (Classical)** | `github.com` (ECDSA-P-256, 90d) |
| 47 | `rust:slim` | Infra / CLI | Base-Image CLI (`apk`/`openssl`/`curl`) | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026); | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | - |
| 48 | `perl:5.40-slim` | Infra / CLI | Base-Image CLI (`apk`/`openssl`/`curl`) | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026); curl 8.14.1 … | TLS 1.3 | `X25519MLKEM768` | **PQC Hybrid (RFC 10024)** | `cloudflare.com` (ECDSA-P-256, 91d) |
| 49 | `traefik:v3.3` | Infra / CLI | Component Runtime (Inbound Server) | Traefik 3.3.7 (go1.23.8) | TLS 1.3 | `X25519` `[HRR]` | **PQC Downgrade (Classical)** | `localhost` (ECDSA-P-256, 31d) |
| 50 | `busybox:latest` | Infra / CLI | Base-Image CLI (`apk`/`openssl`/`curl`) | BusyBox v1.38.0 (2026-05-13 02:21:49 UTC) multi-call binary. | TLS 1.2 | `X25519` | Classical Only (HNDL Vulnerable) | `cloudflare.com` (ECDSA-P-256, 91d) |

## 5. `tls-xray v0.3.0` Cloud Production Performance Profile

Measured on Linux `5.14.0-763.el9.x86_64` (`x86_64`, `Intel Xeon Processor (Cascadelake)`, `2 vCPU`, `OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)`, median across 5 alternating A/B rounds) using `bench/run_benchmark.sh` + C11 OpenSSL harness (`bench/tls_bench_harness.c`) with full TLS 1.3 `X25519MLKEM768` handshakes (`SSL_SESS_CACHE_OFF`, `SSL_OP_NO_TICKET`, `SSL_VERIFY_PEER`):

| Benchmark Metric | Baseline (No Probe) | With `tls-xray` Attached | Delta / Telemetry |
|---|---:|---:|---|
| Single CO-RE binary size | — | **2.31 MiB** | Embedded BPF + QUIC + Go + CBOM + Prometheus |
| Handshake latency p50 (200 iters, client+server in-proc) | 978.60 µs | 1216.88 µs | `+238.28 µs` (`+24.35%`), `tls_events=1260`, `der_events=420`, `drops=0` |
| Handshake latency p99 (200 iters) | 1541.19 µs | 1691.56 µs | `+150.37 µs` (`+9.76%`) |
| Bulk 7168 MiB `0x17` Application Data throughput | 1179.69 MB/s | **1309.69 MB/s** | `+11.02%`, `tls-xray CPU=20.0 ms`, **`hotpath_skipped=1,376,280`** |
| Sustained 1,000-connection `VmRSS` / `VmHWM` | — | **idle 12.9 MiB → peak 24.5 MiB** | `6000` TLS + `2000` DER, `drops(l1=0, l2=0)` |
| 4-Thread 5s burst throughput | 1724.14 QPS | **1351.02 QPS** (6756 conns) | `-373.12 QPS` (`-21.64%`), `drops(l1=0, l2=0)`, `fail_closed=0`, `hotpath_skipped=148,639` |

## 6. Actionable PQC & SC-081v3 Remediation Roadmap

1. **Upgrade Ingress / Reverse Proxies First**: Replace images that silently downgraded `X25519MLKEM768` (`nginx:1.25-alpine`, `nginx:1.27-alpine`, `envoyproxy/envoy:v1.33-latest`, `traefik:v3.3`) with OpenSSL 3.5+ (`nginx:latest`, `haproxy:alpine`, `openresty/openresty:alpine`), Go 1.24+ (`caddy:2-alpine` / newer Traefik), or PQC-enabled Envoy configs to eliminate both silent downgrades and 1-RTT HRR penalties at cluster ingress.
2. **Audit RHEL/Rocky/Alma 9 Crypto Policies**: Even when OpenSSL 3.5+ is installed on EL9-family images, `/etc/crypto-policies/back-ends/opensslcnf.config` restricts default TLS groups to classical `X25519` unless explicitly updated to a PQC-enabled subpolicy.
3. **Retire Draft Kyber (`0x6399`) Workloads**: Upgrade Go 1.23 workloads to Go 1.24+ so clients negotiate RFC 10024 `X25519MLKEM768` (`0x11EC`) rather than deprecated draft `0x6399`.
4. **Automate 47-Day Certificate Rotation Before 2029**: Monitor `tls_xray_sc081_future_warnings` in Prometheus/Grafana and migrate 90-day static TLS certificates to automated ACME / cert-manager ≤ 30-day issuance ahead of CA/B Forum SC-081v3 milestones (200d in 2026 → 100d in 2027 → 47d in 2029).
5. **Continuous Runtime CBOM**: Deploy `deploy/helm/tls-xray` as a least-privilege Kubernetes DaemonSet (`64Mi/128Mi` RAM, zero plaintext capture) to continuously export CycloneDX 1.6 CBOMs and alert on silent PQC downgrades.
