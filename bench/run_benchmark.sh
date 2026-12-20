#!/usr/bin/env bash
set -euo pipefail

# Prevent RHEL 9 / CentOS Stream 9 / Rocky 9 system crypto-policy from silently
# downgrading X25519MLKEM768 in OpenSSL 3.5+.
export OPENSSL_CONF=/dev/null

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_JSON="${1:-$REPO_ROOT/bench/results.json}"
TLS_XRAY_BIN="${TLS_XRAY_BIN:-$REPO_ROOT/target/release/tls-xray}"
METRICS_ADDR="${METRICS_ADDR:-127.0.0.1:19464}"
METRICS_URL="http://${METRICS_ADDR}/metrics"
HEALTHZ_URL="http://${METRICS_ADDR}/healthz"

ROUNDS="${ROUNDS:-5}"
LATENCY_ITERS="${LATENCY_ITERS:-200}"
BULK_MIN_SECONDS="${BULK_MIN_SECONDS:-5}"
BULK_MB_OVERRIDE="${BULK_MB:-0}"
RSS_CONNS="${RSS_CONNS:-1000}"
BURST_THREADS="${BURST_THREADS:-4}"
BURST_SECONDS="${BURST_SECONDS:-5}"

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: run_benchmark.sh must be run as root (sudo) to attach eBPF probes." >&2
    exit 1
fi

if [[ "$ROUNDS" -lt 1 ]]; then
    echo "ERROR: ROUNDS must be >= 1 (recommended 5..10)." >&2
    exit 1
fi

for cmd in gcc openssl curl python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "ERROR: required command '$cmd' not found in PATH." >&2
        exit 1
    fi
done

if [[ ! -x "$TLS_XRAY_BIN" ]]; then
    echo "ERROR: tls-xray release binary not found or not executable." >&2
    echo "Build it first with: cargo build --release --locked" >&2
    exit 1
fi

TMP_DIR="/tmp/tls_xray_bench_$$"
mkdir -p "$TMP_DIR"
TLS_XRAY_PID=""

stop_tls_xray() {
    if [[ -n "$TLS_XRAY_PID" ]] && kill -0 "$TLS_XRAY_PID" 2>/dev/null; then
        kill -INT "$TLS_XRAY_PID" 2>/dev/null || true
        for _ in $(seq 1 50); do
            if ! kill -0 "$TLS_XRAY_PID" 2>/dev/null; then
                break
            fi
            sleep 0.1
        done
        if kill -0 "$TLS_XRAY_PID" 2>/dev/null; then
            kill -KILL "$TLS_XRAY_PID" 2>/dev/null || true
        fi
        wait "$TLS_XRAY_PID" 2>/dev/null || true
    fi
    TLS_XRAY_PID=""
}

cleanup() {
    stop_tls_xray
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

start_tls_xray() {
    stop_tls_xray
    "$TLS_XRAY_BIN" scan --metrics-addr "$METRICS_ADDR" \
        >"$TMP_DIR/tls_xray.out" 2>"$TMP_DIR/tls_xray.err" &
    TLS_XRAY_PID=$!

    local ready=0
    for _ in $(seq 1 50); do
        if ! kill -0 "$TLS_XRAY_PID" 2>/dev/null; then
            echo "ERROR: tls-xray exited prematurely. stderr:" >&2
            cat "$TMP_DIR/tls_xray.err" >&2
            exit 1
        fi
        if curl -fsS "$HEALTHZ_URL" >/dev/null 2>&1 && grep -q "tls-xray attached" "$TMP_DIR/tls_xray.err" 2>/dev/null; then
            ready=1
            break
        fi
        sleep 0.1
    done

    if [[ "$ready" -ne 1 ]]; then
        echo "ERROR: timed out waiting for tls-xray readiness on $HEALTHZ_URL" >&2
        cat "$TMP_DIR/tls_xray.err" >&2
        exit 1
    fi

    # Wait > 1s MetricsServer tick so baseline /metrics snapshot is populated.
    sleep 1.2
}

read_proc_status_kb() {
    local pid="$1"
    local field="$2"
    awk -v key="${field}:" '$1 == key { print $2; found=1; exit } END { if (!found) print 0 }' "/proc/${pid}/status"
}

read_proc_cpu_ms() {
    local pid="$1"
    local clk_tck
    clk_tck="$(getconf CLK_TCK)"
    python3 - "$pid" "$clk_tck" <<'PY'
import sys
pid, clk = sys.argv[1], int(sys.argv[2])
with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
    raw = f.read()
rparen = raw.rfind(")")
fields = raw[rparen + 2:].split()
# fields[11] = utime (field 14), fields[12] = stime (field 15)
ticks = int(fields[11]) + int(fields[12])
print(f"{(ticks * 1000.0) / clk:.2f}")
PY
}

scrape_metrics_to_file() {
    local dest="$1"
    curl -fsS "$METRICS_URL" >"$dest"
}

echo "[1/6] Generating ephemeral ECDSA P-256 certificate..."
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$TMP_DIR/key.pem" -out "$TMP_DIR/cert.pem" \
    -days 1 -nodes -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null

echo "[2/6] Compiling C11 OpenSSL 3.x benchmark harness..."
gcc -O2 -Wall -Wextra -std=c11 -pthread \
    -o "$TMP_DIR/harness" "$SCRIPT_DIR/tls_bench_harness.c" -lssl -lcrypto

echo "[3/6] Warmup & bulk size calibration (target >= ${BULK_MIN_SECONDS}s per bulk run)..."
"$TMP_DIR/harness" --cert "$TMP_DIR/cert.pem" --key "$TMP_DIR/key.pem" --mode latency --iters 50 >/dev/null
WARMUP_BULK_JSON="$("$TMP_DIR/harness" --cert "$TMP_DIR/cert.pem" --key "$TMP_DIR/key.pem" --mode bulk --mb 256)"
if [[ "$BULK_MB_OVERRIDE" -gt 0 ]]; then
    BULK_MB="$BULK_MB_OVERRIDE"
else
    BULK_MB="$(python3 - "$WARMUP_BULK_JSON" "$BULK_MIN_SECONDS" <<'PY'
import json, math, sys
d = json.loads(sys.argv[1])
min_s = float(sys.argv[2])
rate = max(10.0, float(d.get("throughput_mb_s", 256.0)))
# Target >= min_s seconds with a 15% safety margin so CLK_TCK=100 quantization is negligible
target_mb = int(math.ceil((rate * min_s * 1.15) / 128.0) * 128)
print(max(512, min(target_mb, 16384)))
PY
)"
fi
echo "      Calibrated BULK_MB=${BULK_MB} MiB | ROUNDS=${ROUNDS} alternating A/B trials"

: > "$TMP_DIR/base_lat.jsonl"
: > "$TMP_DIR/att_lat.jsonl"
: > "$TMP_DIR/base_bulk.jsonl"
: > "$TMP_DIR/att_bulk.jsonl"
: > "$TMP_DIR/base_burst.jsonl"
: > "$TMP_DIR/att_burst.jsonl"

run_attached_round() {
    local r="$1"

    start_tls_xray
    local lat_json
    lat_json="$("$TMP_DIR/harness" --cert "$TMP_DIR/cert.pem" --key "$TMP_DIR/key.pem" --mode latency --iters "$LATENCY_ITERS")"
    sleep 1.2
    scrape_metrics_to_file "$TMP_DIR/metrics_lat_${r}.prom"
    stop_tls_xray
    printf '%s\n' "$lat_json" >> "$TMP_DIR/att_lat.jsonl"

    start_tls_xray
    scrape_metrics_to_file "$TMP_DIR/metrics_bulk_before_${r}.prom"
    local cpu_before cpu_after bulk_json
    cpu_before="$(read_proc_cpu_ms "$TLS_XRAY_PID")"
    bulk_json="$("$TMP_DIR/harness" --cert "$TMP_DIR/cert.pem" --key "$TMP_DIR/key.pem" --mode bulk --mb "$BULK_MB")"
    cpu_after="$(read_proc_cpu_ms "$TLS_XRAY_PID")"
    sleep 1.2
    scrape_metrics_to_file "$TMP_DIR/metrics_bulk_after_${r}.prom"
    stop_tls_xray
    python3 - "$bulk_json" "$cpu_before" "$cpu_after" "$TMP_DIR/metrics_bulk_before_${r}.prom" "$TMP_DIR/metrics_bulk_after_${r}.prom" >> "$TMP_DIR/att_bulk.jsonl" <<'PY'
import json, sys
def parse_prom(path):
    vals = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"): continue
            parts = line.split()
            if len(parts) >= 2:
                try: vals[parts[0]] = int(float(parts[1]))
                except ValueError: pass
    return vals
d = json.loads(sys.argv[1])
mb = parse_prom(sys.argv[4])
ma = parse_prom(sys.argv[5])
d["tls_xray_cpu_ms"] = round(max(0.0, float(sys.argv[3]) - float(sys.argv[2])), 2)
d["hotpath_skipped"] = max(0, ma.get("tls_xray_ebpf_hotpath_skipped_total", 0) - mb.get("tls_xray_ebpf_hotpath_skipped_total", 0))
d["appdata_0x17_done"] = max(0, ma.get("tls_xray_ebpf_appdata_0x17_done_total", 0) - mb.get("tls_xray_ebpf_appdata_0x17_done_total", 0))
print(json.dumps(d))
PY

    start_tls_xray
    local burst_json
    burst_json="$("$TMP_DIR/harness" --cert "$TMP_DIR/cert.pem" --key "$TMP_DIR/key.pem" --mode burst --threads "$BURST_THREADS" --seconds "$BURST_SECONDS")"
    sleep 1.2
    scrape_metrics_to_file "$TMP_DIR/metrics_burst_${r}.prom"
    stop_tls_xray
    printf '%s\n' "$burst_json" >> "$TMP_DIR/att_burst.jsonl"
}

run_baseline_round() {
    "$TMP_DIR/harness" --cert "$TMP_DIR/cert.pem" --key "$TMP_DIR/key.pem" --mode latency --iters "$LATENCY_ITERS" >> "$TMP_DIR/base_lat.jsonl"
    "$TMP_DIR/harness" --cert "$TMP_DIR/cert.pem" --key "$TMP_DIR/key.pem" --mode bulk --mb "$BULK_MB" >> "$TMP_DIR/base_bulk.jsonl"
    "$TMP_DIR/harness" --cert "$TMP_DIR/cert.pem" --key "$TMP_DIR/key.pem" --mode burst --threads "$BURST_THREADS" --seconds "$BURST_SECONDS" >> "$TMP_DIR/base_burst.jsonl"
}

echo "[4/6] Running ${ROUNDS} alternating A/B rounds (Baseline vs Attached)..."
for r in $(seq 1 "$ROUNDS"); do
    if (( r % 2 == 1 )); then
        echo "      Round ${r}/${ROUNDS}: Baseline -> Attached"
        run_baseline_round
        run_attached_round "$r"
    else
        echo "      Round ${r}/${ROUNDS}: Attached -> Baseline"
        run_attached_round "$r"
        run_baseline_round
    fi
done

echo "[5/6] Running Sustained ${RSS_CONNS}-Connection VmRSS Curve..."
start_tls_xray
RSS_IDLE_KB="$(read_proc_status_kb "$TLS_XRAY_PID" "VmRSS")"
ATT_RSS_WORKLOAD_JSON="$("$TMP_DIR/harness" --cert "$TMP_DIR/cert.pem" --key "$TMP_DIR/key.pem" --mode burst --threads 2 --conns "$RSS_CONNS")"
sleep 1.2
RSS_POST_KB="$(read_proc_status_kb "$TLS_XRAY_PID" "VmRSS")"
RSS_PEAK_KB="$(read_proc_status_kb "$TLS_XRAY_PID" "VmHWM")"
scrape_metrics_to_file "$TMP_DIR/metrics_rss.prom"
stop_tls_xray

echo "[6/6] Aggregating median / IQR / std statistics..."
KERNEL_SYSNAME="$(uname -s)"
KERNEL_REL="$(uname -r)"
ARCH="$(uname -m)"
CPU_CORES="$(nproc)"
CPU_MODEL="$(awk -F: '/^model name/{gsub(/^[ \t]+/, "", $2); print $2; exit}' /proc/cpuinfo || true)"
if [[ -z "$CPU_MODEL" ]]; then
    CPU_MODEL="$(lscpu 2>/dev/null | awk -F: '/Model name:/{gsub(/^[ \t]+/, "", $2); print $2; exit}' || echo "unknown")"
fi
OPENSSL_VER="$(openssl version)"
BIN_SIZE_BYTES="$(stat -c%s "$TLS_XRAY_BIN")"
TIMESTAMP_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

mkdir -p "$(dirname "$OUT_JSON")"

python3 - \
    "$OUT_JSON" \
    "$TIMESTAMP_UTC" \
    "$KERNEL_SYSNAME" \
    "$KERNEL_REL" \
    "$ARCH" \
    "$CPU_MODEL" \
    "$CPU_CORES" \
    "$OPENSSL_VER" \
    "$BIN_SIZE_BYTES" \
    "$ROUNDS" \
    "$TMP_DIR" \
    "$RSS_CONNS" \
    "$RSS_IDLE_KB" \
    "$RSS_POST_KB" \
    "$RSS_PEAK_KB" \
    "$ATT_RSS_WORKLOAD_JSON" <<'PY'
import json
import os
import statistics
import sys


def load_jsonl(path):
    with open(path, "r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def parse_prom(path):
    vals = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                try:
                    vals[parts[0]] = int(float(parts[1]))
                except ValueError:
                    pass
    return vals


def summarize(vals):
    s = sorted(float(v) for v in vals)
    n = len(s)
    med = statistics.median(s)
    std = statistics.stdev(s) if n >= 2 else 0.0
    if n >= 4:
        qs = statistics.quantiles(s, n=4, method="inclusive")
        iqr = qs[2] - qs[0]
    elif n >= 2:
        iqr = s[-1] - s[0]
    else:
        iqr = 0.0
    return {
        "median": round(med, 2),
        "iqr": round(iqr, 2),
        "std": round(std, 2),
        "min": round(s[0], 2),
        "max": round(s[-1], 2),
        "samples": [round(x, 2) for x in vals],
    }


def pct_delta(base, att):
    if base == 0:
        return 0.0
    return round(((att - base) / base) * 100.0, 2)


(
    out_json,
    timestamp_utc,
    kernel_sysname,
    kernel_rel,
    arch,
    cpu_model,
    cpu_cores,
    openssl_ver,
    bin_size_bytes,
    rounds_s,
    tmp_dir,
    rss_conns,
    rss_idle_kb,
    rss_post_kb,
    rss_peak_kb,
    att_rss_workload_raw,
) = sys.argv[1:]

rounds = int(rounds_s)
base_lat_runs = load_jsonl(os.path.join(tmp_dir, "base_lat.jsonl"))
att_lat_runs = load_jsonl(os.path.join(tmp_dir, "att_lat.jsonl"))
base_bulk_runs = load_jsonl(os.path.join(tmp_dir, "base_bulk.jsonl"))
att_bulk_runs = load_jsonl(os.path.join(tmp_dir, "att_bulk.jsonl"))
base_burst_runs = load_jsonl(os.path.join(tmp_dir, "base_burst.jsonl"))
att_burst_runs = load_jsonl(os.path.join(tmp_dir, "att_burst.jsonl"))
att_rss_workload = json.loads(att_rss_workload_raw)

lat_proms = [parse_prom(os.path.join(tmp_dir, f"metrics_lat_{r}.prom")) for r in range(1, rounds + 1)]
burst_proms = [parse_prom(os.path.join(tmp_dir, f"metrics_burst_{r}.prom")) for r in range(1, rounds + 1)]
m_rss = parse_prom(os.path.join(tmp_dir, "metrics_rss.prom"))

base_lat_stats = {k: summarize([x[k] for x in base_lat_runs]) for k in ("p50_us", "p95_us", "p99_us", "mean_us")}
att_lat_stats = {k: summarize([x[k] for x in att_lat_runs]) for k in ("p50_us", "p95_us", "p99_us", "mean_us")}

base_bulk_tp = summarize([x["throughput_mb_s"] for x in base_bulk_runs])
att_bulk_tp = summarize([x["throughput_mb_s"] for x in att_bulk_runs])
att_bulk_elapsed = summarize([x["elapsed_ms"] for x in att_bulk_runs])
att_bulk_cpu = summarize([x["tls_xray_cpu_ms"] for x in att_bulk_runs])
bulk_hotpath_med = int(round(statistics.median([x["hotpath_skipped"] for x in att_bulk_runs])))
bulk_0x17_med = int(round(statistics.median([x["appdata_0x17_done"] for x in att_bulk_runs])))

base_burst_qps = summarize([x["qps"] for x in base_burst_runs])
att_burst_qps = summarize([x["qps"] for x in att_burst_runs])

result = {
    "environment": {
        "timestamp_utc": timestamp_utc,
        "kernel_sysname": kernel_sysname,
        "kernel_release": kernel_rel,
        "arch": arch,
        "cpu_model": cpu_model,
        "cpu_cores": int(cpu_cores),
        "openssl_version": openssl_ver,
        "binary_size_bytes": int(bin_size_bytes),
        "ab_rounds": rounds,
    },
    "handshake_latency": {
        "iters": att_lat_runs[0]["iters"],
        "group": att_lat_runs[0]["group"],
        "baseline": {
            "p50_us": base_lat_stats["p50_us"]["median"],
            "p95_us": base_lat_stats["p95_us"]["median"],
            "p99_us": base_lat_stats["p99_us"]["median"],
            "mean_us": base_lat_stats["mean_us"]["median"],
            "stats": base_lat_stats,
        },
        "attached": {
            "p50_us": att_lat_stats["p50_us"]["median"],
            "p95_us": att_lat_stats["p95_us"]["median"],
            "p99_us": att_lat_stats["p99_us"]["median"],
            "mean_us": att_lat_stats["mean_us"]["median"],
            "stats": att_lat_stats,
        },
        "delta": {
            "p50_us": round(att_lat_stats["p50_us"]["median"] - base_lat_stats["p50_us"]["median"], 2),
            "p50_pct": pct_delta(base_lat_stats["p50_us"]["median"], att_lat_stats["p50_us"]["median"]),
            "p95_us": round(att_lat_stats["p95_us"]["median"] - base_lat_stats["p95_us"]["median"], 2),
            "p95_pct": pct_delta(base_lat_stats["p95_us"]["median"], att_lat_stats["p95_us"]["median"]),
            "p99_us": round(att_lat_stats["p99_us"]["median"] - base_lat_stats["p99_us"]["median"], 2),
            "p99_pct": pct_delta(base_lat_stats["p99_us"]["median"], att_lat_stats["p99_us"]["median"]),
            "mean_us": round(att_lat_stats["mean_us"]["median"] - base_lat_stats["mean_us"]["median"], 2),
            "mean_pct": pct_delta(base_lat_stats["mean_us"]["median"], att_lat_stats["mean_us"]["median"]),
        },
        "probe_telemetry": {
            "tls_events_emitted_median": int(round(statistics.median([m.get("tls_xray_ebpf_tls_events_emitted_total", 0) for m in lat_proms]))),
            "der_events_emitted_median": int(round(statistics.median([m.get("tls_xray_ebpf_der_events_emitted_total", 0) for m in lat_proms]))),
            "drops_l1_total": sum(m.get('tls_xray_ebpf_ringbuf_drops_total{layer="l1"}', 0) for m in lat_proms),
            "drops_l2_total": sum(m.get('tls_xray_ebpf_ringbuf_drops_total{layer="l2"}', 0) for m in lat_proms),
            "fail_closed_total": sum(m.get("tls_xray_ebpf_fail_closed_errors_total", 0) for m in lat_proms),
        },
    },
    "bulk_throughput": {
        "mb": att_bulk_runs[0]["mb"],
        "group": att_bulk_runs[0]["group"],
        "baseline": {
            "throughput_mb_s": base_bulk_tp["median"],
            "stats": base_bulk_tp,
        },
        "attached": {
            "throughput_mb_s": att_bulk_tp["median"],
            "elapsed_ms_median": att_bulk_elapsed["median"],
            "stats": att_bulk_tp,
        },
        "delta": {
            "throughput_mb_s": round(att_bulk_tp["median"] - base_bulk_tp["median"], 2),
            "throughput_pct": pct_delta(base_bulk_tp["median"], att_bulk_tp["median"]),
        },
        "tls_xray_cpu_ms": att_bulk_cpu["median"],
        "tls_xray_cpu_ms_stats": att_bulk_cpu,
        "hotpath_skipped": bulk_hotpath_med,
        "appdata_0x17_done": bulk_0x17_med,
    },
    "sustained_memory": {
        "target_conns": int(rss_conns),
        "workload": att_rss_workload,
        "idle_kb": int(rss_idle_kb),
        "post_1000_kb": int(rss_post_kb),
        "peak_rss_kb": int(rss_peak_kb),
        "growth_kb": int(rss_post_kb) - int(rss_idle_kb),
        "drops_l1": m_rss.get('tls_xray_ebpf_ringbuf_drops_total{layer="l1"}', 0),
        "drops_l2": m_rss.get('tls_xray_ebpf_ringbuf_drops_total{layer="l2"}', 0),
        "fail_closed": m_rss.get("tls_xray_ebpf_fail_closed_errors_total", 0),
        "tls_events_emitted": m_rss.get("tls_xray_ebpf_tls_events_emitted_total", 0),
        "der_events_emitted": m_rss.get("tls_xray_ebpf_der_events_emitted_total", 0),
    },
    "burst_qps": {
        "threads": att_burst_runs[0].get("threads", 4),
        "baseline": {
            "qps": base_burst_qps["median"],
            "conns_median": int(round(statistics.median([x["conns"] for x in base_burst_runs]))),
            "stats": base_burst_qps,
        },
        "attached": {
            "qps": att_burst_qps["median"],
            "conns_median": int(round(statistics.median([x["conns"] for x in att_burst_runs]))),
            "stats": att_burst_qps,
        },
        "delta": {
            "qps": round(att_burst_qps["median"] - base_burst_qps["median"], 2),
            "qps_pct": pct_delta(base_burst_qps["median"], att_burst_qps["median"]),
        },
        "drops_l1_total": sum(m.get('tls_xray_ebpf_ringbuf_drops_total{layer="l1"}', 0) for m in burst_proms),
        "drops_l2_total": sum(m.get('tls_xray_ebpf_ringbuf_drops_total{layer="l2"}', 0) for m in burst_proms),
        "fail_closed_total": sum(m.get("tls_xray_ebpf_fail_closed_errors_total", 0) for m in burst_proms),
        "hotpath_skipped_median": int(round(statistics.median([m.get("tls_xray_ebpf_hotpath_skipped_total", 0) for m in burst_proms]))),
    },
}

tmp_out = f"{out_json}.tmp.{os.getpid()}"
with open(tmp_out, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2)
    f.write("\n")
os.replace(tmp_out, out_json)

print("")
print("================================================================================")
print(f" tls-xray Empirical Benchmark Summary ({arch} | {kernel_rel} | {openssl_ver} | {rounds} A/B rounds)")
print("================================================================================")
print(f" Binary size: {int(bin_size_bytes) / (1024 * 1024):.2f} MiB ({bin_size_bytes} bytes)")
print(f" Negotiated TLS 1.3 Group: {result['handshake_latency']['group']}")
print("--------------------------------------------------------------------------------")
print(f" 1. Handshake Latency ({result['handshake_latency']['iters']} iters, median +/- IQR across {rounds} rounds):")
print(f"    p50 : {base_lat_stats['p50_us']['median']:8.2f} us (IQR {base_lat_stats['p50_us']['iqr']:.2f}) -> {att_lat_stats['p50_us']['median']:8.2f} us (IQR {att_lat_stats['p50_us']['iqr']:.2f})  (delta {result['handshake_latency']['delta']['p50_us']:+.2f} us / {result['handshake_latency']['delta']['p50_pct']:+.2f}%)")
print(f"    p95 : {base_lat_stats['p95_us']['median']:8.2f} us (IQR {base_lat_stats['p95_us']['iqr']:.2f}) -> {att_lat_stats['p95_us']['median']:8.2f} us (IQR {att_lat_stats['p95_us']['iqr']:.2f})  (delta {result['handshake_latency']['delta']['p95_us']:+.2f} us / {result['handshake_latency']['delta']['p95_pct']:+.2f}%)")
print(f"    p99 : {base_lat_stats['p99_us']['median']:8.2f} us (IQR {base_lat_stats['p99_us']['iqr']:.2f}) -> {att_lat_stats['p99_us']['median']:8.2f} us (IQR {att_lat_stats['p99_us']['iqr']:.2f})  (delta {result['handshake_latency']['delta']['p99_us']:+.2f} us / {result['handshake_latency']['delta']['p99_pct']:+.2f}%)")
print(f" 2. Bulk {result['bulk_throughput']['mb']} MiB 0x17 Throughput (median elapsed {att_bulk_elapsed['median']:.0f} ms):")
print(f"    Rate: {base_bulk_tp['median']:8.2f} MB/s (IQR {base_bulk_tp['iqr']:.2f}) -> {att_bulk_tp['median']:8.2f} MB/s (IQR {att_bulk_tp['iqr']:.2f})  (delta {result['bulk_throughput']['delta']['throughput_pct']:+.2f}%)")
print(f"    tls-xray CPU: {att_bulk_cpu['median']:.2f} ms (IQR {att_bulk_cpu['iqr']:.2f}) | hotpath_skipped: {bulk_hotpath_med} | 0x17_done: {bulk_0x17_med}")
print(f" 3. Sustained {rss_conns}-Connection VmRSS:")
print(f"    idle={rss_idle_kb} kB | post_{rss_conns}={rss_post_kb} kB | peak(VmHWM)={rss_peak_kb} kB | drops(l1={result['sustained_memory']['drops_l1']}, l2={result['sustained_memory']['drops_l2']})")
print(f" 4. {result['burst_qps']['threads']}-Thread Burst QPS (median +/- IQR):")
print(f"    QPS : {base_burst_qps['median']:8.2f} (IQR {base_burst_qps['iqr']:.2f}) -> {att_burst_qps['median']:8.2f} (IQR {att_burst_qps['iqr']:.2f})  (delta {result['burst_qps']['delta']['qps']:+.2f} / {result['burst_qps']['delta']['qps_pct']:+.2f}%) | drops(l1={result['burst_qps']['drops_l1_total']}, l2={result['burst_qps']['drops_l2_total']}) | fail_closed={result['burst_qps']['fail_closed_total']}")
print("================================================================================")
print(f" Saved full structured JSON to: {out_json}")
PY
