#!/usr/bin/env bash
set -euo pipefail

# Zero-external-network live kernel eBPF smoke verification for tls-xray.
# Exercises 4 loopback scenarios (OpenSSL TLS 1.3 + 64 KiB canary, stripped Go 1.24+
# X25519MLKEM768, real-kernel UDP QUIC v1 Initial X25519MLKEM768 + coalesced 1-RTT
# canary truncation, and GnuTLS gnutls-cli TLS 1.3 + canary), then validates:
#   - CANARY_LEAKS == 0 across all output artifacts
#   - Zero RingBuf drops (L1 & L2), zero fail-closed errors, non-zero L1/L2/0x17 telemetry
#   - Offline OWASP CycloneDX 1.6 & 1.7 schema + FormatChecker + RFC 6901 citation pointers

BIN="target/release/tls-xray"
MODE="native"
CONTAINER_IMAGE=""
STRICT=0

usage() {
    cat <<'EOF'
Usage: scripts/ci_live_smoke.sh [OPTIONS]
  --bin <path>               Path to tls-xray binary (default: target/release/tls-xray)
  --mode <mode>              Execution mode: native | least-priv | container (default: native)
  --container-image <image>  Container image reference (required for --mode container)
  --strict                   Enable strict fail-closed validation on all 4 scenarios
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin)
            BIN="${2:-}"
            shift 2
            ;;
        --mode)
            MODE="${2:-}"
            shift 2
            ;;
        --container-image)
            CONTAINER_IMAGE="${2:-}"
            shift 2
            ;;
        --strict)
            STRICT=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$MODE" in
    native|least-priv|container) ;;
    *)
        echo "ERROR: invalid --mode '$MODE' (expected native, least-priv, or container)" >&2
        exit 2
        ;;
esac

if [[ "$MODE" == "container" ]]; then
    if [[ -z "$CONTAINER_IMAGE" ]]; then
        echo "ERROR: --container-image is required when --mode container is selected" >&2
        exit 2
    fi
else
    if [[ ! -x "$BIN" ]]; then
        echo "ERROR: tls-xray binary not found or not executable: $BIN" >&2
        exit 1
    fi
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

for tool in openssl python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool '$tool' not found in PATH" >&2
        exit 1
    fi
done

HAS_GO=1
if ! command -v go >/dev/null 2>&1; then
    if [[ "$STRICT" -eq 1 ]]; then
        echo "ERROR: required tool 'go' not found in PATH (--strict)" >&2
        exit 1
    fi
    echo "WARNING: optional tool 'go' not found; skipping Scenario B (pass --strict to fail closed)" >&2
    HAS_GO=0
fi

HAS_GNUTLS=1
if ! command -v gnutls-cli >/dev/null 2>&1; then
    if [[ "$STRICT" -eq 1 ]]; then
        echo "ERROR: required tool 'gnutls-cli' not found in PATH (--strict)" >&2
        exit 1
    fi
    echo "WARNING: optional tool 'gnutls-cli' not found; skipping Scenario D (pass --strict to fail closed)" >&2
    HAS_GNUTLS=0
fi

if [[ "$MODE" == "least-priv" ]]; then
    if ! command -v setpriv >/dev/null 2>&1; then
        echo "ERROR: required tool 'setpriv' not found for --mode least-priv" >&2
        exit 1
    fi
fi

CONTAINER_RT=""
if [[ "$MODE" == "container" ]]; then
    if command -v podman >/dev/null 2>&1; then
        CONTAINER_RT="podman"
    elif command -v docker >/dev/null 2>&1; then
        CONTAINER_RT="docker"
    else
        echo "ERROR: neither podman nor docker found for --mode container" >&2
        exit 1
    fi
fi

TMP="$(mktemp -d /tmp/tls_xray_live_smoke.XXXXXX)"
chmod 0755 "$TMP"

PIDS_TO_CLEAN=()
cleanup() {
    for pid in "${PIDS_TO_CLEAN[@]:-}"; do
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    if [[ -n "${CONTAINER_RT:-}" && -d "${TMP:-}" ]]; then
        local cidfile cid
        for cidfile in "$TMP"/probe*.cid; do
            if [[ -s "$cidfile" ]]; then
                cid="$(tr -d '[:space:]' < "$cidfile" 2>/dev/null || true)"
                if [[ -n "$cid" ]]; then
                    "$CONTAINER_RT" rm -f "$cid" >/dev/null 2>&1 || true
                fi
            fi
        done
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT

# Generate per-run random 32-hex canary (must NEVER appear in any probe output)
CANARY_HEX="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
CANARY="TLSXRAY_CANARY_${CANARY_HEX}"

# Reserve free loopback TCP/UDP ports
read -r METRICS_PORT PORT_A PORT_D PORT_16 METRICS_PORT_16 < <(python3 - <<'PY'
import socket
ports = []
socks = []
for _ in range(5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    ports.append(str(s.getsockname()[1]))
    socks.append(s)
for s in socks:
    s.close()
print(" ".join(ports))
PY
)

echo "=== tls-xray live smoke (mode=${MODE}, strict=${STRICT}, kernel=$(uname -r), arch=$(uname -m)) ==="

# Verify --mode least-priv drops CAP_SYS_ADMIN (bit 21 == 0) before invoking probe
LEAST_PRIV_CAPS="-all,+bpf,+perfmon,+sys_ptrace,+dac_read_search"
if [[ "$MODE" == "least-priv" ]]; then
    if ! setpriv --list-caps 2>/dev/null | grep -qx 'bpf'; then
        # Fallback for util-linux < 2.39 (e.g. Ubuntu 22.04): CAP_PERFMON=38, CAP_BPF=39
        LEAST_PRIV_CAPS="-all,+cap_39,+cap_38,+sys_ptrace,+dac_read_search"
    fi
    setpriv --reuid=0 --regid=0 --clear-groups \
        --inh-caps="$LEAST_PRIV_CAPS" \
        --ambient-caps="$LEAST_PRIV_CAPS" \
        --bounding-set="$LEAST_PRIV_CAPS" \
        -- bash -c '
            cap_eff=$(awk "/^CapEff:/{print \$2}" /proc/self/status)
            if [[ -z "$cap_eff" || ! "$cap_eff" =~ ^[0-9a-fA-F]+$ ]]; then
                echo "ERROR: empty or invalid CapEff=\"$cap_eff\" in /proc/self/status" >&2
                exit 1
            fi
            if (( (16#$cap_eff & (1 << 21)) != 0 )); then
                echo "ERROR: CAP_SYS_ADMIN (bit 21) is still set in CapEff=0x$cap_eff" >&2
                exit 1
            fi
            echo "least-priv self-check passed: CapEff=0x$cap_eff (CAP_SYS_ADMIN=0)"
        '
fi

# 1. Generate ephemeral ECDSA P-256 Root CA + 120-day leaf cert (DNS:localhost,DNS:go-pqc.local,DNS:gnutls-smoke.local,IP:127.0.0.1)
cat > "$TMP/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = tls-xray-smoke-root-ca
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

cat > "$TMP/leaf.cnf" <<'EOF'
[req]
distinguished_name = dn
req_extensions = v3_leaf
prompt = no
[dn]
CN = localhost
[v3_leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,DNS:go-pqc.local,DNS:gnutls-smoke.local,IP:127.0.0.1
EOF

OPENSSL_CONF=/dev/null openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/ca.key"
OPENSSL_CONF=/dev/null openssl req -x509 -new -key "$TMP/ca.key" -sha256 -days 365 \
    -config "$TMP/ca.cnf" -out "$TMP/ca.pem"

OPENSSL_CONF=/dev/null openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/leaf.key"
OPENSSL_CONF=/dev/null openssl req -new -key "$TMP/leaf.key" -config "$TMP/leaf.cnf" -out "$TMP/leaf.csr"
OPENSSL_CONF=/dev/null openssl x509 -req -in "$TMP/leaf.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca.key" \
    -CAcreateserial -sha256 -days 120 -extfile "$TMP/leaf.cnf" -extensions v3_leaf -out "$TMP/leaf.pem"

# 2. Pre-build Scenario B: Stripped Go 1.24+ zero-dependency X25519MLKEM768 loopback binary (-ldflags="-s -w")
cat > "$TMP/go_pqc_smoke.go" <<'EOF'
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) != 6 {
		fmt.Fprintf(os.Stderr, "usage: %s <ca.pem> <leaf.pem> <leaf.key> <canary> <trigger_file>\n", os.Args[0])
		os.Exit(2)
	}
	caPEM, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	cert, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
	if err != nil {
		panic(err)
	}
	canary := os.Args[4]
	triggerFile := os.Args[5]
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		panic("failed to append CA PEM")
	}

	// Wait for trigger file so tls-xray /proc discovery attaches Go entry uprobe dynamically
	// across both root-PID-namespace Linux and child-PID-namespace WSL2.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(triggerFile); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	srvCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		panic(err)
	}
	defer ln.Close()

	doneSrv := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			doneSrv <- err
			return
		}
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
		doneSrv <- nil
	}()

	cliCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		RootCAs:          roots,
		ServerName:       "go-pqc.local",
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}

	payload := strings.Repeat(canary+"\n", 512)
	conn, err := tls.Dial("tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		panic(err)
	}
	st := conn.ConnectionState()
	if st.Version != tls.VersionTLS13 {
		panic(fmt.Sprintf("expected TLS 1.3 (0x0304), got 0x%04x", st.Version))
	}
	if _, err := conn.Write([]byte(payload)); err != nil {
		panic(err)
	}
	_ = conn.Close()

	if err := <-doneSrv; err != nil {
		panic(err)
	}
}
EOF

GO_SMOKE_PID=""
if [[ "$HAS_GO" -eq 1 ]]; then
    (cd "$TMP" && CGO_ENABLED=0 go build -ldflags="-s -w" -o "$TMP/go_pqc_smoke" "$TMP/go_pqc_smoke.go")
    echo "Compiled stripped Go 1.24+ X25519MLKEM768 smoke binary: $(ls -lh "$TMP/go_pqc_smoke" | awk '{print $5}')"

    # Launch Scenario B Go binary before tls-xray starts so dynamic /proc .gopclntab discovery attaches cleanly
    "$TMP/go_pqc_smoke" "$TMP/ca.pem" "$TMP/leaf.pem" "$TMP/leaf.key" "$CANARY" "$TMP/go_trigger" &
    GO_SMOKE_PID=$!
    PIDS_TO_CLEAN+=("$GO_SMOKE_PID")
    sleep 0.15
fi

# Helper to launch tls-xray in the selected execution mode
launch_tls_xray() {
    local stdout_log="$1"
    local stderr_log="$2"
    local cidfile="$3"
    shift 3
    case "$MODE" in
        native)
            "$BIN" "$@" >"$stdout_log" 2>"$stderr_log" &
            ;;
        least-priv)
            setpriv --reuid=0 --regid=0 --clear-groups \
                --inh-caps="$LEAST_PRIV_CAPS" \
                --ambient-caps="$LEAST_PRIV_CAPS" \
                --bounding-set="$LEAST_PRIV_CAPS" \
                -- "$BIN" "$@" >"$stdout_log" 2>"$stderr_log" &
            ;;
        container)
            rm -f "$cidfile"
            "$CONTAINER_RT" run --rm --cidfile "$cidfile" --pid=host --network=host --read-only \
                --cap-drop=ALL --cap-add=BPF --cap-add=PERFMON --cap-add=SYS_PTRACE --cap-add=DAC_READ_SEARCH \
                --security-opt no-new-privileges:true \
                --security-opt seccomp=unconfined \
                -v /sys/kernel/btf/vmlinux:/sys/kernel/btf/vmlinux:ro \
                -v "$TMP:$TMP:rw" \
                "$CONTAINER_IMAGE" "$@" >"$stdout_log" 2>"$stderr_log" &
            ;;
    esac
}

# Wait until a local 127.0.0.1 TCP listener enters TCP_LISTEN (0A) in /proc/net/tcp without consuming connections
wait_for_tcp_listen() {
    local srv_pid="$1"
    local port="$2"
    local hex_port
    hex_port="$(printf '%04X' "$port")"
    for _ in $(seq 1 50); do
        if ! kill -0 "$srv_pid" 2>/dev/null; then
            echo "ERROR: test TLS server (pid=${srv_pid}, port=${port}) exited prematurely" >&2
            return 1
        fi
        if awk -v hp="0100007F:${hex_port}" '$2 == hp && $4 == "0A" { found=1; exit } END { exit !found }' /proc/net/tcp 2>/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    echo "ERROR: test TLS server on 127.0.0.1:${port} did not reach TCP_LISTEN in time" >&2
    return 1
}

# Wait until a launched tls-xray instance serves /healthz == ok and has attached >= 1 library
wait_for_probe_ready() {
    local probe_pid="$1"
    local metrics_port="$2"
    local stderr_log="$3"
    local ready=0
    local health=""
    for _ in $(seq 1 100); do
        if ! kill -0 "$probe_pid" 2>/dev/null; then
            echo "ERROR: tls-xray exited prematurely before becoming ready:" >&2
            cat "$stderr_log" >&2 || true
            exit 1
        fi
        health="$(python3 -c "
import urllib.request
try:
    with urllib.request.urlopen('http://127.0.0.1:${metrics_port}/healthz', timeout=0.5) as r:
        print(r.read().decode().strip())
except Exception:
    pass
" 2>/dev/null || true)"
        if [[ "$health" == "ok" ]] && grep -Eq 'tls-xray attached .* uprobes attached to [1-9][0-9]* libraries' "$stderr_log"; then
            ready=1
            break
        fi
        sleep 0.1
    done
    if [[ "$ready" -ne 1 ]]; then
        echo "ERROR: tls-xray did not become ready (/healthz != ok or 0 attached libs):" >&2
        cat "$stderr_log" >&2 || true
        exit 1
    fi
}

# 3. Start main live tls-xray probe (CBOM 1.7 + observations JSON + Prometheus metrics)
launch_tls_xray "$TMP/stdout.jsonl" "$TMP/stderr.log" "$TMP/probe.cid" \
    scan --duration 30s \
    --cbom "$TMP/cbom17.json" --cbom-spec 1.7 \
    --json "$TMP/obs.json" \
    --metrics-addr "127.0.0.1:${METRICS_PORT}" \
    --format jsonl
PROBE_PID=$!
PIDS_TO_CLEAN+=("$PROBE_PID")

wait_for_probe_ready "$PROBE_PID" "$METRICS_PORT" "$TMP/stderr.log"
grep -E 'tls-xray attached' "$TMP/stderr.log"

# Verify container mode enforces NoNewPrivs == 1 and CAP_SYS_ADMIN == 0 on the exact launched container PID via --cidfile
if [[ "$MODE" == "container" ]]; then
    if [[ ! -s "$TMP/probe.cid" ]]; then
        echo "ERROR: container cidfile $TMP/probe.cid missing or empty" >&2
        exit 1
    fi
    CTR_ID="$(cat "$TMP/probe.cid")"
    CTR_PID="$("$CONTAINER_RT" inspect -f '{{.State.Pid}}' "$CTR_ID" 2>/dev/null | tr -d '[:space:]')"
    if [[ -z "$CTR_PID" || ! "$CTR_PID" =~ ^[1-9][0-9]*$ ]] || (( CTR_PID <= 1 )) || [[ ! -r "/proc/${CTR_PID}/status" ]]; then
        echo "ERROR: unable to inspect running containerized tls-xray PID (cid=${CTR_ID}, pid='${CTR_PID}') in /proc for NoNewPrivs/CapEff check" >&2
        exit 1
    fi
    CTR_NNP="$(awk '/^NoNewPrivs:/{print $2}' "/proc/${CTR_PID}/status")"
    CTR_CAPEFF="$(awk '/^CapEff:/{print $2}' "/proc/${CTR_PID}/status")"
    if [[ -z "$CTR_NNP" || "$CTR_NNP" != "1" ]]; then
        echo "ERROR: container tls-xray pid=${CTR_PID} expected NoNewPrivs==1, got '${CTR_NNP}'" >&2
        exit 1
    fi
    if [[ -z "$CTR_CAPEFF" || ! "$CTR_CAPEFF" =~ ^[0-9a-fA-F]+$ ]]; then
        echo "ERROR: container tls-xray pid=${CTR_PID} returned empty or invalid CapEff='${CTR_CAPEFF}'" >&2
        exit 1
    fi
    if (( (16#$CTR_CAPEFF & (1 << 21)) != 0 )); then
        echo "ERROR: container tls-xray pid=${CTR_PID} still has CAP_SYS_ADMIN (bit 21) in CapEff=0x${CTR_CAPEFF}" >&2
        exit 1
    fi
    echo "container self-check passed: cid=${CTR_ID:0:12} pid=${CTR_PID} NoNewPrivs=${CTR_NNP} CapEff=0x${CTR_CAPEFF} (CAP_SYS_ADMIN=0)"
fi

# --- Scenario A: OpenSSL TLS 1.3 + 64 KiB canary ---
echo "[Scenario A] OpenSSL TLS 1.3 loopback + 64 KiB canary..."
OPENSSL_CONF=/dev/null openssl s_server \
    -accept "127.0.0.1:${PORT_A}" \
    -cert "$TMP/leaf.pem" -key "$TMP/leaf.key" \
    -tls1_3 -quiet >/dev/null 2>&1 &
SRV_A=$!
PIDS_TO_CLEAN+=("$SRV_A")

wait_for_tcp_listen "$SRV_A" "$PORT_A"

SCEN_A_RC=0
python3 - "$CANARY" <<'PY' 2>/dev/null | timeout 4 env OPENSSL_CONF=/dev/null openssl s_client \
    -connect "127.0.0.1:${PORT_A}" -servername localhost \
    -CAfile "$TMP/ca.pem" -verify_return_error -tls1_3 -quiet >/dev/null 2>&1 || SCEN_A_RC=$?
import os, sys
canary = sys.argv[1]
line = f"GET /smoke?secret={canary} HTTP/1.1\r\n"
buf = (line * ((65536 // len(line)) + 2))[:66000]
try:
    sys.stdout.write(buf)
    sys.stdout.flush()
except BrokenPipeError:
    os._exit(0)
PY
if [[ "$SCEN_A_RC" -ne 0 && "$SCEN_A_RC" -ne 124 && "$SCEN_A_RC" -ne 141 ]]; then
    if [[ "$STRICT" -eq 1 ]]; then
        echo "ERROR: Scenario A openssl s_client failed with rc=${SCEN_A_RC} (--strict)" >&2
        exit "$SCEN_A_RC"
    fi
    echo "WARNING: Scenario A openssl s_client exited with rc=${SCEN_A_RC}" >&2
fi
kill -TERM "$SRV_A" 2>/dev/null || true
wait "$SRV_A" 2>/dev/null || true

# --- Scenario B: Stripped Go 1.24+ X25519MLKEM768 loopback ---
if [[ "$HAS_GO" -eq 1 ]]; then
    echo "[Scenario B] Stripped Go 1.24+ X25519MLKEM768 loopback..."
    touch "$TMP/go_trigger"
    wait "$GO_SMOKE_PID"
else
    echo "[Scenario B] Skipped (go not installed; non-strict mode)"
fi

# --- Scenario C: Real-kernel UDP loopback QUIC v1 Initial X25519MLKEM768 + coalesced 1-RTT canary ---
echo "[Scenario C] Real-kernel UDP loopback QUIC v1 Initial X25519MLKEM768 + coalesced 1-RTT canary..."
python3 - "$CANARY" <<'PY'
import ctypes
import ctypes.util
import hashlib
import hmac
import socket
import struct
import sys

canary = sys.argv[1].encode("ascii")

def load_libcrypto():
    candidates = [
        "libcrypto.so.3",
        "libcrypto.so.4",
        ctypes.util.find_library("crypto"),
    ]
    for name in candidates:
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_aes_128_gcm.restype = ctypes.c_void_p
            lib.EVP_aes_128_ecb.restype = ctypes.c_void_p
            lib.EVP_EncryptInit_ex.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                ctypes.c_char_p, ctypes.c_char_p,
            ]
            lib.EVP_EncryptInit_ex.restype = ctypes.c_int
            lib.EVP_CIPHER_CTX_ctrl.argtypes = [
                ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p,
            ]
            lib.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int
            lib.EVP_CIPHER_CTX_set_padding.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.EVP_CIPHER_CTX_set_padding.restype = ctypes.c_int
            lib.EVP_EncryptUpdate.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
                ctypes.c_char_p, ctypes.c_int,
            ]
            lib.EVP_EncryptUpdate.restype = ctypes.c_int
            lib.EVP_EncryptFinal_ex.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
            ]
            lib.EVP_EncryptFinal_ex.restype = ctypes.c_int
            return lib
        except OSError:
            continue
    raise RuntimeError("unable to load host libcrypto.so.3 / libcrypto.so.4")

LIBCRYPTO = load_libcrypto()
EVP_CTRL_GCM_SET_IVLEN = 0x9
EVP_CTRL_GCM_GET_TAG = 0x10

def aes128_ecb_block(key: bytes, block16: bytes) -> bytes:
    ctx = LIBCRYPTO.EVP_CIPHER_CTX_new()
    assert ctx
    try:
        assert LIBCRYPTO.EVP_EncryptInit_ex(ctx, LIBCRYPTO.EVP_aes_128_ecb(), None, key, None) == 1
        assert LIBCRYPTO.EVP_CIPHER_CTX_set_padding(ctx, 0) == 1
        out = ctypes.create_string_buffer(32)
        outl = ctypes.c_int(0)
        assert LIBCRYPTO.EVP_EncryptUpdate(ctx, out, ctypes.byref(outl), block16, len(block16)) == 1
        return out.raw[: outl.value]
    finally:
        LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)

def aes128_gcm_encrypt(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    ctx = LIBCRYPTO.EVP_CIPHER_CTX_new()
    assert ctx
    try:
        assert LIBCRYPTO.EVP_EncryptInit_ex(ctx, LIBCRYPTO.EVP_aes_128_gcm(), None, None, None) == 1
        assert LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, len(nonce), None) == 1
        assert LIBCRYPTO.EVP_EncryptInit_ex(ctx, None, None, key, nonce) == 1
        outl = ctypes.c_int(0)
        if aad:
            assert LIBCRYPTO.EVP_EncryptUpdate(ctx, None, ctypes.byref(outl), aad, len(aad)) == 1
        ct = ctypes.create_string_buffer(len(plaintext) + 16)
        ct_len = ctypes.c_int(0)
        assert LIBCRYPTO.EVP_EncryptUpdate(ctx, ct, ctypes.byref(ct_len), plaintext, len(plaintext)) == 1
        fin_len = ctypes.c_int(0)
        assert LIBCRYPTO.EVP_EncryptFinal_ex(ctx, ctypes.c_void_p(ctypes.addressof(ct) + ct_len.value), ctypes.byref(fin_len)) == 1
        tag = ctypes.create_string_buffer(16)
        assert LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1
        return ct.raw[: ct_len.value + fin_len.value] + tag.raw
    finally:
        LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()

def hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full = b"tls13 " + label
    info = struct.pack("!HB", length, len(full)) + full + b"\x00"
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:length]

def derive_initial_keys_v1(dcid: bytes, role_label: bytes):
    salt_v1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    init_secret = hkdf_extract(salt_v1, dcid)
    role_secret = hkdf_expand_label(init_secret, role_label, 32)
    key = hkdf_expand_label(role_secret, b"quic key", 16)
    iv = hkdf_expand_label(role_secret, b"quic iv", 12)
    hp = hkdf_expand_label(role_secret, b"quic hp", 16)
    return key, iv, hp

def encode_varint(v: int) -> bytes:
    if v < 0x40:
        return bytes([v])
    if v < 0x4000:
        return struct.pack("!H", 0x4000 | v)
    return struct.pack("!I", 0x80000000 | v)

def wrap_hs(msg_type: int, body: bytes) -> bytes:
    n = len(body)
    return bytes([msg_type, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF]) + body

def ext(etype: int, data: bytes) -> bytes:
    return struct.pack("!HH", etype, len(data)) + data

def build_ch_mlkem(sni: str) -> bytes:
    sni_b = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(sni_b)) + sni_b
    sni_ext = ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)
    alpn_entry = b"\x02h3"
    alpn_ext = ext(0x0010, struct.pack("!H", len(alpn_entry)) + alpn_entry)
    groups = struct.pack("!HH", 0x11EC, 0x001D)
    groups_ext = ext(0x000A, struct.pack("!H", len(groups)) + groups)
    vers_ext = ext(0x002B, struct.pack("!BH", 2, 0x0304))
    ks_entry = struct.pack("!HH", 0x11EC, 64) + (b"\x42" * 64)
    ks_ext = ext(0x0033, struct.pack("!H", len(ks_entry)) + ks_entry)
    exts = sni_ext + alpn_ext + groups_ext + vers_ext + ks_ext
    body = (
        struct.pack("!H", 0x0303)
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1302)
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    return wrap_hs(0x01, body)

def build_sh_mlkem() -> bytes:
    vers_ext = ext(0x002B, struct.pack("!H", 0x0304))
    ks_ext = ext(0x0033, struct.pack("!HH", 0x11EC, 64) + (b"\x55" * 64))
    exts = vers_ext + ks_ext
    body = (
        struct.pack("!H", 0x0303)
        + (b"\x33" * 32)
        + b"\x00"
        + struct.pack("!H", 0x1302)
        + b"\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    return wrap_hs(0x02, body)

def build_quic_initial_v1(key_dcid: bytes, dcid: bytes, scid: bytes, role_label: bytes, pn: int, crypto_msg: bytes, pad_to: int = 0) -> bytes:
    key, iv, hp = derive_initial_keys_v1(key_dcid, role_label)
    frame = b"\x06" + encode_varint(0) + encode_varint(len(crypto_msg)) + crypto_msg
    pn_bytes = struct.pack("!H", pn)
    pn_len = len(pn_bytes)
    first_byte = 0xC0 | (pn_len - 1)  # Long Header | Fixed=1 | Initial(0) | pn_len=2
    prefix = bytes([first_byte]) + struct.pack("!I", 0x00000001) + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + b"\x00"
    if pad_to > 0:
        min_payload = max(0, pad_to - (len(prefix) + 2 + pn_len + 16))
        if len(frame) < min_payload:
            frame += b"\x00" * (min_payload - len(frame))
    pkt_len = pn_len + len(frame) + 16
    aad = prefix + encode_varint(pkt_len) + pn_bytes
    nonce_int = int.from_bytes(iv, "big") ^ pn
    nonce = nonce_int.to_bytes(12, "big")
    ct_and_tag = aes128_gcm_encrypt(key, nonce, aad, frame)
    sample = ct_and_tag[4 - pn_len : 4 - pn_len + 16]
    mask = aes128_ecb_block(hp, sample)
    protected_first = first_byte ^ (mask[0] & 0x0F)
    protected_pn = bytes(b ^ m for b, m in zip(pn_bytes, mask[1 : 1 + pn_len]))
    return bytes([protected_first]) + prefix[1:] + encode_varint(pkt_len) + protected_pn + ct_and_tag

orig_dcid = bytes.fromhex("8394c8f03e515708")
cli_scid = bytes.fromhex("a1b2c3d4e5f60708")
srv_scid = bytes.fromhex("1020304050607080")

cli_initial = build_quic_initial_v1(orig_dcid, orig_dcid, cli_scid, b"client in", 0, build_ch_mlkem("quic-smoke.local"), pad_to=1200)
srv_initial = build_quic_initial_v1(orig_dcid, cli_scid, srv_scid, b"server in", 0, build_sh_mlkem(), pad_to=0)
# Coalesce a 1-RTT Short Header packet carrying the canary immediately after Server Initial
short_hdr_canary = b"\x40" + cli_scid + (canary * 8)
srv_datagram = srv_initial + short_hdr_canary

srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv_sock.bind(("127.0.0.1", 0))
srv_addr = srv_sock.getsockname()

cli_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
cli_sock.bind(("127.0.0.1", 0))
cli_sock.connect(srv_addr)

cli_sock.send(cli_initial)
data, peer = srv_sock.recvfrom(4096)
assert len(data) == len(cli_initial)
srv_sock.sendto(srv_datagram, peer)
reply = cli_sock.recv(4096)
assert len(reply) == len(srv_datagram)

cli_sock.close()
srv_sock.close()
PY

# --- Scenario D: Real GnuTLS gnutls-cli TLS 1.3 + canary ---
if [[ "$HAS_GNUTLS" -eq 1 ]]; then
    echo "[Scenario D] Real GnuTLS gnutls-cli TLS 1.3 + canary..."
    OPENSSL_CONF=/dev/null openssl s_server \
        -accept "127.0.0.1:${PORT_D}" \
        -cert "$TMP/leaf.pem" -key "$TMP/leaf.key" \
        -tls1_3 -quiet >/dev/null 2>&1 &
    SRV_D=$!
    PIDS_TO_CLEAN+=("$SRV_D")

    wait_for_tcp_listen "$SRV_D" "$PORT_D"

    SCEN_D_RC=0
    printf 'GET /gnutls?secret=%s HTTP/1.1\r\nHost: gnutls-smoke.local\r\n\r\n' "$CANARY" \
        | timeout 4 gnutls-cli --x509cafile="$TMP/ca.pem" --sni-hostname=gnutls-smoke.local \
            --verify-hostname=gnutls-smoke.local -p "$PORT_D" 127.0.0.1 >/dev/null 2>&1 || SCEN_D_RC=$?
    if [[ "$SCEN_D_RC" -ne 0 && "$SCEN_D_RC" -ne 124 && "$SCEN_D_RC" -ne 141 ]]; then
        if [[ "$STRICT" -eq 1 ]]; then
            echo "ERROR: Scenario D gnutls-cli failed with rc=${SCEN_D_RC} (--strict)" >&2
            exit "$SCEN_D_RC"
        fi
        echo "WARNING: Scenario D gnutls-cli exited with rc=${SCEN_D_RC}" >&2
    fi
    kill -TERM "$SRV_D" 2>/dev/null || true
    wait "$SRV_D" 2>/dev/null || true
else
    echo "[Scenario D] Skipped (gnutls-cli not installed; non-strict mode)"
fi

# Allow 1s Prometheus tick to refresh, scrape /metrics, then stop probe cleanly via SIGINT
sleep 1.5
python3 - "$METRICS_PORT" "$TMP/metrics.prom" <<'PY'
import sys, urllib.request
port, out_path = sys.argv[1], sys.argv[2]
with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as resp:
    body = resp.read().decode("utf-8")
with open(out_path, "w", encoding="utf-8") as f:
    f.write(body)
PY

kill -INT "$PROBE_PID" 2>/dev/null || true
wait "$PROBE_PID"

# 4. Lightweight CBOM 1.6 scan with OpenSSL loopback handshake (synchronized via /healthz)
echo "[CBOM 1.6] Running readiness-synchronized CycloneDX 1.6 scan..."
launch_tls_xray "$TMP/stdout16.jsonl" "$TMP/stderr16.log" "$TMP/probe16.cid" \
    scan --duration 15s \
    --cbom "$TMP/cbom16.json" --cbom-spec 1.6 \
    --metrics-addr "127.0.0.1:${METRICS_PORT_16}" \
    --format jsonl
PROBE16_PID=$!
PIDS_TO_CLEAN+=("$PROBE16_PID")

wait_for_probe_ready "$PROBE16_PID" "$METRICS_PORT_16" "$TMP/stderr16.log"

OPENSSL_CONF=/dev/null openssl s_server \
    -accept "127.0.0.1:${PORT_16}" \
    -cert "$TMP/leaf.pem" -key "$TMP/leaf.key" \
    -tls1_3 -naccept 1 -quiet >/dev/null 2>&1 &
SRV_16=$!
PIDS_TO_CLEAN+=("$SRV_16")
wait_for_tcp_listen "$SRV_16" "$PORT_16"
CBOM16_CLI_RC=0
printf 'GET /cbom16?secret=%s HTTP/1.1\r\n\r\n' "$CANARY" \
    | timeout 4 env OPENSSL_CONF=/dev/null openssl s_client \
        -connect "127.0.0.1:${PORT_16}" -servername localhost \
        -CAfile "$TMP/ca.pem" -verify_return_error -tls1_3 -quiet >/dev/null 2>&1 || CBOM16_CLI_RC=$?
if [[ "$CBOM16_CLI_RC" -ne 0 && "$CBOM16_CLI_RC" -ne 124 && "$CBOM16_CLI_RC" -ne 141 ]]; then
    if [[ "$STRICT" -eq 1 ]]; then
        echo "ERROR: CBOM 1.6 openssl s_client failed with rc=${CBOM16_CLI_RC} (--strict)" >&2
        exit "$CBOM16_CLI_RC"
    fi
    echo "WARNING: CBOM 1.6 openssl s_client exited with rc=${CBOM16_CLI_RC}" >&2
fi
kill -TERM "$SRV_16" 2>/dev/null || true
wait "$SRV_16" 2>/dev/null || true
sleep 0.3
kill -INT "$PROBE16_PID" 2>/dev/null || true
wait "$PROBE16_PID"

# 5. Unified fail-closed assertions (Canary, Metrics, Scenarios A/B/C/D, CycloneDX 1.6 & 1.7 Schemas)
python3 - "$REPO_ROOT" "$TMP" "$CANARY" "$CANARY_HEX" "$STRICT" "$HAS_GO" "$HAS_GNUTLS" <<'PY'
import json
import pathlib
import re
import sys

repo_root = pathlib.Path(sys.argv[1])
tmp = pathlib.Path(sys.argv[2])
canary = sys.argv[3]
canary_hex = sys.argv[4]
strict = int(sys.argv[5])
has_go = int(sys.argv[6])
has_gnutls = int(sys.argv[7])

errors = []

# 1. Zero canary leakage across ALL output files
leak_files = [
    tmp / "cbom17.json",
    tmp / "cbom16.json",
    tmp / "obs.json",
    tmp / "metrics.prom",
    tmp / "stdout.jsonl",
    tmp / "stderr.log",
    tmp / "stdout16.jsonl",
    tmp / "stderr16.log",
]
canary_leaks = 0
for p in leak_files:
    if not p.exists():
        errors.append(f"missing expected artifact: {p.name}")
        continue
    data = p.read_bytes()
    if canary.encode("ascii") in data or canary_hex.encode("ascii") in data:
        canary_leaks += 1
        errors.append(f"CANARY LEAK detected in {p.name}")

# 2. Parse Prometheus metrics
metrics_txt = (tmp / "metrics.prom").read_text(encoding="utf-8")
def get_metric(pattern):
    m = re.search(pattern, metrics_txt, re.M)
    return int(float(m.group(1))) if m else None

drops_l1 = get_metric(r'^tls_xray_ebpf_ringbuf_drops_total\{layer="l1"\}\s+([0-9.]+)$')
drops_l2 = get_metric(r'^tls_xray_ebpf_ringbuf_drops_total\{layer="l2"\}\s+([0-9.]+)$')
fail_closed = get_metric(r'^tls_xray_ebpf_fail_closed_errors_total\s+([0-9.]+)$')
tls_emitted = get_metric(r'^tls_xray_ebpf_tls_events_emitted_total\s+([0-9.]+)$')
der_emitted = get_metric(r'^tls_xray_ebpf_der_events_emitted_total\s+([0-9.]+)$')
appdata_0x17 = get_metric(r'^tls_xray_ebpf_appdata_0x17_done_total\s+([0-9.]+)$')

if drops_l1 != 0:
    errors.append(f"expected drops_l1 == 0, got {drops_l1}")
if drops_l2 != 0:
    errors.append(f"expected drops_l2 == 0, got {drops_l2}")
if fail_closed != 0:
    errors.append(f"expected fail_closed == 0, got {fail_closed}")
if not (tls_emitted and tls_emitted > 0):
    errors.append(f"expected tls_events_emitted > 0, got {tls_emitted}")
if not (der_emitted and der_emitted > 0):
    errors.append(f"expected der_events_emitted > 0, got {der_emitted}")
if not (appdata_0x17 and appdata_0x17 > 0):
    errors.append(f"expected appdata_0x17_done > 0, got {appdata_0x17}")

# 3. Verify Scenarios A, B, C, D in obs.json
obs = json.loads((tmp / "obs.json").read_text(encoding="utf-8"))

scen_a = any(
    o.get("transport") == "tcp"
    and o.get("sni") == "localhost"
    and o.get("leaf_cert") is not None
    and o.get("cert_source") in ("PeerD2i", "LocalI2d")
    and o.get("cert_verify_ret") == 1
    for o in obs
)
scen_b = any(
    o.get("transport") == "tcp"
    and o.get("negotiated_group") == 4588
    and o.get("cert_source") == "GoX509"
    and o.get("leaf_cert") is not None
    for o in obs
)
scen_c = any(
    o.get("transport") == "quic"
    and o.get("negotiated_group") == 4588
    and o.get("sni") == "quic-smoke.local"
    for o in obs
)
scen_d = any(
    o.get("comm") == "gnutls-cli"
    and o.get("cert_source") == "GnuTlsX509"
    and o.get("cert_verify_ret") == 1
    and o.get("leaf_cert") is not None
    for o in obs
)

if not scen_a:
    errors.append("Scenario A (OpenSSL TLS 1.3 + PeerD2i/LocalI2d + cert_verify_ret==1) FAILED")
if has_go:
    if not scen_b:
        errors.append("Scenario B (Stripped Go 1.24+ X25519MLKEM768 + GoX509) FAILED")
elif strict:
    errors.append("Scenario B skipped while --strict is enabled")
else:
    print("WARNING: Scenario B skipped because go is unavailable (non-strict mode)", file=sys.stderr)
if not scen_c:
    errors.append("Scenario C (QUIC v1 Initial X25519MLKEM768) FAILED")
if has_gnutls:
    if not scen_d:
        errors.append("Scenario D (GnuTLS gnutls-cli + GnuTlsX509 + cert_verify_ret==1) FAILED")
elif strict:
    errors.append("Scenario D skipped while --strict is enabled")
else:
    print("WARNING: Scenario D skipped because gnutls-cli is unavailable (non-strict mode)", file=sys.stderr)

# 4. Offline CycloneDX 1.6 & 1.7 schema validation with FormatChecker
import jsonschema
from jsonschema import Draft7Validator, FormatChecker

def make_validator(schema_path: pathlib.Path, extra_docs: dict[str, pathlib.Path]):
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    store = {}
    root_id = schema.get("$id", "")
    if root_id:
        store[root_id] = schema
        if root_id.startswith("http://"):
            store["https://" + root_id[len("http://"):]] = schema
    store[schema_path.name] = schema
    for uri, fp in extra_docs.items():
        doc = json.loads(fp.read_text(encoding="utf-8"))
        store[uri] = doc
        if uri.startswith("http://"):
            store["https://" + uri[len("http://"):]] = doc
        doc_id = doc.get("$id", "")
        if doc_id:
            store[doc_id] = doc

    fc = FormatChecker()
    if "date-time" not in fc.checkers:
        from datetime import datetime
        @fc.checks("date-time", ValueError)
        def _check_rfc3339(val):
            if not isinstance(val, str):
                return True
            if "T" not in val and "t" not in val:
                raise ValueError("missing T separator")
            datetime.fromisoformat(val.replace("Z", "+00:00").replace("z", "+00:00"))
            return True

    try:
        from referencing import Registry, Resource
        resources = [(uri, Resource.from_contents(doc)) for uri, doc in store.items()]
        registry = Registry().with_resources(resources)
        return Draft7Validator(schema, registry=registry, format_checker=fc)
    except Exception:
        resolver = jsonschema.RefResolver(base_uri=root_id, referrer=schema, store=store)
        return Draft7Validator(schema, resolver=resolver, format_checker=fc)

def collect_keys(val, out):
    if isinstance(val, dict):
        for k, v in val.items():
            out.add(k)
            collect_keys(v, out)
    elif isinstance(val, list):
        for item in val:
            collect_keys(item, out)

def resolve_json_pointer(doc, ptr: str):
    if not ptr.startswith("/"):
        return None
    cur = doc
    for raw_tok in ptr[1:].split("/"):
        tok = raw_tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, list):
            idx = int(tok)
            cur = cur[idx]
        elif isinstance(cur, dict):
            cur = cur[tok]
        else:
            return None
    return cur

f16 = repo_root / "tests/fixtures/cyclonedx-1.6"
v16 = make_validator(
    f16 / "bom-1.6.schema.json",
    {
        "http://cyclonedx.org/schema/spdx.schema.json": f16 / "spdx.schema.json",
        "spdx.schema.json": f16 / "spdx.schema.json",
        "http://cyclonedx.org/schema/jsf-0.82.schema.json": f16 / "jsf-0.82.schema.json",
        "jsf-0.82.schema.json": f16 / "jsf-0.82.schema.json",
    },
)
cbom16 = json.loads((tmp / "cbom16.json").read_text(encoding="utf-8"))
v16_errs = list(v16.iter_errors(cbom16))
if v16_errs:
    errors.append(f"cbom16.json failed CycloneDX 1.6 schema: {v16_errs[0].message}")
cbom16_components = cbom16.get("components") or []
if len(cbom16_components) == 0:
    errors.append("cbom16.json has empty components list (expected > 0 cryptographic components)")
keys16 = set()
collect_keys(cbom16, keys16)
for bad17 in ("citations", "certificateFileExtension", "relatedCryptographicAssets", "algorithmFamily", "ellipticCurve"):
    if bad17 in keys16:
        errors.append(f"cbom16.json leaked CycloneDX 1.7 key '{bad17}'")

f17 = repo_root / "tests/fixtures/cyclonedx-1.7"
v17 = make_validator(
    f17 / "bom-1.7.schema.json",
    {
        "http://cyclonedx.org/schema/cryptography-defs.schema.json": f17 / "cryptography-defs.schema.json",
        "cryptography-defs.schema.json": f17 / "cryptography-defs.schema.json",
        "http://cyclonedx.org/schema/spdx.schema.json": f17 / "spdx.schema.json",
        "spdx.schema.json": f17 / "spdx.schema.json",
        "http://cyclonedx.org/schema/jsf-0.82.schema.json": f17 / "jsf-0.82.schema.json",
        "jsf-0.82.schema.json": f17 / "jsf-0.82.schema.json",
    },
)
cbom17 = json.loads((tmp / "cbom17.json").read_text(encoding="utf-8"))
v17_errs = list(v17.iter_errors(cbom17))
if v17_errs:
    errors.append(f"cbom17.json failed CycloneDX 1.7 schema: {v17_errs[0].message}")
citations = cbom17.get("citations") or []
if not citations:
    errors.append("cbom17.json missing non-empty root-level citations")
else:
    ptr_count = 0
    for c in citations:
        for ptr in c.get("pointers", []):
            try:
                resolved = resolve_json_pointer(cbom17, ptr)
            except Exception:
                resolved = None
            if resolved is None:
                errors.append(f"cbom17.json citation pointer failed to resolve: {ptr}")
            else:
                ptr_count += 1
    if ptr_count == 0:
        errors.append("cbom17.json citations contained zero resolvable pointers")

print(
    f"LIVE_SMOKE_SUMMARY: CANARY_LEAKS={canary_leaks} "
    f"drops(l1={drops_l1},l2={drops_l2}) fail_closed={fail_closed} "
    f"tls_emitted={tls_emitted} der_emitted={der_emitted} appdata_0x17={appdata_0x17} "
    f"scenarios(A={scen_a},B={scen_b},C={scen_c},D={scen_d}) "
    f"obs={len(obs)} cbom16_components={len(cbom16_components)} cbom17_citations={len(citations)}"
)

if errors:
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    print("DEBUG observations:", json.dumps(obs, indent=2)[:4000], file=sys.stderr)
    sys.exit(1)
PY
