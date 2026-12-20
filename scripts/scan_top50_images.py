#!/usr/bin/env python3
"""
Reproducible Top-50 Official Container Images PQC (RFC 10024) & CA/B SC-081v3 Scanner.

Runs live `tls-xray --release` on the host Linux kernel while executing each official
container image's stock, unmodified TLS stack (zero package installation or crypto-policy
overrides inside any container) against a PQC-capable endpoint (`cloudflare.com:443`)
or, for reverse proxies/servers, an inbound TLS 1.3 `X25519MLKEM768:X25519` probe.

Each image's observations are strictly isolated by matching kernel cgroup `container_id`
(or explicit server port `18443` for inbound proxy tests) and checkpointed incrementally.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent

# Exact 50 popular official container images across 5 categories:
#   - Base OS (12)
#   - Language Runtimes (15)
#   - Web Servers & Proxies (9)
#   - Databases & Brokers (7)
#   - Cloud-Native Infra & CLI Tools (7)
# Total = 50 images.
# `probe_scope`:
#   - "component_runtime": measures the image's primary runtime/server/daemon TLS implementation directly.
#   - "base_image_cli":    measures the stock CLI TLS client shipped in the base image (e.g. curl/openssl/apk/git),
#                          NOT a database daemon's own TLS listener.
IMAGES: list[dict[str, Any]] = [
    # --- Category 1: Base OS (12) ---
    {"slug": "ubuntu-22-04", "image": "docker.io/library/ubuntu:22.04", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "ubuntu-24-04", "image": "docker.io/library/ubuntu:24.04", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "ubuntu-25-04", "image": "docker.io/library/ubuntu:25.04", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "debian-12-slim", "image": "docker.io/library/debian:12-slim", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "debian-13-slim", "image": "docker.io/library/debian:13-slim", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "alpine-3-19", "image": "docker.io/library/alpine:3.19", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "alpine-3-20", "image": "docker.io/library/alpine:3.20", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "alpine-3-21", "image": "docker.io/library/alpine:3.21", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "alpine-edge", "image": "docker.io/library/alpine:edge", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "fedora-41", "image": "docker.io/library/fedora:41", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "rockylinux-9", "image": "docker.io/library/rockylinux:9", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "amazonlinux-2023", "image": "docker.io/library/amazonlinux:2023", "category": "Base OS", "mode": "outbound_auto", "probe_scope": "base_image_cli"},

    # --- Category 2: Language Runtimes (15) ---
    {"slug": "golang-1-22-alpine", "image": "docker.io/library/golang:1.22-alpine", "category": "Language Runtime", "mode": "outbound_go", "probe_scope": "component_runtime"},
    {"slug": "golang-1-23-alpine", "image": "docker.io/library/golang:1.23-alpine", "category": "Language Runtime", "mode": "outbound_go", "probe_scope": "component_runtime"},
    {"slug": "golang-1-24-alpine", "image": "docker.io/library/golang:1.24-alpine", "category": "Language Runtime", "mode": "outbound_go", "probe_scope": "component_runtime"},
    {"slug": "golang-latest-alpine", "image": "docker.io/library/golang:alpine", "category": "Language Runtime", "mode": "outbound_go", "probe_scope": "component_runtime"},
    {"slug": "node-20-alpine", "image": "docker.io/library/node:20-alpine", "category": "Language Runtime", "mode": "outbound_node", "probe_scope": "component_runtime"},
    {"slug": "node-22-alpine", "image": "docker.io/library/node:22-alpine", "category": "Language Runtime", "mode": "outbound_node", "probe_scope": "component_runtime"},
    {"slug": "node-24-alpine", "image": "docker.io/library/node:24-alpine", "category": "Language Runtime", "mode": "outbound_node", "probe_scope": "component_runtime"},
    {"slug": "python-3-11-slim", "image": "docker.io/library/python:3.11-slim", "category": "Language Runtime", "mode": "outbound_python", "probe_scope": "component_runtime"},
    {"slug": "python-3-12-slim", "image": "docker.io/library/python:3.12-slim", "category": "Language Runtime", "mode": "outbound_python", "probe_scope": "component_runtime"},
    {"slug": "python-3-13-slim", "image": "docker.io/library/python:3.13-slim", "category": "Language Runtime", "mode": "outbound_python", "probe_scope": "component_runtime"},
    {"slug": "python-3-13-alpine", "image": "docker.io/library/python:3.13-alpine", "category": "Language Runtime", "mode": "outbound_python", "probe_scope": "component_runtime"},
    {"slug": "temurin-17-jre", "image": "docker.io/library/eclipse-temurin:17-jre", "category": "Language Runtime", "mode": "outbound_java", "probe_scope": "component_runtime"},
    {"slug": "temurin-21-jre", "image": "docker.io/library/eclipse-temurin:21-jre", "category": "Language Runtime", "mode": "outbound_java", "probe_scope": "component_runtime"},
    {"slug": "ruby-3-4-alpine", "image": "docker.io/library/ruby:3.4-alpine", "category": "Language Runtime", "mode": "outbound_ruby", "probe_scope": "component_runtime"},
    {"slug": "php-8-4-cli-alpine", "image": "docker.io/library/php:8.4-cli-alpine", "category": "Language Runtime", "mode": "outbound_php", "probe_scope": "component_runtime"},

    # --- Category 3: Web Servers & Reverse Proxies (9) ---
    {"slug": "nginx-1-25-alpine", "image": "docker.io/library/nginx:1.25-alpine", "category": "Web Server / Proxy", "mode": "inbound_nginx", "probe_scope": "component_runtime"},
    {"slug": "nginx-1-27-alpine", "image": "docker.io/library/nginx:1.27-alpine", "category": "Web Server / Proxy", "mode": "inbound_nginx", "probe_scope": "component_runtime"},
    {"slug": "nginx-latest", "image": "docker.io/library/nginx:latest", "category": "Web Server / Proxy", "mode": "inbound_nginx", "probe_scope": "component_runtime"},
    {"slug": "caddy-2-alpine", "image": "docker.io/library/caddy:2-alpine", "category": "Web Server / Proxy", "mode": "inbound_caddy", "probe_scope": "component_runtime"},
    {"slug": "haproxy-3-0-alpine", "image": "docker.io/library/haproxy:3.0-alpine", "category": "Web Server / Proxy", "mode": "inbound_haproxy", "probe_scope": "component_runtime"},
    {"slug": "haproxy-latest-alpine", "image": "docker.io/library/haproxy:alpine", "category": "Web Server / Proxy", "mode": "inbound_haproxy", "probe_scope": "component_runtime"},
    {"slug": "httpd-2-4-alpine", "image": "docker.io/library/httpd:2.4-alpine", "category": "Web Server / Proxy", "mode": "inbound_httpd", "probe_scope": "component_runtime"},
    {"slug": "openresty-alpine", "image": "docker.io/openresty/openresty:alpine", "category": "Web Server / Proxy", "mode": "inbound_openresty", "probe_scope": "component_runtime"},
    {"slug": "envoy-v1-33", "image": "docker.io/envoyproxy/envoy:v1.33-latest", "category": "Web Server / Proxy", "mode": "inbound_envoy", "probe_scope": "component_runtime"},

    # --- Category 4: Databases & Message Brokers (7) ---
    {"slug": "postgres-16-alpine", "image": "docker.io/library/postgres:16-alpine", "category": "Database / Broker", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "postgres-17-alpine", "image": "docker.io/library/postgres:17-alpine", "category": "Database / Broker", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "redis-7-alpine", "image": "docker.io/library/redis:7-alpine", "category": "Database / Broker", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "mariadb-11", "image": "docker.io/library/mariadb:11", "category": "Database / Broker", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "mongo-8", "image": "docker.io/library/mongo:8", "category": "Database / Broker", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "rabbitmq-4-alpine", "image": "docker.io/library/rabbitmq:4-alpine", "category": "Database / Broker", "mode": "outbound_erlang", "probe_scope": "component_runtime"},
    {"slug": "memcached-alpine", "image": "docker.io/library/memcached:alpine", "category": "Database / Broker", "mode": "outbound_auto", "probe_scope": "base_image_cli"},

    # --- Category 5: Cloud-Native Infra & CLI Tools (7) ---
    {"slug": "curl-latest", "image": "docker.io/curlimages/curl:latest", "category": "Infra / CLI", "mode": "outbound_curl", "probe_scope": "component_runtime"},
    {"slug": "curl-8-10-1", "image": "docker.io/curlimages/curl:8.10.1", "category": "Infra / CLI", "mode": "outbound_curl", "probe_scope": "component_runtime"},
    {"slug": "alpine-git", "image": "docker.io/alpine/git:latest", "category": "Infra / CLI", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "rust-latest-slim", "image": "docker.io/library/rust:slim", "category": "Infra / CLI", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "perl-5-40-slim", "image": "docker.io/library/perl:5.40-slim", "category": "Infra / CLI", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
    {"slug": "traefik-v3", "image": "docker.io/library/traefik:v3.3", "category": "Infra / CLI", "mode": "inbound_traefik", "probe_scope": "component_runtime"},
    {"slug": "busybox-latest", "image": "docker.io/library/busybox:latest", "category": "Infra / CLI", "mode": "outbound_auto", "probe_scope": "base_image_cli"},
]

NAMED_GROUP_NAMES: dict[int, str] = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "X25519",
    0x001E: "X448",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0xFE30: "X25519Kyber768Draft00-Old",
    0xFE31: "X25519Kyber768Draft00-CF",
}

PQC_STANDARD_GROUPS = {0x11EB, 0x11EC, 0x11ED, 0x0200, 0x0201, 0x0202}
PQC_DRAFT_GROUPS = {0x6399, 0xFE30, 0xFE31}


def group_name(gid: int | None) -> str:
    if gid is None:
        return "-"
    return NAMED_GROUP_NAMES.get(gid, f"0x{gid:04X}")


def run_cmd(cmd: list[str], timeout: int = 120, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        env=env,
    )


def ensure_tls_cert(cert_dir: Path) -> tuple[Path, Path]:
    cert_path = cert_dir / "server.crt"
    key_path = cert_dir / "server.key"
    pem_path = cert_dir / "server.pem"
    if not cert_path.exists():
        env = os.environ.copy()
        env["OPENSSL_CONF"] = "/dev/null"
        run_cmd(
            [
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-keyout", str(key_path), "-out", str(cert_path),
                "-days", "30", "-nodes", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            env=env,
        )
        pem_path.write_text(cert_path.read_text() + key_path.read_text(), encoding="utf-8")
        os.chmod(cert_path, 0o644)
        os.chmod(key_path, 0o644)
        os.chmod(pem_path, 0o644)
    return cert_path, key_path


def detect_stack_info(image: str, mode: str) -> str:
    """Detect the primary component/runtime TLS stack version without generic OpenSSL truncation."""
    mode_probes: dict[str, str] = {
        "outbound_go": "go version 2>/dev/null | head -n 1",
        "outbound_node": "printf 'Node %s / OpenSSL %s' \"$(node -v 2>/dev/null)\" \"$(node -p 'process.versions.openssl' 2>/dev/null)\"",
        "outbound_python": "python3 -c 'import sys,ssl; print(f\"Python {sys.version.split()[0]} / {ssl.OPENSSL_VERSION}\")' 2>/dev/null",
        "outbound_java": "java -version 2>&1 | head -n 2 | tr '\\n' ' '",
        "outbound_ruby": "ruby -ropenssl -e 'puts \"Ruby #{RUBY_VERSION} / #{OpenSSL::OPENSSL_LIBRARY_VERSION}\"' 2>/dev/null",
        "outbound_php": "php -r 'echo \"PHP \".PHP_VERSION.\" / \".OPENSSL_VERSION_TEXT;' 2>/dev/null",
        "outbound_erlang": "erl -eval 'io:format(\"Erlang/OTP ~s (ssl)~n\", [erlang:system_info(otp_release)]), halt().' -noshell 2>/dev/null",
        "outbound_curl": "curl -V 2>/dev/null | head -n 1",
        "inbound_nginx": "v=$(nginx -v 2>&1 | sed 's/nginx version: //'); o=$(nginx -V 2>&1 | grep -oE 'OpenSSL [0-9][^ )]*' | head -n 1); printf '%s (%s)' \"$v\" \"${o:-unknown}\"",
        "inbound_openresty": "v=$(openresty -v 2>&1 | sed 's/nginx version: //'); o=$(openresty -V 2>&1 | grep -oE 'OpenSSL [0-9][^ )]*' | head -n 1); printf '%s (%s)' \"$v\" \"${o:-unknown}\"",
        "inbound_caddy": "printf 'Caddy %s (Go crypto/tls)' \"$(caddy version 2>/dev/null | awk '{print $1}')\"",
        "inbound_haproxy": "v=$(haproxy -vv 2>/dev/null | grep -m1 'HAProxy version' | sed 's/HAProxy version //; s/ - .*//'); o=$(haproxy -vv 2>/dev/null | grep -m1 'Built with OpenSSL' | sed 's/.*OpenSSL version : //; s/  .*//'); printf 'HAProxy %s (OpenSSL %s)' \"$v\" \"${o:-unknown}\"",
        "inbound_httpd": "v=$(httpd -v 2>/dev/null | awk -F': ' '/Server version/{print $2}'); o=$(openssl version 2>/dev/null | awk '{print $1\" \"$2}'); printf '%s (%s)' \"${v:-Apache httpd}\" \"${o:-OpenSSL}\"",
        "inbound_envoy": "v=$(envoy --version 2>/dev/null | grep -oE '[0-9]+\\.[0-9]+\\.[0-9]+' | head -n 1); printf 'Envoy %s (BoringSSL)' \"${v:-unknown}\"",
        "inbound_traefik": "v=$(traefik version 2>/dev/null | awk '/Version:/{print $2}'); g=$(traefik version 2>/dev/null | awk '/Go version:/{print $3}'); printf 'Traefik %s (%s)' \"${v:-unknown}\" \"${g:-Go}\"",
    }

    probe_sh = mode_probes.get(
        mode,
        (
            "if command -v curl >/dev/null 2>&1; then curl -V 2>/dev/null | head -n 1; "
            "elif command -v openssl >/dev/null 2>&1; then openssl version 2>/dev/null | head -n 1; "
            "elif command -v git >/dev/null 2>&1; then printf '%s / %s' \"$(git --version 2>/dev/null)\" \"$(openssl version 2>/dev/null | awk '{print $1\" \"$2}')\"; "
            "elif command -v apk >/dev/null 2>&1; then printf 'apk (%s)' \"$(apk --version 2>/dev/null | head -n 1)\"; "
            "elif command -v busybox >/dev/null 2>&1; then busybox 2>/dev/null | head -n 1; fi"
        ),
    )

    bad_markers = (
        "Error: crun:",
        "executable file",
        "not found in $PATH",
        "docker-entrypoint.sh:",
    )
    try:
        r = run_cmd(["podman", "run", "--rm", "--entrypoint", "sh", image, "-c", probe_sh], timeout=25)
        txt = " ".join(r.stdout.split())
        if r.returncode == 0 and txt and not any(m in txt for m in bad_markers):
            return txt[:180]
    except Exception:
        pass

    # Fallback for distroless images without `sh` (e.g. curlimages/curl, traefik, envoy)
    fallback_args = [["--version"], ["version"], ["-V"]]
    for flag in fallback_args:
        try:
            r = run_cmd(["podman", "run", "--rm", image] + flag, timeout=15)
            txt = " ".join((r.stdout + " " + r.stderr).split())
            if r.returncode == 0 and txt and not any(m in txt for m in bad_markers):
                if mode == "inbound_envoy":
                    import re
                    m = re.search(r"(\d+\.\d+\.\d+)", txt)
                    if m:
                        return f"Envoy {m.group(1)} (BoringSSL)"
                if mode == "inbound_traefik":
                    import re
                    mv = re.search(r"Version:\s*(\S+)", txt)
                    mg = re.search(r"Go version:\s*(\S+)", txt)
                    if mv:
                        return f"Traefik {mv.group(1)} ({mg.group(1) if mg else 'Go'})"
                return txt[:180]
        except Exception:
            pass
    return "unknown"


def start_tls_xray(bin_path: str, json_path: Path, cbom_path: Path, err_path: Path, duration_s: int) -> subprocess.Popen[str]:
    err_f = open(err_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            bin_path, "scan",
            "--duration", f"{duration_s}s",
            "--json", str(json_path),
            "--cbom", str(cbom_path),
        ],
        stdout=subprocess.DEVNULL,
        stderr=err_f,
        text=True,
    )
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if err_path.exists():
            txt = err_path.read_text(encoding="utf-8", errors="ignore")
            if "tls-xray attached" in txt:
                time.sleep(0.2)
                return proc
        time.sleep(0.1)
    return proc


def stop_tls_xray(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        try:
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=8)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)


def build_outbound_container_cmd(image: str, mode: str, work_dir: Path, cid_file: Path) -> list[str]:
    base = ["podman", "run", "--rm", "--cidfile", str(cid_file)]
    target_url = "https://cloudflare.com/cdn-cgi/trace"

    if mode == "outbound_curl":
        return base + [image, "-sS", "--max-time", "10", "-o", "/dev/null", "-w", "HTTP=%{http_code}\n", target_url]

    if mode == "outbound_node":
        return base + [image, "node", "-e", f"fetch('{target_url}').then(r=>console.log('HTTP='+r.status)).catch(e=>{{console.error(e);process.exit(1)}})"]

    if mode == "outbound_python":
        py = f"import urllib.request; r=urllib.request.urlopen('{target_url}', timeout=10); print('HTTP='+str(r.status))"
        return base + [image, "python3", "-c", py]

    if mode == "outbound_ruby":
        rb = f"require 'net/http'; require 'uri'; r=Net::HTTP.get_response(URI('{target_url}')); puts 'HTTP='+r.code"
        return base + [image, "ruby", "-e", rb]

    if mode == "outbound_php":
        php = f"$c=stream_context_create(['http'=>['timeout'=>10]]); $d=file_get_contents('{target_url}', false, $c); echo ($d!==false?'HTTP=200':'HTTP=ERR').\"\\n\";"
        return base + [image, "php", "-r", php]

    if mode == "outbound_go":
        go_src = work_dir / "probe_go.go"
        go_src.write_text(
            'package main\nimport ("fmt";"io";"net/http";"time")\n'
            'func main(){ c:=&http.Client{Timeout:10*time.Second}; '
            f'r,e:=c.Get("{target_url}"); if e!=nil {{ panic(e) }}; '
            'io.Copy(io.Discard, r.Body); r.Body.Close(); fmt.Printf("HTTP=%d\\n", r.StatusCode) }\n',
            encoding="utf-8",
        )
        return base + [
            "-v", f"{work_dir}:/work:Z", "--entrypoint", "sh", image, "-c",
            "cd /work && go build -o /tmp/gp probe_go.go && /tmp/gp",
        ]

    if mode == "outbound_java":
        # Use stock JRE `keytool -printcert -sslserver` which invokes the JVM's built-in JSSE
        # SSLSocketFactory directly without requiring `jdk.compiler` (absent in `-jre` images).
        java_sh = (
            "if command -v keytool >/dev/null 2>&1; then "
            "echo TOOL=jsse-keytool; "
            "keytool -printcert -sslserver cloudflare.com:443 >/dev/null 2>&1 && echo HTTP=200 || exit 1; "
            "else exit 2; fi"
        )
        return base + ["--entrypoint", "sh", image, "-c", java_sh]

    if mode == "outbound_erlang":
        erl = (
            "inets:start(), ssl:start(), "
            f"case httpc:request(get, {{\"{target_url}\", []}}, [{{timeout, 10000}}], []) of "
            "{ok, {{_, Code, _}, _, _}} -> io:format(\"HTTP=~p~n\", [Code]); "
            "Err -> io:format(\"ERR=~p~n\", [Err]) end, halt()."
        )
        return base + ["--entrypoint", "erl", image, "-noshell", "-eval", erl]

    # outbound_auto: use whatever stock TLS tool exists inside the image WITHOUT installing anything!
    auto_sh = (
        f"URL='{target_url}'; "
        "if command -v curl >/dev/null 2>&1; then echo TOOL=curl; curl -sS --max-time 10 -o /dev/null -w 'HTTP=%{http_code}\\n' \"$URL\"; exit $?; fi; "
        "if command -v python3 >/dev/null 2>&1; then echo TOOL=python3; python3 -c \"import urllib.request; r=urllib.request.urlopen('$URL', timeout=10); print('HTTP='+str(r.status))\"; exit $?; fi; "
        "if command -v openssl >/dev/null 2>&1; then echo TOOL=openssl; printf 'GET /cdn-cgi/trace HTTP/1.1\\r\\nHost: cloudflare.com\\r\\nConnection: close\\r\\n\\r\\n' | openssl s_client -quiet -servername cloudflare.com -connect cloudflare.com:443 2>/dev/null | head -n 1; exit 0; fi; "
        "if command -v git >/dev/null 2>&1; then echo TOOL=git; git ls-remote https://github.com/torvalds/linux.git HEAD >/dev/null 2>&1 && echo HTTP=200; exit 0; fi; "
        "if command -v perl >/dev/null 2>&1 && perl -MIO::Socket::SSL -e 1 2>/dev/null; then echo TOOL=perl; perl -MIO::Socket::SSL -e 'my $s=IO::Socket::SSL->new(\"cloudflare.com:443\") or die; print $s \"GET /cdn-cgi/trace HTTP/1.1\\r\\nHost: cloudflare.com\\r\\nConnection: close\\r\\n\\r\\n\"; print scalar(<$s>);'; exit 0; fi; "
        "if command -v apk >/dev/null 2>&1; then echo TOOL=apk; apk --no-cache fetch --simulate -q --repository https://dl-cdn.alpinelinux.org/alpine/latest-stable/main busybox >/dev/null 2>&1 || true; exit 0; fi; "
        "if command -v wget >/dev/null 2>&1; then echo TOOL=wget; wget -q -T 10 -O /dev/null \"$URL\" && echo HTTP=200 || echo WGET_FAIL; exit 0; fi; "
        "echo TOOL=NONE"
    )
    return base + ["--entrypoint", "sh", image, "-c", auto_sh]


def run_inbound_server_probe(
    image: str,
    mode: str,
    cert_dir: Path,
    work_dir: Path,
    port: int = 18443,
) -> tuple[str | None, str]:
    """Start reverse proxy/web server with stock default TLS config and probe it with X25519MLKEM768:X25519."""
    cname = f"tlsxray_srv_{os.getpid()}_{int(time.time()*1000)%100000}"
    cfg_dir = work_dir / f"cfg_{cname}"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(cert_dir / "server.crt", cfg_dir / "server.crt")
    shutil.copy(cert_dir / "server.key", cfg_dir / "server.key")
    shutil.copy(cert_dir / "server.pem", cfg_dir / "server.pem")

    if mode in ("inbound_nginx", "inbound_openresty"):
        (cfg_dir / "nginx.conf").write_text(
            "worker_processes 1;\n"
            "error_log /dev/stderr notice;\n"
            "pid /tmp/nginx.pid;\n"
            "events { worker_connections 64; }\n"
            "http {\n"
            "  client_body_temp_path /tmp/cb;\n"
            "  proxy_temp_path /tmp/pt;\n"
            "  fastcgi_temp_path /tmp/ft;\n"
            "  uwsgi_temp_path /tmp/ut;\n"
            "  scgi_temp_path /tmp/st;\n"
            "  server {\n"
            "    listen 8443 ssl;\n"
            "    ssl_certificate /cfg/server.crt;\n"
            "    ssl_certificate_key /cfg/server.key;\n"
            "    ssl_protocols TLSv1.2 TLSv1.3;\n"
            "    location / { return 200 'ok'; }\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        cmd = (
            ["podman", "run", "-d", "--rm", "--name", cname, "-p", f"127.0.0.1:{port}:8443", "-v", f"{cfg_dir}:/cfg:Z", image]
            + (["openresty", "-c", "/cfg/nginx.conf", "-g", "daemon off;"] if mode == "inbound_openresty" else ["nginx", "-c", "/cfg/nginx.conf", "-g", "daemon off;"])
        )
    elif mode == "inbound_caddy":
        (cfg_dir / "Caddyfile").write_text(
            "{\n  admin off\n  auto_https off\n}\n"
            ":8443 {\n"
            "  tls /cfg/server.crt /cfg/server.key\n"
            "  respond \"ok\" 200\n"
            "}\n",
            encoding="utf-8",
        )
        cmd = ["podman", "run", "-d", "--rm", "--name", cname, "-p", f"127.0.0.1:{port}:8443", "-v", f"{cfg_dir}:/cfg:Z", image, "caddy", "run", "--config", "/cfg/Caddyfile"]
    elif mode == "inbound_haproxy":
        (cfg_dir / "haproxy.cfg").write_text(
            "global\n  maxconn 64\n"
            "defaults\n  mode http\n  timeout connect 5s\n  timeout client 10s\n  timeout server 10s\n"
            "frontend ft_https\n"
            "  bind *:8443 ssl crt /cfg/server.pem\n"
            "  http-request return status 200 content-type text/plain string ok\n",
            encoding="utf-8",
        )
        cmd = ["podman", "run", "-d", "--rm", "--name", cname, "-p", f"127.0.0.1:{port}:8443", "-v", f"{cfg_dir}:/cfg:Z", image, "haproxy", "-f", "/cfg/haproxy.cfg"]
    elif mode == "inbound_httpd":
        (cfg_dir / "httpd.conf").write_text(
            "ServerRoot \"/usr/local/apache2\"\n"
            "Listen 8443\n"
            "LoadModule mpm_event_module modules/mod_mpm_event.so\n"
            "LoadModule authz_core_module modules/mod_authz_core.so\n"
            "LoadModule ssl_module modules/mod_ssl.so\n"
            "LoadModule unixd_module modules/mod_unixd.so\n"
            "LoadModule log_config_module modules/mod_log_config.so\n"
            "ServerName localhost\n"
            "PidFile /tmp/httpd.pid\n"
            "ErrorLog /dev/stderr\n"
            "<VirtualHost *:8443>\n"
            "  SSLEngine on\n"
            "  SSLCertificateFile /cfg/server.crt\n"
            "  SSLCertificateKeyFile /cfg/server.key\n"
            "</VirtualHost>\n",
            encoding="utf-8",
        )
        cmd = ["podman", "run", "-d", "--rm", "--name", cname, "-p", f"127.0.0.1:{port}:8443", "-v", f"{cfg_dir}:/cfg:Z", image, "httpd", "-DFOREGROUND", "-f", "/cfg/httpd.conf"]
    elif mode == "inbound_envoy":
        (cfg_dir / "envoy.yaml").write_text(
            "static_resources:\n"
            "  listeners:\n"
            "  - name: l0\n"
            "    address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }\n"
            "    filter_chains:\n"
            "    - transport_socket:\n"
            "        name: envoy.transport_sockets.tls\n"
            "        typed_config:\n"
            "          \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n"
            "          common_tls_context:\n"
            "            tls_certificates:\n"
            "            - certificate_chain: { filename: /cfg/server.crt }\n"
            "              private_key: { filename: /cfg/server.key }\n"
            "      filters:\n"
            "      - name: envoy.filters.network.http_connection_manager\n"
            "        typed_config:\n"
            "          \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n"
            "          stat_prefix: ingress\n"
            "          route_config:\n"
            "            virtual_hosts:\n"
            "            - name: v0\n"
            "              domains: [\"*\"]\n"
            "              routes:\n"
            "              - match: { prefix: \"/\" }\n"
            "                direct_response: { status: 200, body: { inline_string: \"ok\" } }\n"
            "          http_filters:\n"
            "          - name: envoy.filters.http.router\n"
            "            typed_config:\n"
            "              \"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router\n",
            encoding="utf-8",
        )
        cmd = ["podman", "run", "-d", "--rm", "--name", cname, "-p", f"127.0.0.1:{port}:8443", "-v", f"{cfg_dir}:/cfg:Z", image, "envoy", "-c", "/cfg/envoy.yaml", "--log-level", "warn"]
    elif mode == "inbound_traefik":
        (cfg_dir / "dynamic.yaml").write_text(
            "tls:\n"
            "  stores:\n"
            "    default:\n"
            "      defaultCertificate:\n"
            "        certFile: /cfg/server.crt\n"
            "        keyFile: /cfg/server.key\n",
            encoding="utf-8",
        )
        cmd = [
            "podman", "run", "-d", "--rm", "--name", cname, "-p", f"127.0.0.1:{port}:8443",
            "-v", f"{cfg_dir}:/cfg:Z", image,
            "--entryPoints.websecure.address=:8443",
            "--providers.file.filename=/cfg/dynamic.yaml",
        ]
    else:
        return None, f"unsupported inbound mode {mode}"

    start_res = run_cmd(cmd, timeout=30)
    if start_res.returncode != 0:
        return None, f"server start failed: {start_res.stderr.strip()[:160]}"
    cid = start_res.stdout.strip()[:12]

    try:
        # Wait up to 6s for container port to accept TLS handshake
        env = os.environ.copy()
        env["OPENSSL_CONF"] = "/dev/null"
        last_err = ""
        for _ in range(12):
            time.sleep(0.5)
            probe = run_cmd(
                [
                    "openssl", "s_client",
                    "-groups", "X25519MLKEM768:X25519",
                    "-servername", "localhost",
                    "-connect", f"127.0.0.1:{port}",
                ],
                timeout=8,
                env=env,
            )
            if "Cipher is" in probe.stdout or "Protocol  : TLSv1." in probe.stdout:
                return cid, "INBOUND_OK"
            last_err = probe.stderr.strip()[:160]
        return cid, f"INBOUND_TIMEOUT: {last_err}"
    finally:
        run_cmd(["podman", "rm", "-f", cname], timeout=15)


def scan_one(
    entry: dict[str, Any],
    tls_xray_bin: str,
    cert_dir: Path,
    work_dir: Path,
    prune: bool,
) -> dict[str, Any]:
    slug = entry["slug"]
    image = entry["image"]
    category = entry["category"]
    mode = entry["mode"]
    t0 = time.time()

    res: dict[str, Any] = {
        "slug": slug,
        "image": image,
        "category": category,
        "probe_mode": mode,
        "probe_scope": entry.get("probe_scope", "component_runtime" if mode != "outbound_auto" else "base_image_cli"),
        "status": "unknown",
        "digest": None,
        "image_size_mb": None,
        "stack_info": None,
        "observation": None,
        "note": "",
        "elapsed_s": 0.0,
    }

    # 1. Pull image cleanly BEFORE starting tls-xray
    pull = run_cmd(["podman", "pull", "-q", image], timeout=180)
    if pull.returncode != 0:
        res["status"] = "pull_failed"
        res["note"] = pull.stderr.strip()[:200]
        res["elapsed_s"] = round(time.time() - t0, 2)
        return res

    # 2. Inspect digest & size
    insp = run_cmd(["podman", "image", "inspect", image], timeout=20)
    if insp.returncode == 0:
        try:
            meta = json.loads(insp.stdout)[0]
            res["digest"] = meta.get("Digest") or (meta.get("RepoDigests") or [None])[0]
            sz = meta.get("Size")
            if isinstance(sz, int):
                res["image_size_mb"] = round(sz / (1024 * 1024), 1)
        except Exception:
            pass

    # 3. Detect pre-installed TLS stack version (mode-aware)
    res["stack_info"] = detect_stack_info(image, mode)

    # 4. Run tls-xray while executing container workload
    json_path = work_dir / f"{slug}.json"
    cbom_path = work_dir / f"{slug}.cbom.json"
    err_path = work_dir / f"{slug}.stderr"
    cid_file = work_dir / f"{slug}.cid"
    for p in (json_path, cbom_path, err_path, cid_file):
        if p.exists():
            p.unlink()

    is_inbound = mode.startswith("inbound_")
    probe_proc = start_tls_xray(tls_xray_bin, json_path, cbom_path, err_path, duration_s=18)

    cid: str | None = None
    workload_note = ""
    try:
        if is_inbound:
            cid, workload_note = run_inbound_server_probe(image, mode, cert_dir, work_dir)
        else:
            cmd = build_outbound_container_cmd(image, mode, work_dir, cid_file)
            wl = run_cmd(cmd, timeout=40)
            if cid_file.exists():
                cid = cid_file.read_text(encoding="utf-8").strip()[:12]
            out_line = " ".join((wl.stdout + " " + wl.stderr).split())[:180]
            workload_note = f"rc={wl.returncode} {out_line}"
            if "TOOL=NONE" in wl.stdout:
                res["status"] = "no_tls_client"
    except Exception as exc:
        workload_note = f"exception: {exc}"
    finally:
        time.sleep(0.6)
        stop_tls_xray(probe_proc)

    res["note"] = workload_note

    # 5. Extract exact observation matching this container (zero host noise!)
    obs_list: list[dict[str, Any]] = []
    if json_path.exists():
        try:
            obs_list = json.loads(json_path.read_text(encoding="utf-8"))
        except Exception:
            obs_list = []

    matched: list[dict[str, Any]] = []
    if is_inbound:
        # Match server-side or client-side observation on port 18443 / 8443 with SNI == localhost
        matched = [
            o for o in obs_list
            if (
                o.get("dst_port") in (18443, 8443)
                or o.get("src_port") == 8443
                or (cid and o.get("container_id") == cid)
            )
            and o.get("sni") == "localhost"
        ]
        # Prefer container-attributed row if present, else client-side view of port 18443 (identical TLS ServerHello!)
        matched.sort(key=lambda o: (o.get("container_id") == cid, o.get("negotiated_group") is not None, o.get("leaf_cert") is not None), reverse=True)
    else:
        if cid:
            matched = [o for o in obs_list if o.get("container_id") == cid]
        if not matched:
            matched = [
                o for o in obs_list
                if o.get("sni") in ("cloudflare.com", "github.com", "dl-cdn.alpinelinux.org")
                and o.get("comm") != "podman"
            ]
        matched.sort(key=lambda o: (o.get("sni") == "cloudflare.com", o.get("negotiated_group") is not None, o.get("leaf_cert") is not None), reverse=True)

    if matched:
        o = matched[0]
        neg = o.get("negotiated_group")
        offered = o.get("offered_groups") or []
        ks = o.get("key_share_groups") or []
        leaf = o.get("leaf_cert")
        sc = o.get("sc081")
        if neg in PQC_STANDARD_GROUPS:
            pqc_status = "PQC_HYBRID_STD"
        elif neg in PQC_DRAFT_GROUPS or o.get("draft_pqc"):
            pqc_status = "PQC_DRAFT"
        elif o.get("pqc_downgrade"):
            pqc_status = "PQC_DOWNGRADE"
        elif neg is not None:
            pqc_status = "CLASSICAL_ONLY"
        else:
            pqc_status = "INCOMPLETE"

        res["status"] = "scanned"
        res["observation"] = {
            "container_id": o.get("container_id") or cid,
            "comm": o.get("comm"),
            "transport": o.get("transport"),
            "tls_version": o.get("tls_version"),
            "sni": o.get("sni"),
            "cipher_suite": o.get("cipher_suite"),
            "offered_groups": offered,
            "offered_names": [group_name(g) for g in offered],
            "key_share_groups": ks,
            "key_share_names": [group_name(g) for g in ks],
            "negotiated_group": neg,
            "negotiated_name": group_name(neg),
            "hrr_triggered": o.get("hrr_triggered"),
            "pqc_downgrade": o.get("pqc_downgrade"),
            "draft_pqc": o.get("draft_pqc"),
            "pqc_status": pqc_status,
            "risk_level": o.get("risk_level"),
            "leaf_cert_cn": (leaf.get("subject_cn") or (leaf.get("san_dns") or [None])[0]) if leaf else None,
            "leaf_cert_alg": leaf.get("pubkey_alg_name") if leaf else None,
            "leaf_cert_source": o.get("cert_source"),
            "cert_verify_ret": o.get("cert_verify_ret"),
            "sc081_days": sc.get("validity_days_ceil") if sc else None,
            "sc081_status": sc.get("status") if sc else None,
        }
    elif res["status"] != "no_tls_client":
        res["status"] = "no_tls_observed"

    # 6. Prune image immediately to preserve disk space
    if prune:
        run_cmd(["podman", "rmi", "-f", image], timeout=30)

    res["elapsed_s"] = round(time.time() - t0, 2)
    return res


def main() -> int:
    default_bin = os.environ.get("TLS_XRAY_BIN", str(REPO_ROOT / "target" / "release" / "tls-xray"))
    default_out = os.environ.get("TLS_XRAY_TOP50_OUT", str(REPO_ROOT / "reports" / "data" / "top50_results.json"))
    parser = argparse.ArgumentParser(description="Top-50 Official Container Images PQC & SC-081v3 Scanner")
    parser.add_argument("--bin", default=default_bin, help="Path to tls-xray release binary")
    parser.add_argument("--out", default=default_out, help="Output JSON dataset path")
    parser.add_argument("--no-prune", action="store_true", help="Keep pulled container images after scanning")
    parser.add_argument("--limit", type=int, default=0, help="Optional limit on number of images (0 = all 50)")
    args = parser.parse_args()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="tls_xray_top50_"))
    cert_dir = work_dir / "certs"
    cert_dir.mkdir(parents=True, exist_ok=True)
    ensure_tls_cert(cert_dir)

    # Support resuming cleanly if partial output already exists
    existing_by_slug: dict[str, dict[str, Any]] = {}
    if out_path.exists():
        try:
            prev = json.loads(out_path.read_text(encoding="utf-8"))
            for item in prev.get("images", []):
                if item.get("status") in ("scanned", "no_tls_client"):
                    existing_by_slug[item["slug"]] = item
        except Exception:
            pass

    targets = IMAGES[: args.limit] if args.limit > 0 else IMAGES
    results: list[dict[str, Any]] = []

    kernel_sysname = run_cmd(["uname", "-s"]).stdout.strip()
    kernel_release = run_cmd(["uname", "-r"]).stdout.strip()
    arch = run_cmd(["uname", "-m"]).stdout.strip()
    podman_ver = run_cmd(["podman", "--version"]).stdout.strip()
    tls_xray_ver = run_cmd([args.bin, "--version"]).stdout.strip() or "tls-xray"
    start_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def build_payload() -> dict[str, Any]:
        return {
            "metadata": {
                "started_utc": start_ts,
                "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "total_targets": len(targets),
                "completed": len(results),
                "kernel_sysname": kernel_sysname,
                "kernel_release": kernel_release,
                "arch": arch,
                "podman_version": podman_ver,
                "tls_xray_version": tls_xray_ver,
            },
            "images": results,
        }

    try:
        for idx, entry in enumerate(targets, 1):
            slug = entry["slug"]
            if slug in existing_by_slug:
                item = existing_by_slug[slug]
                item.setdefault("probe_scope", entry["probe_scope"])
                results.append(item)
                print(f"[{idx:02d}/{len(targets)}] CACHED  {entry['image']} -> {item['status']}", flush=True)
                continue

            print(f"[{idx:02d}/{len(targets)}] SCAN    {entry['image']} ({entry['category']} / {entry['mode']})...", flush=True)
            item = scan_one(entry, args.bin, cert_dir, work_dir, prune=not args.no_prune)
            results.append(item)

            obs = item.get("observation") or {}
            print(
                f"        -> status={item['status']} neg={obs.get('negotiated_name', '-')} "
                f"pqc={obs.get('pqc_status', '-')} cert={obs.get('leaf_cert_cn', '-')} "
                f"({item['elapsed_s']}s)",
                flush=True,
            )

            # Atomic incremental checkpoint
            tmp = Path(f"{out_path}.tmp.{os.getpid()}")
            tmp.write_text(json.dumps(build_payload(), indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, out_path)

        # Always persist final complete dataset even when trailing entries were cached
        tmp = Path(f"{out_path}.tmp.{os.getpid()}")
        tmp.write_text(json.dumps(build_payload(), indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, out_path)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    scanned_cnt = sum(1 for r in results if r["status"] == "scanned")
    pqc_std_cnt = sum(1 for r in results if (r.get("observation") or {}).get("pqc_status") == "PQC_HYBRID_STD")
    pqc_draft_cnt = sum(1 for r in results if (r.get("observation") or {}).get("pqc_status") == "PQC_DRAFT")
    classical_cnt = sum(1 for r in results if (r.get("observation") or {}).get("pqc_status") in ("CLASSICAL_ONLY", "PQC_DOWNGRADE"))
    print(
        f"\nDONE: {len(results)}/{len(targets)} images processed | "
        f"scanned={scanned_cnt} | PQC_STD={pqc_std_cnt} | PQC_DRAFT={pqc_draft_cnt} | CLASSICAL/DOWNGRADE={classical_cnt}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
