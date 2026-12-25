# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.5.x` | Yes |
| `< 0.5.0` | No |

## Architectural Security Guarantees

`tls-xray` is designed as a **read-only, zero-plaintext** cryptographic observability agent. The following properties are enforced by automated CI security gates (`scripts/verify_security_gates.py`) on every build:

1. **Zero Application Plaintext Access**:
   - The probe never hooks `SSL_read`, `SSL_write`, `SSL_peek`, `SSL_read_ex`, `SSL_write_ex`, `SSL_peek_ex`, `SSL_read_early_data`, `SSL_write_early_data`, `gnutls_record_recv*`, `gnutls_record_send*`, `gnutls_record_cork*`, `gnutls_record_uncork*`, or equivalent decrypt/encrypt paths.
   - Layer-1 kernel tracing (`fentry`/`fexit` on `tcp_sendmsg`/`tcp_recvmsg` and `udp_sendmsg`/`udp_recvmsg`) captures only unencrypted TLS handshake records (`0x16`), QUIC Initial packets (RFC 9001 / RFC 9369), and public handshake metadata. On the first TLS `0x17` Application Data record or any fail-closed condition, the per-socket state transitions monotonically to `STATE_DONE` under `bpf_spin_lock`, bypassing all subsequent payload traffic.
   - RFC 9849 Encrypted Client Hello (`0xFE0D`) outer extensions are parsed strictly zero-copy (`skip_vec_u16`): `enc` and `payload` ciphertexts are skipped without heap allocation or ring-buffer emission.
2. **Zero Go `uretprobe` Crash Surface**:
   - Go runtime inspection uses entry-only `uprobe` on `crypto/x509.ParseCertificate` (never `uretprobe`), preventing goroutine stack-growth corruption.
3. **Least-Privilege Runtime**:
   - Kubernetes DaemonSet and Helm manifests run with `privileged: false`, dropping all capabilities except `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`, and `CAP_DAC_READ_SEARCH` (`CAP_DAC_READ_SEARCH` is used strictly for cross-UID read-only `/proc/[pid]/root` ELF/uprobe discovery; never `CAP_SYS_ADMIN`, no host network write access).
   - `seccompProfile: { type: Unconfined }` is documented and scoped strictly because container runtime default seccomp filters block `perf_event_open(2)` for uprobe attachment when `CAP_SYS_ADMIN` is absent.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, use GitHub's private vulnerability reporting workflow:

- **GitHub Security Advisories**: <https://github.com/ionix-labs/tls-xray/security/advisories/new>

Please include:

- A clear description of the vulnerability and affected component (`bpf/`, `src/`, `deploy/`, or CI).
- Steps to reproduce, minimal PoC, or affected kernel/compiler version (`uname -a`, `clang --version`).
- Any potential impact on the zero-plaintext boundary, BPF verifier safety, DoS bounds, or container isolation.

### Response Timeline

- **Acknowledgement**: within 3 business days.
- **Triage & Assessment**: within 7 business days.
- **Fix & Coordinated Disclosure**: prioritized for `P0` zero-plaintext or memory-safety regressions, with credit given to reporters unless anonymity is requested.
