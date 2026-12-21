# 技术架构确认书（ADR）：tls-xray — 零明文云原生运行时 TLS / QUIC 与后量子密码可观测引擎

> **定位**：零明文抓取、最小权限的云原生运行时 TLS / QUIC / 证书合规（SC-081v3）/ 后量子密码（PQC）eBPF 只读可观测引擎  
> **当前版本**：`v0.3.0`（2026-12-20，已完成 Phase 0–3 全部工程闭环与双内核实机验证）  
> **代码规模实测**：CO-RE C eBPF 采集面 `1,653 LOC`（`bpf/`）+ Rust 控制/解析/CBOM/指标面 `9,457 LOC`（`src/`）+ 集成/回归测试 `5,864 LOC`（`tests/`，52 项全离线测试含官方 OWASP CycloneDX 1.6 Schema 全量格式校验）

---

## 1. 学术论文与最新标准依据（2024–2026）

| 维度 | 最新论文 / 标准（2024–2026） | 对本架构的直接决定 |
| :--- | :--- | :--- |
| **PQC 握手分片与实测差距** | • *Mind the Gap: Policy vs Reality in Post-Quantum TLS Deployment* (ACM IMC 2026 / arXiv)<br>• *Layered Performance Analysis of TLS 1.3 Handshakes: Classical, Hybrid, and Pure Post-Quantum Key Exchange* (arXiv 2026)<br>• *Measuring Post-Quantum TLS Deployment Across UK Internet Sectors* (arXiv:2608.02147)<br>• *Measurement Study of Post-Quantum Readiness of Internet* (arXiv 2026) | 混合 `X25519MLKEM768` 使 `ClientHello` 膨胀至 **1.4–1.6 KB+**，超过 MTU 1500 **必然触发 TCP 分包**；且大量后端/入口代理静默降级至传统算法并触发额外 1-RTT HRR。**放弃 TC 单包解析，升级到内核 Socket 字节流层抓取。** |
| **后量子协议与算法标准** | • **RFC 10024** (*Hybrid Key Exchange in TLS 1.3*): `0x11EC` (`X25519MLKEM768`), `0x11EB` (`SecP256r1MLKEM768`), `0x11ED` (`SecP384r1MLKEM1024`)<br>• **RFC 9001 / RFC 9369** (QUIC v1 / v2 Initial 加密头保护)<br>• **NIST FIPS 203 / 204 / 205** (ML-KEM / ML-DSA `0x0904`–`0x0906` / SLH-DSA)<br>• **OpenSSL 3.5+ / Go 1.24+** 原生支持 ML-KEM | 除 Key Share 组 ID 外，同步捕获 **HelloRetryRequest (HRR)**、**客户端提议组 vs 实际协商组降级差异**、`ClientHello` 中 ML-DSA-44/65/87 `SignatureScheme`、QUIC Initial 握手，以及 X.509 中的 ML-DSA / SLH-DSA OID。 |
| **短周期证书与 CBOM 合规** | • **CA/B Forum Ballot SC-081v3**：2026-03-15 降至 **200 天** → 2027-03-15 降至 **100 天** → 2029-03-15 降至 **47 天**（DCV 复用降至 10 天）<br>• **OWASP CycloneDX 1.6 CBOM (ECMA-424)** | 将 SC-081 端实体证书超期预警与 PQC 迁移统一建模，原生导出通过官方 OWASP `bom-1.6.schema.json` 全量校验的 CycloneDX 1.6 CBOM JSON（含 `related-crypto-material` 公钥引用、ECDSA `curve` 及 NIST 量子安全等级 `AES-256-GCM=5` / `ChaCha20-Poly1305=5` / `SHA-384=4`）。 |
| **现代 eBPF 内核范式** | • **OpenTelemetry eBPF (OBI / Beyla)** & **Cilium Tetragon** 归因架构<br>• Linux `x86_64 >= 5.15`（或含 tracing `bpf_spin_lock` 回移的 RHEL 9.4+ / EL9 内核，如 `5.14.0-763.el9`）/`aarch64 >= 5.18`：`fentry`/`fexit` BTF Trampoline、`BPF_MAP_TYPE_SK_STORAGE`（含 `bpf_spin_lock`）、`BPF_MAP_TYPE_LRU_HASH`、per-CPU 原子占用位（`-mcpu=v3`）+ `BPF_MAP_TYPE_RINGBUF` | 用 `fentry`/`fexit` 替代 `kprobe`，用 `SK_STORAGE` + `bpf_spin_lock` + `seq` 版本保护实现 O(1) 并发安全与 `STATE_DONE` 终态单调不可逆；`open_skel.load()` 失败路径结合 `uname -r`、OS `errno`、BTF 状态与 Verifier 输出提供精准权限/BTF/内核诊断；per-CPU scratch 通过原子 `BPF_CMPXCHG` 占用位防 `PREEMPT_DYNAMIC` 抢占踩踏；严禁挂钩 `SSL_read`/`SSL_write`/`SSL_peek` 与 Go `uretprobe`。 |

---

## 2. 核心架构决策（ADR-001 ~ ADR-006，已按 v0.3.0 实态同步）

- **ADR-001（技术栈）**：**CO-RE C 内核采集面（`bpf/`，1,653 LOC，含 TCP Layer-1A、QUIC Layer-1B、OpenSSL/BoringSSL Layer-2A 与 Go Layer-2B）+ 内存安全 Rust 控制与解析面（`src/`，9,457 LOC，`libbpf-rs` + `libbpf-cargo` 编译期嵌入 `2.31 MiB` 单静态二进制）**。目标机零 Clang/LLVM 依赖，同时获得原生 `__builtin_preserve_access_index` 跨内核 CO-RE 稳定性。
- **ADR-002（Layer 1A TCP + Layer 1B QUIC/HTTP3 握手抓取）**：
  - **TCP (`Layer 1A`)**：`fentry/fexit tcp_sendmsg` + BTF 自适应双版本 `fentry/fexit tcp_recvmsg`（`v515` 6 参 / `v519+` 5 参）+ `BPF_MAP_TYPE_SK_STORAGE`（内嵌 `struct bpf_spin_lock` 与 `dir_state.seq` 单调版本保护，保障并发读写与 `STATE_DONE` 单调不可逆）+ `bpf_get_socket_cookie(sk)`。入口拦截 TCP `MSG_TRUNC (0x20)` 立即 fail-closed 置 `STATE_DONE`（严禁读用户态陈旧内存）；`STATE_INIT` 核验 `tcp_sk(sk)->bytes_sent`/`bytes_received` 流起点（RX 侧先读 `rcv_nxt`/`copied_seq` 再读 `bytes_received` 对抗 `tcp_rcv_nxt_update` 无锁读取竞态）及记录头后第 6 字节（`0x01` ClientHello / `0x02` ServerHello）；双栈 `::ffff:a.b.c.d` 自动提取真实 IPv4 源/目的地址；支持 Linux >= 5.15（及含回移的 RHEL 9.4+ / EL9）至 6.12+ CO-RE `iov_iter`（`ITER_IOVEC` / `ITER_UBUF`）多段 `iovec`；遇 `0x17`/非 TLS/异常 fail-closed 立即置 `STATE_DONE`（热路径 `< 20 ns`）。
  - **QUIC (`Layer 1B`)**：`fentry/fexit udp_sendmsg`/`udpv6_sendmsg`（`fexit` 核验 `ret >= 24` 后才发射）与双版本 `udp_recvmsg`/`udpv6_recvmsg`，首字节 `(b0 & 0xC0) != 0xC0` 快速拦截 1-RTT Short Header，支持跨 `iovec` scatter-gather 线性拼接与严格 varint 边界截断；用户态实现 RFC 9001/9369 Initial 解密、预鉴权 Client Initial 建表（防伪造包放大）、有界 256 槽早到 Server Initial 缓存、64 段区间合并 `QuicCryptoBuffer`、QUIC Retry 状态重置与 CID 隔离多连接键。
- **ADR-003（Layer 2A OpenSSL/BoringSSL/AWS-LC + Layer 2B Go 1.18+ 证书元数据）**：
  - **OpenSSL / BoringSSL / AWS-LC / Netty / CPython (`Layer 2A`)**：基于 `BPF_MAP_TYPE_LRU_HASH` 追踪 `SSL_do_handshake`/`SSL_connect`/`SSL_accept`/`SSL_free`（清理 `hs_map[tid]`）与 Layer-1 `0x16` 活跃窗口，单钩 `d2i_X509` + `i2d_X509`（上限 **16 KiB** 支持 ML-DSA-87，超长 DER 如大尺寸 SLH-DSA 递增 `ringbuf_drops_l2`）+ `X509_verify_cert`。用户态采用 `O_NONBLOCK` 流式 `pread` ELF64 解析（校验 `e_machine`/`EI_DATA` 宿主匹配与 48 MiB 累计读取预算），支持 `libssl-*.so*`/`libboringssl.so*`/`libaws-lc.so*`/`libnetty_tcnative_*.so*`/`_ssl.cpython-*.so` 白名单与最大 256 inode 有界 `UprobeLinkRegistry`（连续 3 轮无进程引用自动回收 `bpf_link` FD）。Memory BIO 回退关联强制拒绝 `ssl_ptr` 冲突、裸 IP 校验 `dst_ip <-> san_ips`、中间 CA 校验 `issuer_dn == ca.subject_dn`，并按 PID 分桶消除 O(N×M) 退化。
  - **Go 1.18–1.25+ (`Layer 2B`)**：通过 `.gopclntab` + `.rela.dyn` `R_*_RELATIVE` 定位 stripped Go 二进制中的 `crypto/x509.ParseCertificate`，**严格仅挂入口 `uprobe`（严禁 Go `uretprobe`）**；内核内实现跨 CPU 时间戳无下溢保护 + 双桶原子令牌桶（普通叶/中间证书与自签名根证书分桶）+ 拆分为 4 个纯标量参数全局 `__noinline` BPF 子程序（`tls_xray_der_read_tl`、无分支借位掩码 `tls_xray_der_cmp8`、线性分块 `tls_xray_der_dn_equal`、`tls_xray_der_is_self_signed`，配合 `der_byte_at` 不透明掩码屏障防止 LLVM 19+/23 消除 `& 0x3FFF` 边界检查），彻底消除 Clang 14 Verifier `-E2BIG` 路径爆炸（`on_go_x509_parse_cert` 含全部 4 个子程序实测仅 `1,955` insns @ WSL2 5.15 Clang 14.0.0、`1,778` insns @ EL9 5.14 容器 Debian Clang 14.0.6、`1,756` insns @ EL9 5.14 宿主机 Clang 23.1.3），确保冷启动 `SystemCertPool()` 加载 ~140 张系统根 CA 绝不饿死后续 TLS 1.3 叶证书。
- **ADR-004（零明文、最小权限与非特权 Seccomp 契约）**：内核硬边界仅采样 `ContentType == 0x16`（TCP 每方向 `<= 8 KiB`）、QUIC Initial 与 `d2i_X509`/`i2d_X509`/`crypto/x509.ParseCertificate` 公开证书；CI 静态源码门控 + BPF ELF section 门控 + `cargo fmt --all -- --check` 强门控确保零 `SSL_read`/`SSL_write`、零 Go `uretprobe`；Kubernetes DaemonSet / Helm Chart 显式配置 `runAsUser: 0`、`privileged: false`、`allowPrivilegeEscalation: false`、`readOnlyRootFilesystem: true`、最小能力集（`CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_PTRACE` + `CAP_DAC_READ_SEARCH`，严禁 `CAP_SYS_ADMIN`）以及 `seccompProfile: { type: Unconfined }`（实测 Podman 5.8.5 默认 seccomp 在无 `CAP_SYS_ADMIN` 时虽放行 `bpf()` 但仍以 `-EPERM` 拦截 `perf_event_open()` 导致 Layer-2 uprobe 挂载数为 0，Kubernetes `RuntimeDefault` 亦拦截 `bpf()`/`perf_event_open()`；严格生产集群可替换为允许 `bpf` 与 `perf_event_open` 的自定义 `Localhost` seccomp profile），默认资源配额 `requests: 10m/64Mi`、`limits: 200m/128Mi`。
- **ADR-005（数据模型、指标与输出）**：`TlsCryptoObservation`（含 `offered_signature_algorithms` / `offered_pqc_signature_algorithms`）统一驱动终端表格、SIEM JSONL、原子 `--json`、官方 Schema 校验的 CycloneDX 1.6 CBOM JSON、以及有界并发防 Slowloris 的 Prometheus `/metrics` + `/healthz`；`RiskLevel::QuantumSafe` 严格要求 TLS 1.3 + RFC 10024/ML-KEM 密钥交换 + PQC 证书签名**且** PQC 叶公钥 + 验证通过 + SC-081v3 47 天合规。
- **ADR-006（双内核多编译器 Verifier、非特权容器活体实测与低噪声基准）**：已在 **EL9 `5.14.0-763.el9.x86_64`**（宿主机 Clang 23.1.3 + 未修改 `Dockerfile` Debian Bookworm Clang 14.0.6 + OpenSSL 3.5.10）与 **WSL2 `5.15.167.4-microsoft-standard-WSL2`**（Ubuntu Clang 14.0.0）双内核三编译器全量通过 22/22 BPF 程序 Verifier 加载（全部 `< 4,400` insns，`on_go_x509_parse_cert` 含 4 个全局 DER 子程序 `1,756`–`1,955` insns），并完成非特权 Podman 容器活体 `scan` 验证（`/healthz` `200 ok`、`/metrics` 零丢包、OpenSSL 3.5 / `curl` / 裁剪 Go 1.24 `-ldflags="-s -w"` 实测全绿）；云端 5 轮交替 A/B 基准实测（`bench/results_el9.json`，`7,168 MiB` 长连接 `0x17` 数据流 `~5.47s`）：
  - 长连接 `0x17` 吞吐无退化（`1179.69 → 1309.69 MB/s`，探针 CPU 中位数 `20.0 ms` / 约 **0.37%** 单核，`hotpath_skipped = 1,376,280`）；
  - 1,000 并发连接后常驻 `VmRSS` `12.9 MiB → 24.5 MiB peak`（零丢包）；
  - 双端同进程 TLS 1.3 `X25519MLKEM768` 握手 `p50` 增量 `+238.28 µs`（约 ~119 µs/端，含 Layer-2 OpenSSL uprobe 陷入），4 线程满载突发握手 QPS `1724.14 → 1351.02`（`-21.64%`，`drops=0`、`fail_closed=0`）。

---

## 3. 已知架构边界（诚实披露）

1. **最低内核要求（`BPF_PROG_TYPE_TRACING` `bpf_spin_lock`）**：要求 **x86_64 Linux >= 5.15**（或包含 tracing `bpf_spin_lock` 回移的 **RHEL 9.4+ / EL9 内核**，如实测 `5.14.0-763.el9`）或 **aarch64 >= 5.18** 且启用 BTF；原版上游 5.14 或未回移早期 EL9 内核在 `open_skel.load()` 失败时，由 `diagnose_bpf_load_error()` 结合 `uname -r`、OS `errno`、BTF 状态与 Verifier 报错给出明确的可操作诊断。
2. **`CONFIG_IPV6=m` 内核**：若内核将 IPv6 编译为可加载模块，`/sys/kernel/btf/vmlinux` 可能不含 `udpv6_sendmsg`/`udpv6_recvmsg`，此时 IPv6 QUIC 采集将打印明确告警并优雅降级（不影响 IPv4 TCP/QUIC 及 IPv4-mapped `::ffff:` 双栈 TCP）。
3. **超大 TLS 1.2 证书链**：TCP Layer-1 握手缓冲每方向上限 8 KiB，极端庞大的 TLS 1.2 证书链回退解析可能截断；Layer-2 DER 单证捕获上限 16 KiB（超长证书如大尺寸 SLH-DSA 触发 fail-closed 并递增 `ringbuf_drops_l2`）。
4. **超大 Go `.gopclntab`（> 32 MiB）与 ELF 读取预算（48 MiB）**：超出安全预算的超大型二进制将跳过 Layer-2 uprobe 解析以防 OOM，仍保留 Layer-1 握手与 PQC 可观测能力。
5. **Go 非 mTLS 服务端与静态链接 BoringSSL 服务端**：Go `crypto/x509.ParseCertificate` 仅在解析对端证书时触发，故 Go 非 mTLS 服务端自身叶证书不经该符号；未导出 `i2d_X509` 的静态 BoringSSL 服务端（如 Envoy）仅呈现 Layer-1 握手指标。
6. **非连接态 UDP QUIC Layer-2 与短命容器窗口**：非连接态 QUIC 依赖 PID + ±500ms + SNI/SAN 关联 Layer-2 证书；极短命容器（`< 0.5 ms` 内完成握手退出）仍保证 100% Layer-1 握手捕获。
7. **私有 CA 与 SC-081v3 口径**：CA/B Forum SC-081v3 法规约束公信 CA 签发的端实体服务器证书；私有/企业 PKI 叶证书按相同 200d/100d/47d 阈值给出参考性态势评估，CA/非叶证书标记为 `NotApplicableCa`。
