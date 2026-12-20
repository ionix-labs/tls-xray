# 技术架构确认书（ADR）：tls-xray — 零明文云原生运行时 TLS 与后量子密码可观测引擎

> **定位**：零明文抓取、最小权限的云原生运行时 TLS / 证书合规（SC-081）/ 后量子密码（PQC）X 光机  
> **目标导向**：面向大厂核心安全/内核基建 Offer + 高质量开源标杆（聚焦引擎 A 单二进制只读探针，暂砍引擎 B 透明代理）  
> **批准状态**：已批准（2026-12-20）

---

## 1. 学术论文与最新标准依据（2024–2026）

| 维度 | 最新论文 / 标准（2024–2026） | 对本架构的直接决定 |
| :--- | :--- | :--- |
| **PQC 握手分片与实测差距** | • *Mind the Gap: Policy vs Reality in Post-Quantum TLS Deployment* (ACM IMC 2026 / arXiv)<br>• *Layered Performance Analysis of TLS 1.3 Handshakes: Classical, Hybrid, and Pure Post-Quantum Key Exchange* (arXiv 2026)<br>• *Measuring Post-Quantum TLS Deployment Across UK Internet Sectors* (arXiv:2608.02147)<br>• *Measurement Study of Post-Quantum Readiness of Internet* (arXiv 2026) | 混合 `X25519MLKEM768` 使 `ClientHello` 膨胀至 **1.4–1.6 KB+**，超过 MTU 1500 **必然触发 TCP 分包**；且大量后端/源站静默降级至传统算法。**放弃 TC 单包解析，升级到内核 Socket 字节流层抓取。** |
| **后量子协议与算法标准** | • **RFC 10024** (*Hybrid Key Exchange in TLS 1.3*): `0x11EC` (`X25519MLKEM768`), `0x11EB` (`SecP256r1MLKEM768`), `0x11ED` (`SecP384r1MLKEM1024`)<br>• **NIST FIPS 203 / 204 / 205** (ML-KEM / ML-DSA / SLH-DSA)<br>• **OpenSSL 3.5+** 原生支持 ML-KEM 与 ML-DSA | 除 Key Share 组 ID 外，同步捕获 **HelloRetryRequest (HRR)**、**客户端提议组 vs 实际协商组降级差异**，以及 X.509 中的 ML-DSA OID。 |
| **短周期证书与 CBOM 合规** | • **CA/B Forum Ballot SC-081v3**：2026-03-15 降至 **200 天** → 2027-03-15 降至 **100 天** → 2029-03-15 降至 **47 天**（DCV 复用降至 10 天）<br>• **OWASP CycloneDX 1.6 / 1.7 CBOM (ECMA-424)** | 将 SC-081 证书超期预警与 PQC 迁移统一建模，原生导出 CycloneDX 1.6/1.7 `cryptoProperties` JSON。 |
| **现代 eBPF 内核范式** | • **OpenTelemetry eBPF (OBI / Beyla)** & **Cilium Tetragon** 归因架构<br>• Linux 5.11–6.8+：`fentry`/`fexit` BTF Trampoline、`BPF_MAP_TYPE_SK_STORAGE`、`BPF_MAP_TYPE_TASK_STORAGE`、`BPF_MAP_TYPE_RINGBUF` | 用 `fentry` 替代 `kprobe`，用 `SK_STORAGE`/`TASK_STORAGE` 实现 O(1) 自动生命周期管理；严禁挂钩 `SSL_read`/`SSL_write`。 |

---

## 2. 核心架构决策（ADR-001 ~ ADR-006）

- **ADR-001（技术栈）**：**极薄 CO-RE C 内核采集面（< 400 LOC）+ 内存安全 Rust 控制与解析面（`libbpf-rs` + `libbpf-cargo` 编译期嵌入单静态二进制）**。目标机零 Clang/LLVM 依赖，同时获得原生 `__builtin_preserve_access_index` 跨内核 CO-RE 稳定性。
- **ADR-002（Layer 1 握手抓取）**：采用 **`fentry/tcp_sendmsg` + `fentry/fexit tcp_recvmsg` + `BPF_MAP_TYPE_SK_STORAGE`**（替代 TC）。直接获得未分片出站流与已重组入站流、零 K8s `veth` netlink 竞态、天然进程上下文归因（`pid`/`cgroup_id`/`sock_cookie`），并通过 CO-RE `bpf_core_field_exists` 兼容 Linux 5.15 (`iov`) 与 6.0+ (`ITER_UBUF`/`__iov`)；首包非 `0x16` 或遇到 `0x17` 立即置 `done=1`（热路径 < 20ns）。
- **ADR-003（Layer 2 证书元数据）**：采用 **ABI 稳定 DER 边界探测**——`SSL_do_handshake`/`SSL_connect`/`SSL_accept` 置位 `BPF_MAP_TYPE_TASK_STORAGE`，门控 `d2i_X509`/`d2i_X509_AUX` 读取原始 RFC 5280 ASN.1 DER 字节流交 Rust `x509-parser` 解析，叠加 `uretprobe:X509_verify_cert`。零 OpenSSL 内部结构体偏移，一套通吃 OpenSSL 1.1.1 / 3.0–3.5（含 ML-DSA）；Phase 2 同理平滑扩展 Go `crypto/x509.ParseCertificate`。
- **ADR-004（零明文与最小权限契约）**：内核硬边界仅采样 `ContentType == 0x16`（<= 4KB）与 `d2i_X509` 公开证书，全仓库禁绝 `SSL_read`/`SSL_write`；放弃 TC 后无需 `CAP_NET_ADMIN`，仅需 `CAP_BPF` + `CAP_PERFMON`。
- **ADR-005（数据模型与输出）**：`TlsCryptoObservation` 驱动终端交互表格（`tls-xray scan --duration 60s`）、CycloneDX 1.6/1.7 CBOM JSON、Prometheus `/metrics`；风险分级 `CRITICAL` / `HIGH (PQC-VULNERABLE)` / `MEDIUM (HYBRID-PARTIAL)` / `QUANTUM-SAFE`。
- **ADR-006（多内核 CI 与 Benchmark）**：GitHub Actions + `virtme-ng`/QEMU 覆盖 Linux **5.15 / 6.1 / 6.6 / 6.8+**；压测目标：长连接 CPU 开销 < 0.5%（综合 < 1.5%）、常驻 RSS < 20 MB、单次握手延迟增量 < 50 μs。

---

## 3. 分期路线图

1. **Phase 0（PoC 实证）**：在独立云端 Linux 6.x 测试机验证 `iov_iter` CO-RE 读取跨包 `X25519MLKEM768` + `d2i_X509` DER 捕获（< 150 行最小原型）。
2. **Phase 1（W1–W3，MVP v0.1）**：完成 `libbpf-rs` + CO-RE C 探针 + Rust TLS/X.509 解析器 + 终端报表 + CycloneDX 1.6/1.7 CBOM JSON。
3. **Phase 2（W4–W5，云原生与 CI 压测）**：`cgroup v2` → 容器/K8s Pod 归因、最小权限 DaemonSet Helm Chart、4 内核 QEMU CI 与可复现 Benchmark 报告。
4. **Phase 3（W6，发布破圈）**：扫描 50 个热门官方容器镜像实测长文 + Show HN；v0.2 视反馈扩展 Go `crypto/x509.ParseCertificate` 与 QUIC Initial 解析。
