# 项目规格与架构边界说明（tls-xray `v0.3.0`）

> **项目定位**：零明文抓取的云原生运行时 TLS / QUIC、CA/B SC-081v3 短周期证书与后量子密码（PQC）eBPF 只读可观测引擎  
> **架构详述**：见 [ARCHITECTURE_ADR.md](ARCHITECTURE_ADR.md)  
> **门控结论**：`NARROW → PASS`（砍掉引擎 B 透明代理，聚焦引擎 A 单二进制只读探针，v0.3.0 已交付 TCP + QUIC/HTTP3 + OpenSSL/BoringSSL/AWS-LC + Go 1.18+ 全链路只读观测）

---

## 1. 范围与红线锁定

- **已交付核心能力（`v0.3.0`）**：
  1. **Layer 1A（TCP）**：`fentry/fexit tcp_sendmsg` + BTF 自适应双版本 `fentry/fexit tcp_recvmsg`（`v515` 6 参 / `v519+` 5 参）+ `BPF_MAP_TYPE_SK_STORAGE`（内嵌 `bpf_spin_lock`、`STATE_DONE` 单调不可逆与 `seq` 并发版本保护）+ per-CPU 原子占用位（`-mcpu=v3` 防 `PREEMPT_DYNAMIC` 踩踏）+ `RingBuf`。`open_skel.load()` 失败路径结合 `uname -r`（`/proc/sys/kernel/osrelease`）、OS `errno`、BTF 状态与 Verifier 报错提供精准权限/BTF/内核诊断（要求 x86_64 Linux >= 5.15 或含 tracing `bpf_spin_lock` 回移的 RHEL 9.4+ / EL9 内核，aarch64 >= 5.18）。严格校验流起点（`bytes_sent`/`bytes_received`）与首握手第 6 字节（`0x01`/`0x02`），拦截 TCP `MSG_TRUNC (0x20)`，双栈 `::ffff:a.b.c.d` 自动提取源/目的 IPv4，每方向仅采 `ContentType 0x16` `<= 8 KiB`，遇 `0x17`/非 TLS/异常 fail-closed 立即 `STATE_DONE`。
  2. **Layer 1B（QUIC/HTTP3）**：`fentry/fexit udp_sendmsg`/`udpv6_sendmsg`（`fexit` 校验 `ret >= 24`）+ 双版本 `udp_recvmsg`/`udpv6_recvmsg`，跨 `iovec` scatter-gather 拼接，1 字节拒绝 1-RTT Short Header，用户态 RFC 9001/9369 Initial 解密、预鉴权建表、Retry 重置、CID 隔离多连接、64 段区间合并与 256 槽有界早到缓存。
  3. **Layer 2A（OpenSSL / BoringSSL / AWS-LC / Netty / CPython）**：`SSL_do_handshake`/`SSL_connect`/`SSL_accept`/`SSL_free`（清理 `hs_map[tid]`）+ Layer-1 `0x16` 活跃窗口门控下挂载 `d2i_X509` + `i2d_X509`（上限 **16 KiB** 支持 ML-DSA-87，超限递增 `ringbuf_drops_l2`）+ `X509_verify_cert`。`O_NONBLOCK` 流式 `pread` ELF64 校验宿主架构/端序与 48 MiB 累计读取预算，最大 256 inode 有界 `UprobeLinkRegistry` 自动回收失活容器 `bpf_link` FD。
  4. **Layer 2B（Go 1.18–1.25+）**：通过 `.gopclntab` + `.rela.dyn` 挂载 `crypto/x509.ParseCertificate` **入口 `uprobe`（严禁 Go `uretprobe`）**，跨 CPU 时间戳防下溢 + 双桶原子令牌桶（普通证书与自签名根 CA 隔离），避免冷启动 `SystemCertPool()` 饿死 TLS 1.3 叶证书。
  5. **Rust 用户态引擎**：`ClientHello`/`ServerHello`/HRR/RFC 10024（`0x11EC`/`0x11EB`/`0x11ED` + 旧草案 `0x6399` + ML-DSA-44/65/87 `SignatureScheme` `0x0904`–`0x0906`）+ `x509-parser` + CA/B SC-081v3 含首尾秒级合规评估 + 官方 OWASP CycloneDX 1.6 `bom-1.6.schema.json` 全量离线校验 CBOM + 有界并发 Prometheus `/metrics` & `/healthz` + 最小权限 Kubernetes Helm Chart / Multi-Arch Dockerfile。
- **永久红线（严禁引入）**：
  - 引擎 B（透明 PQC 升级代理 / TPROXY / `sockmap`）。
  - 任何挂钩 `SSL_read`/`SSL_write` 明文缓冲区的代码（CI 静态与 BPF ELF 门控硬拦截）。
  - 任何 Go `uretprobe`（规避 Go 协程栈增长 `runtime.morestack` 崩溃风险，CI 静态与 BPF ELF 门控硬拦截）。

---

## 2. 已知架构边界与使用前提

| 边界项 | 技术成因与行为 | 缓解或说明 |
| :--- | :--- | :--- |
| **最低内核版本（`BPF_PROG_TYPE_TRACING` `bpf_spin_lock`）** | 原版 Linux 5.14 及未回移的早期 RHEL 9 内核不允许在 `fentry`/`fexit` tracing 程序中调用 `bpf_spin_lock#93` | 精确最低要求：**x86_64 Linux >= 5.15**（或包含 tracing `bpf_spin_lock` 回移的 **RHEL 9.4+ / EL9 内核**，如 `5.14.0-763.el9`）或 **aarch64 >= 5.18** 且启用 BTF；`open_skel.load()` 失败时结合 `uname -r`、OS `errno` 与 Verifier 报错给出可操作权限/BTF/内核诊断 |
| **`CONFIG_IPV6=m`** | 若宿主机内核将 IPv6 编译为模块而非内置，`/sys/kernel/btf/vmlinux` 可能不含 `udpv6_sendmsg`/`udpv6_recvmsg` | 启动时输出明确 stderr 告警并禁用 IPv6 QUIC 采集；IPv4 TCP/QUIC 与 `::ffff:` 双栈 TCP 不受影响 |
| **超大 TLS 1.2 证书链** | Layer-1 TCP 握手采集每方向硬上限 8 KiB | 优先由 Layer-2 `d2i_X509`/`i2d_X509` 逐张捕获（单证上限 16 KiB）；超过 16 KiB DER（如大尺寸 SLH-DSA）fail-closed 并递增 `ringbuf_drops_l2` |
| **超大 Go `.gopclntab` (> 32 MiB)** | 流式 ELF 解析设单节 32 MiB、单 ELF 48 MiB 累计读取上限防 OOM | 超限二进制跳过 Layer-2 Go uprobe，仍保留 100% Layer-1 TCP/QUIC PQC 观测 |
| **Go 非 mTLS 服务端 / 静态 BoringSSL 服务端** | Go `crypto/x509.ParseCertificate` 仅解析对端证书；静态 BoringSSL（如 Envoy）未导出 `i2d_X509` | Layer-1 完整捕获 TLS 版本、PQC 协商、HRR 与静默降级；服务端本地叶证书需依赖客户端侧或外部扫描补充 |
| **非连接态 UDP QUIC 与极短命容器** | 非连接态 UDP 无稳定单向 `sock_cookie`；`< 0.5 ms` 瞬时容器早于 `/proc` uprobe 挂载 | 非连接态 QUIC 通过 PID + ±500 ms + SNI/SAN 关联 Layer-2 证书；Layer-1 始终 100% 捕获 |
| **私有 CA 与 SC-081v3** | CA/B Forum SC-081v3 仅具公信 CA 约束力 | 私有/内部 PKI 叶证书按相同 200d/100d/47d 阈值给出参考性态势信号；CA/非叶证书标记 `NotApplicableCa` |

---

## 3. 双内核实机验证记录（`v0.3.0` 终态）

> **安全运维提醒**：所有 eBPF 验证均在独立隔离测试环境执行，严禁在生产业务节点直接调试未验证探针，且仓库中严禁写入任何服务器口令、私钥、Token 或内网主机名。

| 核验项 | 目标验收断言 | 实测结果 | 状态 |
| :--- | :--- | :--- | :---: |
| **1. 双内核 BPF Verifier** | Linux EL9 `5.14.0-763.el9.x86_64` 与 WSL2 `5.15.167.4-microsoft-standard-WSL2` 零报错加载全部 TCP/QUIC/uprobe 程序（含 `bpf_spin_lock`、`-mcpu=v3` 原子占用位、CO-RE `tcp_sk`） | 双内核 `tls-xray 0.3.0` 加载与 52/52 离线测试全绿，`verify_security_gates.py --self-test --static --bpf-elf --version-tag v0.3.0` 检验全部 3 个 skeleton（111 sections）零违规 | [x] |
| **2. PQC + Go 1.24 + QUIC v1/HTTP3 + 双栈实测** | OpenSSL 3.5 `X25519MLKEM768`、Go 1.24 冷启动 `SystemCertPool()`、`openssl s_client -quic -alpn h3`、`::ffff:127.0.0.1` 双栈连接全部准确捕获 | EL9 实测全部命中：`cloudflare.com` TCP/QUIC 均检出 `0x11EC`；Go 1.24 冷启动叶证书 `GoX509` 正常捕获无饿死；双栈 `src_ip=127.0.0.1`（非 `0.0.0.0`） | [x] |
| **3. 零明文与边界回归** | `0x17` 应用载荷零泄露、TCP `MSG_TRUNC (0x20)` fail-closed、mid-stream 与非法第 6 字节不误采样、失败 `udp_sendmsg` 不发事件 | 双内核实测 `SECRET_0X17_*` 零泄露、`MIDSTREAM_FALSE_POSITIVES=0`、`fail_closed=1`、`drops(l1=0,l2=0)` | [x] |
| **4. 云端多轮基准与 Top-50 实测** | 5 轮交替 A/B 基准（`bulk >= 5s`）+ Top 50 官方容器镜像实扫 + 多架构 Dockerfile `podman build` | 详见 [bench/results_el9.json](../bench/results_el9.json) 与 [reports/TOP50_CONTAINER_PQC_SC081_REPORT.md](../reports/TOP50_CONTAINER_PQC_SC081_REPORT.md)；`podman build` 产出 `89.3 MB` 镜像并验证 `--version` 输出 `tls-xray 0.3.0` | [x] |
