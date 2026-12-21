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
  4. **Layer 2B（Go 1.18–1.25+）**：通过 `.gopclntab` + `.rela.dyn` 挂载 `crypto/x509.ParseCertificate` **入口 `uprobe`（严禁 Go `uretprobe`）**，跨 CPU 时间戳防下溢 + 双桶原子令牌桶（普通证书与自签名根 CA 隔离）+ 4 个全局 `__noinline` 纯标量 DER 子程序（`tls_xray_der_read_tl`、`tls_xray_der_cmp8`、`tls_xray_der_dn_equal`、`tls_xray_der_is_self_signed` + `der_byte_at` 掩码屏障），兼容 Clang 14.0.0 / 14.0.6 / 23.1.3，避免冷启动 `SystemCertPool()` 饿死 TLS 1.3 叶证书并彻底根治 Clang 14 BPF Verifier `-E2BIG`。
  5. **Rust 用户态引擎**：`ClientHello`/`ServerHello`/HRR/RFC 10024（`0x11EC`/`0x11EB`/`0x11ED` + 旧草案 `0x6399` + ML-DSA-44/65/87 `SignatureScheme` `0x0904`–`0x0906`）+ `x509-parser` + CA/B SC-081v3 含首尾秒级合规评估 + 官方 OWASP CycloneDX 1.6 `bom-1.6.schema.json` 全量离线校验 CBOM + 有界并发 Prometheus `/metrics` & `/healthz` + 最小权限 Kubernetes Helm Chart / Multi-Arch Dockerfile。
- **永久红线（严禁引入）**：
  - 引擎 B（透明 PQC 升级代理 / TPROXY / `sockmap`）。
  - 任何挂钩 `SSL_read`/`SSL_write` 明文缓冲区的代码（CI 静态与 BPF ELF 门控硬拦截）。
  - 任何 Go `uretprobe`（规避 Go 协程栈增长 `runtime.morestack` 崩溃风险，CI 静态与 BPF ELF 门控硬拦截）。

---

## 2. 已知架构边界与使用前提

| 边界项 | 技术成因与行为 | 缓解或说明 |
| :--- | :--- | :--- |
| **非特权容器 Seccomp 策略** | 无 `CAP_SYS_ADMIN` 时，OCI/Kubernetes `RuntimeDefault` 会拦截 `bpf()` 与/或 `perf_event_open()` 返回 `-EPERM`（Podman 5.8.5 实测拦截 `perf_event_open()` 致 0 uprobe 挂载） | `deploy/daemonset.yaml` 与 Helm Chart 默认声明 `seccompProfile: { type: Unconfined }`（保持 `privileged: false`、`readOnlyRootFilesystem: true`、零 `CAP_SYS_ADMIN`）；高合规集群可替换为允许 `bpf` 与 `perf_event_open` 的自定义 `Localhost` profile |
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
| **1. 双内核多编译器 BPF Verifier** | WSL2 `5.15.167.4`（Ubuntu Clang 14.0.0）与 EL9 `5.14.0-763.el9`（容器 Debian Clang 14.0.6 + 宿主机 Clang 23.1.3）零 `-E2BIG` 加载全部 22 个 BPF 程序，且 `on_go_x509_parse_cert` 及全部新 DER 子程序 `< 5,000` insns | 全部 22/22 程序 `rc=0` 加载成功：`on_go_x509_parse_cert`（含 4 个全局 DER 子程序）实测 `1,955` insns（WSL2 Clang 14.0.0）/ `1,778` insns（EL9 容器 Clang 14.0.6）/ `1,756` insns（EL9 宿主机 Clang 23.1.3），全程序峰值 `<= 4,377` insns；52/52 单测 + `cargo fmt --check` + `clippy -D warnings` + `verify_security_gates.py` 全绿 | [x] |
| **2. 非特权容器 Seccomp 与活体 `scan` 实测** | 原生未修改 `Dockerfile`（Clang 14.0.6）构建容器镜像，以最小非特权能力集验证步骤 A（默认 seccomp）与步骤 B（`--security-opt seccomp=unconfined`，无 `--privileged`/无 `CAP_SYS_ADMIN`）活体抓包 + 裁剪 Go 1.24 测试 | 步骤 A 确认 Podman 5.8.5 默认 seccomp 放行 `bpf()` 但拦截 `perf_event_open()` 返回 `-EPERM`（0 uprobe）；步骤 B 全量挂载 4 目标，`/healthz` `200 ok`，`/metrics` `drops(l1=0,l2=0)`、`fail_closed=0`，实时捕获 OpenSSL 3.5 / `curl` 与裁剪 Go 1.24.13（`-ldflags="-s -w"`）`X25519MLKEM768` (`0x11EC`) + `GoX509` 叶子证书零崩溃零根 CA 污染；`helm lint`/`helm template` 全绿 | [x] |
| **3. 零明文与边界回归** | `0x17` 应用载荷零泄露、TCP `MSG_TRUNC (0x20)` fail-closed、mid-stream 与非法第 6 字节不误采样、失败 `udp_sendmsg` 不发事件 | 双内核实测 `SECRET_0X17_*` 零泄露、`MIDSTREAM_FALSE_POSITIVES=0`、`fail_closed=1`、`drops(l1=0,l2=0)` | [x] |
| **4. 云端多轮基准与 Top-50 实测** | 5 轮交替 A/B 基准（`bulk >= 5s`）+ Top 50 官方容器镜像实扫 + 多架构 Dockerfile `podman build` | 详见 [bench/results_el9.json](../bench/results_el9.json) 与 [reports/TOP50_CONTAINER_PQC_SC081_REPORT.md](../reports/TOP50_CONTAINER_PQC_SC081_REPORT.md)；`podman build` 产出 `89.3 MB` 镜像并验证 `--version` 输出 `tls-xray 0.3.0` | [x] |
