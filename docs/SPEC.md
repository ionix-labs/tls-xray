# Phase-0 项目规格与减法门控（tls-xray）

> **项目定位**：零明文抓取的云原生运行时 TLS、SC-081 短证书与后量子密码（PQC）eBPF 只读可观测引擎  
> **架构详述**：见 [ARCHITECTURE_ADR.md](ARCHITECTURE_ADR.md)  
> **门控结论**：`NARROW → PASS`（已砍掉引擎 B 透明代理与首批 Go uprobe，聚焦引擎 A 单二进制只读探针）

---

## 1. 减法与边界锁定

- **保留（MVP v0.1 必做）**：
  1. Layer 1：`fentry/tcp_sendmsg` + `fentry/fexit tcp_recvmsg` + `BPF_MAP_TYPE_SK_STORAGE` + `RingBuf`（仅采 `ContentType 0x16` <= 4KB，解决 ML-KEM 跨包分片与进程归因）。
  2. Layer 2：`SSL_do_handshake`/`SSL_connect`/`SSL_accept`（`BPF_MAP_TYPE_TASK_STORAGE`）门控 `d2i_X509`/`d2i_X509_AUX` + `X509_verify_cert`（零内部结构体偏移、零明文）。
  3. Rust 用户态解析：`ClientHello`/`ServerHello`/HRR/RFC 10024（`0x11EC`/`0x11EB`/`0x11ED`）+ `x509-parser`（RSA/ECDSA/ML-DSA + CA/B SC-081 有效性）+ 终端彩色表格 + CycloneDX 1.6/1.7 CBOM JSON。
- **砍掉（MVP 阶段严禁范围蔓延）**：
  - 引擎 B（透明 PQC 升级代理 / TPROXY / `sockmap`）。
  - 首批 Go `crypto/tls` 内部结构体 uprobe（留待 v0.2 用 `crypto/x509.ParseCertificate` DER 边界方案扩展）。
  - 任何触碰 `SSL_read`/`SSL_write` 明文缓冲区的代码。

---

## 2. Phase-0 云端 Linux 测试机实证检查单（正式铺开业务代码前必须打勾）

> **安全运维提醒**：严禁在已有生产业务的服务器节点（如 `sv-arb-01` / `gcp-swiss-01` / `gcp-tokyo-01` / `sh-speaker-01`）上调试未验证的 eBPF 探针；请单独准备一台可随时重建的云端 Linux 6.x 测试机并登记至个人大脑 `resources/inventory/servers.md`。

| 核验项 | 目标验收断言 | 实测结果 | 状态 |
| :--- | :--- | :--- | :---: |
| **1. 云端 Linux 测试环境** | Linux 6.1/6.8+、`CONFIG_DEBUG_INFO_BTF=y`（`/sys/kernel/btf/vmlinux` 存在）、安装 `clang`/`llvm`/`bpftool`/Rust 工具链 | 待核验 | [ ] |
| **2. ML-KEM 跨包实测** | 本地 `curl`/OpenSSL 3.5 访问支持 `X25519MLKEM768` 端点，`fentry/tcp_sendmsg` 完整拿到 >1500B ClientHello 并检出 `0x11EC` | 待核验 | [ ] |
| **3. `d2i_X509` DER 捕获** | `SSL_do_handshake` 门控下 `d2i_X509` 成功吐出有效 ASN.1 DER，Rust `x509-parser` 正确解出 Subject/PubKey/NotAfter | 待核验 | [ ] |
| **4. 热路径零干扰验证** | 非 TLS 连接及 `0x17` Application Data 触发 `SK_STORAGE` `done=1` 快速短接，RingBuf 零无关事件 | 待核验 | [ ] |
