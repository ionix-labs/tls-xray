# AGENTS.md — tls-xray 项目协作宪法

> **项目目标**：零明文抓取的云原生运行时 TLS、SC-081 短证书与后量子密码(PQC) eBPF 只读可观测引擎（libbpf-rs + CO-RE C + Rust，聚焦引擎 A 单二进制探针与 CycloneDX CBOM）
> **四维画像**：`domains=['common']` | `layers=['architecture', 'backend', 'devops', 'testing']` | `langs=['rust']` | **大脑母库**：`<BRAIN_ROOT>`

## 1. 开工前强制门控（Skeptical & Phase-0 Gate）

1. 编码前先调用 **`$skeptical-gate`** 并填写 [docs/SPEC.md](docs/SPEC.md)，确认减法与一手证伪已通过后再铺开主体代码。
2. 临时探索脚本与实验数据一律放入 `scratch/`（已 `.gitignore` 隔离），禁止污染核心代码区。
3. 严禁保存私钥、Token 或任何登录密码（本仓库已挂载 L4 `pre-commit` 拦截钩子）；如部署云端长期后台服务，可直接将服务器 IP/服务信息登记至个人大脑 `resources/inventory/servers.md`。

## 2. 已分配高频犯错防线（Mistakes Watchlist）

- **`MISTAKE-010` (L4) 在存量红海赏金池中挖掘 1-Hop AI 显眼单文件洞导致高频撞车**：在上线超 30 天老池、头部 $0 押金高流量池（公开 GitHub 零命中对私密 triage 队列盲视）或专职内部团队硬件钱包上审计 >72h 存量代码或 1-Hop AI 显眼洞，导致极高有效撞车率（含 2026-12-09 Polygon #105408 撞 #103025、#105410 撞 #103935）；已升级至 strict_collision_audit.py L4 确定性硬拦截。
- **`MISTAKE-011` (L3) 重编译前漏验默认入口全跳可达性与 Open PR Diff 洪流，及单看 HEAD 漏标正式版行号偏移**：在 EF BBP 核心客户端/编译器审计中，仅凭关键词检索评估撞车率或未逐跳核验默认网络入口前置拦截即投入重编译，易落入活跃研究员 PR 洪流造成无效构建与高撞车风险；同时仅核验 HEAD 易遗漏最新官方稳定发行 Tag 及外围文件行号偏移。
- **`MISTAKE-004` (L4) 代码注释、维基文档或记忆文件中残留明文密码与密钥凭据**：在脚本注释、示例夹具或记忆文件中遗留 SSH/Wi-Fi/数据库明文密码、API 密钥或外部凭据文件路径。

## 3. 关联领域规范与历史相似项目

- **全栈零信任防白嫖与生产后台运维规范**：`<BRAIN_ROOT>/knowledge/domains/web-app/backend/zero-trust-and-service-ops.md`
- **量化策略反回测幻觉与防过拟合工程规范**：`<BRAIN_ROOT>/knowledge/domains/quant/anti-illusion-and-overfit.md`
- **Web3 链上套利与真伪池底层验证铁律**：`<BRAIN_ROOT>/knowledge/domains/web3/onchain-arbitrage-verification.md`
- **个人高杠杆 AI 协作与红队批判准则**：`<BRAIN_ROOT>/knowledge/domains/common/ai-skeptical-collaboration.md`

## 4. 已挂载大脑自研 Skills（全 Agent 通用）

- 本项目已从个人大脑 `skills/` 母库自动链接（`.agents/skills/` & `.claude/skills/`）：`skeptical-gate`, `resource-ledger`
