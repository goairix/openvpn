# Changelog

All notable changes to **GoAirix OpenVPN** are documented in this file.

## [v1.3.0] - 2026-12-27

**GoAirix OpenVPN v1.3.0** 将平台从企业零信任 VPN 边界拓展为 **统一边缘网络入口 + 轻量级 SD-WAN 智能组网平台**，新增端口 443 透明多路复用、出向 443 反向内网穿透、托管零信任正向代理，以及基于 WireGuard 加密骨干的多出口策略路由（PBR）与链路 SLA 质量探测和自动故障切换。

### 新增核心能力

- **统一边缘入口与反向穿透（M9）**
  - **443 端口 TLS SNI 透明多路复用**：纯 Go 零解密读取 `ClientHello`（SNI/ALPN），单 443 端口同时承载控制面/ZTNA、WSTunnel、OpenVPN TCP 及内网 L4 TLS 透传；内置启动参数自动探测与部署形态锁定（`-enable-sni-mux` 单机统一 vs `--edge-listen` 多网关边缘）、来源 CIDR 白名单、并发上限、SSRF 防护与在线 SNI 试算。
  - **出向 443 反向穿透连接器（`openvpn-sync connector` / `forward`）**：无公网 IP / 封禁 UDP / 禁装 TUN 的隔离内网节点仅需发起单条出向 HTTPS/WSS 443 加密长连接，即可复用发布 L7 HTTP(S) 与 L4 TCP/UDP 内网服务；默认强制零信任鉴权，受控公开模式需叠加全局 `AllowPublicTunnels` 熔断开关、来源白名单、每 IP 限流与过期时间。
  - **托管零信任正向代理（HTTP CONNECT / SOCKS5）**：供 `curl` / `git` / IDE / CI Runner 按个人同步令牌（`gax_me_*`）或服务账号令牌（`gax_sa_*`）免装网卡使用；先鉴权后解析单次 DNS（防 DNS 重绑定与 RFC 1918 / 云元数据私网逃逸），并记录完整边缘访问审计日志。
- **轻量级 SD-WAN 与智能分流（M10）**
  - **多网关 WireGuard 加密全互联骨干（`wg-mesh`）**：自动化密钥分发、跨区域全互联/Hub-Spoke 拓扑编排与内核接口生命周期管理。
  - **多出口池与动态策略路由（PBR）**：按目标 CIDR、域名后缀、GeoIP 国家/地区或特定源用户/部门将流量精准分流至直连、指定区域出口网关或隧道；支持 DNS 回答自动注入内核 `nftables` 动态集合、规则优先级、回退策略与在线路径模拟。
  - **链路 SLA 主动探测与迟滞自动切流**：网关侧持续采集 RTT、抖动与丢包指标，按迟滞窗口自动触发主备出口故障切换与平滑回切，并支持管理员人工切流与事件审计。
- **数据层、客户端自更新、AI 运维与文档**
  - **CLI 与 Skill 联动自更新机制（`openvpn-sync upgrade`）**：新增 `openvpn-sync upgrade`（支持 `-check`、`-version`、`-mirror`、`-from-server`、`-with-skill` / `-skill-only`），强制下载校验 `SHA256SUMS.txt` 后原子替换当前二进制并联动同步 `skills/vpn-ops/SKILL.md`；控制面在所有 `/api/` 响应附带 `X-GoAirix-Version` 并支持 `-client-releases-dir` 内网镜像分发（`/api/client-releases`），CLI/MCP 与管理端连接器列表自动提示版本漂移。
  - SQLite / PostgreSQL 新增幂等迁移脚本 `011`–`012`，覆盖边缘入口、连接器、穿透服务、托管代理、访问日志与 SD-WAN 骨干/出口/PBR/SLA 指标表。
  - `openvpn-sync mcp` 新增边缘访问日志查询工具 `vpn_query_edge_access_logs`（只读工具集扩充至 16 个，运维写模式 19 个），并同步更新 `skills/vpn-ops/SKILL.md` 新增边缘穿透排查与 SD-WAN 分流/SLA 排障 SOP。
  - 站内 Wiki 与 `README.md` 新增「边缘入口与反向穿透」「SD-WAN 与智能分流」完整运维专题、核心痛点对比定位及案例 7–8 实战组网图解。

## [v1.2.2] - 2026-12-26

**GoAirix OpenVPN v1.2.2** 正式上线 **GHCR 官方多架构 Docker 镜像（`ghcr.io/goairix/openvpn`，支持 `linux/amd64` 与 `linux/arm64`）** 自动构建与发布，Docker 部署用户可直接 `docker compose pull` 开箱即用，无需在服务器本地编译。

### 新增特性与构建优化

- **GHCR 多架构容器镜像自动发布（`ghcr.io/goairix/openvpn`）**
  - GitHub Actions 发版流水线新增 `build-docker` 阶段，推送版本标签时自动构建并推送 `linux/amd64` 与 `linux/arm64` 双架构镜像（自动打标 `v1.2.2`、`1.2.2`、`1.2` 与 `latest`，预发布标签不覆盖 `latest`）。
  - `deploy/docker/Dockerfile` 升级为 `FROM --platform=$BUILDPLATFORM` 原生交叉编译（Node.js 22 + Go 1.26），大幅提升跨架构构建速度，并补充完整 OCI 镜像标签（`description`、`revision`、`created`）。
  - `deploy/docker/compose.yaml` 与 `.env.example` 默认切换为官方预构建镜像 `${IMAGE_NAME:-ghcr.io/goairix/openvpn}:${IMAGE_TAG:-latest}`，同时保留 `build` 配置兼容本地源码自建。

### 文档更新

- 同步更新 [Docker Compose 部署指南](deploy/docker/README.md)、[README.md](README.md) 与管理端内置 Wiki，全面切换为 `docker compose pull && docker compose up -d --wait` 官方镜像流程，并清晰区分 `docker compose down` 与会清空数据卷的 `docker compose down -v`。

## [v1.2.1] - 2026-12-26

**GoAirix OpenVPN v1.2.1** 为 `v1.2.0` 的体验与可观测性补丁版本，修复 AI 巡检发现的两处后端状态展示缺陷，并优化 API 令牌签发弹窗与内置 Wiki 提示框视觉体验。

### 问题修复

- **WireGuard 接入节点在线状态判定（`GET /api/sites`）**：修复 `RuntimeService.SitesStatus` 未按 WireGuard 近期握手时间（3 分钟内）设置 `Online` 字段的问题，消除多协议监控与 AI 巡检（`vpn_security_posture_report`）对在线 WireGuard 节点的误报。
- **非超管 / Service Account 运行概览策略版本显示（`GET /api/overview`）**：修复 `parsePolicySummary` 仅断言完整 `PolicyStatus` 结构体导致普通管理员与只读 Service Account 令牌读取到 `Policy.ActiveVersion = 0`（展示为 `已生效 v0`）的问题。

### 界面优化

- **「请立即保存 API 令牌」弹窗重构**：消除多行提示词逐行灰色行内边框与顶部截断问题，改用整块圆角 `<pre>` 代码卡片，新增「一键接入 AI 工具（推荐）」与「API 调用示例 (curl)」双 Tab，并在顶部提供醒目的「一键复制提示词」主按钮与「复制令牌」状态反馈。
- **内置文档 Wiki 提示框与跳转链接优化**：修复圆角 `.wiki-callout` 单侧边框产生弧形红线的视觉瑕疵（改为 `::before` 笔直 4px 色条 + 淡色边框），并将跨文章跳转按钮改为简洁的下划线链接样式。

## [v1.2.0] - 2026-12-26

**GoAirix OpenVPN v1.2.0** 推出原生 **AI 运维治理体系** 与 **GitHub Actions 全平台自动化发布流水线**，构建“服务端只读令牌护栏 + 纯 Go 内置 MCP Server（`openvpn-sync mcp`）+ 标准 `vpn-ops` 运维 Skill + 一键复制给 AI 自动接入”四位一体能力，支持零门槛对接 **Antigravity、Codex、WorkBuddy、Claude Code、Claude Desktop、Cursor** 等主流 AI 工具，并同步新增独立边缘网关轻量包（`goairix-openvpn-gateway`）。

### 新增特性

- **Service Account 令牌「只读模式（ReadOnly）」安全护栏**
  - 为 `gax_sa_*` Service Account API 令牌新增 `ReadOnly` 模式（SQLite `PRAGMA table_info` 幂等补列 + PostgreSQL 迁移 `010_api_token_readonly.sql`，存量令牌平滑兼容）。
  - 服务端 Bearer 中间件对只读令牌物理拦截所有写请求（`POST`/`PUT`/`PATCH`/`DELETE`），仅放行已授权模块的 `GET`/`HEAD` 及无副作用模拟接口（`POST /api/policy/simulate`、`POST /api/config/preview`）。
  - 管理端「安全与告警 → API 令牌与 OpenAPI」签发弹窗默认开启「只读模式」，签发成功后自动生成填入当前域名与令牌的 **「一键复制给 AI 自动接入提示词」**，粘贴给 AI 工具即可自动下载校验 `openvpn-sync`、以 `0600` 保存令牌、注册 MCP 并安装 `vpn-ops` Skill。
- **纯 Go 内置 MCP Server（`openvpn-sync mcp`）**
  - 在零外部依赖的跨平台 `openvpn-sync` CLI 中内置 stdio JSON-RPC 2.0 MCP Server（支持协议 `2024-11-05` / `2025-03-26` / `2025-06-18`）。
  - 默认只读暴露 **12 个高语义运维诊断工具**：复合连通性根因排障（`vpn_diagnose_access`）、每日安全与健康巡检（`vpn_security_posture_report`）、策略模拟、运行概览、网关自检、OpenVPN/WireGuard 实时会话、NFLOG 流日志、私有 DNS 日志、安全异常、审计流水、接入节点与 HA 状态、资源与 ZTNA 清单。
  - 可选 `-allow-write` 参数暴露 **3 个受控写工具**（`vpn_resolve_anomaly`、`vpn_refresh_fqdn`、`vpn_decide_access_request`），仍受服务端非只读令牌、模块 RBAC 与 `sa:<id>` 审计三重约束；高危接口（私钥/配置导出、删账号/删资源、超管配置）永不暴露。
- **内置标准 Agent Skill（`skills/vpn-ops/SKILL.md`）**
  - 固化连通性逐层排查 SOP、每日安全巡检报告模板、行为异常研判、JIT 临时权限风险评估及零信任安全红线，随每个发布包一并交付。
- **GitHub Actions 全平台自动化发布流水线（`.github/workflows/release.yml`）**
  - 推送 `v*` 标签自动执行 Go vet/race/全量单测与前端 lint/build 门禁，并行构建并发布：
    - Linux 服务端完整合包：`goairix-openvpn-<tag>-linux-{amd64,arm64}.tar.gz`
    - Linux 独立边缘网关包（仅 `openvpn-gateway`）：`goairix-openvpn-gateway-<tag>-linux-{amd64,arm64}.tar.gz`
    - 6 平台独立客户端 CLI / MCP 包：`openvpn-sync-<tag>-{darwin,linux,windows}-{amd64,arm64}.{tar.gz,zip}`
  - 自动生成统一 `SHA256SUMS.txt`、自动提取 `CHANGELOG.md` 版本说明并支持 `workflow_dispatch` 干跑验证（`dry_run`）。

### 文档完善

- 新增 [AI 运维治理与 MCP / Skill 接入指南](docs/operations/ai-governance.md)，覆盖一键自动接入与 Antigravity / Codex / WorkBuddy / Claude / Cursor 分步手动配置。
- 同步更新 [部署运维手册](docs/operations/deployment.md)、[README.md](README.md) 及管理端内置 Wiki，补齐 GitHub Releases 预编译服务端包与多网关集群「仅安装独立边缘网关（`goairix-openvpn-gateway`）」安装步骤。

## [v1.1.0] - 2026-12-26

**GoAirix OpenVPN v1.1.0** 聚焦生产运维可观测性、ZTNA 复杂前端兼容与全链路安全性能加固，新增超级管理员服务日志查看器（支持 systemd `journald` 与 Docker 容器双模式）、深度安全加固、ZTNA 共享连接池与子路径/SSR 增强，并大幅充实了内置技术与运维 Wiki 文档。

### 新增特性

- **超级管理员「服务日志」查看与导出（systemd + Docker 双模式）**
  - 新增「运行监控 → 服务日志」页面及 `GET /api/service-logs`、`GET /api/service-logs/download` 接口（严格限制超级管理员 RBAC 访问）。
  - 针对 `openvpn-admin` 非特权运行无权读 `journald` 的边界，由 `openvpn-gateway` 通过 Unix Socket 提供固定 4 服务白名单（`openvpn-admin`、`openvpn-gateway`、`openvpn-managed`、`strongswan`）结构化日志桥接，零 Shell 拼接，内置私钥、Bearer Token、`gax_*` 令牌与 URL 凭据自动脱敏。
  - **Docker 部署原生支持**：在不挂载 `/var/run/docker.sock` 的前提下，`openvpn-admin` 与 `openvpn-gateway` 采用进程内 1000 行环形缓冲，`openvpn` 与 `charon` 采用 `tmpfs` 有界滚动日志（`2MB`）并同步输出至容器 `stdout`，同时兼顾 Web 查看与 `docker compose logs`。
  - 支持时间范围（15m/1h/6h/24h/7d/不限）、行数（100–1000）、级别筛选（ERROR/WARN+/全部）、关键词高亮、5 秒自动刷新、一键复制与 `.log` 下载。
- **ZTNA 子路径代理增强（面向 Next.js / SPA / 现代前端）**
  - 新增 HTTP `Link` 预加载头、`Refresh`、`Content-Location` 及 HTML `srcset`/`imagesrcset`/`poster` 子路径自动重写，修复 Next.js App Router 字体预加载 404 问题。
  - 前端运行时 shim 补充 `TURBOPACK_CHUNK_BASE_PATH`、`history.pushState`/`replaceState`、`EventSource`（SSE）与 `navigator.sendBeacon` 拦截。

### 安全与性能加固

- **IPsec/IKEv2 配置防注入校验**：在 `IPsecConfig.Validate()` 中为写入 `swanctl.conf` 的 `ServerID` 与 `DNSDomains` 增加严格字符白名单校验，防止换行与花括号指令注入。
- **平台 HTTP 安全响应头**：为管理端与个人门户统一添加 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: strict-origin-when-cross-origin` 及 HTTPS 下的 `Strict-Transport-Security`（不干扰 ZTNA 反代上游）。
- **ZTNA 反向代理共享连接池与超时优化**：将每请求新建 `http.Transport` 改为双共享连接池（`secureTransport`/`insecureTransport`），消除高频 TLS 握手与连接/goroutine 滞留；补齐 `SetXForwarded()` 透传真实协议与主机，并对已鉴权 ZTNA 长连接/WebSocket（如 PVE noVNC）与备份下载解除 60s 写超时。
- **私有 DNS 代理并发限流**：`dnsproxy` UDP 监听增加 `256` 并发信号量上限，防止突发 DNS 洪泛耗尽 goroutine 与 UDP 套接字。
- **代理头与下载头加固**：收紧 ZTNA `isHTTPSRequest` 仅采信来自 `trustedProxies` 的 `X-Forwarded-Proto`；规范化备份下载 `Content-Disposition` 文件名转义。
- **HTTPS 扫描器日志降噪**：过滤公网端口扫描器触发的无害旧版 TLS/弱套件/`EOF`/`connection reset by peer` 握手噪音（保留真实服务端与证书错误），并将历史残留握手记录归类为 `INF`。

### 文档与界面体验优化

- **实战组网案例六**：新增家庭/小型办公室无公网 IP 全内网远程访问实战指南（对比 PVE Debian LXC、独立 Linux 主机与 Windows 仅本机/三层转发三种方案，附拓扑图与 ZTNA 联动）。
- **Let's Encrypt 免费泛域名 TLS 证书指南**：在「私有 DNS 与 ZTNA」文档新增 `acme.sh` + DNS-01（阿里云 / 腾讯云 DNSPod / Cloudflare）免费泛域名证书部署与自动续签完整手册，明确说明通配符需同签主域 SAN 与非特权权限重载。
- **网关集群边界澄清**：在文档与「集群与灾备」管理页补充「网关集群 vs 接入节点」对比说明与单机免配置提示。
- **界面打磨**：消除「网关运行态自检」弹窗重复嵌套卡片、改为 2 列防折行布局并新增「重新检测」按钮；重新生成真透明无白边多尺寸 RGBA `favicon.ico` 与 `favicon.svg`；区分概览页「主机运行时长」与「服务运行时长」标签；修复变更操作后的前端状态即时刷新。

## [v1.0.0] - 2026-12-25 (General Availability)

**GoAirix OpenVPN v1.0.0 GA** 是首个正式生产可用版本，提供集 **OpenVPN 2.6**、**WireGuard**、**原生 IPsec / IKEv2** 与 **无客户端 ZTNA 浏览器应用网关** 于一体的企业级零信任 VPN 与内网访问控制平台。

### 核心特性

- **三协议与 IPv4/IPv6 全栈双栈数据面**
  - **OpenVPN Community 2.6**：客户端证书强绑定、`tls-crypt-v2` 抗扫描加固、多备用接入点弱网回退、配置差异预览与失败自动回滚。
  - **WireGuard**：账号独立多设备密钥对、浏览器本地零落盘扫码、Per-Peer 抗量子预共享密钥（PQ-PSK）一键轮换、WireGuard-over-TLS（WSS 443）抗封锁封装、重叠网段独立 `ip netns` + 唯一预约 UDP 端口（`52000–52199`）1:1 地址映射。
  - **原生 IPsec / IKEv2**：基于 strongSwan `charon`/`swanctl` 与 Linux `xfrm-vpn` 接口，一键导出 Apple `.mobileconfig` 与 Windows PowerShell 免客户端分流配置。
  - **Linux `table inet` 默认拒绝防火墙**：正向与回包双向逐包授权核验，策略原子生效后毫秒级拦截存量 TCP/UDP 连接，撤权失步自动隔离失步设备，并支持按用户双向 QoS 限速（`nftables` + `tc` HTB/`fq_codel`）。
- **无客户端 ZTNA 应用网关与私有 DNS 代理**
  - 支持 `/ztna/<app-id>/...` 子路径（含自动子路径重写）及独立子域名 `PublicHost` SSO 路由发布内网 HTTP/HTTPS/WebSocket 应用，实时复用资源授权、TTL、条件访问与 Step-Up 重认证，自动剥离平台会话 Cookie 并内置反 SSRF 与 `X-ZTNA-User` 身份头注入。
  - 内置纯 Go RFC 1035 私有 DNS 代理（隧道口 `:53` 权限感知 Split-Horizon，未授权私域返回 `NXDOMAIN`）与动态 FQDN 域名资源（防 DNS Rebinding + 优雅保留期）。
- **零信任访问治理**
  - 资源支持多 IPv4/IPv6 CIDR、动态 FQDN、L4 TCP/UDP 端口段与资源级 ICMPv4/ICMPv6 开关；支持用户、递归多级部门、目录组与资源组并集授权。
  - 内置访问模板、限时授权（Grant TTL，5 秒自动回收）、条件访问（时区时间窗 / 来源 CIDR / 离线 GeoIP）、JIT 临时权限自助申请审批（防自批）、高敏资源 Step-Up 重认证、定期权限复核（Access Review）与只读策略模拟器。
- **企业身份集成与认证安全**
  - 支持本地账号、LDAP/LDAPS/StartTLS、飞书 / 企业微信 / 钉钉云目录定时同步与标准 SCIM 2.0（RFC 7643/7644）自动供号。
  - 支持 OIDC 单点登录（PKCE + JWKS）、TOTP 2FA（含强制管理员 2FA）、WebAuthn Passkeys（FIDO2 无密码登录）、双 Realm 持久化会话、防爆破双维限流与 AES-256-GCM 静态加密主密钥。
- **运行概览、可观测、多网关集群与加密灾备**
  - 全新管理端「运行概览」首页，支持自动探测部署模式（Kubernetes / Docker / Podman / systemd / 二进制）并在容器模式下自动通过 `gateway.sock` `/net-metrics` 采集展示网关侧真实网卡与流量。
  - 内置公开免鉴权三栏式技术与运维 Wiki 文档中心（`/docs`），包含原理图、外部中间件对接手册、对端应用实操配置与 5 大实战组网案例。
  - 支持多网关 TLS 1.3 mTLS 集群并发策略扇出、接入节点主备高可用（Site HA）、受控出口节点（Exit Node）与站点互联（Site-to-Site）。
  - 支持 NFLOG 零载荷连接级流量审计、异常行为检测与自动熔断隔离、Prometheus `/metrics`、Syslog RFC 5424/5425 SIEM、Webhook 告警、Argon2id + AES-256-GCM 端到端加密备份（本地 & S3/MinIO/R2/OSS）与 `openvpn-admin restore` 离线恢复。
  - 提供零依赖跨平台 `openvpn-sync` CLI（`sync` / `status` / `probe` / `tunnel` / `check` / `version`）与 OpenAPI 3.1.0（`/api/openapi.json`）。
- **稳定性与架构**
  - 后端 4 层 DDD + `google/wire` 静态装配（`internal/arch_test.go` 边界守护）；SQLite 默认启用 WAL 模式与并发安全连接器，PostgreSQL 支持迁移 `001`–`009`。
  - 统一 `Makefile` 与 Docker 构建元数据注入（默认版本 `1.0.0`），`openvpn-admin`、`openvpn-gateway`、`openvpn-sync` 均支持 `version` 子命令。
