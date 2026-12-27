# GoAirix OpenVPN

**企业级零信任 VPN 与内网访问控制平台** — 基于 Go（4 层 DDD）与 React 19 构建，统一纳管 **OpenVPN**、**WireGuard**、**原生 IPsec / IKEv2** 与 **无客户端 ZTNA 浏览器应用网关**，提供 IPv4/IPv6 双栈数据面、多源企业身份集成、精细化零信任访问治理、主机与网关实时运行概览、多网关集群高可用及加密灾备。

> 当前版本：**v1.3.0** · 控制面 Go 1.26 / React 19 + Ant Design 6 · 数据面 Linux `nftables`（`table inet` 默认拒绝）

[核心能力](#核心能力) · [系统架构](#系统架构) · [快速开始](#快速开始) · [界面预览](#界面预览) · [文档索引](#文档索引) · [开发与构建](#开发与构建)

---

## 核心能力

> **为什么不止于传统 VPN？** 传统 VPN 解决的是「人连进内网」；本平台在此之上进一步补齐了两块企业高频网络痛点：
> - **统一边缘入口**：解决无公网 IP、禁入站与 UDP、终端禁装 VPN 客户端、单一 TCP 443 端口复用、临时外放风险高以及 CLI/CI 需轻量受控代理的“接入最后一公里”难题；
> - **轻量级 SD-WAN**：解决多地域网关各自为战需频繁换配置、全局出口一刀切绕路且易危及内网隔离、以及跨境/多线出口劣化靠人工救火的“流量调度与高可用”难题。

### 1. 多协议接入与下一代网络数据面

| 能力域 | 说明 |
| --- | --- |
| **OpenVPN Community 2.6** | 客户端证书鉴权、`tls-crypt-v2` 抗扫描加固、多 `remote` 弱网自动回退、分流路由与可选 Split DNS |
| **WireGuard** | 账号独立密钥对、**Per-Peer 抗量子预共享密钥（PQ-PSK）一键轮换**、**WireGuard-over-TLS 443 WebSocket 抗封锁中继**、重叠网段独立 `netns` 地址映射 |
| **原生 IPsec / IKEv2** | 基于 Linux `xfrm-vpn` + strongSwan `swanctl`，一键导出 **Apple `.mobileconfig`** 与 **Windows PowerShell** 免客户端分流配置 |
| **IPv4 / IPv6 全栈双栈** | 三协议共用账号与资源授权，支持 IPv4/IPv6 隧道地址池、路由下发与 `table inet` 双向逐包访问控制 |
| **网关内置私有 DNS 代理** | 纯 Go RFC 1035 DNS 引擎监听隧道口 `:53`，按当前账号授权执行 **Split-Horizon 过滤**（未授权私有域名返回 `NXDOMAIN`）并记录 DNS 审计日志 |
| **精细路由与网络控制** | 支持**资源级 ICMPv4 / ICMPv6（Ping）开关**、**受控出口节点（Exit Node，严格屏蔽 RFC 1918/ULA 私网绕过）**、**受控 Site-to-Site 站点互联**及按设备/用户 **QoS 带宽限速**（`tc` HTB + `nftables`，接入节点豁免） |
| **统一边缘入口与反向穿透** | 支持**端口 443 TLS SNI 透明零解密复用**（`-enable-sni-mux` / `--edge-listen`）、无公网 IP **出向 443 反向连接器（`openvpn-sync connector` / `forward`）**（支持零信任 L7/L4 与带全局熔断开关、来源白名单、限流及过期的受控公开模式）以及**托管零信任 HTTP CONNECT / SOCKS5 代理**（防私网逃逸与反 SSRF） |
| **轻量级 SD-WAN 与智能分流** | 支持多网关 **`wg-mesh` 加密骨干网**（`0600` 本地 X25519 密钥与默认拒绝隔离）、**命名多出口（唯一 `fwmark` + Linux 路由表 `101–249`）**、**DNS→`nftables` 动态超时集合智能分流（PBR，严格私网零逃逸保护）**及 **`linkprobe` 主动探测 + 迟滞防抖 SLA 自动容灾回切** |

### 2. 无客户端 ZTNA 与零信任访问治理

- **无客户端 ZTNA 应用网关**：通过 `/ztna/<app-id>/...` 发布内网 Web / 仪表盘 / WebSSH 应用，原生支持 HTTP/HTTPS 与 WebSocket 透传；每次请求实时校验资源授权、TTL、条件策略与 Step-Up 二次验证，自动剥离平台会话 Cookie 并内置反 SSRF 防护。
- **精细资源模型**：单个资源支持多 IPv4/IPv6 CIDR、**动态 FQDN 域名（A/AAAA 定时解析）**及 L4 TCP/UDP 端口段与 ICMP 控制；支持按用户、多级部门（自动覆盖下级部门）与目录组授权，并可编排**资源组与访问模板**。
- **条件访问与闭环治理**：支持时间窗、来源 CIDR 与零外网离线 **GeoIP 国家/地区限制**；内置 **JIT 临时权限自助申请与审批**、**敏感资源 Step-Up 重认证**、**定期权限复核（Access Review）**与只读**策略模拟器**。
- **即时在线撤权**：数据面同时校验正向流量与回包，策略经网关原子确认后立即拦截已有 TCP/UDP 连接后续报文，且不影响同一会话对其他已授权资源的访问。

### 3. 企业身份认证与目录生态

- **多源身份目录**：本地账号可完全独立运行；支持 **LDAP / LDAPS / StartTLS** 组织同步，以及 **飞书 / 企业微信 / 钉钉** 云目录定时同步（按来源实例与外部稳定 ID 隔离，保护本地账号与管理员权限）。
- **SCIM 2.0 自动供号**：内置标准 **RFC 7643 / 7644** 服务端（`/scim/v2/Users`、`/scim/v2/Groups`），支持 Okta / Entra ID / Keycloak 秒级推送入离职与改组撤权。
- **现代多因素与无密码认证**：支持 **OIDC 单点登录（PKCE + RS256/ES256）**、**TOTP 2FA**（可按策略强制管理员开启）及纯 Go **WebAuthn / Passkeys（FIDO2 无密码登录与硬件安全密钥）**。
- **最小权限与独立门户**：区分超级管理员、按模块细粒度授权的普通管理员与普通用户；管理端与个人门户使用独立登录会话（持久化于数据库，支持服务重启不掉线），普通管理员无法越权操作管理员账号。

### 4. 运行概览、数据面可观测与安全运营

- **运行概览仪表盘（管理端首页）**：
  - 实时展示 CPU、内存、磁盘、网络实时速率/累计/峰值、网络接口明细、平台服务健康状态与进程构建元信息（版本、Commit、构建时间、Go 版本、PID、CPU/内存/堆占用）；
  - 自动探测宿主机运行环境（`Kubernetes` / `Docker 容器` / `Podman 容器` / `二进制 · systemd` / `二进制部署`）；
  - 在 Docker / Kubernetes 分离容器部署下，自动通过 `gateway.sock`（只读 `/net-metrics`）采集并展示**网关侧真实网卡（`eth0`、`tun-vpn`、`wg-vpn`、`xfrm-vpn` 等）与 VPN 实时流量**（标注 `网关侧`）。
- **连接级流量审计与异常熔断**：基于 Linux `nftables` **NFLOG** 实现 L3/L4 聚合流量审计与 CSV 导出；内置异常行为检测（内网扫描、不可能旅行、非工作时段大流量）与自动隔离熔断。
- **可观测集成与 AI 运维治理**：
  - 最小模块权限 **Service Account API 令牌（`gax_sa_*`）**（支持服务端物理拦截写操作的 **`ReadOnly` 只读模式**）与 **OpenAPI 3.1.0（`/api/openapi.json`）**；
  - **纯 Go 内置 MCP Server（`openvpn-sync mcp`）与运维 Skill（[`skills/vpn-ops/SKILL.md`](skills/vpn-ops/SKILL.md)）**：默认只读提供 16 个高语义运维诊断工具（一键连通性根因排查 `vpn_diagnose_access`、安全健康巡检 `vpn_security_posture_report`、边缘连接器与 SNI/代理状态 `vpn_list_edge_connectors`、边缘访问审计 `vpn_query_edge_access_logs`、SD-WAN 链路 SLA 报告 `vpn_link_quality_report` 与多出口路由模拟 `vpn_simulate_egress_route` 等），可选 `-allow-write` 开启受控写操作，无缝接入 Antigravity / Codex / WorkBuddy / Claude / Cursor；
  - **RFC 5424 / 5425 Syslog SIEM 实时外发**（TLS/TCP/UDP）、Prometheus `/metrics` 与 Webhook 告警（飞书 / 钉钉 / 企微 / Slack / 通用 JSON）；
  - 零外部依赖跨平台 **`openvpn-sync` CLI**（macOS / Linux / Windows），支持个人同步令牌（`gax_me_*`）自动续签配置、多网关延迟与 MTU 测速（`probe`）、WG-over-TLS 443 本地抗封锁中继（`tunnel`）、出向 443 反向连接器守护（`connector`）、免 VPN 客户端 L4 端口转发（`forward`）、端到端连通性诊断（`check`）及 stdio MCP 服务（`mcp`）。

### 5. 多网关集群高可用与加密灾备

- **多网关集群**：支持本机受限 Unix Socket 与远程 **TLS 1.3 mTLS 网关节点**注册，多地域/主备网关组并发下发策略并逐台核验生效状态。
- **专用接入节点（Access Node）**：支持 OpenVPN 内网接入、WireGuard 隧道地址/内网直连/重叠网段 `netns` 地址映射，以及**接入节点主备 HA 自动切换**。
- **端到端加密灾备**：内置 **Argon2id + AES-256-GCM** 定时加密备份（`.ovpnbackup`，支持本地目录与 S3 / MinIO / R2 / OSS 异地归档）及 `openvpn-admin restore` 离线校验与恢复。

---

## 系统架构

```text
                        ┌──────────────────────────────────────────────┐
                        │   Web 管理端 (/admin) · 个人门户 (/) · ZTNA   │
                        │        React 19 + TypeScript + Ant Design 6  │
                        └──────────────────────┬───────────────────────┘
                                               │ HTTPS / TLS 热重载（同源 /api/、/scim/v2/、/ztna/）
                                               ▼
┌─────────────────────┐      ┌─────────────────────────────────────────┐      ┌──────────────────────────┐
│ openvpn-sync CLI    │─────▶│         openvpn-admin（非特权账号）        │─────▶│ SQLite (WAL) / PostgreSQL │
│ sync/probe/mcp      │      │ Go 1.26 · 4 层 DDD · Wire · RBAC/审计    │      │ 迁移 001–010 · 持久化会话 │
└─────────────────────┘      └────────────────────┬────────────────────┘      └──────────────────────────┘
                                                  │ 本机受限 Unix Socket / 远程 TLS 1.3 mTLS
                                                  ▼
                             ┌─────────────────────────────────────────┐
                             │       openvpn-gateway（网络管理权限）     │
                             │  策略原子发布 · 默认拒绝 · /net-metrics  │
                             └─────┬──────────┬──────────┬────────┬────┘
                                   │          │          │        │
                                   ▼          ▼          ▼        ▼
                              OpenVPN 2.6  WireGuard   IPsec   nftables (inet)
                              (tun-vpn)    (wg-vpn /  (xfrm)   tc QoS · NFLOG
                                            netns)             私有 DNS (:53)
```

| 组件 | 入口 / 路径 | 技术栈与职责 |
| --- | --- | --- |
| 管理服务 | `cmd/openvpn-admin` | Go 1.26（4 层 DDD + `google/wire`）；身份认证、零信任策略治理、多网关编排、ZTNA 代理、加密灾备与 SIEM/Webhook 外发，以普通系统账号运行 |
| 网关服务 | `cmd/openvpn-gateway` | 通过受限 Unix Socket 或 TLS 1.3 mTLS 接收结构化请求，托管 OpenVPN、WireGuard、IPsec/strongSwan、WSTunnel、私有 DNS 代理、`nftables`、`tc` QoS、NFLOG 与 `/net-metrics` |
| 客户端同步与 AI MCP CLI | `cmd/openvpn-sync` | 零外部依赖跨平台 CLI；提供 `sync`、`status`、`check`、`probe`、`tunnel`、`connector`、`forward`、`mcp`（stdio MCP Server）与 `version` 命令 |
| AI 运维治理 Skill | `skills/vpn-ops/SKILL.md` | 标准 Agent Skill；固化连通性排障 SOP、每日安全巡检、异常响应与人工审批红线 |
| Web 控制台 | `web/` | React 19、TypeScript、Vite、Ant Design 6；提供运行概览、边缘入口、SD-WAN 组网、管理控制台、系统文档百科与个人自助门户 |
| 数据存储 | `internal/infrastructure/persistence/` | SQLite（默认启用 WAL 模式与并发安全连接器）或 PostgreSQL（幂等迁移 `001`–`012`） |

默认部署基线为单台 Linux 网关（OpenVPN + 可选 WireGuard / IPsec），并支持按需横向扩展多台远程 mTLS 网关节点与主备接入节点组。

---

## 快速开始

### 方式一：Docker Compose（推荐全新 Linux 部署）

需要 Docker Engine、Compose v2，以及支持 TUN、WireGuard、`nftables`、network namespace（如需 IPsec 则需 `xfrm_interface`）的 Linux 内核。

```bash
cd deploy/docker
cp .env.example .env
mkdir -p secrets
chmod 700 secrets
```

启动前准备 3 项配置（完整说明见 [Docker Compose 部署指南](deploy/docker/README.md)）：

1. 在 `.env` 中将 `VPN_PUBLIC_HOST` 设为实际公网域名或 IPv4，并按需调整对外端口与数据库模式（默认 SQLite，可选内置或外部 PostgreSQL）。
2. 将初始超级管理员密码（至少 8 位）写入 `secrets/admin-password`（权限 `0600`）。
3. 将 HTTPS 完整证书链和私钥分别保存为 `secrets/tls.crt`、`secrets/tls.key`（权限 `0600`）；生产环境建议同时准备 16 字节以上的随机主密钥 `secrets/encryption-key`。

拉取官方多架构镜像（`ghcr.io/goairix/openvpn`，支持 `linux/amd64` 与 `linux/arm64`）并启动（如需本地源码自建，将 `docker compose pull` 换为 `docker compose build` 即可）：

```bash
docker compose config --quiet
docker compose pull
docker compose up -d --wait --wait-timeout 180
docker compose ps
```

默认对外端口：

| 用途 | 默认端口 | 说明 |
| --- | --- | --- |
| 个人门户、管理端与 ZTNA | TCP `443` | 对应 `.env` 中 `HTTPS_PORT` |
| OpenVPN | UDP `1194`（可选 TCP `1194`） | 对应 `OPENVPN_PORT` |
| WireGuard | UDP `51820` | 对应 `WIREGUARD_PORT` |
| WireGuard 地址映射节点 | UDP `52000–52199` | 仅启用重叠网段地址映射时需要 |
| 原生 IPsec / IKEv2 | UDP `500`、`4500` | 对应 `IPSEC_IKE_PORT` / `IPSEC_NATT_PORT` |

部署完成后访问（将 `vpn.example.com` 替换为实际域名）：

| 入口 | 地址 | 用途 |
| --- | --- | --- |
| 个人门户 | `https://vpn.example.com/` | 自助申请临时权限、查看授权资源、下载个人 VPN 配置 / ZTNA 入口 |
| 管理端 | `https://vpn.example.com/admin` | 运行概览、VPN/节点配置、账号授权、审计与集群运维 |

使用本地账号 `admin` 和初始密码登录管理端即可开始配置。**日常运维切勿执行 `docker compose down -v`**，以免删除业务与网关凭证数据卷。

### 方式二：Linux 二进制 / systemd 部署

直接从 [GitHub Releases](https://github.com/goairix/openvpn/releases) 下载对应预编译包，核对 `SHA256SUMS.txt` 后按 [编译、部署与日常运维手册](docs/operations/deployment.md) 安装启用（免装 Go/Node.js）：

- **单机完整服务端包**：`goairix-openvpn-<tag>-linux-{amd64,arm64}.tar.gz`（含 `openvpn-admin`、`openvpn-gateway`、`openvpn-sync`、Web 前端产物与全部 systemd 单元）
- **独立边缘网关包（仅 `openvpn-gateway`）**：`goairix-openvpn-gateway-<tag>-linux-{amd64,arm64}.tar.gz`（专用于多网关集群中的远程 TLS 1.3 mTLS 网关节点，无需部署控制面与 Web）
- **跨平台客户端 / AI MCP 包**：`openvpn-sync-<tag>-{darwin,linux,windows}-{amd64,arm64}.{tar.gz,zip}`（含 `skills/vpn-ops/SKILL.md`）

---

## 界面预览

以下截图均来自 **v1.0.0** 实际界面渲染，采用虚构企业运维演示数据，不包含任何真实环境信息。

### 运行概览

管理端首页直观呈现网关主机资源（CPU / 内存 / 磁盘 / 实时网络吞吐）、部署环境探测、`eth0` / `tun-vpn` / `wg-vpn` / `xfrm-vpn` 网络接口、各协议与治理模块健康状态及进程构建元信息。

![运行概览：主机资源、网络接口、服务状态与进程构建信息](docs/images/overview.jpg)

### 账号管理

统一管理本地、LDAP、飞书/企微/钉钉及 SCIM 2.0 企业目录账号，查看管理员角色、启用状态和在线情况，并直接维护资源授权。

![账号管理：本地与多源企业目录账号、管理员角色和连接状态](docs/images/user-management.jpg)

### 资源、授权与无客户端 ZTNA

按业务维度组织内网资源，支持多 IPv4/IPv6 CIDR、FQDN 动态域名、端口限制、ICMP 开关与 Step-Up 高敏标记；支持按用户、部门、目录组与资源组灵活授权，并支持无客户端 ZTNA Web 应用发布。

![资源管理：IPv4/IPv6、FQDN 域名、端口规则与接入节点关联](docs/images/resources.jpg)

![授权关系：目录组、部门、用户与资源组授权及有效期管理](docs/images/resource-grants.jpg)

![无客户端 ZTNA 应用：内网 Web / 仪表盘 / WebSocket 反向代理发布](docs/images/ztna-apps.jpg)

### 接入节点

集中管理总部数据中心、研发集群与分支机构的 OpenVPN / WireGuard 接入节点，支持节点高可用组（Site HA）、重叠网段地址映射及站点互联策略。

![接入节点：Site HA 高可用组、WireGuard/OpenVPN 节点与内网访问范围](docs/images/access-nodes.jpg)

### VPN 与 WireGuard 配置

可视化编排 OpenVPN（含多备用接入点、QoS 限速与原生 IPsec / IKEv2）及 WireGuard（含 IPv4/IPv6 双栈、抗量子 PQ-PSK 与 WG-over-TLS 443 抗封锁封装），支持发布前差异预览与失败自动回滚。

![VPN 配置：OpenVPN 连接设置、备用接入点、QoS 与原生 IPsec 标签页](docs/images/vpn-settings.jpg)

![WireGuard 配置：双栈隧道池、映射端口范围、PQ-PSK 与 WG-over-TLS 443](docs/images/wireguard-settings.jpg)

### 身份集成与个人门户

支持 LDAP / Active Directory、飞书/企微/钉钉云目录及 SCIM 2.0 自动供号；用户登录独立个人门户即可管理多协议设备（OpenVPN / WireGuard / 原生 IPsec）、直接打开无客户端 ZTNA 应用，并配置 Passkeys、CLI 同步令牌与两步验证。

![身份集成：LDAP 安全连接、云目录同步与 SCIM 2.0 自动供号](docs/images/identity-integration.jpg)

![个人门户：Step-Up 状态、OpenVPN/WireGuard/IPsec 多协议配置与 ZTNA 应用入口](docs/images/personal-portal.jpg)

---

## 安全模型与使用边界

- **最小权限隔离**：`openvpn-admin` 以非特权系统账号运行；`openvpn-gateway` 仅通过权限受限的本机 Unix Socket 或 TLS 1.3 mTLS 接受结构化指令，禁止将外部输入拼接为 Shell 命令。
- **默认拒绝数据面**：网关启动时先建立 `nftables` 默认拒绝规则，再加载有效策略；路由下发仅负责选路，正向与回包均经过逐包授权检查，严禁 `client-to-client` / DCO 绕过规则。
- **访问端与接入节点分离**：普通用户和管理员个人电脑仅作为访问端；需被访问的远端内网或主机应配置为专用接入节点，且节点不得主动访问用户或其他未授权节点。
- **地址与路由约定**：直连内网节点承载前缀不得重叠（同 HA 主备组除外）；启用 WireGuard 地址映射时，映射后访问前缀须全局唯一并在配置端口范围内唯一预约。个人配置默认不接管默认路由（除非显式授权并启用受控 Exit Node）。
- **凭证安全**：私钥、含私钥的 `.ovpn`/`.conf`、目录密钥与下载令牌仅保存在受限位置，并支持通过主密钥进行 AES-256-GCM 静态加密，严禁写入 Git、日志或审计。

---

## 文档索引

| 文档 | 说明 |
| --- | --- |
| [Docker Compose 部署指南](deploy/docker/README.md) | 容器化安装、端口与数据卷、SQLite/PostgreSQL、构建参数、IPsec/IPv6、备份与升级 |
| [Linux 编译、部署与运维手册](docs/operations/deployment.md) | 源码编译、systemd 单元、数据库、身份目录、多网关 mTLS、加密灾备与故障排查 |
| [正式域名与 HTTPS 配置](docs/operations/domain-tls.md) | 域名解析、证书链与私钥核验、443 监听及证书热更新/续期 |
| [WireGuard 与接入节点手册](docs/operations/wireguard.md) | 隧道地址访问、内网直连、重叠网段地址映射与节点日常维护 |
| [Windows Server 接入节点](docs/operations/site-windows-server.md) | Windows 内网接入节点安装、路由配置与验收步骤 |
| [AI 运维治理与 MCP / Skill 接入指南](docs/operations/ai-governance.md) | 复制一段话自动接入 MCP + `vpn-ops` Skill、全平台 `openvpn-sync` 下载与三级安全护栏 |
| [企业演进路线图与架构规格](docs/superpowers/specs/2026-12-24-enterprise-evolution-roadmap.md) | 零信任治理、数据面、IPv6、多网关 HA、自动化生态与身份体系总览 |
| [M6–M8 高级网络与 ZTNA 规格](docs/superpowers/specs/2026-12-25-m8-ztna-and-ipsec-design.md) | 私有 DNS 代理（[M6](docs/superpowers/specs/2026-12-25-m6-nextgen-network-design.md)）、WSTunnel/Exit Node/S2S（[M7](docs/superpowers/specs/2026-12-25-m7-transport-and-routing-design.md)）、ZTNA 与原生 IPsec（M8） |
| [开发约定（AGENTS.md）](AGENTS.md) | 仓库 DDD 分层规范、Wire 装配、测试要求与提交流程 |

---

## 开发与构建

### 环境要求

- **Go**：`1.26.0` 或更高版本（以 [go.mod](go.mod) 为准）
- **Node.js**：`22.x` 及配套 `npm`（前端依赖锁文件为 `web/package-lock.json`）

### 常用命令

```bash
# 后端格式化、静态检查、测试与带元数据构建（自动注入 Commit 与 BuildTime）
make fmt
go vet ./...
go test -race ./...
make build

# 查看打入二进制的版本、提交、构建时间、Go 版本与平台
./openvpn-admin version
./openvpn-gateway version

# 构建跨平台客户端同步工具 openvpn-sync
go build -trimpath -o bin/openvpn-sync ./cmd/openvpn-sync

# 修改 internal/di/ 依赖装配后重新生成 Wire 代码
make wire

# 前端检查与构建（产物输出至 web/dist/）
npm --prefix web ci
npm --prefix web run lint
npm --prefix web run format:check
npm --prefix web run build
```

> - 入口包均由同目录下多个 Go 文件组成，必须按包路径（如 `./cmd/openvpn-admin`）编译，不能单独编译 `main.go`。
> - Docker 构建同样支持 `BUILD_VERSION`、`BUILD_COMMIT`、`BUILD_TIME` 参数；未显式指定时自动从 `.git/HEAD` 与 UTC 时间注入。
> - VPN 隧道、地址绑定与在线撤权变更需在具备网络管理权限的隔离 Linux 环境中完成实机或集成验证。

### 目录结构

```text
cmd/
  openvpn-admin/           控制面服务入口（含 restore 灾备恢复与 version 子命令）
  openvpn-gateway/         网关数据面守护进程（serve / bootstrap / learn-address / version）
  openvpn-sync/            跨平台客户端配置同步、诊断与 MCP CLI（sync / probe / tunnel / check / mcp）
skills/
  vpn-ops/                 内置 AI 运维治理 Agent Skill（SKILL.md）
internal/
  domain/                  纯领域模型、值对象、领域错误、领域服务与仓储/端口契约
  application/             用例编排、DTO 与应用服务
  interfaces/              HTTP 路由、Realm/CSRF/RBAC/Bearer 中间件及 SCIM/OpenAPI 映射
  infrastructure/          SQLite(WAL)/PostgreSQL 持久化、外部适配器、TLS 服务与 Linux 数据面运行时
  di/                      google/wire 依赖装配与生命周期管理
web/                       React 19 + TypeScript + Ant Design 6 管理端与个人门户
deploy/                    Docker Compose、Linux systemd 与 Windows 节点部署模板
docs/                      运维手册、截图、演进路线图与设计/验收规格
```

---

## 参与贡献

欢迎通过 Issue 反馈问题或建议，或通过 Pull Request 提交改进。

- 反馈问题时请附带版本（`openvpn-admin version` 输出）、部署方式（Docker / systemd）、复现步骤与脱敏日志，切勿包含密码、令牌、私钥或 `.ovpn`/`.conf` 配置。
- 提交代码前请阅读 [开发约定](AGENTS.md)，确保 `gofmt`、`go vet`、`go test ./...`（及前端 `lint` / `build`）全部通过，并同步更新相关文档。

## 许可证

本项目采用 [MIT License](LICENSE)，版权所有 © 2026 GoAirix contributors。第三方组件遵循其各自许可证。
