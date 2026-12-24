# GoAirix OpenVPN

基于 Go 和 React 的企业级零信任 VPN 管理平台，统一管理 OpenVPN、WireGuard、IPv4/IPv6 双栈、多源企业身份目录（本地 / LDAP / 飞书 / 企微 / 钉钉 / SCIM 2.0 / OIDC / Passkeys）、精细化零信任访问治理、多网关集群高可用与加密灾备。

通过 Web 管理端配置网关集群、管理接入节点、编排零信任权限策略与流量审计。用户登录个人门户后，可自助申请临时权限、查看获授资源，并通过网页或 `openvpn-sync` CLI 同步个人 VPN 配置。

[界面预览](#界面预览) · [快速开始](#快速开始) · [部署文档](deploy/docker/README.md) · [运维手册](docs/operations/deployment.md) · [企业演进路线图](docs/superpowers/specs/2026-12-24-enterprise-evolution-roadmap.md) · [参与贡献](#参与贡献)

## 功能

- **三协议与 IPv6 双栈接入**：
  - 支持 **OpenVPN Community Edition**（含 `tls-crypt-v2` 与多 `remote` 弱网回退）、**WireGuard**（含 **Per-Peer 抗量子预共享密钥 PQ-PSK 一键轮换** 与 **WireGuard-over-TLS 443 WebSocket 抗封锁封装**）及 **原生 IPsec / IKEv2**（Linux `xfrm-vpn` + strongSwan `swanctl` + 一键导出 Apple `.mobileconfig` 与 Windows PowerShell 分流脚本）；
  - 各协议共用账号和资源授权并支持 IPv4/IPv6 全栈双栈隧道、路由、Split DNS 与 `table inet` 双向逐包访问控制。
- **无客户端 ZTNA 浏览器应用网关**：
  - 支持将内网 Web / 仪表盘 / WebSSH 应用通过 `/ztna/<app-id>/...` 无客户端发布，原生支持 HTTP/HTTPS 与 WebSocket 透传；
  - 每次请求实时复用既有资源授权、TTL、条件策略与 Step-Up 二次验证，自动剥离平台会话 Cookie 并内置反 SSRF 保护。
- **高级网络与路由能力**：
  - **网关内置私有 DNS 代理**：纯 Go RFC 1035 DNS 引擎监听网关隧道口 `:53`，提供权限感知 Split-Horizon 过滤（未授权私有域名返回 `NXDOMAIN`）与 SQLite/PostgreSQL DNS 查询审计日志；
  - **资源级 ICMPv4 / ICMPv6 精细控制**：支持按资源开关 Ping 探测（`echo-request`/`echo-reply`），并在策略模拟器中支持 `icmp`/`icmpv6` 诊断；
  - **受控出口节点（Exit Node）**：按用户/部门/目录组白名单提供固定公网出口，同时通过 `nftables` 严格屏蔽 RFC 1918/ULA 私网绕过；
  - **受控 Site-to-Site 站点互联**：显式声明接入节点间 L3/L4 单向或双向互通策略，未声明节点组合维持默认拒绝。
- **企业身份与无密码认证生态**：
  - 支持本地账号、LDAP/LDAPS/StartTLS 组织同步，以及**飞书 / 企业微信 / 钉钉**云目录定时同步；
  - 内置标准 **SCIM 2.0（RFC 7643 / 7644）** 供号服务端（`/scim/v2/Users`、`/scim/v2/Groups`），支持 Okta / Entra ID / Keycloak 秒级推送入离职与改组撤权；
  - 支持 **OIDC 单点登录（PKCE + RS256/ES256）**、**TOTP 2FA** 以及纯 Go **WebAuthn / Passkeys（FIDO2 无密码登录与硬件安全密钥）**。
- **零信任访问治理**：
  - 资源支持多 IPv4/IPv6 CIDR、**动态 FQDN 域名（A/AAAA）**与 L4 TCP/UDP 端口段限制；支持按用户、多级部门（自动包含下级）和目录组授权；
  - 支持**资源组与访问模板**、**条件访问**（时间窗、来源 CIDR、零外网离线 GeoIP 国家/地区限制）、**JIT 临时权限自助申请与审批**、**敏感资源 Step-Up 重认证**、**定期权限复核（Access Review）**与只读**策略模拟器**。
- **数据面可观测与安全防护**：
  - 支持基于 Linux `nftables` **NFLOG 连接级流量审计**（L3/L4 聚合查询与 CSV 导出）与规则驱动的**异常行为检测与自动熔断隔离**（内网扫描、不可能旅行、非工作时段大流量）；
  - 支持按设备/用户执行 **QoS 带宽限速**（`tc` HTB + `nftables` 限流，专用接入节点自动豁免）；
  - 在线撤权通过 `nftables` 核验正向流量与回包，策略确认后立即拦截已有连接后续报文。
- **多网关集群高可用与加密灾备**：
  - 支持本机 Unix Socket 与远程 **TLS 1.3 mTLS 网关节点**注册、多地域/主备网关组并发策略下发与逐台确认；
  - 支持专用接入节点（Access Node）直连内网、WireGuard 隧道地址、重叠网段独立 `netns` 地址映射及 **节点主备高可用自动切换**；
  - 内置 **Argon2id + AES-256-GCM 端到端加密备份**（本地与 S3/MinIO/R2/OSS 定时异地归档）及 `openvpn-admin restore` 离线校验与恢复。
- **自动化集成与安全运营**：
  - 提供最小模块权限的 **Service Account API 令牌（`gax_sa_*`）** 与 **OpenAPI 3.1.0（`/api/openapi.json`）** 规范；
  - 内置 **RFC 5424 / 5425 Syslog SIEM 实时外发**（TLS/TCP/UDP）、Prometheus `/metrics` 与 Webhook 告警（飞书/钉钉/企微/Slack/通用 JSON）；
  - 提供零依赖跨平台 **`openvpn-sync` CLI**（macOS / Linux / Windows），支持个人同步令牌（`gax_me_*`）自动续签证书、同步路由漂移、多网关延迟/MTU 测速（`probe`）、WireGuard-over-TLS 443 本地抗封锁中继（`tunnel`）及端到端连通性诊断（`check`）。
- **管理员最小权限与独立门户**：区分超级管理员、普通管理员（按模块精细授权）与普通用户；管理端与个人门户使用独立登录会话。

## 界面预览

以下截图来自项目实际界面，使用虚构的企业运维演示数据。账号、部门、网络地址与连接状态均为示例，不包含真实部署信息。

### 账号管理

统一管理本地与 LDAP 账号，查看角色、启用状态和连接情况，并从用户列表分配资源访问权限。

![账号管理：本地与企业目录账号、管理员角色和连接状态](docs/images/user-management.jpg)

### 资源与授权

以业务名称组织生产运维、监控、财务和研发资源，将多个地址归入同一资源，并关联承载它们的接入节点。

![资源管理：业务资源名称、关联节点及多个 IPv4 地址](docs/images/resources.jpg)

按用户、部门或目录组分配访问权限，清晰展示每项授权的对象与资源。

![授权关系：运维中心、研发中心、财务部及目录组的资源授权](docs/images/resource-grants.jpg)

### 接入节点

集中查看总部数据中心、研发环境和分支机构的接入协议、访问范围、凭证状态及连接记录。

![接入节点：OpenVPN 与 WireGuard 节点及内网访问范围](docs/images/access-nodes.jpg)

### VPN 配置

按连接设置、地址路由、域名解析和安全会话组织 OpenVPN 配置，设置企业连接域名、接入协议与监听端口，发布前可预览变更。

![VPN 配置：企业连接域名、接入协议与监听设置](docs/images/vpn-settings.jpg)

### WireGuard 配置

配置独立的公网端点、隧道地址池和 MTU，并统一限定地址映射节点可使用的 UDP 端口范围。

![WireGuard 配置：公网端点、隧道地址池与映射端口范围](docs/images/wireguard-settings.jpg)

### 身份集成

通过 LDAP 服务账号连接企业目录，配置安全连接、目录搜索范围与字段映射，支持连接测试和组织同步。

![身份集成：企业 LDAP 安全连接与服务账号配置](docs/images/identity-integration.jpg)

### 个人门户

用户登录后获取客户端、下载个人连接配置，并按资源名称查看自己的访问范围。

![个人门户：客户端下载、个人 VPN 配置和已授权资源](docs/images/personal-portal.jpg)

## 架构

| 组件 | 技术与职责 |
| --- | --- |
| Web 界面 | React 19、TypeScript、Vite、Ant Design 6；提供管理端与个人门户 |
| 管理服务 | Go 1.26（4 层 DDD + `google/wire`）；处理身份认证、零信任治理、多网关编排、灾备与 SIEM 外发，以普通系统账号运行 |
| 网关服务 | 通过本机受限 Unix Socket 或远程 TLS 1.3 mTLS 接收结构化请求，管理 OpenVPN、WireGuard、IPsec/XFRM、WSTunnel、私有 DNS 代理、nftables、`tc` QoS 与 NFLOG |
| 客户端同步 CLI | `cmd/openvpn-sync`；零外部依赖跨平台 CLI，用于自动同步/续签个人配置、多网关测速（`probe`）、WG-over-TLS 抗封锁中继（`tunnel`）与连通性检测（`check`） |
| 数据存储 | SQLite 或 PostgreSQL（迁移 `001`–`008`）；保存账号、策略快照、审批/复核、流量日志、多网关状态与 Passkeys |
| VPN 数据通路 | OpenVPN 2.6、WireGuard 与 `table inet` nftables；在 Linux 网关执行 IPv4/IPv6 双向默认拒绝访问控制 |

默认部署基线为单台 Linux 网关（单 OpenVPN 实例 + 可选 WireGuard 主实例），并可按需横向扩展多台远程 mTLS 网关节点与主备接入节点组；WireGuard 地址映射节点使用独立网络命名空间和 UDP 端口。

## 快速开始

### Docker Compose

适用于全新 Linux 部署。需要 Docker Engine、Compose v2，以及支持 TUN、WireGuard、nftables 和网络命名空间的 Linux 内核。

在仓库根目录执行：

```bash
cd deploy/docker
cp .env.example .env
mkdir -p secrets
chmod 700 secrets
```

启动前完成以下配置：

1. 在 `.env` 中设置 `VPN_PUBLIC_HOST` 为实际公网域名或 IPv4，并按需调整对外端口。
2. 将初始管理员密码写入 `secrets/admin-password`，至少 8 个字符。
3. 将 HTTPS 证书链和对应私钥分别保存为 `secrets/tls.crt`、`secrets/tls.key`，限制这三个文件的权限为 `0600`。
4. 确认域名解析、内核模块和服务器端口已准备好。具体命令见 [Docker 部署指南](deploy/docker/README.md)。

随后构建并启动：

```bash
docker compose config --quiet
docker compose build
docker compose up -d --wait --wait-timeout 180
docker compose ps
```

默认 HTTPS 端口为 `443`。以下以 `vpn.example.com` 为示例，部署时替换为实际域名：

| 入口 | 地址 | 用途 |
| --- | --- | --- |
| 个人门户 | `https://vpn.example.com/` | 查看资源、下载个人 VPN 配置 |
| 管理端 | `https://vpn.example.com/admin` | 配置网关、管理账号与授权 |

使用本地账号 `admin` 和准备好的初始密码登录管理端，配置 VPN 协议，创建资源与用户并分配权限。用户随后在个人门户下载配置并导入对应客户端。管理员访问两个入口也需要分别登录。

Compose 默认使用 SQLite，也支持切换为 **Compose 内置 PostgreSQL** 或 **外部 PostgreSQL**（详见 [数据库后端选择](deploy/docker/README.md#数据库后端选择sqlite--内置-postgresql--外部-postgresql)），通过独立数据卷保存业务数据和网关凭证。**不要执行 `docker compose down -v`，该操作会删除数据卷。** 备份、证书续期和镜像更新见 [Docker 运维说明](deploy/docker/README.md#6-持久化备份与镜像更新)。

### Linux / systemd

需要直接管理宿主机进程、避免容器网络桥接层或自行安排部署目录时，请参阅 [编译、部署与日常运维手册](docs/operations/deployment.md)。

## 使用范围

- 资源授权支持 IPv4 / IPv6 地址与网段、动态 FQDN 域名以及可选的 TCP/UDP 端口与端口段规则（留空表示允许全部协议和端口）。
- 普通用户电脑作为访问端；需要被授权访问的设备应配置为专用接入节点。
- 通过节点访问内网资源，需要配置节点转发及内网回程路由，或采用合适的 SNAT。仅访问节点本机的 WireGuard 隧道地址不需要内网回程路由。
- 内网直连模式要求节点承载网段不重叠（同 HA 主备组内的主备节点可共享同一前缀并按优先级切换）；启用 WireGuard 地址映射后，访问网段必须全局唯一，每个映射节点占用配置范围内的独立 UDP 端口。
- WireGuard 的最近握手与流量是观测记录，不代表持续在线。个人配置不接管默认路由；与其他 VPN 同时使用时仍需检查路由冲突。
- 网关需要管理隧道、路由和防火墙的系统权限。Docker 部署的权限要求与边界见 [部署指南](deploy/docker/README.md#权限与实现边界)。

## 文档

| 文档 | 内容 |
| --- | --- |
| [Docker Compose 部署](deploy/docker/README.md) | 全新安装、端口、数据卷、IPv6、加密灾备与更新 |
| [部署与运维手册](docs/operations/deployment.md) | 源码编译、systemd、数据库、身份集成、多网关 mTLS、CLI 及故障排查 |
| [域名与 HTTPS](docs/operations/domain-tls.md) | 正式证书、域名配置与证书续期 |
| [WireGuard 接入节点](docs/operations/wireguard.md) | 隧道地址访问、内网资源访问、地址映射与节点维护 |
| [企业级演进路线图与设计规格](docs/superpowers/specs/2026-12-24-enterprise-evolution-roadmap.md) | M1–M5 零信任治理、数据面、IPv6、多网关 HA、自动化与企业身份生态规格 |

## 开发

需要 Go 1.26 或更高版本、Node.js 22.13 或更高的 22.x 版本及 npm。Go 版本及依赖以 `go.mod` 为准，前端依赖使用 `web/package-lock.json`。

```bash
# 后端检查与构建
go test -race ./...
go vet ./...
go build -o bin/ ./cmd/openvpn-admin ./cmd/openvpn-gateway ./cmd/openvpn-sync

# 前端检查与构建
npm --prefix web ci
npm --prefix web run lint
npm --prefix web run format:check
npm --prefix web run build
```

从仓库根目录按包构建 `./cmd/openvpn-admin`、`./cmd/openvpn-gateway` 与 `./cmd/openvpn-sync`。每个入口由同目录下的多个 Go 文件组成，单独编译 `main.go` 会遗漏启动代码。上述命令生成 `bin/openvpn-admin`、`bin/openvpn-gateway` 和 `bin/openvpn-sync`，前端产物位于 `web/dist/`。

VPN 数据通路集成测试需要具备网络管理权限的隔离 Linux 环境，不能以普通单元测试结果代替实际隧道验证。

```text
cmd/                       服务与工具入口（openvpn-admin / openvpn-gateway / openvpn-sync）
internal/domain/           纯领域模型、值对象、领域错误、领域服务与端口契约
internal/application/      应用服务与用例编排
internal/interfaces/       HTTP 路由、Realm/CSRF/RBAC/Bearer 中间件与 SCIM/OpenAPI 映射
internal/infrastructure/   持久化（SQLite/PostgreSQL/UoW）、外部适配器、HTTP/TLS 服务与 Linux 数据面运行时
internal/di/               google/wire 控制面依赖装配与生命周期管理（修改后运行 make wire）
web/                       管理端与个人门户
deploy/                    Docker、Linux 与节点部署文件
docs/operations/           部署与运维文档
```

## 参与贡献

欢迎通过 Issue 报告问题或提出建议，通过 Pull Request 提交改进。

提交问题时请提供版本、部署方式、复现步骤和经过脱敏的错误信息。不要公开密码、会话令牌、私钥或含私钥的 VPN 配置。提交代码前请阅读 [开发约定](AGENTS.md)，运行与改动相关的检查，并同步更新受影响的文档。

## 许可证

本项目采用 [MIT License](LICENSE)，版权所有 © 2026 GoAirix contributors。第三方组件遵循各自的许可证。
