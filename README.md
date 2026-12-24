# GoAirix OpenVPN

基于 Go 和 React 的 VPN 管理平台，统一管理 OpenVPN、WireGuard、本地与 LDAP 账号、资源授权及连接凭证。

通过 Web 管理端配置网关、管理接入节点和分配访问权限。用户登录个人门户后，可以查看获授权的资源并下载自己的 VPN 配置。

[界面预览](#界面预览) · [快速开始](#快速开始) · [部署文档](deploy/docker/README.md) · [运维手册](docs/operations/deployment.md) · [参与贡献](#参与贡献)

## 功能

- **双协议接入**：支持 OpenVPN Community Edition 与 WireGuard，两种协议共用账号和资源授权，分别管理证书或密钥。
- **账号与身份集成**：支持本地账号、LDAP 登录及组织同步，可配置 LDAP 搜索范围、字段映射、StartTLS 和 LDAPS。
- **资源授权**：一个资源可包含多个 IPv4 地址或 CIDR，支持可选的 TCP/UDP 端口与端口段限制；支持按用户、部门和目录组授权，部门权限包含下级部门。
- **管理员权限**：区分超级管理员、普通管理员和普通用户；普通管理员按模块授权，管理权限与个人 VPN 访问权限独立。
- **用户自助门户**：查看可访问资源，下载 OpenVPN `.ovpn` 或 WireGuard `.conf`；个人门户与管理端使用独立登录会话。
- **专用接入节点**：通过节点访问远端内网，或通过 WireGuard 隧道地址访问节点本机；可选地址映射支持不同节点使用相同的原始内网网段。
- **配置与运维**：提供 OpenVPN 配置预览、发布与失败回滚，支持监听、路由、NAT、DNS、加密、会话和 MTU 设置。
- **状态与审计**：查看 OpenVPN 在线会话并主动断开连接，查看 WireGuard 最近握手与流量，记录账号、授权和配置变更。
- **在线撤权**：通过 nftables 对正向流量及回包执行授权检查，撤权策略生效后拦截已有连接的后续报文。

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
| Web 界面 | React、TypeScript、Vite、Ant Design；提供管理端和个人门户 |
| 管理服务 | Go；处理身份认证、资源授权、凭证分发与审计，以普通系统账号运行 |
| 网关服务 | 通过受限 Unix Socket 接收结构化请求，管理 VPN 实例、路由与防火墙 |
| 数据存储 | SQLite 或 PostgreSQL；保存账号、授权、配置和审计 |
| VPN 数据通路 | OpenVPN、WireGuard 与 nftables；在 Linux 网关执行访问控制 |

部署基线为单台 Linux 网关、一个 OpenVPN 实例及可选的 WireGuard 主实例。WireGuard 地址映射节点使用独立网络命名空间和 UDP 端口。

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

- 资源授权支持 IPv4 地址和网段，并支持可选的 TCP/UDP 端口及端口段规则（留空表示允许全部协议和端口）。
- 普通用户电脑作为访问端；需要被授权访问的设备应配置为专用接入节点。
- 通过节点访问内网资源，需要配置节点转发及内网回程路由，或采用合适的 SNAT。仅访问节点本机的 WireGuard 隧道地址不需要内网回程路由。
- 内网直连模式要求节点承载网段不重叠；启用 WireGuard 地址映射后，访问网段必须全局唯一，每个映射节点占用配置范围内的独立 UDP 端口。
- WireGuard 的最近握手与流量是观测记录，不代表持续在线。个人 WireGuard 配置不接管默认路由或 DNS；与其他 VPN 同时使用时仍需检查路由冲突。
- 网关需要管理隧道、路由和防火墙的系统权限。Docker 部署的权限要求与边界见 [部署指南](deploy/docker/README.md#权限与实现边界)。

## 文档

| 文档 | 内容 |
| --- | --- |
| [Docker Compose 部署](deploy/docker/README.md) | 全新安装、端口、数据卷、备份与更新 |
| [部署与运维手册](docs/operations/deployment.md) | 源码编译、systemd、数据库、身份集成及故障排查 |
| [域名与 HTTPS](docs/operations/domain-tls.md) | 正式证书、域名配置与证书续期 |
| [WireGuard 接入节点](docs/operations/wireguard.md) | 隧道地址访问、内网资源访问、地址映射与节点维护 |

## 开发

需要 Go 1.26 或更高版本、Node.js 22.13 或更高的 22.x 版本及 npm。Go 版本及依赖以 `go.mod` 为准，前端依赖使用 `web/package-lock.json`。

```bash
# 后端检查与构建
go test ./...
go vet ./...
go build -o bin/ ./cmd/openvpn-admin ./cmd/openvpn-gateway

# 前端检查与构建
npm --prefix web ci
npm --prefix web run lint
npm --prefix web run format:check
npm --prefix web run build
```

从仓库根目录按包构建 `./cmd/openvpn-admin` 和 `./cmd/openvpn-gateway`。每个入口由同目录下的多个 Go 文件组成，单独编译 `main.go` 会遗漏启动代码。上述命令生成 `bin/openvpn-admin` 和 `bin/openvpn-gateway`，前端产物位于 `web/dist/`。

VPN 数据通路集成测试需要具备网络管理权限的隔离 Linux 环境，不能以普通单元测试结果代替实际隧道验证。

```text
cmd/                       服务入口（openvpn-admin / openvpn-gateway）
internal/domain/           纯领域模型、值对象、领域错误、领域服务与端口契约
internal/application/      应用服务与用例编排
internal/interfaces/       HTTP 路由、Realm/CSRF/RBAC 中间件与响应映射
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
