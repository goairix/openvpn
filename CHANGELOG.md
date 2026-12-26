# Changelog

All notable changes to **GoAirix OpenVPN** are documented in this file.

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
