# Changelog

All notable changes to **GoAirix OpenVPN** are documented in this file.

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
