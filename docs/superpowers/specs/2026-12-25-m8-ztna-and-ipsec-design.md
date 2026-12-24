# M8：无客户端 ZTNA Web 反向代理与原生 IPsec/IKEv2 协议支持设计规格

**日期**：2026-12-25
**状态**：已完成（Completed — 2026-12-25）
**前置里程碑**：M7（已完成）

---

## 1. 目标与范围

M8 在纯 Go 1.26 标准库与 4 层 DDD 架构下，将平台从双协议 VPN 扩展为覆盖「无客户端零信任应用网关 + 三协议企业 VPN（OpenVPN / WireGuard / 原生 IPsec IKEv2）」的完整体系：

1. **无客户端 ZTNA 浏览器反向代理（`/ztna/<app-id>/...`）**：
   - 管理员可将任意内网 Web/WebSSH/仪表盘应用登记为 `ZTNAApp` 并绑定至既有受管资源（`ResourceID`）；
   - 自动复用平台全套零信任鉴权引擎（本地/LDAP/OIDC/Passkey 会话、用户/部门/目录组授权、临时授权 TTL、时间窗口/源 IP/GeoIP 条件策略、Step-Up 数据面重认证），无需安装任何 VPN 客户端，也不暴露内网真实 IP；
   - 支持 HTTP/HTTPS 及 WebSocket（如 WebSSH、Grafana Live、K8s Dashboard）实时透传；严格剥离平台 `openvpn_session` Cookie 与伪造 `X-ZTNA-*` 请求头，内置反 SSRF 校验（禁止环回、链路本地与云元数据地址），个人门户提供一键启动卡片。
2. **原生 IPsec / IKEv2 协议支持（Linux `xfrm` + strongSwan `swanctl`）**：
   - 新增独立协议类型 `ProtocolIPsec = "ipsec"` 与 `IPsecConfig`（`GET/PUT /api/ipsec`），支持独立 IPv4/IPv6 隧道地址池、IKE/NAT-T 端口（500/4500）、现代 AEAD 加密套件（`AES-256-GCM + SHA-384 + ECP-384`）与 Linux `xfrm` 路由接口（`xfrm-vpn`，`if_id=42`）；
   - `nftables` 在启用 IPsec 时将 `xfrm-vpn` 纳入统一默认拒绝、跨接口隔离、`@isolated` 吊销隔离与细粒度 L3/L4/ICMP/ExitNode 规则体系；
   - 新增个人门户原生配置导出 `POST /api/me/ipsec/profile`：支持一键生成 **Apple macOS/iOS `.mobileconfig`** 与 **Windows 10/11 PowerShell 分流脚本 `.ps1`**，实现零第三方客户端原生接入。

---

## 2. 安全边界与向后兼容

- `TestLegacySnapshotDigest` 100% 字节保持一致（`IPsec` 未启用时不纳入 `managedNames` 且通过 `json:",omitempty"` 省略）。
- ZTNA 代理强制在每次请求实时核验会话与授权条件，绝不向后端透传平台管理会话 Cookie；个人门户列表接口绝不暴露后端 `UpstreamURL`。
- IPsec IKEv2 CA 与客户端证书私钥仅存于网关受限目录（mode `0600`），不写入控制面数据库或审计日志。
