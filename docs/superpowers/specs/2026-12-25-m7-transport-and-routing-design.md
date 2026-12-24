# M7：抗封锁传输与高级路由拓扑（WG-over-TLS · 受控出口节点 · Site-to-Site 互联）设计规格

**日期**：2026-12-25
**状态**：已完成（Completed — 2026-12-25）
**前置里程碑**：M6（已完成）

---

## 1. 目标与范围

M7 在保持纯 Go 1.26 标准库零新增依赖与 4 层 DDD 架构的前提下，补齐三项企业级传输抗封锁与高级组网能力：

1. **WireGuard over TLS 443 抗封锁封装（Pure-Go WSTunnel + `openvpn-sync tunnel`）**：
   - 在网关侧提供纯 Go RFC 6455 WebSocket-over-TLS 二进制帧 UDP 隧道监听引擎 `internal/infrastructure/runtime/wstunnel`，将伪装在 HTTPS 443（可自定义端口与路径，如 `/wg-tunnel`）上的 WebSocket 二进制帧 1:1 桥接至本机 `127.0.0.1:<WireGuardPort>`；
   - 非 WebSocket 请求或路径不匹配时直接返回普通 `404 Not Found`，规避主动探测；TLS 证书支持复用或自动在网关私密目录（mode `0600`）签发 ECDSA P-256 证书；
   - `cmd/openvpn-sync` 新增 `tunnel` 子命令，在客户端本地监听 UDP 端口并经由 TLS 1.3 WebSocket 隧道中继至网关，支持断网指数退避重连及从 `GET /api/me/gateways` 自动发现。
2. **受控出口节点（Controlled Exit Node / 固定公网出口白名单）**：
   - 保持普通个人配置默认分流不接管默认路由；
   - 新增平台级受控出口节点策略 `ExitNodeConfig`（`GET/PUT /api/exit-node/config`，仅超级管理员），按用户/部门/目录组白名单授予固定公网出口权限；
   - **关键零信任安全不变量**：`nftables` 仅放行获授权设备前往**公网目的地址**的转发与源 NAT 伪装，显式排除 RFC 1918（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、CGNAT（`100.64.0.0/10`）、环回、链路本地与 IPv6 ULA（`fc00::/7`），因此获得 Exit Node 权限绝不会绕过任何内网资源授权检查。
3. **受控 Site-to-Site 站点互联策略（Site-to-Site Routing Policy）**：
   - 保持未声明接入节点之间默认拒绝（`AGENTS.md` 安全边界）；
   - 新增显式可审计的 `SiteRoute` 策略模型与 API（`GET/POST/PUT/DELETE /api/site-routes`，RBAC 归属 `ModuleSites`），声明 `SourceSiteID` → `DestSiteID`、可选 L4 端口协议规则及双向开关；
   - 策略编译仅在两端节点均处于活跃状态时下发至 `Snapshot.SiteRoutes`，由网关 `nftables` `site_forward` 链精确放行声明网段与端口及 `ct direction reply ct state established` 回包，其余节点组合仍默认拒绝。

---

## 2. 安全边界与向后兼容

- 所有新增快照字段（`WSTunnelEnabled`、`WSTunnelPort`、`WSTunnelPath`、`AllowExitNode`、`SiteRoutes`）均标注 `json:",omitempty"`，关闭时 `TestLegacySnapshotDigest` 保持 100% 字节一致。
- WebSocket 隧道帧大小硬上限 65,535 字节、并发隧道数与空闲超时均受限，防止慢速连接与内存耗尽攻击。
- Exit Node 规则严格隔离内网保留前缀，杜绝通过 `0.0.0.0/0` 访问未授权私有内网。
