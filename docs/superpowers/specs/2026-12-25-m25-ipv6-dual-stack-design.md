# M2.5：IPv6 全栈双栈（IPv6 Full-Stack Dual-Stack）设计规格

**日期**：2026-12-25
**状态**：已完成实现、全量回归与本机 Linux Docker 容器真实内核验收
**关联路线图**：[企业级演进总体架构路线图](2026-12-24-enterprise-evolution-roadmap.md)

---

## 1. 目标与非目标

### 目标
在保持现有 IPv4-only 部署 **100% 零改动、零破坏、快照摘要字节兼容** 的前提下，为 OpenVPN 与 WireGuard 平台提供端到端可选 IPv6 双栈能力：
1. **双栈资源与 FQDN**：授权资源（`ResourceAddresses`）支持 IPv4 与 IPv6 单地址/CIDR 混合配置；FQDN 解析可选开启 `EnableIPv6`（同时解析 `A` + `AAAA`），IPv6 防 DNS Rebinding 过滤 `::`、`::1`、`fe80::/10`、`ff00::/8` 及已配置 IPv6 隧道池；
2. **可选双栈隧道池与确定性地址映射**：OpenVPN（`Config.TunnelNetworkV6`）与 WireGuard（`WireGuardConfig.TunnelNetworkV6`）支持可选 `/48`–`/96` IPv6 隧道网段（如 `fd00:8::/64`、`fd00:9::/64`），且两协议 IPv6 隧道池不得重叠；设备 `TunnelIPv6` 由 `(TunnelNetworkV6, TunnelNetwork, TunnelIP)` 确定性偏移派生（网关 `::1`，设备从 `::2` 起与 IPv4 主机偏移一一对应），无需破坏存量设备或新增数据库迁移；
3. **双协议数据面与配置下发**：
   - OpenVPN：`server-ipv6 <poolV6>`、`push "route-ipv6 <prefix>"`、`push "dhcp-option DNS6 <ip>"`、CCD `ifconfig-ipv6-push <ip6>/<bits> <gw6>`；
   - WireGuard：网关接口 `ip -6 address add <gw6>/128` 与受控 `proto 186` 路由、Peer `AllowedIPs` 同时绑定 `<ip4>/32, <ip6>/128`、客户端 `.conf` 输出双栈 `Address` 与 IPv4/IPv6 `AllowedIPs`；
4. **`nftables` `table inet` + `tc` + NFLOG 全栈双栈**：
   - 复用现有 `table inet openvpn_management`，新增 `set isolated_v6 { type ipv6_addr; }` 与按设备拆分的 `device_<n>_v6`（`type ipv6_addr; flags interval; auto-merge;`），对称执行 `ip6 saddr/daddr` 正反向逐包授权、L4 端口规则、上行限速、NAT66（启用 NAT 时）与异常隔离；
   - Linux `tc` 下行 QoS 为同一设备追加 `protocol ipv6 prio 2 u32 match ip6 dst <ip6>/128 flowid 1:<minor>`，与 IPv4 共享同一 HTB 限速桶；
   - NFLOG 包头解析扩展支持 IPv6 40 字节基础头 + TCP/UDP/ICMPv6（仍在 64 字节 `snaplen` 零载荷边界内）；
5. **权限模拟器与管理端 UI**：模拟器支持输入 IPv4 或 IPv6 目标地址并识别双栈隧道状态；资源、FQDN、OpenVPN、WireGuard、模拟器和在线文档页面同步支持双栈配置。

### 非目标（首期边界）
- 不支持纯 IPv6-only（无 IPv4 隧道）模式；IPv4 隧道仍是所有设备的稳定主标识，IPv6 作为平滑启用的双栈增强。
- 专用接入节点（Site）的地址映射（NAT44 Namespace 映射）保持 IPv4；直连内网的 IPv6 资源与双栈客户端转发完整支持。

---

## 2. 确定性隧道 IPv6 派生规则

`DeriveTunnelIPv6(poolV6, poolV4 netip.Prefix, ip4 netip.Addr) (netip.Addr, bool)`：
- `poolV6` 必须为规范 IPv6 单播前缀，掩码长度 `48 <= bits <= 96`（保证至少 32 位主机空间，可无损容纳任意 `/8`–`/29` IPv4 隧道偏移），且不得为未指定、回环、链路本地或多播地址；
- `offset = uint32(ip4) - uint32(poolV4.Masked().Addr())`（`offset >= 1`）；
- `ip6 = poolV6.Masked().Addr() + offset`（网关取 `offset = 1` 即 `::1`，设备随 IPv4 从 `::2` 起自动分配，严格双射无冲突）；
- 未配置 `TunnelNetworkV6` 时返回零值，原有 IPv4-only 快照、规则与摘要保持字节级一致。

---

## 3. 分层变更设计

| 层级 | 模块与关键改动 |
| --- | --- |
| **Domain** | `valueobject.DeriveTunnelIPv6` / `ValidateTunnelNetworkV6`；`NormalizeResource` 与 `NormalizeResources` 支持 IPv4+IPv6；`FQDNConfig.EnableIPv6` + `IsSafeFQDNTargetIP` 支持 IPv6 安全校验；`BuildSnapshot` 派生 `DevicePolicy.TunnelIPv6` 与 `WireGuardPeer.TunnelIPv6`（未开启 IPv6 隧道时过滤掉 IPv6 目标，防止策略错配）；`SimulateAccess` 支持 IPv6 目标并提示隧道未开启 IPv6 |
| **Application** | `FQDNResolverService` 按 `EnableIPv6` 解析 `ip`（A+AAAA）或 `ip4`（仅 A），`ActiveResolvedMap` 返回 `/32` 与 `/128`；`SimulateService` 放行 IPv4/IPv6 目标 IP；OpenVPN/WireGuard 配置服务与凭证签发传递 `TunnelNetworkV6` 与 `TunnelIPv6` |
| **Infrastructure** | `statedoc` 扩展 `Config.TunnelNetworkV6`、`WireGuardConfig.TunnelNetworkV6`、`DevicePolicy.TunnelIPv6`、`WireGuardPeer.TunnelIPv6`；`firewall/policy.go` + `nftables.go` 双栈集合/规则/NAT66/隔离；`firewall/binding.go` + `instance/config.go` + `vpn/runtime.go` 支持 `server-ipv6`/`ifconfig-ipv6-push`/`route-ipv6`/`DNS6`；`wireguard/runtime.go` + `profile.go` 支持 IPv6 接口地址、路由、AllowedIPs；`qos/types.go` 支持 IPv6 `u32` 下行共享桶；`flowlog/aggregator.go` 支持 IPv6 报头解析 |
| **Interfaces & Web** | HTTP DTO/Handler 透传 `TunnelNetworkV6`、`EnableIPv6`；`ResourcesPage.tsx`、`OpenVPNPage.tsx`、`WireGuardPage.tsx`、`SimulatorPage.tsx`、`AdminGuidePage.tsx` 更新 |

---

## 4. 验收标准

1. `gofmt`、`go test -race ./...`、`go vet ./...`、`internal/arch_test.go` 全通过；
2. 跨平台 `go build`（macOS + Linux `amd64`/`arm64`）与 `npm --prefix web run format:check && lint && build` 全通过；
3. **本机特权 Linux Docker 容器实测**：
   - 真实 `nftables v1.0.6` 加载含 IPv4 + IPv6 双栈集合（`device_0` + `device_0_v6` + `isolated` + `isolated_v6`）、`ip6` 端口规则、`ip6` 上行限速、NAT66 与 NFLOG 的 `table inet openvpn_management` 并验证 `ReadPolicy` 与 `Isolate`（同时隔离 IPv4 与 IPv6 地址）；
   - 真实 `iproute2 tc` 加载含 IPv4 + IPv6 `u32` 过滤器的共享 HTB 限速类并干净卸载。
