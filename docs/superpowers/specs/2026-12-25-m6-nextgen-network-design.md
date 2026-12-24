# M6：下一代核心网络面增强（PQ-PSK · 网关内置 DNS 代理 · ICMP 策略 · 智能测速）设计规格

**日期**：2026-12-25
**状态**：已完成（Completed — 2026-12-25）
**关联路线图**：[企业级演进总体架构路线图](2026-12-24-enterprise-evolution-roadmap.md)

---

## 1. 目标与范围

M6 聚焦现有 OpenVPN + WireGuard + Linux `nftables` 数据面的四项高价值网络核心增强，零外部重量级依赖（纯 Go 1.26 标准库）：

1. **WireGuard Per-Peer 抗量子预共享密钥（PQ-PSK）与一键轮换**：
   - 为每个 WireGuard Peer（个人设备与接入节点）在网关本地生成并持久化独立 32 字节 `PresharedKey`（绝不外泄至控制面数据库、日志或审计）；
   - 通过 `WireGuardConfig.EnablePSK` 开关控制，`wg syncconf` 与 `.conf` 配置同步下发 `PresharedKey`，支持通过 `POST /api/wireguard/psk/rotate` 对单设备或全量 Peer 一键轮换（客户端通过个人门户或 `openvpn-sync` 自动同步新配置）。
2. **资源级 ICMPv4 / ICMPv6 精细化控制（`AllowICMP`）**：
   - 在 `ResourceMeta` 新增可选 `AllowICMP bool`，仅当显式开启时，`nftables` 为获授权设备放行指向该资源目标的 `icmp echo-request/echo-reply` 与 `icmpv6 echo-request/echo-reply`（即使该资源配置了严格的 L4 端口规则，也可按需放行 Ping 诊断；核心数据库默认仍禁 Ping）；
   - `SimulateAccess` 支持 `icmp` / `icmpv6` 协议模拟。
3. **网关内置私有 DNS 代理（权限感知解析 + DNS 查询审计）**：
   - 新增纯 Go RFC 1035 DNS 线协议解析与转发引擎 `internal/infrastructure/runtime/dnsproxy`，按配置监听网关隧道口（`tun-vpn` / `wg-vpn` 网关 IP `:53`）；
   - 开启时在 `nftables` `vpn_input`/`vpn_output` 仅精确放行隧道口到网关本机隧道 IP 的 `udp/tcp 53`，其余输入输出维持默认拒绝；
   - 支持按来源隧道 IP 识别设备与授权域名集合，对未授权的私有域名返回 `NXDOMAIN`（权限感知视图隔离），并将聚合查询日志同步至控制面 `dns_query_logs`（迁移 `009_dns_proxy_and_network.sql`，SQLite + PostgreSQL 双库契约）。
4. **`openvpn-sync probe` 多网关智能测速与 MTU 建议**：
   - 新增个人门户只读端点 `GET /api/me/gateways`（仅返回已启用网关的区域、公开端点与协议端口，不含内部 mTLS 证书或内网地址）；
   - `cmd/openvpn-sync` 新增 `probe` 子命令，并发测算各网关 RTT/连通性并给出推荐最优网关与 MTU 建议（支持 `-json` 输出）。

---

## 2. 安全边界与兼容性不变量

- **向后兼容零破坏**：所有新增快照字段（`EnablePSK`、`PSKRevision`、`ICMPDestinations`、`DNSProxy`）均带 `json:",omitempty"` / `json:",omitzero"`，关闭时与历史快照 SHA-256 摘要 100% 字节一致。
- **密钥零泄露**：WireGuard Peer `PresharedKey` 仅保存在网关受限目录（mode `0600`），不写入控制面数据库、审计事件或 HTTP 错误日志。
- **严格默认拒绝**：网关内置 DNS 代理仅在 `vpn_input`/`vpn_output` 放行指向网关隧道 IP 的 53 端口，不开放宿主机其他端口；ICMP 仅放行显式授权资源的 Echo Request/Reply，不放行其他 ICMP 类型。
- **4 层 DDD 分层**：严守 `internal/arch_test.go`，改动 DI 装配后执行 `make wire`。
