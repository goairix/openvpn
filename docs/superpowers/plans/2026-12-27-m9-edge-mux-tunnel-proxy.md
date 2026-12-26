# M9 统一网络边缘入口（443 SNI 复用 · 反向穿透 · 托管代理）实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在纯 Go 1.26 / 4 层 DDD 与 React 19 架构下，交付 M9 三大边缘网络能力：443 端口 TLS SNI 透明多路复用（单机/多网关通用）、纯出站 443 反向穿透连接器（`openvpn-sync connector` / `forward`，支持 L7/L4 与零信任/受控公开双模式）以及零信任托管 HTTP/SOCKS5 代理。

**Architecture:** 共享纯 Go `pkg/snimux` 在单机 `openvpn-admin` 或远程边缘 `openvpn-gateway` 上零解密分流 443 流量；`runtime/revtunnel` 基于 WebSocket 二进制多路复用构建纯出站穿透通道，并与现有 `ZTNAHandler` 及受控 L4 监听协同；`runtime/egressproxy` 复用现有身份凭证、资源授权、连接器拨号与反私网逃逸边界提供 HTTP CONNECT / SOCKS5 代理。持久化统一通过 `011_edge_mux_tunnel_proxy.sql`（SQLite WAL + PostgreSQL 双库契约）与 `statedoc` 原子事务演进。

**Tech Stack:** Go 1.26 标准库（`net`, `crypto/tls`, `net/http`, `net/netip`）、`google/wire`、SQLite (WAL) / PostgreSQL、React 19 + TypeScript + Ant Design 6。

**Spec:** [docs/superpowers/specs/2026-12-26-m9-m10-edge-tunnel-and-sdwan-design.md](../specs/2026-12-26-m9-m10-edge-tunnel-and-sdwan-design.md)

## Global Constraints

- 严守 4 层 DDD 导入方向：`internal/domain/` 零 HTTP/SQL/外层依赖，`internal/arch_test.go` 始终全绿。
- 严禁引入 Redis、gRPC、第三方 WebSocket/代理重型依赖；全部网络协议采用纯 Go 标准库实现。
- `PolicySnapshot` 新增字段必须标注 `json:",omitempty"` / `json:",omitzero"`，关闭状态与历史 `TestLegacySnapshotDigest` 100% 字节一致。
- 迁移编号为 `011_edge_mux_tunnel_proxy.sql`，必须同时提供 SQLite 与 PostgreSQL 版本并通过双库幂等迁移测试。
- 涉及 `internal/di/` 变更必须运行 `make wire` 并提交 `internal/di/wire_gen.go`。
- 禁止将外部输入拼接为 Shell 命令；连接器令牌（`gax_cn_*`）数据库仅存 SHA-256 哈希，禁止写入日志或审计。
- 每个 Task 完成后运行对应 `go test -race` 与 `gofmt`，独立小步提交至分支 `feat/m9-m10-edge-tunnel-and-sdwan`。

## Review Focus

以下 5 类高风险边界条件与故障模式已绑定到对应 Task 的测试用例中：

1. **SNI 首包分片 / 慢速连接（Slowloris）/ 非 TLS 流量**：客户端分两次 TCP 发送 `ClientHello`、建立连接后静默超时（>3s）或发送超 16KB / 非 TLS 字节时，SNI Mux 须正确重组完整首包回放或安全关闭/回退，零 goroutine 泄漏（绑定 **Task 1**）。
2. **连接器本地目标白名单与 SSRF / DNS Rebinding 防护**：控制面下发未登记目标或环回/云元数据地址（`169.254.169.254`），以及域名解析在校验后被重绑定至内网保留地址时，连接器与拨号器必须在拨号瞬间拦截（绑定 **Task 3、Task 5**）。
3. **全局公开穿透熔断（`AllowPublicTunnels`）与过期/限流/IP 白名单**：关闭全局开关或服务到达 `ExpiresAt` 时，所有 `public` 穿透入口须立即失效（无需重启），同时 `zero_trust` 服务不受影响；超 RPS 或非白名单来源 CIDR 立即拒绝（绑定 **Task 4**）。
4. **托管代理私网逃逸拦截**：用户仅持有 `ExitNode` 公网出口权限但无某 RFC 1918 / CGNAT / ULA 内网资源授权时，通过 HTTP CONNECT / SOCKS5 访问该私网 IP 或解析至该私网 IP 的域名必须被拒绝并记入审计（绑定 **Task 5**）。
5. **向后兼容与双库迁移幂等**：M9 全部关闭时 `TestLegacySnapshotDigest` 保持 100% 一致；`011_edge_mux_tunnel_proxy.sql` 在 SQLite（WAL）与 PostgreSQL 上重复打开无报错（绑定 **Task 2**）。

---

### Task 1: 纯 Go 443 TLS SNI 透明多路复用引擎（`pkg/snimux`）

**Files:**
- Create: `internal/infrastructure/pkg/snimux/clienthello.go`
- Create: `internal/infrastructure/pkg/snimux/mux.go`
- Create: `internal/infrastructure/pkg/snimux/mux_test.go`

**Interfaces:**
- Consumes: Go 标准库 `net`、`net/netip`、`context`、`sync/atomic`
- Produces:
  - `snimux.ParseClientHello(r io.Reader, maxBytes int) (info ClientHelloInfo, raw []byte, err error)`
  - `type ClientHelloInfo struct { ServerName string; ALPN []string; IsTLS bool }`
  - `type RouteTarget struct { ID, SNIHost, TargetKind, TargetAddr, ConnectorID string; AllowedCIDRs []netip.Prefix; MaxConnections int; Enabled bool }`
  - `type DialerFunc func(ctx context.Context, target RouteTarget) (net.Conn, error)`
  - `type Mux struct` with `New(cfg Config, fallback FallbackHandler, dialer DialerFunc) *Mux`, `UpdateRoutes(routes []RouteTarget)`, `Match(sni string) (RouteTarget, bool)`, `Serve(ctx context.Context, ln net.Listener) error`

- [ ] **Step 1: Write the failing unit tests in `internal/infrastructure/pkg/snimux/mux_test.go`**

覆盖：
- `TestParseClientHelloFragmented`：将真实 `tls.Client` 产生的 `ClientHello` 拆成 3 次短写入，断言精确提取 `ServerName` 与 `ALPN`，且 `raw` 字节完整等于原始握手包。
- `TestMuxRoutesPassthroughAndFallback`：在同一监听端口上同时测试：① 命中 `TLSPassthroughRoute` 时零解密透传至后端自签名 TLS server 并完成完整双向通信；② 未命中 SNI 时透明回退至 `fallback` HTTPS listener（通过 `peekedConn` 完整保留首包）；③ 来源 CIDR 不匹配或超 `MaxConnections` 时拒绝连接。
- `TestMuxSlowlorisAndNonTLS`：验证客户端建连后不发数据在 `HandshakeTimeout`（测试设为 100ms）内被干净断开无泄漏；验证非 TLS 明文流量不崩溃且按默认回退/拒绝策略处理。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -race ./internal/infrastructure/pkg/snimux/...`
Expected: FAIL (package/symbols undefined)

- [ ] **Step 3: Implement `clienthello.go` and `mux.go`**

- `clienthello.go`：按 RFC 5246/8446 解析 TLS Record Header（`0x16` Handshake）与 Handshake Type `0x01`（ClientHello），严格遵守 `maxBytes`（默认 16384）防止内存放大，跳过 SessionID / CipherSuites / CompressionMethods 后遍历 Extensions 提取 `0x0000`（SNI）与 `0x0010`（ALPN）。
- `mux.go`：实现 `peekedConn`、原子快照路由表 `UpdateRoutes`、源 IP CIDR 检查、每路由原子并发计数器、`io.Copy` 双向全双工透传与优雅关闭；使用 `net.Pipe`/channel listener 适配标准 `http.Server.Serve(fallbackLn)`。

- [ ] **Step 4: Run tests and race detector**

Run: `go test -race -v ./internal/infrastructure/pkg/snimux/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/infrastructure/pkg/snimux/
git commit -m "feat(snimux): add pure-Go TLS SNI transparent multiplexer"
```

---

### Task 2: M9-P1 领域模型、迁移 `011`、API 与单机/边缘网关 443 挂载

**Files:**
- Create: `internal/domain/network/model/edge_mux.go`
- Create: `internal/domain/network/model/edge_mux_test.go`
- Create: `internal/application/network/service/edge_mux.go`
- Create: `internal/interfaces/http/handler/network/edge_mux.go`
- Create: `internal/infrastructure/persistence/store/migrations/011_edge_mux_tunnel_proxy.sql`
- Create: `internal/infrastructure/persistence/store/migrations/postgres/011_edge_mux_tunnel_proxy.sql`
- Modify: `internal/domain/access/model/snapshot.go`（新增 `EdgeMux *EdgeMuxPolicy json:",omitempty"`）
- Modify: `internal/infrastructure/persistence/statedoc/state.go`（新增 `SNIMux *SNIMuxConfig`、`TLSPassthroughRoutes []TLSPassthroughRoute` 等 M9 配置字段）
- Modify: `internal/domain/network/repository/network.go` & `internal/infrastructure/persistence/repository/network.go`
- Modify: `internal/interfaces/http/router/router.go` & `internal/di/`（运行 `make wire`）
- Modify: `internal/infrastructure/server/http/server.go`、`cmd/openvpn-admin/config.go`、`cmd/openvpn-gateway/main.go`、`cmd/openvpn-gateway/server.go`

**Interfaces:**
- Consumes: Task 1 `snimux.Mux`、`snimux.RouteTarget`
- Produces:
  - `netmodel.SNIMuxConfig`（`Enabled`, `DeployMode`: `unified|edge_gateway`, `HandshakeTimeoutSec`, `MaxHelloBytes`）
  - `netmodel.TLSPassthroughRoute`（`ID`, `Name`, `SNIHost`, `TargetKind`, `TargetAddr`, `ConnectorID`, `AllowedCIDRs`, `MaxConnections`, `Enabled`, `NormalizeAndValidate() error`）
  - API：`GET/PUT /api/edge/sni-mux`、`GET/POST/PUT/DELETE /api/edge/sni-routes`、`POST /api/edge/sni-mux/test`（归属 `ModuleVPN`）
  - 迁移 `011_edge_mux_tunnel_proxy.sql` 建表：`edge_connectors`、`tunnel_services`、`edge_access_logs`（双库契约一致）

- [ ] **Step 1: Write failing domain validation, legacy digest, and migration tests**

- `internal/domain/network/model/edge_mux_test.go`：验证合法 SNI 域名、拒绝通配符/IP/端口/环回/云元数据目标（`169.254.169.254`）、拒绝非法 `TargetKind` 和非法 CIDR。
- 在 `internal/infrastructure/persistence/store/governance_migrations_test.go` 追加测试 `TestMigration011EdgeTablesIdempotent`：验证 `011` 迁移在 SQLite 上建表并二次打开幂等。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/domain/network/... ./internal/infrastructure/persistence/store/...`
Expected: FAIL

- [ ] **Step 3: Implement domain, migrations `011`, service, handler, DI, and unified/edge 443 listener hooks**

- 在 `011_edge_mux_tunnel_proxy.sql`（SQLite 与 Postgres 双份）创建 `edge_connectors`、`tunnel_services`、`edge_access_logs` 表与索引。
- 实现 `EdgeMuxService`（事务内写审计并校验 `ModuleVPN`）与 `EdgeMuxHandler`（含只读 `POST /api/edge/sni-mux/test` 试算端点）。
- `PolicySnapshot.EdgeMux` 标注 `json:",omitempty"`，关闭时不写入快照，确保 `TestLegacySnapshotDigest` 100% 一致。
- `openvpn-admin` 支持 `-enable-sni-mux` 将 `snimux.Mux` 挂在主 HTTPS 监听之前并实时热更新路由；`openvpn-gateway` 支持可选 `-listen-edge-addr`（如 `:443`）从已应用快照热更新边缘 SNI 路由。
- 运行 `make wire` 更新 `internal/di/wire_gen.go`。

- [ ] **Step 4: Run full affected test suite & architecture guard**

Run: `gofmt -w . && make wire && go test -race ./internal/domain/... ./internal/application/network/... ./internal/infrastructure/persistence/store/... ./internal/infrastructure/server/http/... ./internal/interfaces/http/... ./internal/...`
Expected: PASS（含 `TestDDDLayerBoundaries` 与 `TestLegacySnapshotDigest`）

- [ ] **Step 5: Commit**

```bash
git add internal/ cmd/
git commit -m "feat(edge): add M9-P1 443 SNI mux domain, API, migration 011, and gateway hooks"
```

---

### Task 3: 纯 Go 双向多路复用反向穿透传输层（`runtime/revtunnel`）

**Files:**
- Create: `internal/infrastructure/runtime/revtunnel/frame.go`
- Create: `internal/infrastructure/runtime/revtunnel/mux.go`
- Create: `internal/infrastructure/runtime/revtunnel/hub.go`
- Create: `internal/infrastructure/runtime/revtunnel/agent.go`
- Create: `internal/infrastructure/runtime/revtunnel/revtunnel_test.go`

**Interfaces:**
- Consumes: `internal/infrastructure/runtime/wstunnel`（可复用 RFC 6455 WebSocket 握手与帧原语）与 Go 标准库
- Produces:
  - `type TargetSpec struct { ServiceID, Protocol, TargetAddr string }`
  - `type Hub struct` with `NewHub() *Hub`, `RegisterConn(connectorID string, wsConn net.Conn, meta ConnectorMeta) (*Session, error)`, `SyncTargets(connectorID string, targets []TargetSpec) error`, `Dial(ctx context.Context, connectorID, serviceID, protocol string) (net.Conn, error)`, `Disconnect(connectorID string)`, `Status(connectorID string) (ConnectorRuntimeStatus, bool)`
  - `type Agent struct` with `NewAgent(cfg AgentConfig) *Agent`, `Run(ctx context.Context) error`

- [ ] **Step 1: Write failing tests in `revtunnel_test.go`**

覆盖：
- `TestRevTunnelTCPMultiplexing`：单条 WebSocket 连接上并发打开 16 条 TCP 流全双工收发与半关闭，验证零串流、零竞态。
- `TestRevTunnelUDPRelay`：验证通过同一多路复用通道透传 UDP 数据报与单包 65507B 上限保护。
- `TestAgentLocalAllowlistBlocksUnlistedTarget`（Review Focus #2）：Hub 发送未在 `ConfigSync` 清单内的 `service_id` 或环回/元数据地址时，Agent 必须在本地拒绝返回错误帧，绝不发起本地拨号。
- `TestRevTunnelHeartbeatAndReconnect`：断开底层连接后验证 Agent 按退避自动重连并恢复 `Hub.Dial` 可用性，验证超 `MaxStreams` 限流拒绝。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -race ./internal/infrastructure/runtime/revtunnel/...`
Expected: FAIL

- [ ] **Step 3: Implement `frame.go`, `mux.go`, `hub.go`, `agent.go`**

- 定义紧凑二进制帧头（`type(1B) + flags(1B) + streamID(4B) + length(4B)`），支持 `StreamOpen`、`StreamOpenAck`、`StreamData`、`StreamClose`、`Ping`、`Pong`、`ConfigSync`。
- 每条流设独立有界缓冲队列与写背压防止慢消费者拖垮整条连接；`Agent` 在 `handleStreamOpen` 中严格用 `serviceID` 查本地 `ConfigSync` 允许表并校验目标地址（禁止环回除外显式允许的 `127.0.0.1` 仅当管理员显式配置该服务且禁止云元数据 `169.254.169.254`）。

- [ ] **Step 4: Run tests with `-race`**

Run: `go test -race -v ./internal/infrastructure/runtime/revtunnel/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/infrastructure/runtime/revtunnel/
git commit -m "feat(revtunnel): add pure-Go outbound WebSocket stream multiplexer and agent"
```

---

### Task 4: M9-P2 反向穿透控制面、ZTNA/L4 发布、受控公开护栏与 CLI（`connector` / `forward`）

**Files:**
- Create: `internal/domain/network/model/edge_tunnel.go`
- Create: `internal/domain/network/model/edge_tunnel_test.go`
- Create: `internal/domain/network/repository/edge_tunnel.go`
- Create: `internal/infrastructure/persistence/store/edge_tunnels.go`
- Create: `internal/infrastructure/persistence/store/edge_tunnels_test.go`
- Create: `internal/infrastructure/persistence/repository/edge_tunnel.go`
- Create: `internal/application/network/service/edge_tunnel.go`
- Create: `internal/interfaces/http/handler/network/edge_tunnel.go`
- Create: `internal/interfaces/http/handler/network/edge_tunnel_test.go`
- Create: `cmd/openvpn-sync/connector.go`
- Create: `cmd/openvpn-sync/forward.go`
- Modify: `internal/domain/access/model/ztna.go` & `internal/interfaces/http/handler/access/ztna.go`（支持 `UpstreamKind="connector"`、`ConnectorID`、`ServiceID` 与受控公开模式校验）
- Modify: `internal/interfaces/http/router/router.go`、`internal/di/`、`cmd/openvpn-sync/main.go`

**Interfaces:**
- Consumes: Task 3 `revtunnel.Hub` / `revtunnel.Agent`、现有 `ZTNAService` / `ZTNAHandler`
- Produces:
  - `netmodel.EdgeConnector`（`ID`, `Name`, `GatewayID`, `TokenHash`, `TokenPrefix`, `Enabled`, ...）
  - `netmodel.TunnelService`（`ID`, `Name`, `ConnectorID`, `Protocol`: `http|https|tcp|udp`, `LocalTarget`, `AccessMode`: `zero_trust|public`, `ResourceID`, `PublicHost`, `ListenPort`, `AllowedSourceCIDRs`, `RateLimitRPS`, `RateLimitBurst`, `MaxConnections`, `ExpiresAt`, `Enabled`）
  - 控制面 API（归属 `ModuleSites`）：
    - `GET/PUT /api/edge/tunnels/policy`（含全局开关 `AllowPublicTunnels`）
    - `GET/POST/DELETE /api/edge/connectors`、`POST /api/edge/connectors/{id}/rotate`
    - `GET/POST/PUT/DELETE /api/edge/tunnel-services`
    - `GET /api/edge/connector/connect`（`gax_cn_*` Bearer 鉴权 WebSocket 注册入口）
  - 个人门户 API：
    - `GET /api/me/tunnels`（脱敏返回本人获授权的 L4/L7 穿透服务）
    - `GET /api/me/tunnels/{id}/forward`（零信任实时鉴权 + WebSocket L4 穿透桥接）
  - CLI：`openvpn-sync connector` 与 `openvpn-sync forward <service-id> --listen 127.0.0.1:<port>`

- [ ] **Step 1: Write failing tests for connector auth, public kill-switch, rate limit, expiry, and L4 forward**

- `edge_tunnel_test.go`：验证 `TunnelService.NormalizeAndValidate()`、`public` 模式必须受全局开关约束与有效 CIDR/端口范围检查、`zero_trust` 模式必须绑定 `ResourceID`。
- `internal/interfaces/http/handler/network/edge_tunnel_test.go`（Review Focus #3）：
  - `TestPublicTunnelGlobalKillSwitchAndExpiry`：验证 `AllowPublicTunnels=false` 时已启用的 `public` 服务立即返回 `403`，`zero_trust` 服务仍正常放行；验证过期的 `ExpiresAt` 服务被拒；验证来源 IP 不在 `AllowedSourceCIDRs` 返回 `403`，超出 `RateLimitRPS` 返回 `429`。
  - `TestL4ForwardZeroTrustEnforcement`：验证授权用户通过 `/api/me/tunnels/{id}/forward` 可连通连接器内网目标，未授权用户或撤权后连接被拒绝。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/domain/network/... ./internal/infrastructure/persistence/store/... ./internal/interfaces/http/handler/network/...`
Expected: FAIL

- [ ] **Step 3: Implement store, service, handlers, ZTNA connector dialer, L4 controlled listener, and CLI subcommands**

- 在 `store/edge_tunnels.go` 实现 SQLite/Postgres 兼容的 `edge_connectors`、`tunnel_services`、`edge_access_logs` 读写（`TokenHash` 使用 SHA-256 哈希，签发令牌仅返回一次）。
- 在 `ZTNAHandler` 扩展 `DialContext`：当应用为 `connector` 上游时通过 `revtunnel.Hub.Dial` 建连；当服务为 `public` 模式且全局开关开启时，依次校验 `ExpiresAt`、`AllowedSourceCIDRs`、每 IP 令牌桶限流与并发数上限并记录审计。
- 在 `cmd/openvpn-sync/connector.go` 实现 `connector` 子命令（`-server`、`-token-file`、`-insecure`），在 `forward.go` 实现 `forward` 子命令（本地监听 TCP/UDP 经 HTTPS WSS 穿透至授权 `service-id`）。
- 运行 `make wire` 更新 DI。

- [ ] **Step 4: Run tests and build CLI**

Run: `make wire && go test -race ./internal/domain/network/... ./internal/application/network/... ./internal/infrastructure/persistence/store/... ./internal/interfaces/http/... ./cmd/openvpn-sync/... && go build ./cmd/openvpn-sync`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/ cmd/
git commit -m "feat(edge): add M9-P2 outbound reverse tunnel connectors, L7/L4 services, and CLI"
```

---

### Task 5: M9-P3 托管身份感知 HTTP CONNECT / SOCKS5 代理（`runtime/egressproxy`）

**Files:**
- Create: `internal/domain/network/model/managed_proxy.go`
- Create: `internal/infrastructure/runtime/egressproxy/server.go`
- Create: `internal/infrastructure/runtime/egressproxy/http_connect.go`
- Create: `internal/infrastructure/runtime/egressproxy/socks5.go`
- Create: `internal/infrastructure/runtime/egressproxy/egressproxy_test.go`
- Create: `internal/application/network/service/managed_proxy.go`
- Create: `internal/interfaces/http/handler/network/managed_proxy.go`
- Modify: `internal/infrastructure/persistence/statedoc/state.go`、`internal/interfaces/http/router/router.go`、`internal/di/`

**Interfaces:**
- Consumes: Task 3 `revtunnel.Hub`、现有 `BearerAuthenticator` / `SimulateAccess` 授权裁决、`ExitNodeConfig`、Task 4 `edge_access_logs` 仓储
- Produces:
  - `netmodel.ManagedProxyConfig`（`HTTPEnabled`, `HTTPListenAddr`, `SOCKS5Enabled`, `SOCKS5ListenAddr`, `AllowPersonalToken`, `AllowServiceToken`, `MaxConnsPerUser`, `IdleTimeoutSec`, `DefaultExitProfileID`）
  - `egressproxy.Authorizer` 接口：`Authorize(ctx, cred, host, port) (Decision, error)`
  - API（归属 `ModuleVPN` / `ModuleAudit`）：`GET/PUT /api/edge/proxy/config`、`GET /api/edge/proxy/logs`、`GET /api/me/proxy`

- [ ] **Step 1: Write failing tests in `egressproxy_test.go`**

覆盖：
- `TestHTTPConnectAndSOCKS5AuthorizedFlows`：验证 HTTP `CONNECT`（`Proxy-Authorization: Basic`）与 SOCKS5（RFC 1928/1929 账号+令牌）在命中授权资源或公网 ExitNode 时正常转发，未认证返回 `407` / SOCKS5 鉴权失败。
- `TestManagedProxyBlocksPrivateEscapeAndSSRF`（Review Focus #2 & #4）：用户具备 `ExitNode` 权限但无该内网资源授权时，请求 `10.99.0.1:6379`、`192.168.1.1:80`、`100.64.0.1:443`、`169.254.169.254:80` 或解析至私网地址的域名，必须全部拒绝（HTTP `403` / SOCKS5 `0x02`）且不触发真实后端建连，并写入 `deny` 审计日志。
- `TestManagedProxyConnectorDialAndConcurrencyLimit`：验证命中绑定连接器的目标时经 `revtunnel.Hub.Dial` 透明连通；验证超出 `MaxConnsPerUser` 被拒绝。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -race ./internal/infrastructure/runtime/egressproxy/...`
Expected: FAIL

- [ ] **Step 3: Implement `egressproxy`, `ManagedProxyService`, handlers, and DI lifecycle**

- 拨号前统一执行 DNS 解析 + 真实 IP 校验（`safeDialContext` 阻断 DNS Rebinding 与 SSRF）；对 `Resource` 授权目标走内网/连接器拨号，对公网目标且具 `ExitNode` 权限的用户严格排除 RFC 1918 / CGNAT / Loopback / Link-Local / ULA 后放行。
- 通过 `internal/di/` 生命周期托管代理监听器的动态启停与优雅关闭，每次建连汇总写入 `edge_access_logs`。
- 运行 `make wire`。

- [ ] **Step 4: Run tests and architecture guard**

Run: `make wire && go test -race ./internal/infrastructure/runtime/egressproxy/... ./internal/application/network/... ./internal/interfaces/http/... ./internal/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/
git commit -m "feat(edge): add M9-P3 zero-trust managed HTTP CONNECT and SOCKS5 proxy"
```

---

### Task 6: M9 Web 管理端与个人门户实现（对齐已评审原型）

**Files:**
- Create: `web/src/pages/edge/EdgePage.tsx`
- Create: `web/src/pages/edge/SNIMuxTab.tsx`
- Create: `web/src/pages/edge/ConnectorsTab.tsx`
- Create: `web/src/pages/edge/ManagedProxyTab.tsx`
- Modify: `web/src/app/adminRoutes.ts`（在「网络配置」下新增 `edge` 路由「边缘入口与穿透」）
- Modify: `web/src/api/types.ts`
- Modify: `web/src/pages/connection/PersonalPortal.tsx`（增加本人可用 L4 穿透服务 `openvpn-sync forward` 卡片与托管代理指引）

**Interfaces:**
- Consumes: Task 2 / Task 4 / Task 5 的 `/api/edge/*` 与 `/api/me/tunnels`、`/api/me/proxy` 接口
- Produces: 管理端「边缘入口与穿透」三标签页完整 CRUD、试算、签发命令弹窗与个人门户入口

- [ ] **Step 1: Add TypeScript types in `web/src/api/types.ts`**

定义 `SNIMuxConfig`、`TLSPassthroughRoute`、`EdgeConnector`、`TunnelService`、`ManagedProxyConfig`、`EdgeAccessLog` 与个人门户脱敏视图类型。

- [ ] **Step 2: Implement `EdgePage.tsx` and the three tabs (`SNIMuxTab`, `ConnectorsTab`, `ManagedProxyTab`)**

按已评审原型实现：
- `SNIMuxTab`：总开关、部署形态切换、SNI 试算、路由增删改弹窗；
- `ConnectorsTab`：全局 `AllowPublicTunnels` 安全总开关警告条、连接器注册/签发启动命令/令牌轮换、L7/L4 穿透服务筛选与发布弹窗（动态切换 `zero_trust` / `public` 表单项）；
- `ManagedProxyTab`：HTTP/SOCKS5 开关与参数配置、实时代理访问审计表。

- [ ] **Step 3: Wire route into `adminRoutes.ts` and update `PersonalPortal.tsx`**

仅对持有 `ModuleVPN` 或 `ModuleSites` 权限的管理员展示对应 Tab（严格遵循前端按后端权限裁剪约定）。

- [ ] **Step 4: Run frontend format, lint, and production build**

Run: `npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build`
Expected: PASS with zero TypeScript/ESLint errors

- [ ] **Step 5: Commit**

```bash
git add web/
git commit -m "feat(web): add M9 edge mux, reverse connector, and managed proxy console UI"
```

---

### Task 7: OpenAPI 规范、MCP 诊断工具、运维文档与 M9 全量验收

**Files:**
- Modify: `internal/interfaces/http/handler/state/openapi.go`（补充 `/api/edge/*`、`/api/me/tunnels`、`/api/me/proxy` 契约）
- Modify: `cmd/openvpn-sync/mcp_tools.go` & `cmd/openvpn-sync/mcp_test.go`（新增只读工具 `vpn_list_edge_connectors`）
- Modify: `web/src/pages/docs/`、`docs/operations/deployment.md`、`skills/vpn-ops/SKILL.md`
- Modify: `docs/superpowers/specs/2026-12-26-m9-m10-edge-tunnel-and-sdwan-design.md`（回填 M9 完成状态）

**Interfaces:**
- Consumes: Task 2 / Task 4 / Task 5 API 端点
- Produces: 完整 OpenAPI 3.1.0 契约、只读 MCP 巡检工具、更新后的部署与使用文档

- [ ] **Step 1: Add failing MCP tool test & OpenAPI coverage assertion**

在 `cmd/openvpn-sync/mcp_test.go` 增加 `TestMCPListEdgeConnectors`；在 `openapi_test.go` 校验新增 `/api/edge/*` 路径均已注册。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./cmd/openvpn-sync/... ./internal/interfaces/http/handler/state/...`
Expected: FAIL

- [ ] **Step 3: Implement OpenAPI definitions, `vpn_list_edge_connectors` MCP tool, and docs**

- [ ] **Step 4: Run full project verification gate**

Run:
```bash
gofmt -l .
go vet ./...
go test -race ./...
go build ./cmd/openvpn-admin ./cmd/openvpn-gateway ./cmd/openvpn-sync
npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build
```
Expected: 全部 0 错误通过（含 `TestDDDLayerBoundaries`、`TestLegacySnapshotDigest` 与 `011` 迁移测试）。

- [ ] **Step 5: Commit**

```bash
git add internal/ cmd/ web/ docs/ skills/
git commit -m "docs(edge): add M9 OpenAPI, MCP connector tool, and operations docs"
```
