# M10 轻量 SD-WAN 与智能选路（骨干互联 · 多出口策略路由 · 智能切路）实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在纯 Go 1.26 / 4 层 DDD 与 React 19 架构下，交付 M10 轻量 SD-WAN 三大能力：多网关加密骨干网（`wg-mesh`）、网关内核态多出口与域名/GeoIP 策略路由（DNS 代理联动 `nftables` `fwmark` + Linux `ip rule` 多路由表）、以及全链路延迟/丢包探针驱动的防抖自动切路（Hysteresis & Cooldown）。

**Architecture:** 网关侧新增纯 Go `runtime/mesh`（管理独立 `wg-mesh` 密钥与跨网关路由）、`runtime/pbr`（结构化管理 `ip rule`/`ip route` 与 `nftables` 动态超时集合）、`runtime/linkprobe`（周期采集骨干/Site/出口 RTT、抖动、丢包）；`nftables.go` 在 `mangle prerouting` 严格跳过 `@exit_private_v4`/`v6` 后对公网目标打标；`dnsproxy` 通过 `OnAnswer` 回调将命中域名后缀的解析 IP 动态注入对应 `fwmark` 超时集合。持久化经 `012_sdwan_backbone_and_pbr.sql`（SQLite WAL + PostgreSQL 双库契约）与 `statedoc` 原子演进。

**Tech Stack:** Go 1.26 标准库、Linux `nftables` / `ip rule` / `wg`、`google/wire`、SQLite (WAL) / PostgreSQL、React 19 + TypeScript + Ant Design 6。

**Spec:** [docs/superpowers/specs/2026-12-26-m9-m10-edge-tunnel-and-sdwan-design.md](../specs/2026-12-26-m9-m10-edge-tunnel-and-sdwan-design.md)

## Global Constraints

- 严守 4 层 DDD 边界，`internal/arch_test.go` 始终全绿；修改 `internal/di/` 后运行 `make wire`。
- `PolicySnapshot` 新增 `MeshBackbone` 与 `PBR` 字段必须标注 `json:",omitempty"`，关闭状态与 `TestLegacySnapshotDigest` 100% 字节一致。
- 严禁通过多出口策略路由绕过内网资源默认拒绝：`nftables` `vpn_pbr_prerouting` 链首条必须跳过 `@exit_private_v4`/`@exit_private_v6`，且 `pbr` 动态注入器必须拒绝私网/保留 IP。
- 网关 `wg-mesh` 私钥仅存网关本地受限目录（mode `0600`），绝不写入数据库、日志或审计；严禁将外部输入拼接为 Shell 命令。
- 迁移编号 `012_sdwan_backbone_and_pbr.sql`，同时提供 SQLite 与 PostgreSQL 版本并通过幂等测试。

## Review Focus

1. **私网隔离不变量（零逃逸）**：任何匹配域名/GeoIP/CIDR 出口规则的解析结果若包含 RFC 1918 / CGNAT / Loopback / Link-Local / ULA，DNS 注入器与 `nftables` `prerouting` 均必须忽略或跳过，绝不放行未授权私网访问（绑定 **Task 2、Task 3**）。
2. **链路抖动防乒乓切路（Hysteresis & Cooldown）**：单次偶发高延迟不触发切路；连续 `K` 次超阈值才切路并进入 `CooldownSec` 冷却期；冷却期内即使主链路恢复也不回切，冷却结束后须连续健康 `M` 次且优于裕量才回切（绑定 **Task 1、Task 4**）。
3. **DNS 动态集防膨胀与 TTL 钳位**：上游返回极小 TTL（如 0s）或极大 TTL（如 86400s）时必须钳位至 `[60s, 3600s]`，且集合元素总数有界上限，防止恶意域名打爆内核内存（绑定 **Task 3**）。
4. **多出口 `FWMark` / `RouteTableID` 唯一性与冲突校验**：自动分配在 `[101..249]` 范围内唯一不冲突，且与系统 `local/main/default` 路由表隔离（绑定 **Task 1**）。
5. **向后兼容与单机平滑升级**：未启用 `wg-mesh` / `PBR` 时快照摘要 100% 字节一致，既有单机 `ExitNodeConfig` 零破坏继续工作（绑定 **Task 2、Task 4**）。

---

### Task 1: M10 领域模型、防抖切路纯领域服务与双库迁移 `012`

**Files:**
- Create: `internal/domain/network/model/sdwan.go`
- Create: `internal/domain/network/model/sdwan_test.go`
- Create: `internal/domain/network/service/sla_failover.go`
- Create: `internal/domain/network/service/sla_failover_test.go`
- Create: `internal/domain/network/repository/sdwan.go`
- Create: `internal/infrastructure/persistence/store/migrations/012_sdwan_backbone_and_pbr.sql`
- Create: `internal/infrastructure/persistence/store/migrations/postgres/012_sdwan_backbone_and_pbr.sql`
- Create: `internal/infrastructure/persistence/store/sdwan.go`
- Create: `internal/infrastructure/persistence/store/sdwan_test.go`
- Modify: `internal/infrastructure/persistence/store/store.go` & `postgres.go`

**Interfaces:**
- Produces:
  - `netmodel.MeshBackboneConfig`, `netmodel.ExitProfile`, `netmodel.EgressRouteRule`, `netmodel.SLAPolicy`, `netmodel.LinkQualitySample`, `netmodel.LinkFailoverEvent`, `netmodel.EgressSimulationResult`
  - `netsvc.SLAFailoverEvaluator`: `Evaluate(state FailoverState, primary, standby LinkMetric, policy netmodel.SLAPolicy, now time.Time) (FailoverDecision, FailoverState)`
  - `netrepo.SDWANRepository`（`InsertLinkQualitySample`, `ListRecentLinkQuality`, `PurgeLinkQualitySamples`, `InsertFailoverEvent`, `ListFailoverEvents`）

- [ ] **Step 1: Write domain models, pure hysteresis failover tests, and migration 012 SQL**
- [ ] **Step 2: Implement `sdwan.go`, `sla_failover.go`, `store/sdwan.go`, and register migration `012`**
- [ ] **Step 3: Run `go test -race` on domain network & store packages**
- [ ] **Step 4: Commit Task 1**

---

### Task 2: `wg-mesh` 骨干运行时、策略快照扩展与 `nftables` PBR/骨干隔离规则

**Files:**
- Create: `internal/infrastructure/runtime/mesh/runtime.go`
- Create: `internal/infrastructure/runtime/mesh/runtime_test.go`
- Modify: `internal/infrastructure/persistence/statedoc/state.go`
- Modify: `internal/domain/access/model/snapshot.go`
- Modify: `internal/infrastructure/persistence/facade/service.go`
- Modify: `internal/infrastructure/persistence/policy/policy.go`
- Modify: `internal/infrastructure/persistence/repository/gateway/snapshot.go`
- Modify: `internal/infrastructure/runtime/firewall/policy.go` & `nftables.go`
- Create: `internal/infrastructure/runtime/firewall/sdwan_test.go`

**Interfaces:**
- Produces:
  - `mesh.Runtime`: `Open(dir)`, `PublicKey()`, `ApplySnapshot(ctx, snap)`, `Register(mux)` (`GET /mesh/public-key`)
  - `PolicyBatch` 生成 `wg-mesh` 隔离规则与 `vpn_pbr_prerouting`（含首条跳过 `@exit_private_v4`/`v6`）及动态超时集合 `pbr_v4_<mark>` / `pbr_v6_<mark>`

- [ ] **Step 1: Write failing tests for `mesh.Runtime` keypair (`0600`) and `nftables` `sdwan_test.go` (including private escape skip & `TestLegacySnapshotDigest`)**
- [ ] **Step 2: Implement `runtime/mesh`, snapshot plumbing (`omitempty`), and `nftables.go` rules**
- [ ] **Step 3: Run `go test -race ./internal/infrastructure/runtime/mesh/... ./internal/infrastructure/runtime/firewall/...`**
- [ ] **Step 4: Commit Task 2**

---

### Task 3: DNS 代理联动 PBR 动态集注入与 Linux 策略路由引擎（`runtime/pbr`）

**Files:**
- Create: `internal/infrastructure/runtime/pbr/router.go`
- Create: `internal/infrastructure/runtime/pbr/router_test.go`
- Modify: `internal/infrastructure/runtime/dnsproxy/server.go`（新增 `OnAnswer` 回调并在解析 A/AAAA 响应后提取 IP + TTL 通知 PBR 注入器）
- Create: `internal/infrastructure/runtime/dnsproxy/pbr_hook_test.go`

**Interfaces:**
- Produces:
  - `pbr.Manager`: `ApplySnapshot(ctx, snap)`, `HandleDNSAnswer(qname string, ips []netip.Addr, ttl time.Duration)`（含 TTL `[60s, 3600s]` 钳位、私网 IP 拦截、元素数上限保护与结构化 `nft add element`）

- [ ] **Step 1: Write failing tests for TTL clamping, private IP rejection, domain suffix matching, and `dnsproxy` `OnAnswer` hook**
- [ ] **Step 2: Implement `runtime/pbr/router.go` and hook `dnsproxy/server.go`**
- [ ] **Step 3: Run `go test -race ./internal/infrastructure/runtime/pbr/... ./internal/infrastructure/runtime/dnsproxy/...`**
- [ ] **Step 4: Commit Task 3**

---

### Task 4: 链路质量探针（`runtime/linkprobe`）、SD-WAN 应用服务、HTTP API、DI 与网关挂载

**Files:**
- Create: `internal/infrastructure/runtime/linkprobe/prober.go`
- Create: `internal/infrastructure/runtime/linkprobe/prober_test.go`
- Create: `internal/application/network/service/sdwan.go`
- Create: `internal/application/network/service/sdwan_test.go`
- Create: `internal/interfaces/http/handler/network/sdwan.go`
- Modify: `internal/domain/network/repository/network.go` & `internal/infrastructure/persistence/repository/network/network.go`
- Modify: `internal/interfaces/http/middleware/rbac.go` & `internal/interfaces/http/router/router.go`
- Modify: `internal/di/modules/network.go`, `internal/di/module.go`, `internal/di/app.go` (`make wire`)
- Modify: `cmd/openvpn-gateway/server.go`

**Interfaces:**
- Produces:
  - 网关端点：`GET /mesh/public-key`、`GET /link-quality`
  - 控制面 API（`ModuleVPN` / 超级管理员）：
    - `GET/PUT /api/sdwan/mesh`、`GET /api/sdwan/topology`
    - `GET/POST/PUT/DELETE /api/sdwan/exits`
    - `GET/POST/PUT/DELETE /api/sdwan/pbr-rules`、`POST /api/sdwan/pbr/simulate`
    - `GET/PUT /api/sdwan/sla/policy`、`GET /api/sdwan/sla/quality`、`GET /api/sdwan/sla/events`、`POST /api/sdwan/sla/failover`

- [ ] **Step 1: Write failing tests for `linkprobe` rolling metrics and `SDWANService` (including PBR simulation private-IP guard & failover recording)**
- [ ] **Step 2: Implement `linkprobe`, `SDWANService`, `SDWANHandler`, RBAC, router, DI (`make wire`), and gateway wiring**
- [ ] **Step 3: Run `make wire && go test -race ./internal/... ./cmd/...`**
- [ ] **Step 4: Commit Task 4**

---

### Task 5: M10 Web 管理端「出口与智能路由」三标签页实现（对齐已评审原型）

**Files:**
- Create: `web/src/pages/sdwan/SDWANPage.tsx`
- Create: `web/src/pages/sdwan/MeshBackboneTab.tsx`（含交互式 SVG 骨干拓扑图）
- Create: `web/src/pages/sdwan/ExitPBRTab.tsx`（命名出口卡片 + 分流规则表 + 在线策略路由模拟器）
- Create: `web/src/pages/sdwan/LinkSLATab.tsx`（SLA 阈值配置 + 实时质量进度条 + 切路审计时间线）
- Modify: `web/src/api/types.ts` & `web/src/app/adminRoutes.ts`（在「网络配置」下新增 `sdwan` 路由「出口与智能路由」）

- [ ] **Step 1: Add TypeScript types and implement `SDWANPage` with its 3 tabs**
- [ ] **Step 2: Run `npm --prefix web run format && format:check && lint && build`**
- [ ] **Step 3: Commit Task 5**

---

### Task 6: M10 OpenAPI、MCP 诊断工具、运维文档与全仓库验证门禁

**Files:**
- Modify: `internal/interfaces/http/handler/state/openapi.go` & `openapi_test.go`
- Modify: `cmd/openvpn-sync/mcp_tools.go` & `cmd/openvpn-sync/mcp_test.go`（新增 `vpn_link_quality_report`、`vpn_simulate_egress_route` 两个只读 MCP 工具）
- Modify: `skills/vpn-ops/SKILL.md`、`docs/operations/deployment.md`、`docs/superpowers/specs/2026-12-26-m9-m10-edge-tunnel-and-sdwan-design.md`

- [ ] **Step 1: Add OpenAPI paths, MCP tools + tests, and docs**
- [ ] **Step 2: Run full repository verification gate (`gofmt`, `go vet ./...`, `go test -race ./...`, 3 binary builds, `web` format/lint/build)**
- [ ] **Step 3: Commit Task 6**
