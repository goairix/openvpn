# OpenVPN 后端 DDD 重构实施计划 — Phase 3（网络/凭证/网关域、Wire DI 收口与旧包清理）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 完成剩余 3 个核心业务域（`network`、`credential`、`gateway`，Stage 4）的 DDD 重构并彻底消除 `devices.Publish` 循环依赖；随后收口 `interfaces/http/{router,middleware}`、落地 `google/wire` 依赖装配（`internal/di/`）、归整 Linux 数据面到 `internal/infrastructure/runtime/`、清理全部旧过渡包并同步 `AGENTS.md`（Stage 5）。

**Architecture:** 先依次落地 `network`（OpenVPN/WireGuard/Site/地址映射与端口预约）、`gateway`（策略发布协调/撤权隔离/对账/在线会话与诊断）与 `credential`（多设备与节点凭证、PKI/WireGuard/Windows Bundle 适配器），确立单向调用链 `credential -> gateway -> observability`；再收口全部 HTTP 路由与中间件，引入 `google/wire` 自动生成 `internal/di/wire_gen.go` 接管 `cmd/openvpn-admin` 生命周期；最后把数据面执行器归整到 `internal/infrastructure/runtime/` 并删除所有旧过渡包。

**Tech Stack:** Go 1.26、标准库、`github.com/google/wire`、SQLite/PostgreSQL、Linux nftables/OpenVPN/WireGuard（数据面隔离测试）。

**Spec:** [docs/superpowers/specs/2026-12-24-backend-ddd-refactor-design.md](../../specs/2026-12-24-backend-ddd-refactor-design.md)

## Global Constraints

- 严格单向依赖，彻底消除 `devices.Publish = handler.PublishGateway` 循环回填；`internal/arch_test.go` 在 Task 6 清空全部历史白名单并强制全仓库零违规。
- 严守核心网络与安全不变量：直连内网承载前缀不得重叠、映射访问前缀全局唯一、映射节点 UDP 端口在配置范围内（默认 52000–52199）事务内唯一预约且清理确认前不释放、节点隧道 `/32` 独立于密钥预约、撤权发布失败时尝试隔离受影响设备并报告实际生效状态、网关启动先默认拒绝再加载策略。
- 私钥、含私钥 `.ovpn`/`.conf`、目录密钥和令牌严禁写入 Git、日志或审计；`Cache-Control: no-store` 与鉴权/CSRF/Realm 隔离语义保持不变。
- 修改 Wire 装配后运行 `make wire`，将 `internal/di/wire_gen.go` 随源码提交。
- 同步更新 `deploy/windows/bundle.go` 与 `AGENTS.md` 中的目录约定与验证说明。

## Review Focus

- **映射端口预约与删除未确认前防重用**：节点删除后若网关尚未确认清理，其预约的映射 UDP 端口与隧道地址绝不能被新建节点复用（由 Task 1 测试覆盖）。
- **撤权发布失败自动隔离与降级上报**：网关 `ApplyPolicy` 失败或超时后，必须读取内核实际版本并对比新旧快照计算失权设备列表，调用 `Isolate` 并返回 `"isolated"` 或 `"revocation-failed"` 状态及触发对应告警（由 Task 2 测试覆盖）。
- **双协议多设备并发签发 IP 冲突与上限校验**：同一用户并发请求创建多个 OpenVPN/WireGuard 设备时，隧道 IP 分配不得冲突、不得突破 `EffectiveMaxDevicesPerProtocol()` 上限，且普通用户不得伪造他人的 `DeviceID` 或 `UserID`（由 Task 3 测试覆盖）。
- **Wire 启动失败资源回滚与优雅关闭顺序**：`di.InitAdminApp` 在任一 provider 失败（如 Metrics 端口被占用、DB 无法打开）时必须立即释放已获取资源不泄漏；正常关闭时必须按 `cancel ctx -> 等待 reconcile/sync/obs/metrics/notifier -> close DB` 顺序退出且无 goroutine 泄漏或死锁（由 Task 5 测试覆盖）。
- **旧版持久化快照零破坏读取**：使用现有历史 SQLite/PostgreSQL 数据库文件与旧格式 `state` JSON（含单前缀资源、无 `MappingPorts`、无 `Protocol` 的遗留设备）启动新架构应用，迁移与策略编译必须完全兼容（由 Task 6 测试覆盖）。

---

### Task 1: `network` 领域层、仓储、应用层与 HTTP Handler（OpenVPN / WireGuard / Site / 地址映射）

**Files:**
- Create: `internal/domain/network/errors/errors.go`
- Create: `internal/domain/network/model/openvpn.go`
- Create: `internal/domain/network/model/wireguard.go`
- Create: `internal/domain/network/model/site.go`
- Create: `internal/domain/network/service/topology_validator.go`
- Create: `internal/domain/network/service/topology_validator_test.go`
- Create: `internal/domain/network/repository/config.go`
- Create: `internal/domain/network/repository/site.go`
- Create: `internal/infrastructure/persistence/repository/network/config.go`
- Create: `internal/infrastructure/persistence/repository/network/site.go`
- Create: `internal/application/network/dto/command/network.go`
- Create: `internal/application/network/dto/response/network.go`
- Create: `internal/application/network/service/openvpn.go`
- Create: `internal/application/network/service/wireguard.go`
- Create: `internal/application/network/service/site.go`
- Create: `internal/application/network/service/network_test.go`
- Create: `internal/interfaces/http/handler/network/openvpn.go`
- Create: `internal/interfaces/http/handler/network/wireguard.go`
- Create: `internal/interfaces/http/handler/network/site.go`
- Modify: `internal/admin/{config,wireguard,sites,routes}.go`（委派至新应用服务）

**Interfaces:**
- Consumes: `domain/shared/{errors,valueobject,port}`, `infrastructure/persistence/uow`, 消费方最小接口 `OpenVPNRuntimeConfigPort`, `PolicyPublisher`。
- Produces:
  - `network/service.TopologyValidator`（校验 OpenVPN/WG 地址池、Split DNS、直连承载网段防重叠、映射访问前缀全局唯一、映射端口范围与预约唯一性）。
  - `application/network/service.OpenVPNConfigService`（`Preview`, `Save`, `Read`）、`WireGuardConfigService`（`Read`, `Save`）、`SiteService`（`MigrateSites`, `List`, `Save`, `Delete`）。

- [ ] **Step 1: Write failing tests for `TopologyValidator` and `SiteService` port reservation**

在 `internal/domain/network/service/topology_validator_test.go` 与 `internal/application/network/service/network_test.go` 编写：
- `TestTopologyValidatorOverlappingPrefixesAndPublicHostGuard`：覆盖直连承载网段重叠拒绝、映射访问网段包含公网端点拒绝、与 VPN 地址池冲突拒绝。
- `TestSiteMappingPortReservedUntilConfirmedDeletion`：节点标记删除但尚未释放端口前，新建节点预约同一端口返回 `KindConflict`；端口超出 `MappingPorts` 范围返回 `KindValidation`。
- `TestWireGuardSplitDNSValidation`：校验 DNS 数量（1–3）、域名后缀数量（1–16）及成对配置约束。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/domain/network/... ./internal/application/network/...`
Expected: FAIL。

- [ ] **Step 3: Implement `domain/network`, `persistence/repository/network`, `application/network`, `interfaces/http/handler/network`**

1. 将 `internal/domain/{site,wireguard,mapping}.go` 与 `internal/instance/config.go` 中的纯校验与模型迁入 `domain/network/`。
2. 将 `internal/application/{sites,site_migration,wireguard}.go` 与 `internal/admin/{config,wireguard,sites}.go` 的用例编排迁入 `application/network/service/`（含配置发布屏障 `ConfigBarrier` + `PublishConfig` + `ConfigReady` 协调）。
3. 将 `uow.PolicyCommitter` 的提交前钩子升级为直接组合 `network/service.TopologyValidator` + `access/service.PolicyCompiler`。
4. 在 `internal/admin` 中委派调用新服务。

- [ ] **Step 4: Run network & admin regression tests**

Run: `gofmt -w internal/ && go test -race ./internal/domain/network/... ./internal/application/network/... ./internal/admin/... ./internal`
Expected: PASS（含 `site_modes_test.go`、`sites_test.go`、`split_dns_test.go`、`wireguard_test.go`、`config_test.go`）。

- [ ] **Step 5: Commit**

```bash
git add internal/domain/network internal/infrastructure/persistence/repository/network internal/application/network internal/interfaces/http/handler/network internal/infrastructure/persistence/uow internal/admin
git commit -m "refactor(network): extract OpenVPN, WireGuard, and site topology into DDD layers"
```

---

### Task 2: `gateway` 领域层、应用发布协调器与 Unix Socket 客户端适配器

**Files:**
- Create: `internal/domain/gateway/errors/errors.go`
- Create: `internal/domain/gateway/model/publish.go`
- Create: `internal/domain/gateway/model/runtime.go`
- Create: `internal/domain/gateway/service/revocation_planner.go`
- Create: `internal/domain/gateway/service/revocation_planner_test.go`
- Create: `internal/domain/gateway/repository/snapshot.go`
- Create: `internal/domain/gateway/port/transport.go`
- Create: `internal/infrastructure/persistence/repository/gateway/snapshot.go`
- Create: `internal/infrastructure/adapter/gateway/socket_adapter.go`
- Create: `internal/application/gateway/dto/response/gateway.go`
- Create: `internal/application/gateway/service/publisher.go`
- Create: `internal/application/gateway/service/runtime.go`
- Create: `internal/application/gateway/service/publisher_test.go`
- Create: `internal/interfaces/http/handler/gateway/publish.go`
- Create: `internal/interfaces/http/handler/gateway/runtime.go`
- Modify: `internal/admin/{routes,sessions,diagnostics}.go`（委派至新 `PublishCoordinator` 与 `RuntimeService`）

**Interfaces:**
- Consumes: `domain/access/model`（`PolicySnapshot`）, `domain/shared/{errors,valueobject}`, `application/observability/service`（最小接口 `AlertEmitter`）。
- Produces:
  - `gateway/service.RevocationPlanner`（`DevicesLosingAccess(prev, desired PolicySnapshot) []netip.Addr`, `RuntimeConfirmed(desired, active) bool`）。
  - `application/gateway/service.PublishCoordinator`（`PublishLatest(ctx) PublishResult`, `PublishOrError(ctx) error`, `Reconcile(ctx) error`, `LastResult() PublishResult`）。
  - `application/gateway/service.RuntimeService`（`LiveSessions`, `WireGuardPeers`, `DisconnectSession`, `Diagnostics`）。

- [ ] **Step 1: Write failing tests for `RevocationPlanner` and `PublishCoordinator` failure isolation**

在 `internal/domain/gateway/service/revocation_planner_test.go` 与 `internal/application/gateway/service/publisher_test.go` 编写：
- `TestRevocationPlannerDetectsL3AndL4Loss`：对比前后快照，精确识别丢失 CIDR 目标或丢失 L4 端口规则的设备隧道 IP，未失权设备不被隔离。
- `TestPublishCoordinatorIsolatesOnApplyFailureAndEmitsAlerts`：模拟 `ApplyPolicy` 失败、`ReadPolicy` 返回旧版本，断言自动调用 `Isolate` 并返回 `State="isolated"` 同时发送 `AlertDeviceIsolated`；若 `Isolate` 也失败则返回 `State="revocation-failed"` 并发送 `AlertPolicyPublishFailed`。
- `TestPublishCoordinatorReconcileTracksUnhealthyTransition`：连续健康/不健康状态切换仅在状态边沿发送 `AlertGatewayUnhealthy`。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/domain/gateway/... ./internal/application/gateway/...`
Expected: FAIL。

- [ ] **Step 3: Implement `domain/gateway`, `persistence/repository/gateway`, `adapter/gateway`, `application/gateway`, `interfaces/http/handler/gateway`**

1. 将 `internal/publish/publish.go` 的策略摘要比对、失权设备计算、并发互斥发布、旧快照清理与失败隔离逻辑完整迁入 `domain/gateway` + `application/gateway/service/publisher.go`。
2. `PublishCoordinator` 直接持有 `AlertEmitter`，彻底接管原 `admin.app.PublishGateway`/`Reconcile`/`gatewayUnhealthy` 状态。
3. 实现 `adapter/gateway/socket_adapter.go` 封装现有 Unix Socket 客户端调用，并在 `internal/admin` 委派调用。

- [ ] **Step 4: Run gateway, publish, and admin regression tests**

Run: `gofmt -w internal/ && go test -race ./internal/domain/gateway/... ./internal/application/gateway/... ./internal/publish/... ./internal/admin/... ./internal`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add internal/domain/gateway internal/infrastructure/persistence/repository/gateway internal/infrastructure/adapter/gateway internal/application/gateway internal/interfaces/http/handler/gateway internal/admin
git commit -m "refactor(gateway): extract policy publish coordinator, revocation planner, and runtime queries"
```

---

### Task 3: `credential` 领域层、适配器与多设备/节点凭证应用层（消除循环依赖）

**Files:**
- Create: `internal/domain/credential/errors/errors.go`
- Create: `internal/domain/credential/model/device.go`
- Create: `internal/domain/credential/service/allocator.go`
- Create: `internal/domain/credential/service/allocator_test.go`
- Create: `internal/domain/credential/repository/device.go`
- Create: `internal/domain/credential/port/issuer.go`
- Create: `internal/infrastructure/persistence/repository/credential/device.go`
- Create: `internal/infrastructure/adapter/credential/openvpn_issuer.go`
- Create: `internal/infrastructure/adapter/credential/wireguard_issuer.go`
- Create: `internal/infrastructure/adapter/credential/windows_bundle.go`
- Create: `internal/application/credential/dto/command/credential.go`
- Create: `internal/application/credential/dto/response/credential.go`
- Create: `internal/application/credential/service/device.go`
- Create: `internal/application/credential/service/site_credential.go`
- Create: `internal/application/credential/service/device_test.go`
- Create: `internal/interfaces/http/handler/credential/device.go`
- Create: `internal/interfaces/http/handler/credential/site_credential.go`
- Modify: `internal/admin/{devices,wireguard,sites,routes}.go`（委派至新应用服务，不再依赖旧 `credential.Service`）

**Interfaces:**
- Consumes: `domain/shared/{errors,valueobject,port}`, `domain/access/service`（检查有效授权与导出路由）, `application/gateway/service.PublishCoordinator`（通过最小端口 `PolicyPublisher` 单向注入）。
- Produces:
  - `credential/service.DeviceAllocator`（设备名规范化、上限校验、固定隧道 IP 分配、WireGuard 路由漂移检测）。
  - `application/credential/service.DeviceService`（`ListUserDevices`, `IssueOrDownloadOpenVPN`, `IssueOrDownloadWireGuard`, `RevokeUserDevice`, `RevokeByAdmin`, `MyVPNOverview`）。
  - `application/credential/service.SiteCredentialService`（`IssueSiteProfile`, `IssueWindowsBundle`, `RevokeSiteProfile`）。

- [ ] **Step 1: Write failing tests for concurrent device allocation, limit enforcement, and ownership isolation**

在 `internal/domain/credential/service/allocator_test.go` 与 `internal/application/credential/service/device_test.go` 编写：
- `TestDeviceServiceConcurrentIssueNoIPCollisionAndRespectsCap`：用户同时发起 8 个并发设备创建请求（上限 3），断言最多创建 3 台设备、分配的隧道 IP 互不冲突、超限返回 `KindConflict`。
- `TestDeviceServiceCannotRevokeOrDownloadOtherUsersDevice`：用户 A 传入用户 B 的 `DeviceID` 时必须返回 `KindNotFound`，绝不泄漏或操作他人凭证。
- `TestDeviceServicePublishFailureRollsBackOrLeavesRevocationSafe`：验证签发/吊销后调用单向注入的 `PolicyPublisher`，无任何对 `admin` 包的反向引用。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/domain/credential/... ./internal/application/credential/...`
Expected: FAIL。

- [ ] **Step 3: Implement `domain/credential`, `infrastructure/{persistence,adapter}/credential`, `application/credential`, `interfaces/http/handler/credential`**

1. 将 `internal/credential/{service,wireguard,sites}.go` 拆分为领域规则（`domain/credential`）、用例编排（`application/credential`）与 PKI/WireGuard/Windows Bundle 基础设施适配器（`infrastructure/adapter/credential`）。
2. 在 `internal/admin` 中切为委托新 `DeviceService` 与 `SiteCredentialService`。

- [ ] **Step 4: Run credential & admin regression tests**

Run: `gofmt -w internal/ && go test -race ./internal/domain/credential/... ./internal/application/credential/... ./internal/admin/... ./internal`
Expected: PASS（含 `devices_test.go`、`windows_bundle_test.go`、`split_dns_test.go`、`sites_test.go`）。

- [ ] **Step 5: Commit**

```bash
git add internal/domain/credential internal/infrastructure/persistence/repository/credential internal/infrastructure/adapter/credential internal/application/credential internal/interfaces/http/handler/credential internal/admin
git commit -m "refactor(credential): split device and site credentials into DDD layers and remove circular publish callback"
```

---

### Task 4: 收口 `interfaces/http`（Router、Middleware、静态资源与状态总览 Handler）

**Files:**
- Create: `internal/interfaces/http/middleware/auth.go`
- Create: `internal/interfaces/http/middleware/realm.go`
- Create: `internal/interfaces/http/middleware/csrf.go`
- Create: `internal/interfaces/http/middleware/rbac.go`
- Create: `internal/interfaces/http/middleware/middleware_test.go`
- Create: `internal/interfaces/http/handler/state/state.go`（按模块裁剪 `/api/state` 响应，替代 `admin.app.state`）
- Create: `internal/interfaces/http/handler/auth/session.go`（登录/登出/会话查询与限流集成）
- Create: `internal/interfaces/http/router/router.go`
- Create: `internal/interfaces/http/router/assets.go`
- Create: `internal/interfaces/http/router/router_test.go`
- Create: `internal/infrastructure/server/http/server.go`（整合原 `cmd/openvpn-admin/server.go` 与 `internal/admin/tlsreload.go`）
- Create: `internal/infrastructure/server/http/tlsreload.go`
- Create: `internal/infrastructure/server/http/tlsreload_test.go`

**Interfaces:**
- Consumes: 全部 7 个模块 `interfaces/http/handler/*` 与 `application/auth/service.SessionService`、`MFAService`。
- Produces:
  - `interfaces/http/router.NewRouter(deps RouterDeps) http.Handler`（注册全部现有 `/api/*` 路由、默认拒绝未映射接口、应用 Realm/Session/CSRF/MustChangePassword/ForceAdminMFA/ModuleRBAC 中间件，挂载 SPA 静态资源）。
  - `infrastructure/server/http.NewCertReloader`、`ServeHTTP`、`ServeMetrics`。

- [ ] **Step 1: Write failing tests for HTTP middleware security gates and route table parity**

在 `internal/interfaces/http/middleware/middleware_test.go` 与 `router/router_test.go` 编写：
- `TestMiddlewareDefaultDenyUnmappedAPIRoute`：未映射管理模块接口默认返回 403。
- `TestMiddlewareRealmIsolationAndCSRF`：个人端 Cookie 不能访问管理端路由；非 GET 请求缺少合法 `X-CSRF-Token` 返回 403。
- `TestMiddlewareForcePasswordChangeAndAdminMFAGate`：`MustChangePassword=true` 或管理员需强制配置 MFA 时仅放行豁免白名单接口，其余一律拒绝。
- `TestStateEndpointScopedByGrantedModules`：普通管理员请求 `GET /api/state` 仅返回其获授权模块对应的数据切片，不泄漏未授权模块数据。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/interfaces/http/... ./internal/infrastructure/server/...`
Expected: FAIL。

- [ ] **Step 3: Implement `interfaces/http/{middleware,router,handler/state,handler/auth}` and `infrastructure/server/http`**

1. 将原 `internal/admin/routes.go` 的路由表、鉴权拦截、模块权限映射（每次请求重读用户权限）、静态文件处理和 `/api/state` 裁剪逻辑完整迁移至 `interfaces/http/`。
2. 将原 `internal/admin/tlsreload.go` 与 `cmd/openvpn-admin/server.go` 的 HTTP/TLS/Metrics 服务封装迁入 `internal/infrastructure/server/http/`。
3. 迁移 `internal/admin/*_test.go` 集成测试至 `internal/interfaces/http/`（保持所有断言、状态码、JSON 字段检查不变）。

- [ ] **Step 4: Run HTTP router & middleware tests**

Run: `gofmt -w internal/interfaces internal/infrastructure/server && go test -race ./internal/interfaces/http/... ./internal/infrastructure/server/... ./internal`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add internal/interfaces/http internal/infrastructure/server
git commit -m "refactor(http): consolidate router, security middleware, and HTTP/TLS servers"
```

---

### Task 5: `google/wire` 装配层（`internal/di/`）与 `cmd/openvpn-admin` 瘦身

**Files:**
- Modify: `go.mod`, `go.sum`（`go get github.com/google/wire`）
- Create: `internal/di/app.go`
- Create: `internal/di/app_test.go`
- Create: `internal/di/infrastructure.go`
- Create: `internal/di/module.go`
- Create: `internal/di/wire.go`
- Create: `internal/di/wire_gen.go`（`make wire` 生成）
- Create: `internal/di/provider/persistence.go`
- Create: `internal/di/provider/adapter.go`
- Create: `internal/di/provider/server.go`
- Create: `internal/di/modules/identity.go`
- Create: `internal/di/modules/auth.go`
- Create: `internal/di/modules/network.go`
- Create: `internal/di/modules/access.go`
- Create: `internal/di/modules/credential.go`
- Create: `internal/di/modules/gateway.go`
- Create: `internal/di/modules/observability.go`
- Modify: `cmd/openvpn-admin/main.go`, `cmd/openvpn-admin/config.go`, `cmd/openvpn-admin/bootstrap.go`（删除手工 `admin.Options` 与 `server.go` 重复逻辑，改为调用 `di.InitAdminApp`）

**Interfaces:**
- Consumes: 全部 7 个模块 `domain`/`application`/`infrastructure`/`interfaces` 构造函数。
- Produces:
  - `di.InitAdminApp(ctx context.Context, cfg di.AdminConfig) (*di.AdminApp, error)`
  - `(*di.AdminApp).Run(ctx context.Context) error`、`(*di.AdminApp).Close() error`

- [ ] **Step 1: Write failing DI lifecycle tests (startup failure rollback & ordered graceful shutdown)**

在 `internal/di/app_test.go` 编写：
- `TestInitAdminAppRollsBackResourcesOnMetricsBindFailure`：先占用一个本地 TCP 端口并传给 `MetricsAddr`，调用 `di.InitAdminApp` 断言返回错误且 DB 连接等已分配资源被立即关闭。
- `TestAdminAppGracefulShutdownOrder`：使用临时 SQLite 启动 `AdminApp`，运行后台 `reconcile`/`directorySync`/`obsLoop`/`notifier` 后取消 `ctx`，断言在超时窗口内干净退出、无竞态、DB 最后关闭。

- [ ] **Step 2: Run test to verify failure**

Run: `go test ./internal/di/...`
Expected: FAIL。

- [ ] **Step 3: Implement `internal/di/` with `google/wire`, run `make wire`, and slim down `cmd/openvpn-admin/`**

1. 执行 `go get github.com/google/wire` 添加编译期依赖。
2. 参照 `microservices/app/internal/di/` 实现 `app.go`（含 `lifetime` 资源回滚与优雅关闭）、`provider/`、`modules/*.go`、`infrastructure.go`、`module.go`、`wire.go`。
3. 运行 `make wire` 生成 `internal/di/wire_gen.go`。
4. 更新 `cmd/openvpn-admin/bootstrap.go` 直接调用 `di.InitAdminApp`（保留 `-print-desired-version`、CLI flags、TLS/Metrics 校验、初始管理员引导和站点迁移行为完全一致）。

- [ ] **Step 4: Verify `wire`, race tests, and admin binary build**

Run: `make wire && gofmt -w internal/di cmd/openvpn-admin && go test -race ./internal/di/... ./cmd/openvpn-admin/... && go build ./cmd/openvpn-admin`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add go.mod go.sum internal/di cmd/openvpn-admin
git commit -m "feat(di): wire control-plane modules with google/wire and unified lifecycle"
```

---

### Task 6: 数据面归整（`internal/infrastructure/runtime/`）、清理旧包、更新文档与全量验收

**Files:**
- Move/Create: `internal/infrastructure/runtime/protocol/...`（共享 Unix Socket 协议 DTO）
- Move/Create: `internal/infrastructure/runtime/firewall/...`（原 `internal/gateway/` 防火墙/nftables/Socket server）
- Move/Create: `internal/infrastructure/runtime/coordinator/...`（原 `internal/runtime/gateway/`）
- Move/Create: `internal/infrastructure/runtime/vpn/...`（原 `internal/runtime/vpn/`）
- Move/Create: `internal/infrastructure/runtime/wireguard/...`（原 `internal/runtime/wireguard/`）
- Move/Create: `internal/infrastructure/persistence/store/...`（原 `internal/store/` SQLite/PostgreSQL 实现与嵌入式迁移 SQL）
- Modify: `cmd/openvpn-gateway/main.go`, `cmd/openvpn-gateway/server.go`
- Modify: `deploy/windows/bundle.go`（更新 `ValidDeploymentID`、`ValidWireGuardKey` 导入至 `internal/domain/shared/valueobject`）
- Delete: 旧过渡包 `internal/admin/`、`internal/application/*.go`、`internal/domain/*.go`、`internal/store/`、`internal/policy/`、`internal/publish/`、`internal/credential/`、`internal/directory/`、`internal/auth/`、`internal/notify/`、`internal/secretbox/`、`internal/instance/`、`internal/gateway/`、`internal/runtime/`
- Modify: `internal/arch_test.go`（清空所有旧包白名单，强制全仓严格 DDD 边界）
- Create: `internal/infrastructure/persistence/store/legacy_compat_test.go`（旧版本 JSON 快照向后兼容测试）
- Modify: `AGENTS.md`（同步更新“实现约束”中的目录约定与 `make wire` 说明）

**Interfaces:**
- Consumes: 全部新 DDD 包与 `internal/infrastructure/runtime/...`。
- Produces: 干净的最终纯正 DDD 仓库结构与零白名单架构守卫。

- [ ] **Step 1: Add legacy DB snapshot compatibility test and tighten `internal/arch_test.go`**

1. 在 `internal/infrastructure/persistence/store/legacy_compat_test.go` 编写 `TestLegacyStateSnapshotFullCompatibility`：写入不含 `Protocol`、单字符串资源地址、无 `MappingPorts` 的历史 JSON `state` 行到 SQLite，通过新 `uow` + `PolicyCompiler` 读取并执行一次新事务提交，断言零报错、版本正常递增、旧设备/资源完整保留。
2. 清空 `internal/arch_test.go` 的过渡期白名单，确保 `internal/` 下除 `domain`、`application`、`infrastructure`、`interfaces`、`di` 外不再残留旧业务平铺目录。

- [ ] **Step 2: Move data plane to `internal/infrastructure/runtime/` and persistence store to `internal/infrastructure/persistence/store/`**

1. 将 `internal/gateway/` 与 `internal/runtime/{gateway,vpn,wireguard}` 迁入 `internal/infrastructure/runtime/{protocol,firewall,coordinator,vpn,wireguard}`，更新 `cmd/openvpn-gateway` 与 `internal/infrastructure/adapter/gateway/` 导入。
2. 将 `internal/store/` 迁入 `internal/infrastructure/persistence/store/`（保留全部 SQLite/PostgreSQL 迁移文件与契约测试）。
3. 更新 `deploy/windows/bundle.go` 导入路径。
4. 删除全部已替代的旧顶层目录（确认所有测试均已迁移至对应新包，不丢失任何测试用例）。
5. 运行 `make wire` 确认 `internal/di/wire_gen.go` 同步无误。
6. 同步更新 `AGENTS.md` 中的目录结构与验证约定。

- [ ] **Step 3: Run full backend + frontend + wire verification suite**

Run:
```bash
make wire
gofmt -l cmd internal deploy
go test ./...
go test -race ./...
go vet ./...
go build ./cmd/openvpn-admin ./cmd/openvpn-gateway
npm --prefix web ci
npm --prefix web run build
```
Expected:
- `gofmt -l` 输出为空；
- `go test ./...` 与 `go test -race ./...` 全绿（含零白名单 `TestDDDLayerBoundaries`）；
- `go vet ./...` 零告警；
- 双二进制 `openvpn-admin`、`openvpn-gateway` 编译成功；
- 前端构建成功。

- [ ] **Step 4: Verify no legacy internal packages remain and check git status**

Run: `find internal -maxdepth 2 -type d | sort`
Expected: 仅包含 `internal/application`, `internal/di`, `internal/domain`, `internal/infrastructure`, `internal/interfaces` 及其标准子目录。

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "refactor(architecture): finalize DDD layout, move runtime data plane, remove legacy packages, and update AGENTS.md"
```
