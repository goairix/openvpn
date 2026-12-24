# M1：零信任访问治理与自助审批实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在现有 4 层 DDD 架构与零信任 `nftables` 数据面之上，分 4 个子阶段完整交付 M1 零信任访问治理能力：资源元数据/资源组/访问模板、时间窗与源 IP/离线 GeoIP 条件访问及无风暴动态发布、JIT 权限自助申请与审批流、VPN 数据面 Step-Up 重认证与定期权限复核。

**Architecture:** 静态配置类治理对象（资源扩展元数据、资源组、访问模板、授权条件、Step-Up 全局开关）以向后兼容字段存入 `statedoc.State`；高频运行态对象（离线 GeoIP 库、JIT 申请单、Step-Up 通行证、复核活动与条目）统一存入迁移 `004_zero_trust_governance.sql` 的独立 SQL 表（全表携带 `gateway_id DEFAULT 'default'` 预留 M3）。策略编译通过注入 `DynamicPolicyContext`（实时时间、设备公网端点、有效 Step-Up 映射、离线 GeoIP 查找）确保正常写事务与 5 秒 `ReconcileDynamicPolicy` 共享同一零信任求值语义，且仅在 `SnapshotDigest` 变化时才递增版本并推送网关。

**Tech Stack:** Go 1.26 (`net/netip`, `database/sql`, `google/wire`, 纯 Go 标准库), SQLite (`modernc.org/sqlite`), PostgreSQL (`pgx/v5`), React + TypeScript + Vite + Ant Design 6 (`web/`).

**Spec:** [2026-12-24-m1-zero-trust-governance-design.md](../specs/2026-12-24-m1-zero-trust-governance-design.md)（总体路线图见 [2026-12-24-enterprise-evolution-roadmap.md](../specs/2026-12-24-enterprise-evolution-roadmap.md)）

## Global Constraints

- 默认在主仓库检出中工作，禁止创建或使用 Git worktree。
- 严格遵守 4 层 DDD 分层与 `internal/arch_test.go`：`domain/` 禁引 `net/http`、`database/sql` 或外层包；`application/` 仅依赖 `domain/`；`interfaces/` 禁直接访问 `infrastructure/`、`di/` 或 `database/sql`。
- 不引入新第三方 Go 或 npm 依赖，坚持 Go 1.26 标准库与现有 `go.mod` / `web/package.json`。
- SQL 迁移与仓储必须同时支持 SQLite 与 PostgreSQL；时间戳统一写入定长 UTC `2006-01-02T15:04:05.000000000Z`。
- 所有新 HTTP 路由必须在 `internal/interfaces/http/middleware/rbac.go` 显式映射（默认拒绝），个人端路由显式加入 `PersonalRoute`，写操作保持 CSRF 与同源校验，修改 Wire 装配后必须执行 `make wire` 并提交 `internal/di/wire_gen.go`。
- 严禁泄露未授权资源内网 IP/端口、私钥、Session Token 或密码到 API、日志或审计；CSV 导出必须执行防公式注入转义。
- 每完成一个独立可验证的 Task，运行受影响包 `go test -race` / `gofmt` / 前端校验后小步提交。

## Review Focus

1. **普通用户与非管理员 Owner 跨权越界**：`/api/me/requestable` 绝不能返回未授权资源的真实 IP/CIDR/端口；资源 Owner 仅能通过 `/api/me/approvals` 和 `/api/me/reviews` 处理其名下条目，绝不能审批或复核授予自己的授权（防自批），且不能访问任何 `/admin` 接口。
2. **动态策略版本风暴与写锁死锁**：5 秒 `ReconcileDynamicPolicy` 在无条件翻转时必须做到零 DB 写入与零 `desired_policies.version` 递增；采集网关设备公网端点 RPC 必须在**未持有 `MutationMu`** 时执行，避免网关短暂超时阻塞全部写接口。
3. **跨午夜时间窗与时区边界错误**：如 `Asia/Shanghai` 周一 `22:00–02:00` 在周二 `01:00` 必须归属周一窗口放行，在周二 `23:00` 必须拒绝；非法 IANA 时区名必须在保存校验时拒绝而不能在编译期 panic。
4. **正常写事务与动态上下文不一致窗口**：当管理员在某用户尚未完成 Step-Up 或位于时间窗外时修改其他授权，`facade.Service.Update` 若不注入同一 `DynamicPolicyContext`，会短暂把受 Step-Up/条件保护的资源下发到网关。两者必须共享同一 `DynamicPolicyProvider`。
5. **并发双审、TTL 降级与删资源悬挂引用**：两名审批人并发批准同一申请单必须通过 SQL CAS 仅放行一次（第二次 409）；批准临时申请或应用访问模板时不得将用户已有的更长/永久直授缩短；删除资源或资源组时必须同步清理组引用、模板引用与关联授权。

---

## Phase M1-P1：资源元数据、资源组与访问模板

### Task 1：资源元数据、资源组、访问模板领域模型与策略编译展开

**Files:**
- Create: `internal/domain/access/model/governance.go`
- Create: `internal/domain/access/service/governance_test.go`
- Modify: `internal/domain/access/model/grant.go`
- Modify: `internal/domain/access/model/resource.go`
- Modify: `internal/domain/access/service/compiler.go`
- Modify: `internal/domain/access/service/simulator.go`
- Modify: `internal/infrastructure/persistence/statedoc/state.go`
- Modify: `internal/infrastructure/persistence/policy/policy.go`
- Modify: `internal/infrastructure/persistence/facade/service.go`

**Interfaces:**
- Produces:
  - `model.TargetKind` (`TargetResource = "resource"`, `TargetGroup = "group"`, `(TargetKind).Effective() TargetKind`)
  - `model.ResourceMeta` (`Description`, `Tags`, `OwnerIDs`, `Requestable`, `MaxGrantTTLHours`, `RequireStepUp`, `GatewayGroupID`)
  - `model.ResourceGroup` (`ID`, `Name`, `Description`, `ResourceIDs`, `Tags`, `OwnerIDs`, `Requestable`, `MaxGrantTTLHours`, `RequireStepUp`, `GatewayGroupID`)
  - `model.AccessTemplate` (`ID`, `Name`, `Description`, `ResourceIDs`, `GroupIDs`, `DefaultTTLHours`, `Condition`)
  - `model.Grant` 扩展 `TargetKind`, `TemplateID`, `Condition`（`SameKey` 按 `(Kind, SubjectID, TargetKind.Effective(), ResourceID)` 比较）
  - `model.CompileInput` 扩展 `ResourceGroups map[string]ResourceGroup`, `ResourceMetadata map[string]ResourceMeta`

- [ ] **Step 1: Write failing domain compiler and simulator tests**

在 `internal/domain/access/service/governance_test.go` 编写表驱动测试覆盖：
1. `TestBuildSnapshot_ResourceGroupExpansion`：授权 `Grant{Kind: UserSubject, TargetKind: TargetGroup, ResourceID: "grp-prod"}` 展开组内全部资源（含 L4 端口规则与映射站点地址），从组内移除资源后快照同步移除目标。
2. `TestBuildSnapshot_LegacyEmptyTargetKind`：`TargetKind == ""` 兼容既有单资源授权。
3. `TestSimulate_GroupGrantMatchedChain`：权限模拟器命中组授权时在 `MatchedGrants` 标注来源资源组信息。
4. `TestGrant_SameKeyDistinctTargetKind`：同 ID 的 `TargetResource` 与 `TargetGroup` 不互相覆盖。

- [ ] **Step 2: Run test to verify failure**

Run: `go test -v ./internal/domain/access/service -run "TestBuildSnapshot_ResourceGroup|TestSimulate_GroupGrant|TestGrant_SameKey"`
Expected: FAIL（类型与字段未定义）

- [ ] **Step 3: Implement domain models, `statedoc` fields, compiler expansion, and simulator bridge**

1. 在 `internal/domain/access/model/governance.go` 定义 `TargetKind`、`ResourceMeta`、`ResourceGroup`、`AccessTemplate` 及规范化/校验方法（标签小写去重 <=16 项、单标签 <=32 字符、`OwnerIDs` 去重 <=10 项、`MaxGrantTTLHours` 0..720）。
2. 在 `internal/domain/access/model/grant.go` 扩展 `Grant`（`TargetKind`、`TemplateID`）与 `CompileInput`（`ResourceGroups`、`ResourceMetadata`）。
3. 在 `internal/domain/access/service/compiler.go` 的 `indexGrants` / `BuildSnapshot` 支持 `TargetGroup` 展开（过滤已过期 Grant，校验组存在性，并集合并不产生重复 CIDR/端口规则）。
4. 在 `internal/domain/access/service/simulator.go` 的 `SimulationContext`、`UserResourcesAt`、`Simulate` 支持组授权展开及 `MatchedGrant` 展示组名。
5. 在 `internal/infrastructure/persistence/statedoc/state.go`、`policy/policy.go`、`facade/service.go` 同步映射 `ResourceMetadata`、`ResourceGroups`、`AccessTemplates` 与 `Grant.TargetKind`/`TemplateID`，保持 JSON 零破坏向后兼容。

- [ ] **Step 4: Run tests and architecture check**

Run: `go test -race ./internal/domain/access/... ./internal/infrastructure/persistence/policy/... ./internal`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/domain/access internal/infrastructure/persistence/statedoc internal/infrastructure/persistence/policy internal/infrastructure/persistence/facade
git commit -m "feat(access): add resource metadata, resource groups, and group grant compilation"
```

---

### Task 2：资源组与访问模板仓储、应用服务、HTTP API、审计与 DI 装配

**Files:**
- Create: `internal/domain/access/repository/governance.go`
- Create: `internal/application/access/dto/command/governance.go`
- Create: `internal/application/access/service/governance.go`
- Create: `internal/application/access/service/governance_test.go`
- Create: `internal/infrastructure/persistence/repository/access/governance.go`
- Create: `internal/interfaces/http/handler/access/governance.go`
- Modify: `internal/domain/access/model/resource.go`
- Modify: `internal/application/access/service/resource.go`
- Modify: `internal/application/access/service/grant.go`
- Modify: `internal/application/access/service/portal_view.go`
- Modify: `internal/infrastructure/persistence/repository/access/resource.go`
- Modify: `internal/infrastructure/persistence/repository/access/grant.go`
- Modify: `internal/infrastructure/persistence/repository/access/portal_view.go`
- Modify: `internal/domain/observability/service/audit_formatter.go`
- Modify: `internal/interfaces/http/handler/access/resource.go`
- Modify: `internal/interfaces/http/handler/access/grant.go`
- Modify: `internal/interfaces/http/middleware/rbac.go`
- Modify: `internal/interfaces/http/router/router.go`
- Modify: `internal/di/modules/access.go`
- Modify: `internal/di/wire.go` + regenerate `internal/di/wire_gen.go`

**Interfaces:**
- Produces:
  - `repository.GovernanceRepository`: `ListResourceGroups`, `SaveResourceGroup`, `DeleteResourceGroup`, `ListAccessTemplates`, `SaveAccessTemplate`, `DeleteAccessTemplate`, `ApplyAccessTemplate`
  - `service.GovernanceService`: `ListGroups`, `SaveGroup`, `DeleteGroup`, `ListTemplates`, `SaveTemplate`, `DeleteTemplate`, `ApplyTemplate`
  - HTTP 路由（均要求 `ModuleResources`）：
    - `GET /api/resource-groups`, `POST /api/resource-groups`, `PUT /api/resource-groups/{id}`, `DELETE /api/resource-groups/{id}`
    - `GET /api/access-templates`, `POST /api/access-templates`, `PUT /api/access-templates/{id}`, `DELETE /api/access-templates/{id}`, `POST /api/access-templates/{id}/apply`

- [ ] **Step 1: Write failing service & HTTP RBAC tests**

在 `internal/application/access/service/governance_test.go` 编写测试：
1. 保存/更新/删除资源组：组名冲突拒绝、引用不存在的资源 ID 拒绝、删除资源时同步清理组与模板引用、删除资源组时同步清理指向该组的 `Grant`。
2. `ApplyTemplate`：套用模板为目标主体写入资源+组授权；当目标用户已有某资源的永久或更长 TTL 直授时，**保留较长有效期不降级**。
3. 路由 RBAC 测试：无 `ModuleResources` 的普通管理员调用上述接口返回 403；个人端会话返回 403。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -v ./internal/application/access/service -run "TestGovernance"`
Expected: FAIL

- [ ] **Step 3: Implement repository, application service, handlers, RBAC, audit formatter, and Wire DI**

1. 扩展 `ResourceService.Save` / `ResourceRepository.Save` 支持可选 `ResourceMeta`（校验 `OwnerIDs` 指向已存在且未删除用户）；`ResourceRepository.Delete` 级联清理 `ResourceMetadata`、`ResourceGroups.ResourceIDs` 与 `AccessTemplates.ResourceIDs`。
2. 扩展 `GrantService.Add` / `Revoke` 支持 `TargetKind`（`resource` / `group`）。
3. 实现 `GovernanceRepository`（经 `uow.PolicyCommitter.WithinPolicyTx` 原子持久化状态+策略快照+审计）与 `GovernanceService`。
4. 在 `PortalViewService` 的 `/api/state`（当调用者拥有 `ModuleResources` 时）附带 `ResourceMetadata`、`ResourceGroups`、`AccessTemplates` 视图（按模块严格裁剪，不向无权限模块泄露）。
5. 在 `audit_formatter.go` 补充 `resource_group.save/delete`、`access_template.save/delete/apply` 中文渲染。
6. 注册路由至 `router.go` 与 `middleware/rbac.go`，更新 `internal/di/modules/access.go`，执行 `make wire`。

- [ ] **Step 4: Run tests, vet, and wire verification**

Run: `make wire && go test -race ./internal/domain/... ./internal/application/access/... ./internal/interfaces/http/... ./internal && go vet ./...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/
git commit -m "feat(access): add resource group and access template APIs with RBAC and DI wiring"
```

---

### Task 3：前端资源元数据、资源组与访问治理骨架 UI（M1-P1）

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/api/client.ts`
- Modify: `web/src/app/adminRoutes.ts`
- Modify: `web/src/pages/resources/ResourceForm.tsx`
- Modify: `web/src/pages/resources/GrantForm.tsx`
- Modify: `web/src/pages/resources/GrantsTable.tsx`
- Modify: `web/src/pages/resources/ResourcesPage.tsx`
- Create: `web/src/pages/resources/ResourceGroupsPanel.tsx`
- Create: `web/src/pages/governance/GovernancePage.tsx`
- Create: `web/src/pages/governance/AccessTemplatesPanel.tsx`

- [ ] **Step 1: Add TypeScript types and API client methods**

在 `web/src/api/types.ts` 和 `client.ts` 新增 `ResourceMeta`、`ResourceGroup`、`AccessTemplate`、`Grant.TargetKind` 及 CRUD/套用接口调用方法。

- [ ] **Step 2: Enhance `/admin/resources` and add `/admin/governance` route**

1. `ResourceForm.tsx`：新增描述、标签（Tag 输入）、资源负责人多选、开放自助申请开关、单次最长申请时长、要求数据面 Step-Up 开关。
2. `ResourceGroupsPanel.tsx`：在 `/admin/resources` 新增「资源组」Tab，支持新建/编辑/删除资源组并勾选成员资源与组级元数据。
3. `GrantForm.tsx` & `GrantsTable.tsx`：支持选择授予「单个资源」或「资源组」，列表中以标签区分。
4. `adminRoutes.ts`：在「访问管理」分组新增 `governance`（「访问治理」，`module: 'resources'`），`GovernancePage.tsx` 首批挂载「访问模板」Tab（含一键套用弹窗），为后续 M1-P3/P4 的「审批队列」「权限复核」预留 Tab 位。

- [ ] **Step 3: Validate frontend formatting, lint, and production build**

Run: `npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build`
Expected: PASS（零告警、零类型错误）

- [ ] **Step 4: Commit**

```bash
git add web/
git commit -m "feat(web): add resource groups, metadata controls, and access templates UI"
```

---

## Phase M1-P2：条件访问（时间窗 + 源 IP/离线 GeoIP）与无风暴动态发布

### Task 4：双库迁移 `004_zero_trust_governance.sql` 与基础持久化契约

**Files:**
- Create: `internal/infrastructure/persistence/store/migrations/004_zero_trust_governance.sql`
- Create: `internal/infrastructure/persistence/store/migrations/postgres/004_zero_trust_governance.sql`
- Modify: `internal/infrastructure/persistence/store/store.go`
- Modify: `internal/infrastructure/persistence/store/postgres.go`
- Create: `internal/infrastructure/persistence/store/governance_migrations_test.go`

**Interfaces:**
- Produces:
  - SQLite 与 PostgreSQL 一致建表：`geo_ip_ranges`、`access_requests`、`stepup_grants`、`review_campaigns`、`review_items`（运行态表统一带 `gateway_id TEXT NOT NULL DEFAULT 'default'` 与规范索引）。
  - `Store.AppendDynamicSnapshot(ctx context.Context, actor, action string, build func(state domain.State, version uint64) (domain.Snapshot, bool, error)) (published bool, version uint64, err error)`：在事务内读取 `state` 与 `latest` 版本，仅当 `build` 返回 `changed=true` 时才递增写入 `desired_policies` 并记审计，绝不改写 `state` 表。

- [ ] **Step 1: Write failing migration and `AppendDynamicSnapshot` tests**

在 `internal/infrastructure/persistence/store/governance_migrations_test.go` 编写测试：
1. 干净初始化与二次重复打开 SQLite（以及可选 PostgreSQL）幂等执行 `004_zero_trust_governance.sql`，验证 5 张新表及索引均存在。
2. `TestStore_AppendDynamicSnapshot_NoOpDoesNotBumpVersion`：`changed=false` 时不递增 `desired_policies.version`、不新增审计记录。
3. `TestStore_AppendDynamicSnapshot_ChangedBumpsVersionWithoutMutatingState`：`changed=true` 时递增 `desired_policies.version`、保持 `state` 字节不变并写入审计。

- [ ] **Step 2: Run test to verify failure**

Run: `go test -v ./internal/infrastructure/persistence/store -run "TestGovernanceMigrations|TestStore_AppendDynamicSnapshot"`
Expected: FAIL

- [ ] **Step 3: Create SQLite & PostgreSQL `004_zero_trust_governance.sql` and wire into `store.go` / `postgres.go`**

在两份 SQL 中使用幂等 `CREATE TABLE IF NOT EXISTS` 与 `CREATE INDEX IF NOT EXISTS`，注册进 `sqliteMigrations` 与 `postgresMigrations`，实现 `AppendDynamicSnapshot`（PostgreSQL 使用 `SELECT body FROM state WHERE id = 1 FOR UPDATE` 串行化版本号分配）。

- [ ] **Step 4: Run store tests**

Run: `go test -race ./internal/infrastructure/persistence/store/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/infrastructure/persistence/store
git commit -m "feat(store): add 004 zero-trust governance migrations and dynamic snapshot commit"
```

---

### Task 5：条件访问领域求值引擎、离线 GeoIP 前缀匹配器与模拟器增强

**Files:**
- Create: `internal/domain/access/model/condition.go`
- Create: `internal/domain/access/service/condition.go`
- Create: `internal/domain/access/service/condition_test.go`
- Create: `internal/domain/access/repository/geoip.go`
- Create: `internal/infrastructure/persistence/store/geoip.go`
- Create: `internal/infrastructure/persistence/repository/access/geoip.go`
- Modify: `internal/domain/access/model/grant.go`
- Modify: `internal/domain/access/service/compiler.go`
- Modify: `internal/domain/access/service/simulator.go`
- Modify: `internal/infrastructure/persistence/statedoc/state.go`
- Modify: `internal/infrastructure/persistence/policy/policy.go`

**Interfaces:**
- Produces:
  - `model.TimeWindow`, `model.AccessCondition`（含 `Validate() error`：合法 IANA TZ、Weekday `0..6`、Minute `0..1439` / `1..1440` 且 `Start != End`、合法 CIDR、2 字母 ISO 国家码）
  - `service.EvaluateCondition(cond *model.AccessCondition, now time.Time, sourceIP netip.Addr, lookupCountry func(netip.Addr) string) (bool, string)`
  - `service.GeoIPMatcher`（不可变有序 IPv4/IPv6 前缀表，最长前缀匹配 `Lookup(ip netip.Addr) string`）
  - `model.CompileInput` 扩展 `DeviceEndpoints map[string]netip.Addr`, `CountryLookup func(netip.Addr) string`
  - `model.SimulationInput` 扩展 `At *time.Time`, `SourceIP netip.Addr`

- [ ] **Step 1: Write failing condition & GeoIP unit tests**

在 `internal/domain/access/service/condition_test.go` 编写表驱动测试覆盖：
1. 普通时间窗（`Asia/Shanghai` 工作日 `09:00–18:00`）边界（08:59 拒、09:00 放、17:59 放、18:00 拒）。
2. **跨午夜时间窗**（周一 `22:00–02:00`）：周一 22:30 放、周二 01:30 放、周二 02:00 拒、周二 22:30 拒。
3. 源 CIDR 拒绝优先（`DeniedSourceCIDRs` 覆盖 `AllowedSourceCIDRs`）；无公网观测 IP 时 Fail-Closed 拒绝。
4. 离线 `GeoIPMatcher` 最长前缀匹配（`/24` 覆盖 `/16`）、未导入数据时 `AllowedCountries` Fail-Closed 拒绝。
5. `BuildSnapshot` 按每设备公网端点独立评估：同一用户设备 A 在国内 IP 放行条件资源、设备 B 在境外 IP 拦截条件资源但仍放行普通资源。
6. `Simulate` 传入 `At` 与 `SourceIP` 返回精确的 `ConditionMatched` 与 `ConditionReason`。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -v ./internal/domain/access/service -run "TestEvaluateCondition|TestGeoIPMatcher|TestBuildSnapshot_Conditional|TestSimulate_Conditional"`
Expected: FAIL

- [ ] **Step 3: Implement condition evaluator, GeoIP SQL store + in-memory matcher, compiler & simulator integration**

实现 `condition.go`、`store/geoip.go`（支持原子全量替换 `ReplaceGeoIPRanges`，校验每行 `CIDR,CC` 格式并限制最大 200,000 行 / 8 MiB）以及 `compiler.go`/`simulator.go` 按设备条件编译。

- [ ] **Step 4: Run tests**

Run: `go test -race ./internal/domain/access/... ./internal/infrastructure/persistence/store/... ./internal/infrastructure/persistence/policy/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/domain/access internal/infrastructure/persistence
git commit -m "feat(access): add conditional access evaluator, offline GeoIP matcher, and simulator support"
```

---

### Task 6：无风暴动态策略发布（`ReconcileDynamicPolicy`）、GeoIP 管理 API 与前端 UI

**Files:**
- Create: `internal/domain/gateway/port/dynamic_policy.go`
- Create: `internal/application/access/service/geoip.go`
- Create: `internal/interfaces/http/handler/access/geoip.go`
- Create: `internal/application/gateway/service/dynamic_reconcile_test.go`
- Modify: `internal/application/gateway/service/publisher.go`
- Modify: `internal/application/gateway/service/runtime.go`
- Modify: `internal/infrastructure/persistence/facade/service.go`
- Modify: `internal/application/access/service/simulate.go`
- Modify: `internal/interfaces/http/handler/access/simulate.go`
- Modify: `internal/interfaces/http/middleware/rbac.go`
- Modify: `internal/interfaces/http/router/router.go`
- Modify: `internal/domain/observability/service/audit_formatter.go`
- Modify: `internal/di/modules/access.go`
- Modify: `internal/di/modules/gateway.go`
- Modify: `internal/di/provider/persistence.go`
- Modify: `internal/di/wire.go` + regenerate `internal/di/wire_gen.go`
- Modify: `web/src/api/types.ts`
- Modify: `web/src/api/client.ts`
- Modify: `web/src/pages/resources/GrantForm.tsx`
- Modify: `web/src/pages/resources/GrantsTable.tsx`
- Modify: `web/src/pages/resources/PolicySimulator.tsx`
- Modify: `web/src/pages/security/SecurityPage.tsx`

**Interfaces:**
- Produces:
  - `facade.DynamicContextProvider`：供 `facade.Service.Update` 与 `RuntimeService.Reconcile` 共用，注入 `Now`、`DeviceEndpoints`、`ActiveStepUp`、`CountryLookup`（**确保正常写事务与周期 Reconcile 策略语义 100% 一致**）。
  - `RuntimeService.Reconcile` 顺序：
    1. 在**未持有 `MutationMu`** 时按需采集 `DeviceEndpoints`（仅当存在源 IP/地域条件授权时）；
    2. 持有 `MutationMu`：清理过期 Grant/申请单 → 执行 `ReconcileDynamicPolicy`（比对最新计算快照的 `SnapshotDigest` 与 `LatestDesired` 摘要，仅不同时调用 `AppendDynamicSnapshot`）→ 调用 `PublishCoordinator.PublishLatest`。
  - 超管 GeoIP API（`IsSuperAdmin()`）：
    - `GET /api/security/geoip/status`
    - `PUT /api/security/geoip`（导入 CSV/TSV，8 MiB 上限，记审计 `geoip.import`）
    - `POST /api/security/geoip/lookup`（测试单 IP 归属）

- [ ] **Step 1: Write failing dynamic reconcile tests**

在 `internal/application/gateway/service/dynamic_reconcile_test.go` 编写测试：
1. `TestReconcileDynamicPolicy_NoChangeSkipsCommitAndPublish`：同一时间窗内连续调用 5 次 `Reconcile`，`desired_policies.version` 保持不变，网关 `ApplyPolicy` 仅调用初始 1 次。
2. `TestReconcileDynamicPolicy_WindowBoundaryTriggersSinglePublish`：时钟跨过时间窗结束边界时，递增一次版本、下发剔除该资源的新快照，且下发失败时自动触发 `Isolate` 隔离受影响设备。
3. `TestReconcileDynamicPolicy_DoesNotHoldMutationMuDuringEndpointRPC`：模拟慢速网关 `Sessions()` RPC，验证并发获取 `MutationMu` 不被阻塞。

- [ ] **Step 2: Run test to verify failure**

Run: `go test -v ./internal/application/gateway/service -run "TestReconcileDynamicPolicy"`
Expected: FAIL

- [ ] **Step 3: Implement dynamic context provider, `ReconcileDynamicPolicy`, GeoIP API, Wire DI, and frontend UI**

1. 注入 `DynamicContextProvider` 到 `facade.Service` 与 `ReconcileCollaborators`。
2. 补齐 `geoip.go` 应用服务、HTTP handler、RBAC、路由与 `make wire`。
3. 升级前端：
   - `GrantForm.tsx` / `GrantsTable.tsx`：折叠式「高级条件访问」表单（时区选择、星期勾选、起止时间、允许/拒绝 CIDR 与国家码）与列表摘要标签；
   - `PolicySimulator.tsx`：新增可选「模拟时间」与「模拟来源公网 IP」输入及条件/Step-Up 判定展示；
   - `SecurityPage.tsx`：新增「离线地域 IP 库」导入与测试卡片。

- [ ] **Step 4: Run Go & frontend verification**

Run: `make wire && go test -race ./... && go vet ./... && npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/ web/
git commit -m "feat(access,gateway): add digest-gated dynamic policy reconcile and conditional access UI"
```

---

## Phase M1-P3：JIT 权限自助申请与审批流

### Task 7：JIT 申请领域模型、SQL 仓储与审批应用服务

**Files:**
- Create: `internal/domain/access/model/request.go`
- Create: `internal/domain/access/repository/request.go`
- Create: `internal/infrastructure/persistence/store/access_requests.go`
- Create: `internal/infrastructure/persistence/repository/access/request.go`
- Create: `internal/application/access/dto/command/request.go`
- Create: `internal/application/access/service/request.go`
- Create: `internal/application/access/service/request_test.go`
- Modify: `internal/domain/observability/model/alert.go`
- Modify: `internal/domain/observability/service/audit_formatter.go`
- Modify: `internal/application/observability/service/alert.go`

**Interfaces:**
- Produces:
  - `repository.AccessRequestRepository`: `Create`, `GetByID`, `List`, `CountPendingByRequester`, `HasPendingForTarget`, `Cancel`, `DecideCAS`, `ExpirePendingBefore`
  - `service.AccessRequestService`: `ListRequestable`, `ListMine`, `Submit`, `Cancel`, `ListPendingForOwner`, `ListAllForAdmin`, `Decide`
  - 新增 `AlertEvent`：`access_request.created`、`access_request.decided`

- [ ] **Step 1: Write failing JIT service & CAS concurrency tests**

在 `internal/application/access/service/request_test.go` 编写测试：
1. `TestListRequestable_RedactsTopology`：仅返回 `Requestable=true` 条目，且结构体中无 IP/CIDR/Port 字段。
2. `TestSubmit_EnforcesPendingCapAndDedup`：同用户同目标重复申请返回 409，超过 10 条待审批返回 400/429，超 `MaxGrantTTLHours` 返回 400。
3. `TestDecide_BlocksSelfApproval`：Owner/管理员尝试审批自己提交的申请单返回 403。
4. `TestDecide_ConcurrentApprovalCAS`：10 个 goroutine 并发批准同一申请单，仅 1 个成功、其余返回 409。
5. `TestDecide_ApproveDoesNotShortenExistingLongerGrant`：申请人已有永久直授时，审批通过 2 小时申请不覆盖为 2 小时。
6. `TestDecide_OwnerScopeIsolation`：非管理员 Owner 只能审批 `OwnerIDs` 包含自己的目标，尝试审批他人资源返回 403。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -v ./internal/application/access/service -run "TestListRequestable|TestSubmit_|TestDecide_"`
Expected: FAIL

- [ ] **Step 3: Implement SQL store, repository, `AccessRequestService`, webhook alerts, and audit formatting**

实现 `store/access_requests.go`（SQLite/PostgreSQL 双兼容参数绑定与 `DecideCAS` `WHERE id=? AND status='pending'`）、`service/request.go`（审批通过后在 `GrantService` 落库并立即发布策略 + 推送 Webhook），并将 `ExpirePendingBefore` 接入 `ReconcileCollaborators`。

- [ ] **Step 4: Run tests**

Run: `go test -race ./internal/domain/... ./internal/application/access/... ./internal/application/observability/... ./internal/infrastructure/persistence/store/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/
git commit -m "feat(access): add JIT access request repository, CAS approval service, and webhook alerts"
```

---

### Task 8：JIT HTTP 接口、RBAC、DI 装配与个人门户/管理端审批 UI

**Files:**
- Create: `internal/interfaces/http/handler/access/request.go`
- Create: `internal/interfaces/http/handler/access/request_test.go`
- Modify: `internal/interfaces/http/middleware/rbac.go`
- Modify: `internal/interfaces/http/router/router.go`
- Modify: `internal/di/modules/access.go`
- Modify: `internal/di/modules/gateway.go`
- Modify: `internal/di/wire.go` + regenerate `internal/di/wire_gen.go`
- Modify: `web/src/api/types.ts`
- Modify: `web/src/api/client.ts`
- Create: `web/src/pages/connection/AccessRequestPanel.tsx`
- Create: `web/src/pages/connection/OwnerApprovalPanel.tsx`
- Create: `web/src/pages/governance/ApprovalQueuePanel.tsx`
- Modify: `web/src/pages/connection/PersonalPortal.tsx`
- Modify: `web/src/pages/connection/AdminConnectionPage.tsx`
- Modify: `web/src/pages/governance/GovernancePage.tsx`

- [ ] **Step 1: Write failing HTTP & RBAC handler tests**

验证：
1. 个人端会话可调用 `/api/me/requestable`、`/api/me/access-requests`、`/api/me/approvals`，但调用 `/api/access-requests` 返回 403；
2. 审批通过后触发 `publishAfter` 实时下发网关；
3. 管理员审批缩短时长超过原申请时长返回 400。

- [ ] **Step 2: Implement HTTP handlers, RBAC mapping, DI wiring, and UI**

1. 注册个人门户路由（`PersonalRoute`）与管理端路由（`ModuleResources`），执行 `make wire`。
2. 个人门户新增「申请权限」Tab（脱敏目录 + 申请弹窗 + 我的申请记录/撤销）与按需显示的「待我审批」Tab（仅当 `approvals` 有条目或当前用户是至少一个资源/资源组 Owner 时显示）。
3. `/admin/governance` 接入「审批队列」Tab（支持状态筛选、批量/单条批准并可缩短时长、拒绝并填写原因）。

- [ ] **Step 3: Run full Go & frontend checks**

Run: `make wire && go test -race ./... && npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add internal/ web/
git commit -m "feat(access,web): expose JIT access request APIs and personal/admin approval UI"
```

---

## Phase M1-P4：VPN 数据面 Step-Up 重认证与定期权限复核

### Task 9：Step-Up 数据面会话重认证（模型、SQL 仓储、策略联动、API 与 DI）

**Files:**
- Create: `internal/domain/auth/model/stepup.go`
- Create: `internal/domain/auth/repository/stepup.go`
- Create: `internal/infrastructure/persistence/store/stepup.go`
- Create: `internal/infrastructure/persistence/repository/auth/stepup.go`
- Create: `internal/application/auth/service/stepup.go`
- Create: `internal/application/auth/service/stepup_test.go`
- Create: `internal/interfaces/http/handler/auth/stepup.go`
- Modify: `internal/domain/auth/model/security_policy.go`
- Modify: `internal/infrastructure/persistence/statedoc/state.go`
- Modify: `internal/domain/access/model/grant.go`
- Modify: `internal/domain/access/service/compiler.go`
- Modify: `internal/domain/access/service/simulator.go`
- Modify: `internal/application/auth/service/mfa.go`
- Modify: `internal/application/auth/service/session.go`
- Modify: `internal/application/identity/service/account.go`
- Modify: `internal/application/access/service/portal_view.go`
- Modify: `internal/interfaces/http/middleware/rbac.go`
- Modify: `internal/interfaces/http/router/router.go`
- Modify: `internal/domain/observability/service/audit_formatter.go`
- Modify: `internal/di/modules/auth.go`
- Modify: `internal/di/modules/gateway.go`
- Modify: `internal/di/wire.go` + regenerate `internal/di/wire_gen.go`

**Interfaces:**
- Produces:
  - `repository.StepUpRepository`: `Create`, `ActiveByUser`, `ActiveMap(ctx, now) (map[string]time.Time, error)`, `RevokeByUser`, `PurgeExpired`
  - `service.StepUpService`: `Status`, `Verify`（TOTP 防重放或本地密码校验 + 限流）, `RevokeSelf`, `ForceRevokeUser`
  - HTTP 路由：
    - `GET /api/me/stepup`, `POST /api/me/stepup/verify`, `DELETE /api/me/stepup`（`PersonalRoute`）
    - `DELETE /api/users/{id}/stepup`（`ModuleAccounts || ModuleSessions` + `CanManageAccount` 校验）
    - `GET/PUT /api/security/policy` 扩展 `DataPlaneReAuthHours`、`StepUpTTLHours`、`StepUpRequireMFA`

- [ ] **Step 1: Write failing Step-Up policy compilation & verification tests**

在 `internal/application/auth/service/stepup_test.go` 与 `internal/domain/access/service/governance_test.go` 编写测试：
1. 资源标记 `RequireStepUp=true`（或全局 `DataPlaneReAuthHours > 0`）时，未激活 Step-Up 的用户设备在 `BuildSnapshot` 中不包含该资源，但仍包含普通资源。
2. 已启用 TOTP 用户提交正确 6 位码激活通行证，重放同一码返回 401；未绑定 TOTP 且 `StepUpRequireMFA=true` 返回 `403 MFA_ENROLLMENT_REQUIRED`；LDAP/OIDC 无本地密码且未绑定 TOTP 时返回 `403 MFA_ENROLLMENT_REQUIRED`。
3. 激活后立即触发动态策略发布放行；主动注销、账号停用、改密、重置 MFA 或管理员强制吊销时立即撤销通行证并触发发布拦截。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -v ./internal/application/auth/service -run "TestStepUp"`
Expected: FAIL

- [ ] **Step 3: Implement Step-Up store, service, compiler gate, lifecycle revocation hooks, API, and Wire DI**

1. 接入 `ActiveStepUp` 到 `DynamicContextProvider` 与 `compiler.go` / `simulator.go`。
2. 在 `account.go`（停用/删除/重置密码）、`session.go`（自助改密）、`mfa.go`（重置 MFA）中联动调用 `stepupRepo.RevokeByUser`。
3. 注册路由、RBAC、审计渲染与 Wire DI（`make wire`）。

- [ ] **Step 4: Run tests**

Run: `make wire && go test -race ./internal/domain/... ./internal/application/auth/... ./internal/application/access/... ./internal/application/gateway/... ./internal/interfaces/http/... ./internal`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/
git commit -m "feat(auth,access): add data-plane Step-Up re-authentication with nftables enforcement"
```

---

### Task 10：定期权限复核（模型、SQL 仓储、逾期处理、合规报告导出、API 与 DI）

**Files:**
- Create: `internal/domain/access/model/review.go`
- Create: `internal/domain/access/repository/review.go`
- Create: `internal/infrastructure/persistence/store/reviews.go`
- Create: `internal/infrastructure/persistence/repository/access/review.go`
- Create: `internal/application/access/dto/command/review.go`
- Create: `internal/application/access/service/review.go`
- Create: `internal/application/access/service/review_test.go`
- Create: `internal/interfaces/http/handler/access/review.go`
- Modify: `internal/domain/observability/model/alert.go`
- Modify: `internal/application/observability/service/alert.go`
- Modify: `internal/domain/observability/service/audit_formatter.go`
- Modify: `internal/interfaces/http/middleware/rbac.go`
- Modify: `internal/interfaces/http/router/router.go`
- Modify: `internal/di/modules/access.go`
- Modify: `internal/di/modules/gateway.go`
- Modify: `internal/di/wire.go` + regenerate `internal/di/wire_gen.go`

**Interfaces:**
- Produces:
  - `repository.ReviewRepository`: `CreateCampaignWithItems`, `ListCampaigns`, `GetCampaign`, `ListItems`, `GetItem`, `DecideItemCAS`, `CompleteCampaignIfDone`, `CancelCampaign`, `ListDueSoonOrOverdueOpenCampaigns`
  - `service.ReviewService`: `CreateCampaign`, `ListCampaigns`, `CampaignDetail`, `CancelCampaign`, `DecideItem`, `BatchDecide`, `ListMyPendingItems`, `ExportCampaign`, `ProcessSchedule`
  - 新增 `AlertEvent`：`review.campaign_started`、`review.campaign_due_soon`、`review.campaign_overdue`
  - HTTP 路由：
    - `GET/POST /api/reviews/campaigns`、`GET /api/reviews/campaigns/{id}`、`POST /api/reviews/campaigns/{id}/cancel`、`POST /api/reviews/items/{itemId}/decide`、`POST /api/reviews/campaigns/{id}/batch-decide`（`ModuleResources`）
    - `GET /api/reviews/campaigns/{id}/export`（`ModuleResources || ModuleAudit`）
    - `GET /api/me/reviews`、`POST /api/me/reviews/{itemId}/decide`（`PersonalRoute`，仅限目标资源 Owner）

- [ ] **Step 1: Write failing review campaign, self-review guard, overdue auto-revoke, and CSV export tests**

在 `internal/application/access/service/review_test.go` 编写测试：
1. 创建 `all_permanent` 复核活动仅纳入无 TTL 或剩余 >30 天的授权；无匹配项返回 400。
2. 禁止复核授予自己的用户直授（返回 403）。
3. `revoke` 决策立即调用 `GrantService.Revoke` 撤权；`set_ttl` 收敛到期时间；所有条目完成时自动置活动为 `completed`。
4. 逾期活动：`auto_revoke_on_overdue=true` 时 `ProcessSchedule` 自动撤销剩余 `pending` 授权并写审计 `review.overdue_revoke`；`false` 时仅告警不撤权。
5. CSV 导出对含 `=CMD(...)` / 前导空格+公式 的备注字段安全转义。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -v ./internal/application/access/service -run "TestReview"`
Expected: FAIL

- [ ] **Step 3: Implement review SQL store, repository, service, Reconcile hook, HTTP handlers, RBAC, and Wire DI**

实现全部代码，将 `ReviewService.ProcessSchedule` 挂入 `ReconcileCollaborators`（按分钟级节流避免每 5 秒重复扫描），运行 `make wire`。

- [ ] **Step 4: Run tests**

Run: `make wire && go test -race ./... && go vet ./...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/
git commit -m "feat(access): add periodic access recertification campaigns, overdue handling, and compliance export"
```

---

### Task 11：前端 Step-Up 重认证、定期权限复核与在线指南更新

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/api/client.ts`
- Create: `web/src/pages/connection/StepUpBanner.tsx`
- Create: `web/src/pages/connection/OwnerReviewPanel.tsx`
- Create: `web/src/pages/governance/ReviewCampaignsPanel.tsx`
- Modify: `web/src/pages/connection/PersonalPortal.tsx`
- Modify: `web/src/pages/connection/AdminConnectionPage.tsx`
- Modify: `web/src/pages/governance/GovernancePage.tsx`
- Modify: `web/src/pages/security/SecurityPage.tsx`
- Modify: `web/src/pages/guide/AdminGuidePage.tsx`

- [ ] **Step 1: Implement Step-Up UI & Security Policy controls**

1. `StepUpBanner.tsx`：在 `/` 与 `/admin/connection` 顶部展示 Step-Up 倒计时/待验证提示条、TOTP/密码验证弹窗、遇到 `MFA_ENROLLMENT_REQUIRED` 引导打开 MFA 绑定弹窗、以及「主动锁定」按钮。
2. `SecurityPage.tsx`：新增「数据面会话重认证（Step-Up）」策略配置卡片（全局重认证周期、高敏资源单次时长、强制要求 TOTP）。

- [ ] **Step 2: Implement Review Campaigns UI & Admin Guide update**

1. `ReviewCampaignsPanel.tsx`：挂载至 `/admin/governance`「权限复核」Tab，支持创建复核活动弹窗、查看进度条、逐条/勾选批量提交「保留 / 收敛有效期 / 撤销」、取消活动与一键导出 CSV/JSON 合规报告。
2. `OwnerReviewPanel.tsx`：在个人门户为资源 Owner 展示待复核条目。
3. `AdminGuidePage.tsx`：补充 M1 零信任访问治理（资源组、访问模板、条件访问与离线 GeoIP、JIT 自助审批、Step-Up 重认证与定期权限复核）操作手册章节。

- [ ] **Step 3: Validate frontend**

Run: `npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build`
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add web/
git commit -m "feat(web): add Step-Up re-auth UI, access review campaigns, and guide documentation"
```

---

### Task 12：M1 全量集成验证、安全评审与交付文档收口

**Files:**
- Modify: `docs/superpowers/specs/2026-12-24-m1-zero-trust-governance-design.md`（状态更新与验收勾选记录）
- Modify: `AGENTS.md`（若涉及部署/行为约定同步更新）

- [ ] **Step 1: Run complete Go test, race, arch, vet, and dual-binary build**

Run:
```bash
gofmt -l cmd internal
go test -race ./...
go vet ./...
go build ./cmd/openvpn-admin ./cmd/openvpn-gateway
```
Expected: `gofmt` 无输出，全部测试与构建 0 失败。

- [ ] **Step 2: Run PostgreSQL migration & contract tests (when Docker/Postgres available)**

Run: 在本地 PostgreSQL 容器或测试 DSN 下运行 `internal/infrastructure/persistence/store` 契约测试，确认 `004_zero_trust_governance.sql` 及新表读写/CAS/时间戳在双库下行为一致；若环境不可用则明确记录未运行项。

- [ ] **Step 3: Run frontend CI checks**

Run: `npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build`
Expected: PASS

- [ ] **Step 4: Security & boundary self-review**

逐条核对本计划 `Review Focus` 中的 5 类高危边界条件对应的单测是否全部绿灯；确认无敏感字段泄露、无 `MutationMu` 跨网络 I/O 持有、无未映射路由。

- [ ] **Step 5: Update spec status and final commit**

```bash
git add docs/superpowers/specs/2026-12-24-m1-zero-trust-governance-design.md
git commit -m "docs(m1): mark M1 zero-trust governance spec verified"
```
