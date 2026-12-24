# OpenVPN 后端 DDD 重构实施计划 — Phase 2（核心授权策略域与身份目录域）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将核心策略引擎与资源/授权域（`access`，Stage 2）以及账号/RBAC/密码/LDAP 目录域（`identity`，Stage 3）完整迁移至纯正 DDD 四层架构，彻底断开 `policy -> gateway` 反向依赖，消除 `admin/routes.go`、`admin/users.go`、`admin/identity.go` 中的全部直接状态修改逻辑。

**Architecture:** 先将 `internal/policy` 的策略计算与 L3/L4 仿真引擎沉入 `internal/domain/access/service/` 并独立出纯领域快照模型（零 `gateway` 依赖），再建立 `application/access` 与 `interfaces/http/handler/access`；随后落地 `domain/identity`、`application/identity` 与 `infrastructure/adapter/identity`（LDAP），并通过 `PolicyUnitOfWork` 完成原子事务提交。

**Tech Stack:** Go 1.26、标准库、`github.com/go-ldap/ldap/v3`、`golang.org/x/crypto/bcrypt`。

**Spec:** [docs/superpowers/specs/2026-12-24-backend-ddd-refactor-design.md](../../specs/2026-12-24-backend-ddd-refactor-design.md)

## Global Constraints

- `internal/domain/access/...` 与 `internal/domain/identity/...` 零外部框架依赖，严禁导入 `internal/gateway`、`internal/store`、`net/http` 或 `github.com/go-ldap/ldap/v3`。
- 保持部门授权递归覆盖全部下级部门、有效权限取并集、限时授权精确按 UTC 过期校验且最长 365 天、节点隧道资源强约束为节点固定 `/32` 等全部业务规则不变。
- 保持“至少保留一个可用本地超级管理员”“普通管理员无法对管理员账号改密/停用/删除”“目录同步保护本地账号与已删账号防复活”“LDAP 同步先无锁拉取再短事务落库”等安全红线 100% 不变。
- 所有写操作继续通过 `PolicyUnitOfWork.WithinPolicyTx` 原子生成单调递增 `desired_policies.version` 与审计记录。

## Review Focus

- **循环部门树与孤儿资源防护**：部门父子关系形成环或授权引用已删除资源时，`PolicyCompiler` 必须返回领域错误而不能死循环或静默放行（由 Task 1 测试覆盖）。
- **限时授权边界与仿真时间点裁剪**：过期授权（`ExpiresAt <= now`）不得出现在编译后的 `PolicySnapshot` 中，且策略仿真在指定/当前时间点必须准确报告拒绝原因（由 Task 1 & Task 2 测试覆盖）。
- **普通管理员越权提权/旁路防护**：普通管理员拥有 `accounts` 模块权限但非超级管理员时，尝试修改管理员的密码/启用状态/模块权限/删除管理员必须返回 `KindForbidden`（由 Task 4 测试覆盖）。
- **LDAP 同步并发锁与离线降级**：并发手动/定时触发 LDAP 同步必须返回 `ErrSyncInProgress`（409）；LDAP 不可达时本地账号登录与完整管理流程不受影响，且错误写入同步状态与告警事件（由 Task 5 测试覆盖）。
- **用户停用/删除后的联动清理**：用户被停用或删除后，必须同步清理其 Web Session、MFA 挑战、触发网关策略发布并吊销其设备凭证，不能留下孤立会话或放行通道（由 Task 4 测试覆盖）。

---

### Task 1: `access` 领域层 — 资源、授权模型与纯领域策略编译器/仿真器

**Files:**
- Create: `internal/domain/access/errors/errors.go`
- Create: `internal/domain/access/model/resource.go`
- Create: `internal/domain/access/model/grant.go`
- Create: `internal/domain/access/model/snapshot.go`
- Create: `internal/domain/access/service/compiler.go`
- Create: `internal/domain/access/service/simulator.go`
- Create: `internal/domain/access/service/compiler_test.go`
- Create: `internal/domain/access/service/simulator_test.go`
- Create: `internal/domain/access/repository/resource.go`
- Create: `internal/domain/access/repository/grant.go`
- Modify: `internal/policy/policy.go`, `internal/policy/simulate.go`（过渡期薄转发至 `domain/access/service`，保证旧调用方编译通过）

**Interfaces:**
- Consumes: `domain/shared/{errors,valueobject}`（零 `internal/gateway` 导入）。
- Produces:
  - `access/model.Resource`, `Grant`, `SubjectKind`, `PolicySnapshot`, `DevicePolicy`, `SitePolicy`, `WireGuardPolicy`, `WireGuardPeer`。
  - `access/service.PolicyCompiler`（`NormalizeResource`, `NormalizeResources`, `ParsePortRules`, `BuildSnapshot`, `UserDestinations`, `UserResources`, `UserCanAccessDNS`）。
  - `access/service.PolicySimulator`（`Simulate(input SimulateInput) (SimulateResult, error)`）。
  - `access/repository.ResourceRepository`, `GrantRepository`。

- [ ] **Step 1: Write failing domain tests for `PolicyCompiler` and `PolicySimulator`**

在 `internal/domain/access/service/compiler_test.go` 与 `simulator_test.go` 编写：
- `TestCompilerRejectsDepartmentCycleAndUnknownResource`：部门环检测与未知资源返回领域验证错误。
- `TestCompilerUnionAndExpiredGrantExclusion`：用户直授 + 上级部门授权 + 组授权取并集，且 `ExpiresAt <= now` 的授权被过滤。
- `TestCompilerMappedSitePrefixTranslationAndPorts`：映射节点资源前缀自动翻译为访问前缀，L4 端口规则与 L3 目标一致输出。
- `TestSimulatorAllowsAndExplainsDenials`：覆盖允许路径（含来源授权、端口匹配）与各类拒绝原因（用户停用、无授权、端口不匹配、限时过期）。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/domain/access/...`
Expected: FAIL。

- [ ] **Step 3: Implement `domain/access/{errors,model,service,repository}` and keep `internal/policy` as thin bridge**

1. 将 `internal/policy/{policy,simulate}.go` 的全部核心逻辑迁入 `internal/domain/access/service/{compiler,simulator}.go`，完全移除对 `internal/gateway` 的依赖，改用 `access/model.PolicySnapshot`。
2. `internal/policy` 保留过渡类型别名和薄转发函数（Phase 3 Stage 5 删除），确保未迁移调用方零破坏。

- [ ] **Step 4: Run tests and architecture guard**

Run: `gofmt -w internal/domain/access internal/policy && go test -race ./internal/domain/access/... ./internal/policy/... ./internal`
Expected: PASS（`arch_test` 验证 `domain/access` 零依赖 `gateway`）。

- [ ] **Step 5: Commit**

```bash
git add internal/domain/access internal/policy
git commit -m "feat(access): move policy compiler and simulator into pure access domain"
```

---

### Task 2: `access` 持久化仓储、应用用例与 HTTP Handler

**Files:**
- Create: `internal/infrastructure/persistence/repository/access/resource.go`
- Create: `internal/infrastructure/persistence/repository/access/grant.go`
- Create: `internal/application/access/dto/command/access.go`
- Create: `internal/application/access/dto/response/access.go`
- Create: `internal/application/access/service/resource.go`
- Create: `internal/application/access/service/grant.go`
- Create: `internal/application/access/service/simulate.go`
- Create: `internal/application/access/service/access_test.go`
- Create: `internal/interfaces/http/handler/access/resource.go`
- Create: `internal/interfaces/http/handler/access/grant.go`
- Create: `internal/interfaces/http/handler/access/simulate.go`
- Modify: `internal/admin/routes.go`, `internal/admin/simulate.go`（将 `createResource`/`removeResource`/`grant`/`revokeGrant`/`simulatePolicy` 委托给新应用服务）

**Interfaces:**
- Consumes: `domain/access/...`, `domain/shared/port`（`PolicyUnitOfWork`, `Clock`, `IDGenerator`）, 消费方最小接口 `PolicyPublisher` 与 `SiteLookup`。
- Produces:
  - `application/access/service.ResourceService`（`Save`, `Remove`）。
  - `application/access/service.GrantService`（`Add`, `Revoke`, `SetUserResources`, `ExpireGrants`）。
  - `application/access/service.SimulateService`（`Simulate`）。

- [ ] **Step 1: Write failing application tests for resources, grants TTL, and simulation**

在 `internal/application/access/service/access_test.go` 编写：
- `TestResourceSaveTunnelSiteEnforcesSingleSlash32`：关联 `SiteAccessTunnel` 节点时仅允许节点固定 `/32` 或自动填充该 `/32`，其他网段返回 `KindValidation`。
- `TestResourceRemoveCascadesGrants`：删除资源同时清除指向该资源的全部 `Grant`。
- `TestGrantAddEnforces365DayMaxAndTargetExistence`：校验过去时间、超过 365 天、不存在的资源或已删除用户均返回领域错误；重复 `(Kind, SubjectID, ResourceID)` 更新 `ExpiresAt`。
- `TestExpireGrantsRemovesExpiredOnly`：只删除到期授权并记录准确数量。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/application/access/...`
Expected: FAIL。

- [ ] **Step 3: Implement `persistence/repository/access`, `application/access`, `interfaces/http/handler/access`, and wire `internal/admin` delegation**

1. 实现 `ResourceRepository` 与 `GrantRepository`（基于 `uow.StateFromContext` 读写）。
2. 将原 `internal/admin/routes.go` 中 `createResource`、`removeResource`、`grant`、`revokeGrant` 及 `internal/application/users.go` 中 `SetUserResources`、`ExpireGrants` 完整迁入 `application/access/service/`。
3. 在 `interfaces/http/handler/access/` 实现薄 Handler；在 `internal/admin/{routes,simulate}.go` 委托给新服务。

- [ ] **Step 4: Run access & admin regression tests**

Run: `gofmt -w internal/ && go test -race ./internal/domain/access/... ./internal/application/access/... ./internal/interfaces/http/handler/access/... ./internal/admin/... ./internal`
Expected: PASS（含 `grant_ttl_test.go`、`simulate_test.go`、`routes_test.go`）。

- [ ] **Step 5: Commit**

```bash
git add internal/infrastructure/persistence/repository/access internal/application/access internal/interfaces/http/handler/access internal/admin
git commit -m "refactor(access): extract resource, grant, and simulation use cases into DDD layers"
```

---

### Task 3: `identity` 领域层与持久化/LDAP 适配器

**Files:**
- Create: `internal/domain/identity/errors/errors.go`
- Create: `internal/domain/identity/model/user.go`
- Create: `internal/domain/identity/model/module.go`
- Create: `internal/domain/identity/model/directory.go`
- Create: `internal/domain/identity/service/access_control.go`
- Create: `internal/domain/identity/service/password_policy.go`
- Create: `internal/domain/identity/service/directory_sync.go`
- Create: `internal/domain/identity/service/access_control_test.go`
- Create: `internal/domain/identity/service/directory_sync_test.go`
- Create: `internal/domain/identity/repository/user.go`
- Create: `internal/domain/identity/repository/directory.go`
- Create: `internal/domain/identity/port/password_hasher.go`
- Create: `internal/domain/identity/port/ldap.go`
- Create: `internal/infrastructure/persistence/repository/identity/user.go`
- Create: `internal/infrastructure/persistence/repository/identity/directory.go`
- Create: `internal/infrastructure/adapter/identity/bcrypt_hasher.go`
- Create: `internal/infrastructure/adapter/identity/ldap_adapter.go`

**Interfaces:**
- Consumes: `domain/shared/{errors,port}`, `infrastructure/persistence/uow`, `internal/directory`。
- Produces:
  - `identity/model.User`, `Module`（8 个模块枚举 + `Valid()`）, `Membership`, `DirectorySnapshot`, `LDAPConfig`。
  - `identity/service.AccessControlService`（`CanManageAccount`, `PreserveSuperAdmin`, `ValidateModuleGrant`）、`PasswordPolicyService`（`ValidateLocalPassword`）、`DirectorySyncPlanner`（`PlanSync(current, upstream) SyncPlan`）。
  - `identity/repository.UserRepository`, `DirectoryRepository`。
  - `identity/port.PasswordHasher`, `LDAPSource`（`Authenticate`, `FetchSnapshot`, `TestConnection`）。

- [ ] **Step 1: Write failing tests for RBAC super-admin protection & directory sync planner**

在 `internal/domain/identity/service/access_control_test.go` 与 `directory_sync_test.go` 编写：
- `TestAccessControlOrdinaryAdminCannotTouchAdmin`：普通管理员拥有 `accounts` 权限时操作管理员目标返回 `ErrForbidden`；超级管理员允许。
- `TestAccessControlPreserveLastLocalSuperAdmin`：停用/降级/删除最后一个可用本地超级管理员返回 `ErrLastSuperAdmin`；存在另一个启用且有密码的本地超管时允许。
- `TestDirectorySyncPlannerProtectsLocalAndDeletedUsers`：目录同步绝不修改本地账号，绝不复活 `Deleted=true` 的目录账号，按 `(Source, ExternalID)` 识别用户并标记上游消失/禁用账号。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/domain/identity/...`
Expected: FAIL。

- [ ] **Step 3: Implement `domain/identity` and `infrastructure/{persistence/repository,adapter}/identity`**

1. 实现 `domain/identity/{errors,model,service,repository,port}`。
2. 在 `infrastructure/adapter/identity/bcrypt_hasher.go` 封装 bcrypt 哈希与比对；在 `ldap_adapter.go` 封装原 `internal/directory/ldap*.go` 连接、绑定、传输安全与属性映射。
3. 在 `infrastructure/persistence/repository/identity/` 实现 `UserRepository` 与 `DirectoryRepository`。

- [ ] **Step 4: Run tests and architecture guard**

Run: `gofmt -w internal/domain/identity internal/infrastructure && go test -race ./internal/domain/identity/... ./internal/infrastructure/... ./internal`
Expected: PASS（`arch_test` 验证 `domain/identity` 零 LDAP/SQL/HTTP 依赖）。

- [ ] **Step 5: Commit**

```bash
git add internal/domain/identity internal/infrastructure/persistence/repository/identity internal/infrastructure/adapter/identity
git commit -m "feat(identity): add identity domain models, RBAC/sync services, repositories, and LDAP adapter"
```

---

### Task 4: `identity` 应用层 — 账号生命周期、RBAC 与密码用例

**Files:**
- Create: `internal/application/identity/dto/command/account.go`
- Create: `internal/application/identity/dto/response/account.go`
- Create: `internal/application/identity/service/account.go`
- Create: `internal/application/identity/service/account_test.go`
- Create: `internal/interfaces/http/handler/identity/account.go`
- Modify: `internal/admin/users.go`, `internal/admin/access.go`, `internal/admin/routes.go`

**Interfaces:**
- Consumes: `domain/identity/...`, `domain/shared/port`（`PolicyUnitOfWork`）, 最小消费接口 `SessionCleaner`, `MFACleaner`, `DeviceRevoker`, `PolicyPublisher`, `RoleChangeNotifier`。
- Produces:
  - `application/identity/service.AccountService`（`BootstrapAdmin`, `AuthenticateLocal`, `CreateAccount`, `UpdateAccount`, `SetAdminModules`, `DeleteUser`, `ResetPassword`, `ChangeOwnPassword`, `GetDetail`）。

- [ ] **Step 1: Write failing tests for account RBAC, disable/delete cascading cleanup, and password change**

在 `internal/application/identity/service/account_test.go` 编写：
- `TestAccountOrdinaryAdminBlockedFromAdminMutation`：普通管理员调用 `UpdateAccount`/`ResetPassword`/`DeleteUser`/`SetAdminModules` 操作管理员账号均返回 `ErrForbidden`。
- `TestAccountDisableRevokesSessionsMFAChallengesAndDevices`：停用账号后断言 `SessionCleaner`、`MFACleaner`、`PolicyPublisher`、`DeviceRevoker` 按顺序触发，角色变更时触发 `RoleChangeNotifier`。
- `TestAccountChangeOwnPasswordClearsMustChangeFlag`：校验旧密码错误拒绝、新密码强度校验、修改成功后清除 `MustChangePassword` 并返回新密码哈希供 Session 轮换。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/application/identity/...`
Expected: FAIL。

- [ ] **Step 3: Implement `AccountService`, HTTP handler, and delegate from `internal/admin`**

1. 将 `internal/application/{accounts,access,users}.go` 与 `internal/admin/{users,access,routes}.go` 的账号、角色、模块授权、改密/重置密码逻辑收敛至 `application/identity/service/account.go`。
2. 在 `interfaces/http/handler/identity/account.go` 实现薄 HTTP Handler，并在 `internal/admin` 委派调用。

- [ ] **Step 4: Run identity & admin regression tests**

Run: `gofmt -w internal/ && go test -race ./internal/application/identity/... ./internal/interfaces/http/handler/identity/... ./internal/admin/... ./internal`
Expected: PASS（含 `access_test.go`、`password_change_test.go`、`routes_test.go`）。

- [ ] **Step 5: Commit**

```bash
git add internal/application/identity internal/interfaces/http/handler/identity internal/admin
git commit -m "refactor(identity): extract account, RBAC, and password use cases"
```

---

### Task 5: `identity` 应用层 — LDAP 目录配置与同步编排及 Phase 2 全量验收

**Files:**
- Create: `internal/application/identity/dto/command/directory.go`
- Create: `internal/application/identity/dto/response/directory.go`
- Create: `internal/application/identity/service/directory.go`
- Create: `internal/application/identity/service/directory_test.go`
- Create: `internal/interfaces/http/handler/identity/directory.go`
- Modify: `internal/admin/identity.go`, `internal/admin/routes.go`

**Interfaces:**
- Consumes: `domain/identity/...`, `domain/shared/port`（`PolicyUnitOfWork`, `SecretCipher`, `Clock`）, 消费方最小接口 `PolicyPublisher`, `DeviceRevoker`, `AlertEmitter`。
- Produces:
  - `application/identity/service.DirectoryService`（`ReadConfig`, `SaveConfig`, `TestConnection`, `Sync`, `RunScheduledSync`, `SyncStatus`, `AuthenticateLDAP`）。

- [ ] **Step 1: Write failing tests for LDAP concurrent sync guard, encryption, and offline failure alert**

在 `internal/application/identity/service/directory_test.go` 编写：
- `TestDirectorySyncConcurrentReturnsConflict`：第一次同步阻塞在 `LDAPSource.FetchSnapshot` 时，第二次并发调用立即返回 `ErrSyncInProgress`（`KindConflict`），且拉取阶段不持有数据库事务锁。
- `TestDirectorySaveEncryptsBindPasswordAndMasksRead`：保存时使用 `SecretCipher` 加密绑定密码；读取配置时不回显明文或密文。
- `TestDirectorySyncFailureEmitsAlertAndKeepsLocalLoginWorking`：上游 LDAP 报错时更新 `SyncStatus.LastError`、发送 `AlertLDAPSyncFailed` 告警，不修改本地状态。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/application/identity/... -run TestDirectory`
Expected: FAIL。

- [ ] **Step 3: Implement `DirectoryService`, HTTP handler, and delegate from `internal/admin/identity.go`**

1. 将 `internal/admin/identity.go` 中的 LDAP 读写、密文加解密、手动/定时同步锁、同步后设备吊销与策略发布编排迁入 `application/identity/service/directory.go`。
2. 在 `interfaces/http/handler/identity/directory.go` 实现薄 Handler，在 `internal/admin/identity.go` 改为委托调用。

- [ ] **Step 4: Run Phase 2 full verification**

Run:
```bash
gofmt -w internal/
go test -race ./...
go vet ./...
go build ./cmd/openvpn-admin ./cmd/openvpn-gateway
```
Expected: 全部 PASS，无架构红线违规，双二进制构建成功。

- [ ] **Step 5: Commit**

```bash
git add internal/application/identity internal/interfaces/http/handler/identity internal/admin
git commit -m "refactor(identity): extract LDAP directory configuration and sync use cases (DDD Phase 2)"
```
