# OpenVPN 后端 DDD 重构实施计划 — Phase 1（底座、架构守卫与外围域）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 建立纯正 DDD 共享内核、持久化工作单元、HTTP 统一错误映射与自动化依赖守卫（Stage 0），并将 `observability` 与 `auth` 两个外围业务域完整迁入四层架构（Stage 1），在不破坏任何现有 HTTP API 和数据库表结构的前提下剥离 `internal/admin` 约 2,500 行逻辑。

**Architecture:** 采用绞杀者模式（Strangler Fig），先搭建 `domain/shared`、`infrastructure/persistence/uow`、`interfaces/http/dto/response/api` 和 `internal/arch_test.go`，再把审计/告警/会话历史指标（`observability`）以及会话/MFA/OIDC/登录限流（`auth`）完整抽离到 `domain -> application -> interfaces/infrastructure` 四层；原 `internal/admin` 中的对应路由在 Phase 1 末期委托给新应用服务，待 Phase 3 收口后统一删除旧壳。

**Tech Stack:** Go 1.26、标准库 `net/http`、`database/sql`（SQLite `modernc.org/sqlite` + PostgreSQL `jackc/pgx/v5`）、`github.com/google/wire`（编译期生成）、`golang.org/x/crypto`。

**Spec:** [docs/superpowers/specs/2026-12-24-backend-ddd-refactor-design.md](../../specs/2026-12-24-backend-ddd-refactor-design.md)

## Global Constraints

- 严格遵守 `interfaces -> application -> domain <- infrastructure` 单向依赖；`domain` 层零 `net/http`、`database/sql`、LDAP 或外部 SDK 依赖。
- 保持 SQLite 与 PostgreSQL 现有 3 个迁移表结构（`state`、`desired_policies`、`audit`、`sessions`、`user_mfa`、`mfa_challenges`、`session_history`）100% 兼容，严禁在运行态表（Session/MFA/History）读写时触发 `desired_policies.version` 递增。
- 保持全部 `/api/*` 路径、JSON 字段名、Cookie 名与属性（`SameSite`、`HttpOnly`、`Secure`）、CSRF 头、Realm 隔离与 `{"error": "..."}` 错误格式向后兼容。
- 禁止引入 Gin、GORM、Redis、MQ、etcd 或 gRPC；除 `github.com/google/wire` 外不新增第三方依赖。
- 统一使用 `any`（禁 `interface{}`）、`errors.Is`/`errors.As`、标准库/第三方/本地 3 组 import，每完成一个可独立验证的任务运行 `gofmt` 与受影响包测试后小步提交。

## Review Focus

- **共享错误并发污染**：并发请求对同一包级 `DomainError` 哨兵调用 `Wrap(err)` 时，绝不能修改共享单例字段或产生数据竞争（由 Task 1 竞态测试覆盖）。
- **PolicyUnitOfWork 事务回滚原子性**：`WithinPolicyTx` 回调返回错误或提交钩子校验失败时，SQL 事务必须回滚，既不修改 `state` 也不递增 `desired_policies.version` 或写入 `audit`（由 Task 2 测试覆盖）。
- **MFA 并发防重放与锁定**：同一 TOTP 时间步在并发验证下仅允许成功一次，且 MFA 挑战超过最大尝试次数必须立即失效（由 Task 6 测试覆盖）。
- **OIDC 跨 Realm 与 SSRF 边界**：OIDC 回调必须严格校验加密事务 Cookie 的 State/Nonce/PKCE/Realm 及单次消费，并禁止私网或含查询参数/锚点的 IssuerURL 绕过（由 Task 7 测试覆盖）。
- **审计导出 CSV 注入与定长 UTC 排序**：审计筛选在秒级整点时间戳与带小数秒时间戳混排时顺序必须正确，CSV 导出对 `=`, `+`, `-`, `@` 开头单元格仍需防御公式注入（由 Task 4 测试覆盖）。

---

### Task 1: 共享内核（`domain/shared`）与 Makefile 工具链准备

**Files:**
- Create: `Makefile`
- Create: `internal/domain/shared/errors/error.go`
- Create: `internal/domain/shared/errors/common.go`
- Create: `internal/domain/shared/errors/error_test.go`
- Create: `internal/domain/shared/valueobject/network.go`
- Create: `internal/domain/shared/valueobject/actor.go`
- Create: `internal/domain/shared/valueobject/network_test.go`
- Create: `internal/domain/shared/port/transaction.go`
- Create: `internal/domain/shared/port/crypto.go`
- Create: `internal/domain/shared/port/clock.go`
- Modify: `go.mod`（仅在需要时于 Phase 3 或本任务通过 `go get github.com/google/wire` 准备 wire 工具目标）

**Interfaces:**
- Consumes: 仅 Go 标准库（`context`, `encoding/base64`, `encoding/json`, `errors`, `fmt`, `net/netip`, `regexp`, `time`）。
- Produces:
  - `shared/errors.Kind`（`KindValidation`..`KindInternal`）、`DomainError`、`NewDomainError(domain, code string, kind Kind, message string, err error) *DomainError`、`(*DomainError).Wrap(err error) *DomainError`、`(*DomainError).Is(target error) bool`、`ErrValidation`/`ErrNotFound`/`ErrForbidden`/`ErrUnauthorized`/`ErrConflict`/`ErrRateLimited`/`ErrUpstream`/`ErrInternal`。
  - `shared/valueobject.VPNProtocol`（`ProtocolOpenVPN`, `ProtocolWireGuard`, `Effective()`, `Valid()`）、`PortRule`（`Validate()`, `String()`）、`PortDestination`、`ResourceAddresses`（含兼容单字符串 JSON 的 `UnmarshalJSON`）、`UDPPortRange`、`PrefixMapping`、`Actor`、`ValidWireGuardKey(string) bool`、`ValidDeploymentID(string) bool`。
  - `shared/port.PolicyUnitOfWork`、`TransactionManager`、`SecretCipher`、`Clock`、`IDGenerator`。

- [ ] **Step 1: Write failing tests for `DomainError` concurrency safety & `ResourceAddresses`/`PortRule` value objects**

在 `internal/domain/shared/errors/error_test.go` 编写：
- `TestDomainErrorWrapImmutabilityAndRace`：启动 32 个 goroutine 并发对共享哨兵 `ErrNotFound` 调用 `Wrap(fmt.Errorf("cause-%d", i))`，断言 `errors.Is(wrapped, ErrNotFound)` 为 true、原哨兵 `ErrNotFound.Unwrap() == nil`、各包装实例互不串扰。
- `TestDomainErrorKindPreserved`：校验 `Kind` 与 `Domain`/`Code`/`Message` 在 `Wrap` 后保留。

在 `internal/domain/shared/valueobject/network_test.go` 编写：
- `TestResourceAddressesUnmarshalLegacyAndSlice`：分别反序列化 `"10.0.0.1/32"`（旧单值格式）与 `["10.0.0.0/24","10.0.1.5/32"]`。
- `TestPortRuleValidate`：覆盖 `tcp:5432`、`udp:53`、`tcp:8000-8080` 成功，及协议非法、`From==0`、`From>To` 失败。
- `TestValidDeploymentIDAndWireGuardKey`：覆盖 `wg-0123456789ab` 与 32 字节全零/合法 base64 密钥边界。

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/domain/shared/...`
Expected: FAIL（包尚不存在）。

- [ ] **Step 3: Implement `domain/shared/{errors,valueobject,port}` and root `Makefile`**

1. 实现 `internal/domain/shared/errors/error.go` 与 `common.go`，参考 `microservices/app/internal/domain/shared/errors/`，增加 `Kind` 字段用于接口层统一 HTTP 状态映射。
2. 实现 `internal/domain/shared/valueobject/network.go` 与 `actor.go`，完整保留现有 `internal/domain/{resources,wireguard,site,mapping}.go` 中的值对象校验规则与 JSON 兼容反序列化。
3. 实现 `internal/domain/shared/port/{transaction,crypto,clock}.go`，定义：
   - `PolicyUnitOfWork.WithinPolicyTx(ctx context.Context, actor, action string, fn func(txCtx context.Context) error) error`
   - `TransactionManager.WithinTx(ctx context.Context, fn func(txCtx context.Context) error) error`
   - `SecretCipher`（`Configured() bool`, `Encrypt(string) (string, error)`, `Decrypt(string) (string, error)`, `IsEncrypted(string) bool`）
   - `Clock`（`Now() time.Time`）与 `IDGenerator`（`NewHex(bytes int) (string, error)`）。
4. 新增根目录 `Makefile`，提供 `test`, `test-race`, `vet`, `build`, `wire`（`wire ./internal/di`）目标。

- [ ] **Step 4: Run tests with `-race` to verify pass**

Run: `gofmt -w internal/domain/shared && go test -race ./internal/domain/shared/...`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add Makefile internal/domain/shared
git commit -m "feat(ddd): add shared domain kernel errors, value objects, and ports"
```

---

### Task 2: 持久化工作单元（`infrastructure/persistence/uow`）、统一 HTTP 错误映射与 DDD 依赖守卫

**Files:**
- Create: `internal/infrastructure/persistence/uow/uow.go`
- Create: `internal/infrastructure/persistence/uow/uow_test.go`
- Create: `internal/infrastructure/adapter/shared/secret_cipher.go`
- Create: `internal/infrastructure/adapter/shared/clock.go`
- Create: `internal/interfaces/http/dto/response/api/response.go`
- Create: `internal/interfaces/http/dto/response/api/response_test.go`
- Create: `internal/arch_test.go`

**Interfaces:**
- Consumes: `domain/shared/errors`, `domain/shared/port`, `internal/domain`（过渡期适配 `domain.Repository` 与 `domain.State`）, `internal/secretbox`。
- Produces:
  - `uow.PolicyCommitter`（包装现有 `domain.Repository` + `PolicyBuilder` 钩子，实现 `shared/port.PolicyUnitOfWork`；通过 `uow.StateFromContext(txCtx) (*domain.State, bool)` 允许事务内各持久化仓储操作当前事务快照，并在回调失败时回滚）。
  - `adapter/shared.NewSecretCipher(*secretbox.Box) sharedport.SecretCipher`、`NewSystemClock() sharedport.Clock`、`NewCryptoIDGenerator() sharedport.IDGenerator`。
  - `response/api.WriteJSON(w http.ResponseWriter, status int, body any)`、`WriteError(w http.ResponseWriter, err error)`。
  - `internal/arch_test.go`：`TestDDDLayerBoundaries`。

- [ ] **Step 1: Write failing tests for `uow`, `response/api`, and `arch_test`**

1. `internal/infrastructure/persistence/uow/uow_test.go`：
   - `TestPolicyCommitterRollbackOnError`：在 SQLite 临时库上运行 `WithinPolicyTx`，回调修改 `State` 后返回错误，断言 `state` 未变、`desired_policies` 版本未增、`audit` 未增。
   - `TestPolicyCommitterAtomicCommitAndNestedReuse`：回调成功后断言 `state`、`desired_policies.version == 1` 与 `audit` 原子生效；嵌套调用 `WithinPolicyTx` 复用外层事务而不死锁。
2. `internal/interfaces/http/dto/response/api/response_test.go`：
   - `TestWriteErrorStatusMapping`：表驱动测试 8 种 `DomainError.Kind` 分别映射为 400/401/403/404/409/429/502/500，且响应体为 `{"error":"<message>"}`（不泄漏内部未包装敏感错误细节或保持现有文案）。
3. `internal/arch_test.go`：
   - `TestDDDLayerBoundaries`：扫描 `internal/domain/...`、`internal/application/...`、`internal/interfaces/...` 的 AST import，校验设计文档第 2 节全部禁止规则（对过渡期旧包单列显式白名单，每个 Stage 逐步清空）。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/infrastructure/persistence/uow ./internal/interfaces/http/dto/response/api ./internal`
Expected: FAIL。

- [ ] **Step 3: Implement `uow`, `adapter/shared`, `response/api`, and `internal/arch_test.go`**

1. 实现 `uow.PolicyCommitter`：在 `WithinPolicyTx` 中委托底层 `repo.Commit`，将 `*domain.State` 绑定到 `txCtx`；提交前调用 `PolicyBuilder(state, version)`；若 `txCtx` 已在事务中则直接复用当前 `*domain.State`。
2. 实现 `adapter/shared` 对 `secretbox.Box`、系统时钟和 `crypto/rand` ID 生成器的轻量适配。
3. 实现 `response/api.WriteJSON` 与 `WriteError`，保持 `Content-Type: application/json; charset=utf-8` 与现有 `{"error": "..."}` 契约一致。
4. 实现 `internal/arch_test.go` 的 Go AST 静态扫描测试。

- [ ] **Step 4: Run tests and verify full suite still passes**

Run: `gofmt -w internal/ && go test -race ./internal/infrastructure/persistence/uow ./internal/interfaces/http/dto/response/api ./internal && go test ./...`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add internal/infrastructure/persistence/uow internal/infrastructure/adapter/shared internal/interfaces/http/dto/response/api internal/arch_test.go
git commit -m "feat(ddd): add policy unit of work, HTTP error mapping, and architecture boundary guard"
```

---

### Task 3: `observability` 领域层与持久化/通知适配器（审计、告警、会话历史）

**Files:**
- Create: `internal/domain/observability/errors/errors.go`
- Create: `internal/domain/observability/model/audit.go`
- Create: `internal/domain/observability/model/alert.go`
- Create: `internal/domain/observability/model/history.go`
- Create: `internal/domain/observability/service/audit_formatter.go`
- Create: `internal/domain/observability/service/audit_formatter_test.go`
- Create: `internal/domain/observability/repository/audit.go`
- Create: `internal/domain/observability/repository/alert.go`
- Create: `internal/domain/observability/repository/history.go`
- Create: `internal/domain/observability/port/dispatcher.go`
- Create: `internal/infrastructure/persistence/repository/observability/audit.go`
- Create: `internal/infrastructure/persistence/repository/observability/alert.go`
- Create: `internal/infrastructure/persistence/repository/observability/history.go`
- Create: `internal/infrastructure/adapter/observability/webhook_dispatcher.go`

**Interfaces:**
- Consumes: `domain/shared/{errors,valueobject,port}`, `infrastructure/persistence/uow`, `internal/store`, `internal/notify`。
- Produces:
  - `observability/repository.AuditRepository`（`Query`, `Page`, `Recent`, `Record`）、`AlertConfigRepository`（`List`, `SaveAll`）、`SessionHistoryRepository`（`Upsert`, `Close`, `CloseStaleOpen`, `Query`, `PurgeBefore`）。
  - `observability/port.AlertDispatcher`（`Dispatch(ctx, webhooks, msg)`, `SendTest(ctx, webhook, msg)`）。
  - `observability/service.AuditFormatter`（`Format(event) FormattedAuditEvent`, `ExportCSV(events) ([]byte, error)`）。

- [ ] **Step 1: Write failing tests for `AuditFormatter` (humanization + CSV injection guard) and repositories**

在 `internal/domain/observability/service/audit_formatter_test.go` 编写：
- `TestAuditFormatterAllKnownActions`：覆盖全部审计动作码中文渲染（`local-user.create`, `grant.add`, `mfa.enable`, `oidc.save`, `alerts.save`, `profile.download` 等）。
- `TestAuditFormatterCSVFormulaGuard`：输入 `Actor="=CMD|'/C calc'!A0"`、`Action="+SUM(1,1)"`、`Detail="@foo"`，断言 CSV 输出前导单引号转义且字段合法。

- [ ] **Step 2: Run test to verify failure**

Run: `go test ./internal/domain/observability/...`
Expected: FAIL。

- [ ] **Step 3: Implement `domain/observability` and `infrastructure/{persistence/repository,adapter}/observability`**

1. 将 `internal/admin/audit.go` 中的纯审计渲染与 CSV 序列化逻辑提取到 `domain/observability/service/audit_formatter.go`（零 `net/http` 依赖）。
2. 定义 `AuditRepository`、`AlertConfigRepository`、`SessionHistoryRepository` 与 `AlertDispatcher` 端口。
3. 在 `infrastructure/persistence/repository/observability/` 实现 3 个仓储（复用 `store` 的 SQLite/PostgreSQL 查询与 `uow.StateFromContext`）。
4. 在 `infrastructure/adapter/observability/webhook_dispatcher.go` 封装 `internal/notify.Dispatcher`（并校验 SSRF NetGuard 与 HMAC 签名）。

- [ ] **Step 4: Run tests to verify pass**

Run: `gofmt -w internal/domain/observability internal/infrastructure && go test -race ./internal/domain/observability/... ./internal/infrastructure/... ./internal`
Expected: PASS（含 `arch_test` 验证 `domain/observability` 零越层依赖）。

- [ ] **Step 5: Commit**

```bash
git add internal/domain/observability internal/infrastructure/persistence/repository/observability internal/infrastructure/adapter/observability
git commit -m "feat(observability): add domain models, audit formatter, repositories, and webhook adapter"
```

---

### Task 4: `observability` 应用层与 HTTP Handler（审计、告警、会话历史与 Prometheus 指标）

**Files:**
- Create: `internal/application/observability/dto/command/observability.go`
- Create: `internal/application/observability/dto/response/observability.go`
- Create: `internal/application/observability/service/audit.go`
- Create: `internal/application/observability/service/alert.go`
- Create: `internal/application/observability/service/history_metrics.go`
- Create: `internal/application/observability/service/observability_test.go`
- Create: `internal/interfaces/http/handler/observability/audit.go`
- Create: `internal/interfaces/http/handler/observability/alert.go`
- Create: `internal/interfaces/http/handler/observability/history_metrics.go`
- Modify: `internal/admin/audit.go`, `internal/admin/alerts.go`, `internal/admin/history_metrics.go`, `internal/admin/routes.go`（改为委托新应用服务/Handler）

**Interfaces:**
- Consumes: `domain/observability/...`, `domain/shared/port`（`PolicyUnitOfWork`, `SecretCipher`, `Clock`）。
- Produces:
  - `application/observability/service.AuditService`（`Query`, `ExportCSV`）。
  - `application/observability/service.AlertService`（`List`, `Save`, `Test`, `Emit`）。
  - `application/observability/service.HistoryMetricsService`（`QueryHistory`, `RunLoop`, `RenderPrometheusMetrics`, `SampleOnce`）。

- [ ] **Step 1: Write failing unit tests for `AuditService`, `AlertService`, and `HistoryMetricsService`**

在 `internal/application/observability/service/observability_test.go` 编写：
- `TestAuditQueryOrderWithExactAndFractionalUTC`：验证整秒 UTC（`Z`）与毫秒 UTC（`.123456Z`）混合时间范围筛选和倒序分页一致。
- `TestAlertSaveEncryptsSecretAndMasksRead`：验证保存 Webhook 密钥时通过 `SecretCipher` 加密，读取时仅返回 `HasSecret: true` 而不回显密文/明文，且缺少加密密钥时拒绝含 Secret 的保存（返回 `KindConflict`）。
- `TestHistoryMetricsSampleAndRender`：验证会话上线、累计流量单调性、断开关闭与 `/metrics` 缓存文本输出。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/application/observability/...`
Expected: FAIL。

- [ ] **Step 3: Implement `application/observability` services, `interfaces/http/handler/observability`, and delegate from `internal/admin`**

1. 实现 `AuditService`、`AlertService`、`HistoryMetricsService`（会话历史采样器需定义最小消费接口 `LiveSessionSource` 以解耦网关运行时）。
2. 实现薄 HTTP Handler 负责参数解析、调用应用服务、写入 JSON/CSV/Prometheus 文本响应。
3. 在 `internal/admin/{audit,alerts,history_metrics,routes}.go` 中将原有实现替换为委托调用新应用服务，确保全部现有 `internal/admin/{audit*,alerts*,history_metrics*}_test.go` 无需修改即可通过。

- [ ] **Step 4: Run full observability & admin regression tests**

Run: `gofmt -w internal/ && go test -race ./internal/domain/observability/... ./internal/application/observability/... ./internal/interfaces/... ./internal/admin/... ./internal`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add internal/application/observability internal/interfaces/http/handler/observability internal/admin
git commit -m "refactor(observability): extract audit, alerts, and session history/metrics into DDD layers"
```

---

### Task 5: `auth` 领域层与适配器（Session、MFA、OIDC、安全策略、登录限流）

**Files:**
- Create: `internal/domain/auth/errors/errors.go`
- Create: `internal/domain/auth/model/session.go`
- Create: `internal/domain/auth/model/mfa.go`
- Create: `internal/domain/auth/model/oidc.go`
- Create: `internal/domain/auth/model/security_policy.go`
- Create: `internal/domain/auth/service/login_guard.go`
- Create: `internal/domain/auth/service/login_guard_test.go`
- Create: `internal/domain/auth/service/mfa_policy.go`
- Create: `internal/domain/auth/repository/session.go`
- Create: `internal/domain/auth/repository/mfa.go`
- Create: `internal/domain/auth/repository/settings.go`
- Create: `internal/domain/auth/port/totp.go`
- Create: `internal/domain/auth/port/oidc.go`
- Create: `internal/infrastructure/persistence/repository/auth/session.go`
- Create: `internal/infrastructure/persistence/repository/auth/mfa.go`
- Create: `internal/infrastructure/persistence/repository/auth/settings.go`
- Create: `internal/infrastructure/adapter/auth/totp_adapter.go`
- Create: `internal/infrastructure/adapter/auth/oidc_adapter.go`

**Interfaces:**
- Consumes: `domain/shared/{errors,port}`, `infrastructure/persistence/uow`, `internal/store`, `internal/auth`。
- Produces:
  - `auth/repository.SessionRepository`, `MFARepository`, `AuthSettingsRepository`。
  - `auth/port.TOTPProvider`, `OIDCProvider`。
  - `auth/service.LoginGuard`（IP + 用户名双重失败计数与冷却锁定）, `MFAPolicyService`（管理员强制 MFA 判定、恢复码生成与哈希规范化）。

- [ ] **Step 1: Write failing tests for `LoginGuard` and `MFAPolicyService`**

在 `internal/domain/auth/service/login_guard_test.go` 编写：
- `TestLoginGuardLockoutAndReset`：连续失败达到阈值返回 `ErrRateLimited`（`KindRateLimited`），成功后清零，窗口过期后自动解锁。
- `TestMFAPolicyAdminEnforcement`：验证 `RequireAdminMFA=true` 时仅管理员且未启用 MFA 需强制引导，普通用户豁免。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/domain/auth/...`
Expected: FAIL。

- [ ] **Step 3: Implement `domain/auth` and `infrastructure/{persistence/repository,adapter}/auth`**

1. 将 `SessionRealm`、`Session`、`MFARecord`、`MFAChallenge`、`OIDCConfig`、`SecurityPolicy` 建模至 `domain/auth/model/`。
2. 将 `internal/admin/ratelimit.go` 核心限流规则提纯为 `domain/auth/service/login_guard.go`（零 `net/http` 依赖）。
3. 实现 SQLite/PostgreSQL 仓储封装（保持 `sessions`、`user_mfa`、`mfa_challenges` 独立表不触碰 `desired_policies.version`）。
4. 在 `infrastructure/adapter/auth/` 适配 `internal/auth/totp.go`、`internal/auth/oidc.go`、`internal/auth/netguard.go`。

- [ ] **Step 4: Run tests to verify pass**

Run: `gofmt -w internal/domain/auth internal/infrastructure && go test -race ./internal/domain/auth/... ./internal/infrastructure/... ./internal`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add internal/domain/auth internal/infrastructure/persistence/repository/auth internal/infrastructure/adapter/auth
git commit -m "feat(auth): add auth domain models, login guard, repositories, and TOTP/OIDC adapters"
```

---

### Task 6: `auth` 应用层 — Session 与 MFA 用例（含并发防重放验证）

**Files:**
- Create: `internal/application/auth/dto/command/auth.go`
- Create: `internal/application/auth/dto/response/auth.go`
- Create: `internal/application/auth/service/session.go`
- Create: `internal/application/auth/service/mfa.go`
- Create: `internal/application/auth/service/mfa_test.go`
- Create: `internal/interfaces/http/handler/auth/mfa.go`
- Modify: `internal/admin/mfa.go`, `internal/admin/sessions.go`, `internal/admin/session_store.go`, `internal/admin/ratelimit.go`, `internal/admin/routes.go`

**Interfaces:**
- Consumes: `domain/auth/...`, `domain/shared/port`, 最小身份读取端口 `AccountAuthenticator`（在 `application/auth/service` 定义，隔离后续 `identity` 域重构）。
- Produces:
  - `application/auth/service.SessionService`（`Create`, `Validate`, `Delete`, `DeleteUserSessions`, `RotateUserSession`, `PurgeExpired`）。
  - `application/auth/service.MFAService`（`Status`, `BeginSetup`, `ConfirmSetup`, `Disable`, `RotateRecoveryCodes`, `ResetUserMFA`, `IssueChallenge`, `VerifyChallenge`, `ReadSecurityPolicy`, `SaveSecurityPolicy`）。

- [ ] **Step 1: Write failing tests for MFA concurrent replay & challenge lockout**

在 `internal/application/auth/service/mfa_test.go` 编写：
- `TestMFAConcurrentTOTPReplayRejected`：16 个 goroutine 同时提交同一有效 TOTP 验证码，断言恰好 1 次成功、15 次失败。
- `TestMFAChallengeLockoutAfterMaxAttempts`：连续提交 5 次错误验证码后，第 6 次即便提交正确验证码也必须被拒绝且挑战已被销毁。
- `TestMFADisableAndResetRequireCorrectGuard`：验证禁用 MFA 需校验当前密码或 TOTP，管理员重置普通用户 MFA 遵守 RBAC。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/application/auth/...`
Expected: FAIL。

- [ ] **Step 3: Implement `SessionService`, `MFAService`, HTTP handler, and delegate from `internal/admin`**

1. 将 `internal/admin/mfa.go`、`sessions.go`、`session_store.go` 的全部业务流程迁入 `application/auth/service/`。
2. HTTP Cookie 读写留在 `interfaces/http/handler/auth/`（应用层只收发 token / `Session` / `MFAChallenge` DTO，不接触 `http.ResponseWriter`）。
3. `internal/admin/mfa.go` 与 `sessions.go` 改为薄委托调用新服务，确保所有现有 `mfa_test.go`、`sessions*_test.go`、`session_realms_test.go`、`ratelimit_test.go` 全绿。

- [ ] **Step 4: Run tests with `-race`**

Run: `gofmt -w internal/ && go test -race ./internal/application/auth/... ./internal/interfaces/http/handler/auth/... ./internal/admin/... ./internal`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add internal/application/auth internal/interfaces/http/handler/auth internal/admin
git commit -m "refactor(auth): extract session management, rate limiting, and MFA use cases"
```

---

### Task 7: `auth` 应用层 — OIDC SSO 用例与 Phase 1 全量验收

**Files:**
- Create: `internal/application/auth/service/oidc.go`
- Create: `internal/application/auth/service/oidc_test.go`
- Create: `internal/interfaces/http/handler/auth/oidc.go`
- Modify: `internal/admin/oidc.go`, `internal/admin/routes.go`

**Interfaces:**
- Consumes: `domain/auth/...`, `domain/shared/port`, `application/auth/service.SessionService`, `application/auth/service.MFAService`。
- Produces:
  - `application/auth/service.OIDCService`（`Providers`, `ReadConfig`, `SaveConfig`, `TestConfig`, `StartLogin`, `CompleteCallback`）。

- [ ] **Step 1: Write failing tests for OIDC SSRF, replay, and realm mismatch**

在 `internal/application/auth/service/oidc_test.go` 编写：
- `TestOIDCSaveRejectsQueryFragmentAndMissingEncryptionKey`：验证 IssuerURL 含 `?`/`#` 返回 `KindValidation`；启用 OIDC 但未配置 `SecretCipher` 返回 `KindConflict`。
- `TestOIDCCallbackRejectsReplayAndRealmMismatch`：验证同一 state 重放被拒绝、admin/personal realm 跨端回调被拒绝、唯一账号匹配失败（0 个或多个候选）被拒绝。

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/application/auth/... -run TestOIDC`
Expected: FAIL。

- [ ] **Step 3: Implement `OIDCService`, HTTP handler, and delegate from `internal/admin/oidc.go`**

1. 将 `internal/admin/oidc.go` 中 OIDC 配置校验、加密存储、PKCE/State/Nonce 事务生成与回调校验逻辑迁入 `application/auth/service/oidc.go`。
2. 在 `interfaces/http/handler/auth/oidc.go` 处理 HTTP 重定向与 `SameSite=Lax` 加密事务 Cookie。
3. 在 `internal/admin/oidc.go` 改为委托调用。

- [ ] **Step 4: Run Phase 1 full verification**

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
git add internal/application/auth internal/interfaces/http/handler/auth internal/admin
git commit -m "refactor(auth): extract OIDC SSO use cases and complete DDD Phase 1"
```
