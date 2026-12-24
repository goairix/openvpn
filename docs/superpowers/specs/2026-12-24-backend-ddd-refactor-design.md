# OpenVPN 后端 DDD 架构重构设计

## 1. 背景与目标

当前 `github.com/goairix/openvpn` 后端非测试代码约 18.3k LOC（含 90 个测试文件，约 10.3k LOC），功能覆盖本地/LDAP/OIDC 认证、TOTP MFA、RBAC 模块权限、资源与 L4 端口授权、策略仿真、OpenVPN 与 WireGuard 双协议多设备凭证、专用接入节点与地址映射、原子策略发布与撤权隔离、审计导出、Webhook 告警及会话历史/Prometheus 指标。

随着功能持续演进，现有代码出现以下结构性问题：

1. **接口层膨胀为上帝包**：`internal/admin/`（~5.8k LOC，21 个文件）直接依赖几乎全部 16 个内部包，将资源与授权校验、MFA 全流程、OIDC 全流程、LDAP 同步与密文加解密、告警、审计导出、会话历史与指标采集全部堆在 `admin.app` 上，并通过 `DB.Update(func(*domain.State) error)` 在 HTTP handler 中直接改写聚合状态。
2. **领域层平铺且规则外泄**：`internal/domain/` 将所有业务状态塞入单一 `domain.State`；纯领域计算 `internal/policy/` 游离在 `domain/` 之外并反向依赖 `internal/gateway/`；`internal/credential/` 与 `internal/directory/` 混杂用例编排、业务规则与底层基础设施实现。
3. **应用层边界被绕过**：`internal/application.Service` 暴露了通用闭包写口 `Update`，并用类型断言（`s.repo.(domain.SessionStore)` 等）探测存储能力。
4. **装配存在隐式循环依赖**：`cmd/openvpn-admin/bootstrap.go` 手工拼接 23 个字段的 `admin.Options`，且需先构造 `devices`、再构造 `admin.New`、再回填 `devices.Publish = handler.PublishGateway`。
5. **错误体系非结构化**：内部返回散落的字符串错误，HTTP 层硬编码状态码或做字符串比对。

### 重构目标

参照 `github.com/goairix/app` 的 DDD 规范，将控制面后端重构为**严格四层、按业务域纵向切分、依赖倒置、编译期 Wire 装配**的纯正 DDD 架构，同时满足以下硬性约束：

- **零外部行为破坏**：所有 `/api/*` 路由、JSON 请求/响应字段、Cookie/CSRF/Realm 隔离语义、`/metrics` 格式及网关 Unix Socket 协议 100% 向后兼容；前端 `web/` 零改动。
- **零数据库 Schema 破坏**：保持现有 SQLite 与 PostgreSQL 表结构（`state`、`desired_policies`、`audit`、`sessions`、`user_mfa`、`mfa_challenges`、`session_history`）完全兼容，严守“`state` + 单调递增 `desired_policies.version` + `audit` 同事务原子提交”的核心安全不变量。
- **保持轻量依赖栈**：除引入编译期代码生成工具 `github.com/google/wire` 外，不引入 Gin、GORM、Redis、MQ、etcd 或 gRPC；继续使用标准库 `net/http` 与 `database/sql`。
- **控制面与数据面职责分离**：`cmd/openvpn-admin` 控制面全面 DDD 化；`cmd/openvpn-gateway` Linux 特权数据面执行器保持轻量、高可靠，归位于 `internal/infrastructure/runtime/`。

---

## 2. 四层架构与强制依赖规则

业务调用方向严格为 **接口层 → 应用层 → 领域层**；基础设施层实现领域层定义的仓储与端口契约；`internal/di/` 在最外层通过 `google/wire` 完成装配。

| 层 | 目录 | 职责与边界 | 禁止事项 |
| --- | --- | --- | --- |
| **接口层** | `internal/interfaces/http/` | 解析 HTTP 请求、校验协议格式、处理 Cookie/CSRF/Realm/RBAC 中间件、将输入转为应用层 Command、调用应用服务、将结果或 `DomainError` 映射为 HTTP 响应 | 禁止判断业务状态、禁止直接操作 `domain.State`、禁止直接调用仓储或基础设施驱动 |
| **应用层** | `internal/application/<模块>/` | 编排用例、组织领域对象/领域服务/仓储、划定事务边界（`PolicyUnitOfWork` / `TransactionManager`）、在提交后触发网关发布或告警等副作用；管理模块内 `dto/command` 与 `dto/response` | 禁止复制领域不变量规则；禁止直接依赖 `net/http`、`database/sql`、LDAP/x509/exec 等基础设施实现 |
| **领域层** | `internal/domain/<域>/` | 按业务域组织 `model/`、`valueobject/`、`service/`、`repository/`、`port/`、`errors/`、`event/`；维护聚合不变量、状态迁移和纯领域计算（如策略编译、仿真、授权求并集、拓扑冲突检查） | 禁止依赖 `application`、`interfaces`、`infrastructure`、`di`；禁止出现 `net/http`、`database/sql`、外部 SDK 或网关执行器类型 |
| **基础设施层** | `internal/infrastructure/` | 实现领域仓储（`persistence/`）与外部能力端口（`adapter/`），封装 SQLite/PostgreSQL、LDAP、OIDC/TOTP、PKI/WireGuard 密钥、AES-GCM SecretBox、Webhook、Unix Socket 客户端、HTTP/TLS Server 及 Linux 数据面执行器（`runtime/`） | 禁止承载核心业务决策 |
| **装配层** | `internal/di/` | 通过 `google/wire`（`wire.go` + `wire_gen.go` + `provider/` + `modules/<模块>.go`）装配全应用依赖图与统一生命周期（启动顺序、失败回滚、优雅关闭） | 禁止包含业务逻辑 |

### 自动化架构守卫

新增 `internal/arch_test.go`，利用 `go/parser` 静态扫描 `internal/` 下所有非测试 Go 文件的 `import` 路径，在每次 `go test ./...` 中强制断言：

1. `internal/domain/...` 不得导入 `internal/application/...`、`internal/interfaces/...`、`internal/infrastructure/...`、`internal/di/...`、`net/http`、`database/sql`、`github.com/go-ldap/ldap/v3`。
2. `internal/application/...` 不得导入 `internal/interfaces/...`、`internal/infrastructure/...`、`internal/di/...`、`net/http`、`database/sql`。
3. `internal/interfaces/...` 不得导入 `internal/infrastructure/persistence/...`、`internal/infrastructure/runtime/...`、`database/sql`。
4. 业务域之间仅允许通过 `domain/shared` 或显式只读契约协作，禁止循环依赖。

---

## 3. 限界上下文（Bounded Context）划分

按业务内聚度将控制面划分为 **7 个业务域 + 1 个共享内核**：

| 域 | 领域模型与值对象 | 核心领域服务 | 仓储与端口契约 | 原代码来源 |
| --- | --- | --- | --- | --- |
| **`shared`** | `VPNProtocol`、`IPv4Prefix`、`PortRule`、`Actor`、`DomainError` | — | `TransactionManager`、`PolicyUnitOfWork`、`SecretCipher`、`Clock`、`IDGenerator` | 公共类型、`internal/secretbox`（端口化） |
| **`identity`** | `User`、`Module`（RBAC 权限枚举）、`Membership`、`DepartmentTree`、`DirectoryGroup`、`LDAPConfig` | `AccessControlService`（超级管理员保护、模块权限校验）、`PasswordPolicyService`、`DirectorySyncPlanner`（目录用户/部门/组对账与离职标记） | `UserRepository`、`DirectoryRepository`、`PasswordHasher`、`LDAPSource` | `domain/access.go`、`application/{accounts,users}.go`、`directory/`、`admin/{users,access,identity}.go` |
| **`auth`** | `Session`、`SessionRealm`、`MFARecord`、`MFAChallenge`、`OIDCConfig`、`SecurityPolicy` | `LoginGuardService`（限流与锁定策略）、`MFAPolicyService`（管理员强制 MFA、步长防重放、恢复码） | `SessionRepository`、`MFARepository`、`AuthSettingsRepository`、`TOTPVerifier`、`OIDCProvider`、`RateLimiter` | `domain/repository.go(Session/MFA)`、`auth/`、`admin/{sessions,session_*,mfa,oidc,ratelimit}.go` |
| **`network`** | `OpenVPNConfig`、`WireGuardConfig`、`Site`、`SiteAccessMode`、`PrefixMapping`、`UDPPortRange` | `TopologyValidator`（VPN 地址池、节点网段重叠、地址映射与映射端口范围校验、Split DNS 校验） | `NetworkConfigRepository`、`SiteRepository` | `domain/{site,wireguard,mapping}.go`、`application/{sites,site_migration,wireguard}.go`、`instance/`、`admin/{config,sites,wireguard}.go` |
| **`access`** | `Resource`、`Grant`、`SubjectKind`、`PolicySnapshot`、`DevicePolicy`、`SitePolicy`、`WireGuardPolicy` | `PolicyCompiler`（按用户/部门递归/组求并集生成 `PolicySnapshot`）、`PolicySimulator`（L3/L4 路径与端口可达性仿真） | `ResourceRepository`、`GrantRepository` | `domain/resources.go`、`policy/`、`application/access.go`、`admin/{routes.go 资源授权,simulate.go}` |
| **`credential`** | `Device`、`DeviceStatus`、`Delivery`、`ProfileBundle` | `DeviceAllocator`（设备上限、固定隧道 IP 分配、节点隧道 `/32` 预约、WireGuard 路由漂移检测） | `DeviceRepository`、`OpenVPNCredentialPort`、`WireGuardCredentialPort`、`WindowsBundleBuilder` | `credential/`、`admin/devices.go`、`deploy/windows`（适配封装） |
| **`gateway`** | `PublishResult`、`PolicyStatus`、`LiveSession`、`WireGuardPeerStatus`、`Diagnostics` | `RevocationPlanner`（对比新旧 `PolicySnapshot` 计算失权设备列表，决定隔离集合） | `PolicySnapshotRepository`、`GatewayTransport`、`VPNRuntimePort`、`WireGuardRuntimePort` | `publish/`、`admin/{routes.go publish/reconcile,sessions,diagnostics}.go` |
| **`observability`** | `AuditEvent`、`AuditFilter`、`AlertWebhook`、`AlertEvent`、`AlertMessage`、`SessionHistoryRecord`、`MetricsSnapshot` | `AuditFormatter`（审计事件中文可读渲染与 CSV 序列化） | `AuditRepository`、`AlertConfigRepository`、`SessionHistoryRepository`、`AlertDispatcher` | `notify/`、`store/{history,audit_prune}.go`、`admin/{audit,alerts,history_metrics}.go` |

---

## 4. 核心机制设计

### 4.1 统一领域错误体系（对齐 `microservices/app`）

在 `internal/domain/shared/errors/` 定义：

```go
type Kind string

const (
	KindValidation   Kind = "validation"    // 400
	KindUnauthorized Kind = "unauthorized"  // 401
	KindForbidden    Kind = "forbidden"     // 403
	KindNotFound     Kind = "not_found"     // 404
	KindConflict     Kind = "conflict"      // 409
	KindRateLimited  Kind = "rate_limited"  // 429
	KindUpstream     Kind = "upstream"      // 502
	KindInternal     Kind = "internal"      // 500
)

type DomainError struct {
	Domain  string
	Code    string
	Kind    Kind
	Message string
	Err     error
}
```

- 每个业务域在 `internal/domain/<域>/errors/` 定义领域错误码与哨兵错误（如 `ErrForbidden`、`ErrSuperAdminRequired`、`ErrResourceNotFound`、`ErrSyncInProgress`、`ErrLDAPUnconfigured`），通过 `Wrap(err)` 保留错误链且避免并发污染全局单例。
- 接口层 `internal/interfaces/http/dto/response/api/error.go` 集中按 `errors.As(err, &domainErr)` 将 `Kind` 映射为 HTTP 状态码并输出与现有前端一致的错误响应体（保持 `{"error": "..."}` 格式不变）。

### 4.2 持久化与原子快照工作单元（`PolicyUnitOfWork`）

本项目最核心的持久化不变量：任何影响 VPN 访问控制、网络拓扑、用户/设备状态的写操作，必须在一个 SQL 事务内原子完成：
1. 加锁读取当前业务聚合状态（PostgreSQL `FOR UPDATE`，SQLite `IMMEDIATE` 事务）。
2. 执行领域不变量与全局拓扑校验（`TopologyValidator`）。
3. 由 `access/service.PolicyCompiler` 计算新版 `PolicySnapshot`（`version = MAX(version) + 1`）。
4. 原子写入 `state (id=1)`、`desired_policies (version, body)` 与 `audit (created_at, actor, action)`。

同时，高频运行态数据（`sessions`、`user_mfa`、`mfa_challenges`、`session_history`）存放在独立 SQL 表中，读写**绝不触发** `desired_policies.version` 递增。

#### 设计方案

在 `internal/domain/shared/port/transaction.go` 定义两个显式事务端口：

```go
// PolicyUnitOfWork 在单个数据库事务中执行会改变授权或拓扑状态的写操作，
// 提交前自动校验全局网络拓扑并生成新版 desired_policies 快照与审计记录。
type PolicyUnitOfWork interface {
	WithinPolicyTx(ctx context.Context, actor, action string, fn func(txCtx context.Context) error) error
}

// TransactionManager 用于不涉及策略快照的独立表事务（如 Session 轮换、MFA 激活）。
type TransactionManager interface {
	WithinTx(ctx context.Context, fn func(txCtx context.Context) error) error
}
```

`internal/infrastructure/persistence/uow/` 实现原理：
- `WithinPolicyTx` 开启 SQL 事务，读取并反序列化内部持久化快照 `persistence.StateDoc`（字段与现有 JSON 100% 兼容，仅存在于 `infrastructure/persistence/` 内部，**不再泄漏到接口层和应用层**），将 `*txSession{tx, stateDoc, dirty}` 注入 `txCtx`。
- 事务内各领域仓储实现（如 `persistence/repository/access/resource.go`、`persistence/repository/identity/user.go`）检测到 `txCtx` 中存在活动 `txSession` 时，直接在其 `stateDoc` 上读写对应的领域模型并完成 `domain <-> persistence` 双向转换；非事务只读调用则直接执行只读查询并转换返回领域模型。
- 回调 `fn(txCtx)` 返回 `nil` 后，`WithinPolicyTx` 自动调用注入的 `PolicyCommitHook`（由 `network/service.TopologyValidator` + `access/service.PolicyCompiler` 组成），校验不变量并生成 `PolicySnapshot`，再将 `stateDoc`、`snapshot` 与 `audit` 在同一 SQL 事务中提交。
- **优势**：
  - 上层（`domain`、`application`、`interfaces`）彻底脱离 `domain.State` 上帝结构，每个仓储只暴露最小聚合方法。
  - 底层 100% 复用现有 SQLite/PostgreSQL 表、索引、迁移脚本和已有生产数据文件。
  - 未来若拆分关系表，只需逐个替换 `persistence/repository/<域>/` 实现。

### 4.3 消除 `devices.Publish` 循环依赖

原代码之所以出现 `devices.Publish = handler.PublishGateway` 回填，是因为“发布策略 + 记录最近结果 + 触发失败/不健康告警”的逻辑被写在了 `admin.app` 上。

重构后单向依赖链清晰无环：

```text
interfaces/http/handler/*
   ├──► application/credential/service  ──► application/gateway/service (PublishCoordinator)
   ├──► application/access/service      ──► application/gateway/service (PublishCoordinator)
   ├──► application/network/service     ──► application/gateway/service (PublishCoordinator)
   └──► application/identity/service    ──► application/gateway/service (PublishCoordinator)
                                                  │
                                                  ▼
                                   application/observability/service (AlertEmitter)
```

- `PublishCoordinator` 持有发布互斥锁、调用 `gateway.Publisher`、记录最近发布状态、在失败/隔离时通知 `AlertEmitter`。
- `credential`、`access`、`network`、`identity` 应用服务直接通过构造函数依赖 `PublishCoordinator`（单向），`interfaces/http` 与后台 `Reconciler` 也调用同一个 `PublishCoordinator`。

### 4.4 `google/wire` 装配与统一生命周期（`internal/di/`）

参照 `microservices/app/internal/di/` 组织控制面装配：

```text
internal/di/
├── wire.go                  # //go:build wireinject — InitAdminApp(ctx, cfg)
├── wire_gen.go              # make wire 生成，随源码提交
├── app.go                   # AdminApp 结构体 + lifetime 资源释放与后台循环管理（reconcile / ldapSync / obsLoop / notifier / metrics / http）
├── infrastructure.go        # InfrastructureSet（SQLite/PG DB, UoW, SecretBox, GatewayClient, Notifier, HTTP/Metrics Server）
├── module.go                # ModulesSet 汇总全部 7 个业务模块 Wire Set
├── provider/
│   ├── persistence.go       # ProvideStore, ProvidePolicyUnitOfWork, ProvideTxManager
│   ├── adapter.go           # ProvideSecretCipher, ProvideGatewayTransport, ProvideLDAPSource, ProvideOIDCProvider, ProvideTOTP, ProvideAlertDispatcher
│   └── server.go            # ProvideHTTPHandler, ProvideHTTPServer, ProvideMetricsServer
└── modules/
    ├── identity.go          # IdentityModuleSet
    ├── auth.go              # AuthModuleSet
    ├── network.go           # NetworkModuleSet
    ├── access.go            # AccessModuleSet
    ├── credential.go        # CredentialModuleSet
    ├── gateway.go           # GatewayModuleSet
    └── observability.go     # ObservabilityModuleSet
```

- `cmd/openvpn-admin/main.go` 与 `bootstrap.go` 精简为：解析 CLI flags/配置 → `app, err := di.InitAdminApp(ctx, cfg)` → `defer app.Close()` → `app.Run(ctx)`。
- 保留现有的严格优雅关闭顺序：先取消 `ctx` → 等待 `reconcile` / `directorySync` / `observability` / `metrics` / `notifier` 全部退出 → 关闭数据库连接，且启动任一步失败自动清理已分配的监听器和连接（复用 `lifetime` 回滚模式）。
- 新增项目根 `Makefile` 提供 `make wire`、`make test`、`make test-race`、`make lint`、`make build`。

### 4.5 数据面（`cmd/openvpn-gateway`）边界

- 将现有 `internal/gateway/`（防火墙、nftables、Unix Socket 服务端、策略绑定）与 `internal/runtime/{gateway,vpn,wireguard}` 统一收口到 `internal/infrastructure/runtime/`：
  - `internal/infrastructure/runtime/protocol/`：控制面与数据面共享的 Unix Socket JSON 请求/响应协议 DTO（如 `PolicyStatus`、`ApplyPolicyRequest`、`DeviceConfig`、`Session`、`PeerStatus`、`Diagnostics`），避免控制面直接依赖 Linux 执行器代码。
  - `internal/infrastructure/runtime/firewall/`：nftables 防火墙与默认拒绝/隔离执行器（原 `internal/gateway/nftables.go`, `policy.go`, `binding.go`, `wireguard_policy.go`, `socket.go`）。
  - `internal/infrastructure/runtime/vpn/`：OpenVPN 进程与客户端凭证/会话执行器（原 `internal/runtime/vpn/`）。
  - `internal/infrastructure/runtime/wireguard/`：WireGuard 主实例与映射节点 namespace 执行器（原 `internal/runtime/wireguard/`）。
  - `internal/infrastructure/runtime/coordinator/`：双协议发布屏障与诊断聚合（原 `internal/runtime/gateway/`）。
- `cmd/openvpn-gateway` 只依赖 `internal/infrastructure/runtime/...` 和 `internal/domain/shared/...`，零引入控制面业务包与数据库依赖。
- 同步更新 `AGENTS.md` 中的目录约定说明。

---

## 5. 渐进迁移策略（绞杀者模式）

整个重构拆分为 **3 个 Phase（6 个 Stage）**，每个 Stage 完成后仓库必须处于可编译、全量测试通过、可独立提交的状态：

- **Phase 1（底座 + 外围域，见实施计划 `phase1.md`）**
  - **Stage 0**：建立 `domain/shared`、`infrastructure/persistence/uow`（包装现有 `store` 且零 Schema 改动）、`interfaces/http/dto/response/api` 统一错误映射、`Makefile`（`make wire`）和 `internal/arch_test.go` 架构依赖守卫。
  - **Stage 1**：完整迁出 `observability`（审计、告警、会话历史、Prometheus 指标）和 `auth`（Session、MFA、OIDC、安全策略、限流）两个域到标准四层，让 `internal/admin` 首批瘦身 ~2,500 行并通过适配器委托给新应用服务。
- **Phase 2（核心授权域 + 身份目录域，见实施计划 `phase2.md`）**
  - **Stage 2**：将 `internal/policy` 迁入 `domain/access/service` 并解除对 `internal/gateway` 的依赖；落地 `domain/access` + `application/access` + `interfaces/http/handler/access`（资源 CRUD、授权/TTL、策略仿真）。
  - **Stage 3**：落地 `domain/identity` + `application/identity` + `infrastructure/adapter/identity`（LDAP）+ `interfaces/http/handler/identity`（本地账号、RBAC、密码管理、目录配置与定时/手动同步）。
- **Phase 3（网络/凭证/网关域 + DI 收口与旧包清理，见实施计划 `phase3.md`）**
  - **Stage 4**：落地 `network`（OpenVPN/WireGuard/Split DNS/Site/地址映射与端口预约）、`credential`（多设备与节点凭证、PKI/WG/Windows Bundle 适配器）、`gateway`（发布协调、撤权隔离、对账、在线会话与诊断），彻底消除 `devices.Publish` 循环依赖。
  - **Stage 5**：收口 `interfaces/http/{router,middleware}`，引入 `google/wire` 完成 `internal/di/` 装配与 `cmd/openvpn-admin` 瘦身；归整数据面至 `internal/infrastructure/runtime/`；清理全部旧过渡包；更新 `deploy/windows/bundle.go` 与 `AGENTS.md`；执行全量回归验证。

---

## 6. 验收标准

1. **架构红线**：`internal/arch_test.go` 全部通过，无跨层反向依赖；`internal/admin`、`internal/application/*.go`（旧单包）、`internal/domain/*.go`（旧平铺包）、`internal/store`、`internal/policy`、`internal/publish`、`internal/credential`、`internal/directory`、`internal/auth`、`internal/notify`、`internal/secretbox`、`internal/instance` 全部清理完毕。
2. **DI 生成与构建**：`make wire` 无差异、`go vet ./...` 零告警、`go build ./cmd/openvpn-admin ./cmd/openvpn-gateway` 成功。
3. **测试与竞态**：`go test ./...` 与 `go test -race ./...` 全量通过；SQLite 与 PostgreSQL（设置 `OPENVPN_TEST_POSTGRES_DSN` 时）持久化契约测试通过；历史旧版本数据库快照反序列化兼容测试通过。
4. **前端与端到端兼容**：`npm --prefix web ci && npm --prefix web run build` 通过；现有全部 HTTP API 集成测试（Realm 隔离、CSRF、MFA 门禁、OIDC、资源授权、多设备下载/吊销、站点映射、审计导出、Prometheus `/metrics`）无需改动契约断言即全部通过。
5. **代码与文档规范**：全部 Go 文件经 `gofmt` 格式化；`AGENTS.md` 目录与验证规范同步更新。
