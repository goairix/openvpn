# M1：零信任访问治理与自助审批详细设计规格

**日期**：2026-12-24
**状态**：已实现并完成本机验证（Implemented & Unit/Race Verified）
**所属路线图**：[2026-12-24-enterprise-evolution-roadmap.md](2026-12-24-enterprise-evolution-roadmap.md)（Milestone 1）
**覆盖需求**：
- `M1-FR-001`：资源元数据增强、资源组（ResourceGroup）与访问模板（AccessTemplate）
- `M1-FR-002`：基于时间窗与源 IP/离线地域的条件访问（Conditional Access）及动态策略无风暴发布
- `M1-FR-003`：JIT 权限自助申请与审批流（Self-Service Access Request & Approval）
- `M1-FR-004`：VPN 数据面会话重认证（Step-Up / Data-Plane Session Re-Auth）
- `M1-FR-005`：定期权限复核（Access Recertification Campaigns）

---

## 1. 目标与架构边界

M1 在不改变现有网关内核零信任模型（`nftables` 双向默认拒绝、无 client-to-client/DCO）的前提下，将平台从“静态人工授权面板”升级为**可自助申请、条件动态生效、高敏强制重认证、定期合规复核**的零信任治理控制面。

### 1.1 核心约束与向后兼容

- **严守 DDD 分层**：所有新增领域模型、服务、仓储、用例与 HTTP 接口按 `internal/{domain,application,infrastructure,interfaces,di}` 分层落位，保持 `internal/arch_test.go` 全绿，修改装配后运行 `make wire`。
- **零破坏升级**：现有 `statedoc.State` JSON、已存在资源/授权/设备与旧版 API 契约完全向后兼容；未配置新字段的资源与授权行为与升级前 100% 一致。
- **运行态与配置态分离**：高频变化的治理运行态数据（JIT 申请单、Step-Up 通行证、复核任务、离线 GeoIP 表）统一落入独立 SQL 表（迁移 `004_zero_trust_governance.sql`，同时提供 SQLite 与 PostgreSQL 版本），绝不写入 `statedoc` JSON，避免 JSON 膨胀与并发写冲突。
- **无策略版本风暴**：引入动态条件（时间窗、源 IP/地域、Step-Up）后，仅当最新计算出的 `PolicySnapshot` 内容摘要（`SnapshotDigest`）与上次已发布摘要不同时才递增版本并下发 `nftables`。
- **M3 前向预留**：新建运行态表统一包含 `gateway_id TEXT NOT NULL DEFAULT 'default'`；资源/资源组元数据预留 `GatewayGroupID string`（`json:",omitempty"`）。

---

## 2. 分阶段交付拆分

为保证每个子阶段聚焦单一闭环、可独立审查与测试，M1 拆分为 4 个顺序子阶段：

| 子阶段 | 涵盖需求 | 数据库迁移 | 交付边界 |
| --- | --- | --- | --- |
| **M1-P1** | `M1-FR-001` 资源元数据、资源组、访问模板 | 无（仅 `statedoc` 向后兼容扩展） | 资源按组授权自动联动、模板一键批量赋权、前端管理页 |
| **M1-P2** | `M1-FR-002` 时间窗 + 源 IP/地域条件访问 + 动态无风暴发布 + 模拟器增强 | `004`（`geo_ip_ranges`） | 条件访问实时生效/拦截、权限模拟器支持时间与来源 IP 模拟 |
| **M1-P3** | `M1-FR-003` JIT 自助申请与审批流 | `004`（`access_requests`） | 个人门户脱敏目录申请、Owner/管理员防自批审批、Webhook 通知、审批即签发 TTL Grant |
| **M1-P4** | `M1-FR-004` 数据面 Step-Up 重认证 + `M1-FR-005` 定期权限复核 | `004`（`stepup_grants`、`review_campaigns`、`review_items`） | 高敏资源按周期数据面重认证阻断/秒级激活、合规复核活动与 CSV/JSON 报告导出 |

> 注：为避免 SQL 迁移文件碎片化，`004_zero_trust_governance.sql` 可在 M1-P2 一次性引入完整幂等 DDL（`CREATE TABLE IF NOT EXISTS`），或在各子阶段按序号明确拆分；推荐在 **M1-P2 一次性落地 `004_zero_trust_governance.sql`**（SQLite + PostgreSQL 双份）并在 M1-P2~P4 逐步启用对应仓储，保持迁移序号整洁。

---

## 3. 详细功能与技术设计

### 3.1 M1-FR-001：资源元数据增强、资源组与访问模板

#### 领域模型（`internal/domain/access/model` & `statedoc`）

1. **资源扩展元数据（`ResourceMeta`）**：
   - `statedoc.State` 新增 `ResourceMetadata map[string]ResourceMeta`（`json:",omitempty"`，按 `resourceID` 索引，保持与既有 `Resources`/`ResourceNames`/`ResourcePorts` 同构）：
     ```go
     type ResourceMeta struct {
         Description      string   `json:",omitempty"`
         Tags             []string `json:",omitempty"` // 小写规范化，最多 16 个，单项 <= 32 字符
         OwnerIDs         []string `json:",omitempty"` // 有效启用用户 ID 列表，最多 10 个
         Requestable      bool     `json:",omitempty"` // 是否在个人门户可申请目录展示
         MaxGrantTTLHours int      `json:",omitempty"` // JIT 单次最长时长（小时）；0 使用默认 24h，最大 720h（30天）
         RequireStepUp    bool     `json:",omitempty"` // 访问该资源是否要求有效数据面 Step-Up
         GatewayGroupID   string   `json:",omitempty"` // M3 预留，空表示默认网关
     }
     ```
2. **资源组（`ResourceGroup`）**：
   - `statedoc.State` 新增 `ResourceGroups map[string]ResourceGroup`（`json:",omitempty"`）：
     ```go
     type ResourceGroup struct {
         ID               string   `json:"ID"`
         Name             string   `json:"Name"`
         Description      string   `json:",omitempty"`
         ResourceIDs      []string `json:",omitempty"` // 扁平引用现有资源 ID，禁止组嵌套组
         Tags             []string `json:",omitempty"`
         OwnerIDs         []string `json:",omitempty"`
         Requestable      bool     `json:",omitempty"`
         MaxGrantTTLHours int      `json:",omitempty"`
         RequireStepUp    bool     `json:",omitempty"` // 若为 true，通过该组访问其下全部资源均要求 Step-Up
         GatewayGroupID   string   `json:",omitempty"` // M3 预留
     }
     ```
   - 校验规则：
     - 组名唯一（忽略大小写和首尾空白），长度 1–64；
     - `ResourceIDs` 每一项必须指向已存在的 `ResourceID`，自动去重排序；
     - 删除资源时自动从所有 `ResourceGroup.ResourceIDs`、`AccessTemplate.ResourceIDs` 中摘除；删除资源组时同步移除所有 `TargetKind == TargetGroup && ResourceID == groupID` 的 `Grant` 并重算策略。
3. **授权目标扩展（`Grant.TargetKind`）**：
   - `Grant` 新增：
     ```go
     type TargetKind string

     const (
         TargetResource TargetKind = "resource"
         TargetGroup    TargetKind = "group"
     )
     ```
   - `Grant` 结构体新增字段：
     - `TargetKind TargetKind`（`json:",omitempty"`；`Effective()` 将空值视为 `TargetResource`，100% 兼容历史数据）；
     - `Condition *AccessCondition`（`json:",omitempty"`，详见 `M1-FR-002`）；
     - `TemplateID string`（`json:",omitempty"`，仅记录由哪个访问模板批量创建，便于追溯）。
   - `SameKey(other Grant)` 升级为比较 `(Kind, SubjectID, TargetKind.Effective(), ResourceID)`。
   - **编译器展开规则（`internal/domain/access/service/compiler.go`）**：
     - 当 `Grant.TargetKind.Effective() == TargetGroup` 时，展开为对应 `ResourceGroup.ResourceIDs` 中全部有效资源；
     - **权限并集语义保持不变**：若用户同时通过「需要 Step-Up 的组」和「不需要 Step-Up 的直授」获得同一资源，只要存在任意一条**当前满足条件**的授权路径覆盖该资源，即放行该资源（纯正向并集模型，避免拒绝规则歧义）。
4. **访问模板（`AccessTemplate`）**：
   - `statedoc.State` 新增 `AccessTemplates map[string]AccessTemplate`（`json:",omitempty"`）：
     ```go
     type AccessTemplate struct {
         ID              string           `json:"ID"`
         Name            string           `json:"Name"`
         Description     string           `json:",omitempty"`
         ResourceIDs     []string         `json:",omitempty"`
         GroupIDs        []string         `json:",omitempty"`
         DefaultTTLHours int              `json:",omitempty"` // 0 表示永久
         Condition       *AccessCondition `json:",omitempty"`
     }
     ```
   - 套用模板操作（`POST /api/access-templates/{id}/apply`）：接收 `{SubjectKind, SubjectID, OverrideTTLHours?}`，在单事务中为目标主体批量幂等写入对应 `Grant`（已有更长有效期直授时保留较长者），记录单条 `access_template.apply` 审计并触发一次网关发布。

#### HTTP 接口与 RBAC（全部归属 `ModuleResources`）
- `GET/POST /api/resource-groups`、`PUT/DELETE /api/resource-groups/{id}`
- `GET/POST /api/access-templates`、`PUT/DELETE /api/access-templates/{id}`、`POST /api/access-templates/{id}/apply`
- `POST /api/resources` / `PUT /api/resources/{id}` 兼容接收可选 `Description`、`Tags`、`OwnerIDs`、`Requestable`、`MaxGrantTTLHours`、`RequireStepUp` 字段。
- `POST /api/grants` / `DELETE /api/grants` 兼容接收可选 `TargetKind`（默认 `"resource"`）与 `Condition`。

---

### 3.2 M1-FR-002：基于时间窗与源 IP/离线地域的条件访问

#### 领域模型（`internal/domain/access/model/condition.go`）

```go
type TimeWindow struct {
    Timezone    string `json:",omitempty"` // IANA 时区名，如 "Asia/Shanghai"，默认 "UTC"
    Weekdays    []int  `json:",omitempty"` // 0=Sunday..6=Saturday；空表示每日
    StartMinute int    `json:"StartMinute"` // 0..1439（如 09:00 = 540）
    EndMinute   int    `json:"EndMinute"`   // 1..1440（如 19:00 = 1140）；允许 StartMinute > EndMinute 表示跨午夜
}

type AccessCondition struct {
    TimeWindows        []TimeWindow   `json:",omitempty"` // 非空时命中任意一个时间窗即满足
    AllowedSourceCIDRs []netip.Prefix `json:",omitempty"` // 非空时设备公网 IP 须命中其一
    DeniedSourceCIDRs  []netip.Prefix `json:",omitempty"` // 命中即拒绝（优先级高于 Allowed）
    AllowedCountries   []string       `json:",omitempty"` // ISO 3166-1 alpha-2 大写，如 ["CN","SG"]；非空时须命中其一
    DeniedCountries    []string       `json:",omitempty"` // 命中即拒绝（优先级高于 Allowed）
}
```

#### 离线 GeoIP 前缀库（零外网调用、零 CGo/第三方库）

- 数据库表 `geo_ip_ranges`（`004_zero_trust_governance.sql`）：
  - 字段：`cidr TEXT PRIMARY KEY`、`country_code TEXT NOT NULL`（2 字母 ISO 大写）、`updated_at TEXT NOT NULL`。
- 启动时与更新后加载至内存不可变有序切片/前缀查找结构 `GeoIPMatcher`（纯 Go `net/netip.Prefix` 最长前缀匹配，支持百万级内高效二分/基数树检索，典型中国/全球聚合表 < 10 万条，内存 < 10 MB）。
- 超级管理员可通过 `PUT /api/security/geoip` 导入标准 `CIDR,COUNTRY_CODE`（CSV/TSV 文本，大小上限 8 MiB）并支持 `GET /api/security/geoip/status`（返回条数、国家数、更新时间与单 IP 归属测试 `POST /api/security/geoip/lookup`）。
- **Fail-Closed 策略**：当授权配置了 `AllowedCountries` 但未导入 GeoIP 数据、或客户端公网 IP 未查到归属国家时，判定为**不满足条件（拒绝放行该条件授权）**；`DeniedCountries` 若查无归属则默认保守放行还是拒绝？若仅配置 `DeniedCountries` 且查无归属（如私有/未收录公网 IP），视为未知国家，在模拟器与诊断中明确标示并默认拒绝以遵循零信任 Fail-Closed（或允许显式在 `AllowedSourceCIDRs` 放行已知内网/专线出口 IP）。

#### 动态策略求值与无风暴发布机制

1. **条件求值规则（`domain/access/service/condition.go`）**：
   - `EvaluateCondition(cond *AccessCondition, now time.Time, sourceIP netip.Addr, lookupCountry func(netip.Addr) string) (allowed bool, reason string)`：
     - `cond == nil` 或全空 → 恒定 `true`；
     - 时间窗：按 `Timezone` 转换 `now`；若跨午夜（`StartMinute > EndMinute`），则当日 `>= StartMinute` 校验当日 `Weekday`，次日 `< EndMinute` 校验**前一日** `Weekday`（避免跨午夜周日/周一边界误判！）；
     - 源 IP/国家：仅当配置了任意源网络/国家条件时才要求 `sourceIP.IsValid()`；若设备当前无有效公网观测 IP，立即返回 `(false, "未观测到设备公网接入地址")`；
     - 拒绝优先：`DeniedSourceCIDRs` / `DeniedCountries` 先判，命中即拒绝；再判 `AllowedSourceCIDRs` / `AllowedCountries`。
2. **设备公网端点采集**：
   - `RuntimeService` 在每 5 秒 `Reconcile` 时，仅当当前 `State` 中**实际存在至少一条带源 IP/地域条件的有效授权**时，才采集活跃设备公网地址映射 `DeviceEndpoints map[string]netip.Addr`（从 `LiveSessions` 的 `RealAddress` 去端口，以及 `WireGuardPeers` 的 `Endpoint` 去端口，且要求 WireGuard 握手在 180 秒内有效）。
   - 若没有任何条件授权使用源 IP/地域，跳过额外端点采集，零性能开销。
3. **动态策略无风暴发布（`PublishCoordinator.ReconcileDynamicPolicy`）**：
   - 在 `Reconcile()` 流程中（`ExpireGrants` 之后、`PublishLatest` 逻辑内）：
     1. 读取当前 `State`、实时 `ActiveStepUp`（来自 `stepup_grants` 表）与按需采集的 `DeviceEndpoints`；
     2. 调用 `access/service.BuildSnapshot(nextVersion, compileInput)` 计算当前时刻的期望快照，并通过 `GatewayTransport.SnapshotDigest(snap)` 计算 SHA-256 摘要；
     3. 与 `Store.LatestDesiredPolicy()` 的摘要及网关当前生效 `active.Digest` 比对：
        - **摘要一致且网关已生效**：直接返回，**零 DB 写入、零版本递增、零 `nftables` 重载**；
        - **摘要发生变化**（例如到达 09:00/19:00 时间窗边界、设备漫游换公网 IP 触发条件变化、Step-Up 激活或到期）：调用 `Store.AppendDynamicSnapshot(ctx, snap, reason)` 单事务递增 `desired_policies.version` 并落盘新快照（不改 `state` 表，写入精简审计如 `policy.dynamic.sync`），随即由现有串行发布器推送至网关并复用 `RevocationPlanner` 失败隔离保护！
   - **单调性与并发安全**：`ReconcileDynamicPolicy` 与管理写接口共用 `MutationMu` 保护窗口，防止与管理员手工修改产生旧版本覆盖新版本的竞态。

#### 权限模拟器升级（`POST /api/policy/simulate`）
- 请求新增可选参数：`At *time.Time`（模拟指定时间点）、`SourceIP string`（模拟公网来源 IP）；
- 响应新增字段：每条命中授权的 `ConditionMatched bool`、`ConditionReason string`、`StepUpRequired bool`、`StepUpActive bool`，清晰解释“为何在当前时间/来源 IP/重认证状态下被放行或拦截”。

---

### 3.3 M1-FR-003：JIT 权限自助申请与审批流

#### 数据模型（表 `access_requests`，`004_zero_trust_governance.sql`）

| 字段 | 类型（SQLite / PostgreSQL） | 说明 |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | UUID / 随机前缀 `req_...` |
| `requester_id` | `TEXT NOT NULL` | 申请人内部 `User.ID` |
| `requester_username` | `TEXT NOT NULL` | 快照用户名（便于历史追溯） |
| `target_kind` | `TEXT NOT NULL` | `'resource'` 或 `'group'` |
| `target_id` | `TEXT NOT NULL` | 资源 ID 或资源组 ID |
| `target_name` | `TEXT NOT NULL` | 申请时快照名称 |
| `duration_minutes` | `INTEGER NOT NULL` | 申请时长（范围 `15` ~ `MaxGrantTTLHours*60`） |
| `reason` | `TEXT NOT NULL` | 申请理由（1–500 字符） |
| `status` | `TEXT NOT NULL` | `pending` / `approved` / `rejected` / `cancelled` / `expired` |
| `reviewer_id` | `TEXT NOT NULL DEFAULT ''` | 审批人内部 ID |
| `reviewer_username` | `TEXT NOT NULL DEFAULT ''` | 审批人用户名 |
| `review_comment` | `TEXT NOT NULL DEFAULT ''` | 审批意见（<= 500 字符） |
| `granted_expires_at` | `TEXT NOT NULL DEFAULT ''` | 审批通过后实际签发授权的 UTC 截止时间（定长 RFC3339Nano） |
| `request_expires_at` | `TEXT NOT NULL` | 申请单超时自动过期时间（默认创建后 72 小时） |
| `gateway_id` | `TEXT NOT NULL DEFAULT 'default'` | M3 预留字段 |
| `created_at` | `TEXT NOT NULL` | 定长 UTC 时间戳 |
| `updated_at` | `TEXT NOT NULL` | 定长 UTC 时间戳 |
| `reviewed_at` | `TEXT NOT NULL DEFAULT ''` | 定长 UTC 时间戳 |

- 索引：`idx_access_requests_status_created(status, created_at)`、`idx_access_requests_requester(requester_id, created_at)`、`idx_access_requests_target(target_kind, target_id)`。

#### 安全与审批边界

1. **脱敏可申请目录（`GET /api/me/requestable`）**：
   - 仅返回 `Requestable == true` 且未被删除的资源和资源组；
   - 响应仅包含 `TargetKind`, `TargetID`, `Name`, `Description`, `Tags`, `MaxGrantTTLHours`, `RequireStepUp`, `AlreadyAuthorized`, `CurrentExpiresAt`；
   - **严格禁止**返回未授权资源的真实 IP/CIDR、端口规则、所属接入节点或内部拓扑。
2. **提交限流与防刷**：
   - 单个用户同时最多存在 `10` 条 `pending` 状态的申请单，且同一 `(requester_id, target_kind, target_id)` 已有 `pending` 单时拒绝重复提交（返回 409）。
3. **审批权限校验与防自批**：
   - 允许审批的主体（满足其一）：
     1. 超级管理员；
     2. 拥有 `ModuleResources` 权限的管理员；
     3. 目标资源或资源组 `OwnerIDs` 中包含的已启用用户（即使不是管理员，也可在个人门户 `/api/me/approvals` 审批名下资源申请，但不获得任何管理端权限）。
   - **防自批红线**：若 `req.RequesterID == actor.ID`，**一律返回 403** 拒绝审批自己的申请。
   - **审批通过幂等与原子性**：
     - SQL 条件更新 `UPDATE access_requests SET status='approved', ... WHERE id=? AND status='pending'`，受影响行数不为 1 则返回 409（防两个审批人并发双击）；
     - 校验申请人当前仍为 `Enabled && !Deleted && !SourceDisabled` 且目标资源/资源组仍存在；
     - 写入直授 `Grant{Kind: UserSubject, SubjectID: requesterID, TargetKind: targetKind, ResourceID: targetID, ExpiresAt: &expiresAt}`：若申请人已有同键直授且原有有效期更长（含永久），**保留较长有效期不降级**；
     - 立即触发网关 `PublishLatest`；记录审计 `access_request.approve`；异步发送 Webhook 告警 `access_request.decided`。
4. **超时自动清理**：
   - 在 5 秒 `Reconcile` 中顺带清理 `status='pending' AND request_expires_at <= now` 的申请单，批量标记为 `expired`（无变更时仅单次轻量索引查询）。

#### HTTP 接口与 RBAC
- 个人门户（`PersonalRoute`）：
  - `GET /api/me/requestable`：列出可申请资源/资源组目录
  - `GET /api/me/access-requests`：查看我发起的申请历史
  - `POST /api/me/access-requests`：发起新申请
  - `POST /api/me/access-requests/{id}/cancel`：申请人撤销自己的 `pending` 申请
  - `GET /api/me/approvals`：查看本人作为资源 Owner 待审批的申请列表（非 Owner 返回空列表）
  - `POST /api/me/approvals/{id}/decide`：资源 Owner 审批（`approve` / `reject`）
- 管理端（`ModuleResources`）：
  - `GET /api/access-requests`（支持 `status`/`requester`/`target` 分页筛选）
  - `POST /api/access-requests/{id}/decide`（管理员审批，支持审批时**缩短**申请时长，但不得超过原申请时长或 `MaxGrantTTLHours`）

---

### 3.4 M1-FR-004：VPN 数据面会话重认证（Step-Up / Session Re-Auth）

#### 配置与数据模型

1. **安全策略扩展（`domain/auth/model.SecurityPolicy` & `statedoc.SecurityPolicy`）**：
   ```go
   type SecurityPolicy struct {
       RequireAdminMFA      bool `json:",omitempty"`
       // DataPlaneReAuthHours 为全局默认数据面重认证周期（小时）；0 表示仅对标记 RequireStepUp 的资源启用（默认 8 小时）。
       DataPlaneReAuthHours int  `json:",omitempty"` // 0 表示不全局强制；1..168 表示全局所有资源要求每 N 小时重认证
       // StepUpTTLHours 控制标记 RequireStepUp 资源的单次重认证有效时长（小时，默认 8，范围 1..72）。
       StepUpTTLHours       int  `json:",omitempty"`
       // StepUpRequireMFA 为 true 时要求用户必须先绑定 TOTP 才可激活 Step-Up（推荐生产开启）。
       StepUpRequireMFA     bool `json:",omitempty"`
   }
   ```
2. **独立运行态表 `stepup_grants`（`004_zero_trust_governance.sql`）**：
   - 字段：`id TEXT PRIMARY KEY`、`user_id TEXT NOT NULL`、`gateway_id TEXT NOT NULL DEFAULT 'default'`、`verified_method TEXT NOT NULL`（`totp` / `password`）、`client_ip TEXT NOT NULL DEFAULT ''`、`verified_at TEXT NOT NULL`、`expires_at TEXT NOT NULL`、`revoked_at TEXT NOT NULL DEFAULT ''`、`revoked_by TEXT NOT NULL DEFAULT ''`。
   - 索引：`idx_stepup_user_active(user_id, revoked_at, expires_at)`。

#### 验证方式与安全闭环

1. **认证方式矩阵（`POST /api/me/stepup/verify`）**：
   - 用户已启用 TOTP 2FA：**强制校验当前 6 位 TOTP 码**（复用 `MFAStore` 的 `last_used_step` 防重放与失败限流）；
   - 用户未启用 TOTP 2FA：
     - 若 `SecurityPolicy.StepUpRequireMFA == true` → 返回 `403` 及 `Code: "MFA_ENROLLMENT_REQUIRED"`，前端直接引导绑定 TOTP；
     - 否则：本地账号须重新输入并校验当前登录密码（受登录限流保护）；LDAP/OIDC 账号无本地密码时强制要求先绑定 TOTP（避免仅靠已有 Cookie 免验证激活 Step-Up）。
2. **数据面零信任执行**：
   - 在 `compiler.go` 编译每个用户的资源权限时：
     - 判定某资源是否需要 Step-Up：`input.GlobalRequireStepUp || resourceMeta.RequireStepUp || viaGroupRequireStepUp`；
     - 若需要 Step-Up 且 `!input.ActiveStepUp[user.ID].After(now)` → **不将该资源编入该用户任何设备的 `Destinations` 与 `PortRules`**；
     - 个人门户（Web 管理后台自身监听于公网或受控入口，不依赖受限内网转发）始终可达，用户随时可登录门户完成重认证；
     - 重认证成功后立即同步调用 `PublishCoordinator.ReconcileDynamicPolicy(ctx)`，秒级将新快照下发网关 `nftables` 放行；
     - 到期后 5 秒内 `Reconcile` 自动重编译并下发新快照，切断已建立的 TCP/UDP 后续报文。
3. **联动失效**：
   - 账号停用、删除、重置密码、修改密码、重置 MFA 或管理员调用 `DELETE /api/users/{id}/stepup` 时，立即将 `stepup_grants` 中该用户有效记录标记 `revoked_at = now` 并触发网关发布拦截。
   - **不产生死锁**：`GET /api/me` 正常展示已授权资源清单，并在需要 Step-Up 的资源上标注 `StepUpRequired: true` 与 `StepUpActive: bool`，提示用户“需先完成重认证后方可访问内网”。

#### HTTP 接口与 RBAC
- 个人门户（`PersonalRoute`）：
  - `GET /api/me/stepup`：查询当前用户重认证状态、有效截止时间及受 Step-Up 保护的资源数量
  - `POST /api/me/stepup/verify`：提交 TOTP 码或密码激活数据面通行证
  - `DELETE /api/me/stepup`：用户主动提前注销当前数据面通行证（下班锁屏场景）并立即触发网关阻断
- 管理端：
  - `GET/PUT /api/security/policy`（超管）：扩展读写 `DataPlaneReAuthHours`、`StepUpTTLHours`、`StepUpRequireMFA`
  - `DELETE /api/users/{id}/stepup`（`ModuleAccounts` 或 `ModuleSessions`，遵守 `CanManageAccount` 角色防越权）：强制吊销指定用户数据面通行证并立即生效

---

### 3.5 M1-FR-005：定期权限复核（Access Recertification）

#### 数据模型（`004_zero_trust_governance.sql`）

1. **复核活动表 `review_campaigns`**：
   - `id TEXT PRIMARY KEY`、`name TEXT NOT NULL`、`scope_kind TEXT NOT NULL`（`all_permanent` / `all` / `resource` / `group` / `department`）、`scope_id TEXT NOT NULL DEFAULT ''`、`status TEXT NOT NULL`（`open` / `completed` / `cancelled`）、`due_at TEXT NOT NULL`、`auto_revoke_on_overdue INTEGER NOT NULL DEFAULT 0`、`created_by TEXT NOT NULL`、`created_at TEXT NOT NULL`、`completed_at TEXT NOT NULL DEFAULT ''`。
2. **复核条目表 `review_items`**：
   - `id TEXT PRIMARY KEY`、`campaign_id TEXT NOT NULL`、`subject_kind TEXT NOT NULL`、`subject_id TEXT NOT NULL`、`subject_name TEXT NOT NULL`、`target_kind TEXT NOT NULL`、`target_id TEXT NOT NULL`、`target_name TEXT NOT NULL`、`original_expires_at TEXT NOT NULL DEFAULT ''`、`reviewer_id TEXT NOT NULL DEFAULT ''`（若目标有唯一或首位 Owner 可预指派，允许所有 Owner 或 `ModuleResources` 管理员协同复核）、`decision TEXT NOT NULL DEFAULT 'pending'`（`pending` / `keep` / `revoke` / `set_ttl`）、`new_expires_at TEXT NOT NULL DEFAULT ''`、`comment TEXT NOT NULL DEFAULT ''`、`decided_by TEXT NOT NULL DEFAULT ''`、`decided_at TEXT NOT NULL DEFAULT ''`、`applied_at TEXT NOT NULL DEFAULT ''`。
   - 索引：`idx_review_items_campaign(campaign_id, decision)`、`idx_review_items_reviewer(reviewer_id, decision)`。

#### 工作流与一致性保证

- **创建活动（`POST /api/reviews/campaigns`）**：
  - 扫描当前所有未过期的 `Grant`，按 `scope_kind`/`scope_id` 过滤（`all_permanent` 筛选 `ExpiresAt == nil` 或剩余有效期 > 30 天的授权），生成不可变快照条目；若匹配条目数为 0 返回 400 提示。
  - 发送 Webhook 告警 `review.campaign_started`。
- **提交决策（`POST /api/reviews/items/{itemId}/decide` 与批量接口）**：
  - 权限：拥有 `ModuleResources` 的管理员或对应目标资源的 `Owner`（同样**禁止审批人复核授予自己的权限** `subject_kind=='user' && subject_id==actor.ID` 返回 403！）；
  - 决策类型：
    - `keep`：保留原授权不变；
    - `revoke`：立即调用 `GrantService.RevokeGrant` 撤销对应授权并触发网关发布，标记 `applied_at`；
    - `set_ttl`：将长期授权收敛为指定 `new_expires_at`（1 天–365 天）并立即持久化；
  - 当活动下所有条目均脱离 `pending` 时自动将 `campaign.status` 置为 `completed` 并记录 `completed_at`。
- **逾期处理（集成进 `Reconcile`）**：
  - 距离 `due_at` 不足 72 小时且仍有 `pending` 条目时，触发 Webhook `review.campaign_due_soon`（24 小时同活动去重）；
  - 超过 `due_at` 且 `auto_revoke_on_overdue == true` 时，自动批量将剩余 `pending` 条目执行 `revoke` 撤权、触发网关发布并记审计 `review.overdue_revoke`；未开启自动撤权时仅推送 `review.campaign_overdue` 告警等待人工收口。
- **合规报告导出（`GET /api/reviews/campaigns/{id}/export?format=csv|json`）**：
  - 需 `ModuleResources` 或 `ModuleAudit` 权限；复用既有 CSV 防公式注入转义逻辑，输出完整复核明细供外部审计留档。

---

## 4. 新增 Webhook 告警事件与审计动作

### 4.1 新增 `AlertEvent` 常量（`domain/observability/model/alert.go`）
- `access_request.created`：新的 JIT 权限申请待审批（无去重，立即推送）
- `access_request.decided`：JIT 权限申请已通过/拒绝（无去重，立即推送）
- `review.campaign_started`：新建定期权限复核活动
- `review.campaign_due_soon`：复核活动临期提醒（24 小时同活动 ID 去重）
- `review.campaign_overdue`：复核活动逾期告警（24 小时同活动 ID 去重）

### 4.2 新增中文审计动作渲染（`domain/observability/service/audit_formatter.go`）
全部新写操作同步接入中文可读审计：`resource_group.save` / `delete`、`access_template.save` / `delete` / `apply`、`geoip.import`、`policy.dynamic.sync`、`access_request.create` / `cancel` / `approve` / `reject` / `expire`、`stepup.verify` / `revoke`、`review.campaign.create` / `cancel` / `decide` / `overdue_revoke`。

---

## 5. 前端信息架构与页面规划（`web/`）

1. **管理端新增路由 `/admin/governance`（「访问治理」，分组 `访问管理`，模块 `resources`）**：
   - Tab 1 **审批队列**：待审批与历史 JIT 申请列表、一键批准（可缩短时长）/拒绝与理由填写；
   - Tab 2 **权限复核**：创建复核活动向导、进度条、逐条/批量“保留 / 收敛有效期 / 撤销”、导出合规报告（CSV/JSON）；
   - Tab 3 **访问模板**：管理岗位权限模板并一键套用到用户/部门/组。
2. **管理端 `/admin/resources`（「资源授权」）增强**：
   - 资源表单新增：描述、标签、资源负责人（多选）、开放自助申请开关、单次最长申请时长、要求数据面 Step-Up 开关；
   - 新增「资源组」Tab：管理资源组及其包含资源；
   - 授权表单与列表：支持选择“单个资源”或“资源组”，并折叠展开“高级条件访问（时间窗 + 允许/禁止来源 CIDR / 国家）”；
   - 权限模拟器：新增可选“模拟时间”与“模拟来源 IP”输入框，展示条件判定与 Step-Up 检查结果。
3. **管理端 `/admin/security`（「安全与认证」，超管专属）增强**：
   - 新增「数据面重认证（Step-Up）」策略卡片（全局重认证周期、敏感资源单次时长、强制要求 TOTP）；
   - 新增「离线地域 IP 库」管理卡片（上传 CSV/TSV、查看已导入网段统计、IP 归属在线测试）。
4. **个人门户 `/` 与 `/admin/connection` 增强**：
   - 顶部增加 **Step-Up 数据面重认证状态栏**（存在受 Step-Up 保护的已授权资源时展示倒计时/待验证状态与「立即验证」「主动锁定」按钮）；
   - 新增「申请权限」Tab：浏览脱敏可申请资源/资源组、提交申请单、跟踪我的申请状态与撤销；
   - 若当前用户是任意资源/资源组的 Owner，动态展示「待我审批」与「待我复核」Tab。

---

## 6. 关键验收标准（Acceptance Criteria）

### M1-P1（资源组 & 模板）
- [x] Given 用户获得资源组 G 的授权，when 管理员向资源组 G 新增资源 R2，then 无需新建授权，网关新策略自动放行 R2；从 G 移除 R2 后网关立即阻断 R2。
- [x] Given 删除资源组 G，then 所有指向 G 的授权被原子清理且网关撤销对应访问。
- [x] Given 应用含 3 个资源的访问模板给某部门，when 部门内某成员已有其中一个资源的永久直授，then 不降级已有直授且其余资源获得模板配置的 TTL。

### M1-P2（条件访问 & 动态无风暴发布）
- [x] Given 某授权配置 `Asia/Shanghai` 工作日 `09:00–18:00` 时间窗，when 系统时间跨过 `18:00` 且 `Reconcile` 执行，then 5 秒内网关自动下发新版本阻断该资源（含已有 TCP/UDP 长连接），且在窗内无变化期间多次 `Reconcile` 不递增 `desired_policies.version`。
- [x] Given 某授权限制 `AllowedCountries=["CN"]` 且已导入离线库，when 设备从非 `CN` 公网 IP 接入或未观测到公网 IP，then 该资源在 `nftables` 中不被放行；同一设备的无条件限制资源仍可正常访问。
- [x] Given 使用跨午夜时间窗 `22:00–02:00` 仅限周一，when 模拟周二 `01:00`，then 正确判定为命中周一的跨午夜窗口；周二 `23:00` 判定为拒绝。

### M1-P3（JIT 自助申请与审批）
- [x] Given 普通用户访问 `GET /api/me/requestable`，then 仅返回 `Requestable=true` 的条目且响应中绝对不包含任何内网 IP/CIDR 或端口配置。
- [x] Given 用户 A 是资源 R 的 Owner 且自己发起了对 R 的申请，when A 尝试审批自己的申请，then 返回 403 拒绝自批；另一位 Owner 或管理员审批通过后，立即签发带 `ExpiresAt` 的直授、下发网关策略并在到期后自动撤权。
- [x] Given 两名审批人并发批准同一申请单，then 仅一次成功，第二次返回 409 冲突。

### M1-P4（Step-Up 重认证 & 定期复核）
- [x] Given 资源 R 标记 `RequireStepUp=true` 且用户已获授权，when 用户未完成 Step-Up 验证时连接 VPN，then 无法访问 R（网关 `nftables` 拦截），但可正常访问非 Step-Up 资源；when 用户在门户完成 TOTP Step-Up 验证，then 1 秒内下发新策略放行 R；when 通行证到期或管理员点击强制失效，then 5 秒内/立即拦截 R 的后续报文。
- [x] Given 开启 `StepUpRequireMFA=true` 且用户未绑定 TOTP，when 调用 `POST /api/me/stepup/verify`，then 返回 `403 MFA_ENROLLMENT_REQUIRED`。
- [x] Given 创建复核活动并存在 2 条永久授权，when 复核人将条目 1 标记 `keep`、条目 2 标记 `revoke`，then 条目 2 立即撤权并下发网关、活动自动变为 `completed`，导出 CSV 包含防公式注入转义后的完整审计记录。

---

## 7. 安全与并发评审要点（Review Focus）

1. **禁止跨模块数据泄露**：普通用户通过 `/api/me/requestable` 或资源 Owner 通过 `/api/me/approvals` 只能访问授权范围内的最小字段，不得借此遍历全量用户列表、设备隧道 IP 或未授权内网网段。
2. **动态发布锁与死锁防护**：`ReconcileDynamicPolicy` 获取设备公网端点（网关 Socket RPC）必须在**不持有 `MutationMu`** 的前提下完成，仅在摘要比对与写入/发布临界区按规范加锁，防止网关短暂超时拖死全部写操作。
3. **跨库 SQL 兼容**：`004_zero_trust_governance.sql` 所有时间戳统一使用定长 UTC RFC3339Nano（与 `002`/`003` 一致），布尔字段与 `RETURNING`/影响行数在 SQLite 与 PostgreSQL 下行为完全一致。
4. **并发与幂等**：JIT 审批、复核决策与 Step-Up TOTP 验证均采用数据库事务 + CAS 条件更新或 `last_used_step` 原子校验，杜绝双审/重放。
5. **非管理员 Owner 权限隔离**：资源 Owner 仅能通过个人门户专用接口审批/复核其名下资源的条目，绝不能绕过 `admin` Realm 访问任何管理端路由。
