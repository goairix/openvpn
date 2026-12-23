# OpenVPN 管理平台全量新特性设计规格

**日期**：2026-12-23
**状态**：已评审修订（Reviewed）
**覆盖范围**：Phase 1（高频体验与排障）、Phase 2（企业安全合规与自动化）、Phase 3（多设备、历史观测、Metrics 与 Split DNS）

---

## 1. 背景与目标

在完成基础双协议（OpenVPN + WireGuard）、接入节点与地址映射、L4 端口策略、持久化会话与网关自检后，平台已具备单网关生产运行能力。本规格定义下一阶段 10 项核心产品与运维特性，围绕三个目标演进：

1. **降低日常运维与用户接入成本**：移动端 WireGuard 扫码导入、本地账号自助改密与首次强制改密、限时授权自动到期撤权、策略可达性模拟诊断。
2. **强化企业级安全合规与自动化**：TOTP 2FA（含强制管理员策略）+ 标准 OIDC 登录、LDAP 定时自动同步与离职自动撤权、审计多维筛选导出与关键事件 Webhook 告警。
3. **补齐规模化运维与多端能力**：双协议单账号多设备命名凭证、连接上下线历史与 Prometheus `/metrics`、双协议受控内网 Split DNS。

### 1.1 架构与安全不变量

所有特性必须遵守 [AGENTS.md](../../../AGENTS.md) 的核心约束：

- **默认拒绝不变**：无论多设备、限时授权还是 Split DNS，所有流量转发与回包仍由 Linux 内核 `nftables` 强制校验，不放开 client-to-client 或 DCO。
- **凭证与密钥隔离**：私钥、`.ovpn`/`.conf`、TOTP 密钥、OIDC ClientSecret、Webhook 签名密钥、LDAP 密码禁止写入 Git、日志或审计；存储在数据库中的外部/认证密钥统一使用 `secretbox`（AES-256-GCM）加密。
- **零重量级外部依赖**：后端优先复用 Go 标准库与 `golang.org/x/crypto`（TOTP、OIDC PKCE/JWKS、Prometheus Exposition 均纯 Go 实现）；前端二维码复用已安装的 Ant Design `QRCode` 组件，不引入冗余依赖。
- **双数据库兼容**：所有 SQL 迁移、查询、索引和事务契约同时支持 SQLite 与 PostgreSQL，使用有序嵌入迁移执行器（`001_initial.sql` → `002_audit_and_mfa.sql` → `003_session_history.sql`）。
- **无缝向后兼容**：现有已持久化 `state` JSON、在线设备证书/WireGuard 密钥和现有 API 路由保持兼容，升级零中断。

---

## 2. 分阶段交付路线图

为控制变更半径与回归风险，10 项特性拆分为 **3 个独立可验证、可独立提交的 Phase**：

| 阶段 | 包含需求 | 核心改动层 | 验收重点 |
| --- | --- | --- | --- |
| **Phase 1** | FR-001 WireGuard 二维码<br>FR-002 自助改密与首次强制改密<br>FR-003 限时授权（Grant TTL）<br>FR-004 权限模拟诊断器 | `domain`、`application`、`policy`、`store`（会话轮换）、`admin`、`web` | 零 DB Schema 迁移；`SetUserResources` 保留 TTL；到期自动撤权实测；所有 Go/前端测试通过 |
| **Phase 2** | FR-005 TOTP 2FA + OIDC 登录<br>FR-006 LDAP 定时自动同步<br>FR-007 审计筛选导出 + Webhook 告警 | 新增 `internal/auth`、`internal/notify`；`store`（迁移 `002_audit_and_mfa.sql`）、`directory`、`admin`、`web` | MFA 运行态独立 SQL 表无策略风暴；OIDC `SameSite=Lax` + 唯一匹配 + SSRF；审计定长 UTC 时间戳；LDAP 无锁拉取 |
| **Phase 3** | FR-008 双协议单账号多设备<br>FR-009 连接历史 + Prometheus `/metrics`<br>FR-010 双协议受控 Split DNS | `domain`、`credential`、`policy`、`runtime/wireguard`、`instance`、`store`（迁移 `003_session_history.sql`）、`admin`、`web`、`AGENTS.md` | 旧单设备无缝兼容；单设备 IDOR 防护；`/metrics` 缓存防 DoS；OpenVPN 升级不锁转发屏障；WireGuard Split DNS 如实标注 OS 差异 |

---

## 3. 功能需求规格（Functional Requirements）

### Phase 1：高频体验与排障

#### FR-001：WireGuard 手机端二维码导入

- **描述**：用户在个人门户（`/`）及管理员个人连接页（`/admin/connection`）中，除下载 `.conf` 文件外，可直接弹出二维码供移动端 WireGuard 客户端扫码导入。
- **技术设计**：
  - 复用 `POST /api/me/wireguard/profile`（返回 WireGuard `.conf` 文本），无需新增服务端私钥接口。
  - 前端使用 Ant Design 6 内置 `QRCode` 组件，**显式传入 `errorLevel="L"`、`size={280}`** 在弹窗内纯本地渲染（AntD 默认 `M` 级仅 2,331 字节，`L` 级可达 2,953 字节）。
  - 弹窗内提供「复制配置」与「下载 `.conf`」按钮；**「下载 `.conf`」直接从内存文本创建 Blob 下载**，避免二次调用 `POST /api/me/wireguard/profile` 引发多余的策略版本递增。
  - **容量保护**：当 `.conf` UTF-8 字节数 > 2900 字节时，提示路由条目过多不适合扫码，引导下载 `.conf` 文件。
  - **隐私清理**：弹窗关闭或组件卸载时立即将组件 state 中的配置文本置空；禁止写入 `localStorage`、`sessionStorage` 或 `console`。
- **验收标准**：
  - [ ] Given 用户已获资源授权且 WireGuard 已启用，when 点击「扫码导入」，then 弹窗以 `errorLevel="L"` 渲染可被 WireGuard 客户端解析的二维码，点击弹窗内「下载 `.conf`」不产生额外 API 请求，关闭弹窗后内存中不再保留私钥文本。
  - [ ] Given 导出配置长度超过 2900 字节，when 点击「扫码导入」，then 显示明确提示并允许直接下载 `.conf`，不渲染损坏二维码。

#### FR-002：用户自助修改密码与首次登录强制改密

- **描述**：本地账号用户可在登录状态下修改自身密码；管理员创建或重置本地账号密码时可勾选「下次登录强制修改密码」。
- **技术设计**：
  - **Domain**：`domain.User` 新增 `MustChangePassword bool`（`json:",omitempty"`）。
  - **Session 原子轮换（防竞态登出与会话固定）**：
    - `domain.SessionStore` 新增 `RotateUserSession(ctx context.Context, userID string, replacement domain.SessionRecord) error`：在单次数据库事务中删除 `userID` 全部旧会话并写入新会话（新随机 Token + 新 CSRF + 新 `PasswordHash`）。内存回退实现同样在 `a.mu` 锁下原子替换。
  - **Application**：
    - 新增 `CreateAccountWithOptions(..., mustChange bool)`、`ResetPasswordWithOptions(..., mustChange bool)`（保留原 `CreateAccount`/`ResetPassword` 签名兼容旧调用）。
    - 新增 `ChangeOwnPassword(ctx, userID, currentPassword, newPassword) (newHash string, err error)`：仅允许本地账号（`Source == ""` 且已有密码哈希）；校验原密码正确、新密码通过 `ValidateLocalPassword` 且不等于原密码；更新 `PasswordHashes[userID]` 并置 `MustChangePassword = false`；写审计 `account.password.change`。
  - **API 与安全守卫**：
    - 新增 `PUT /api/me/password`（加入 `personalRoute` 白名单）：受原密码失败速率限制保护（复用 `a.limiter`）；先校验并提交密码变更，紧接着调用 `rotateUserSession` 原子轮换当前会话并吊销该用户其他所有设备会话，重设 HttpOnly Cookie，返回 `{"CSRF": newCSRF, "User": updatedUser}`。
    - 扩展 `failCode(w, status, code, err)` 输出 `{"Error": "...", "Code": "..."}`，前端 `ApiError` 增加可选 `code?: string`。
    - **受限态守卫**：在 `app.route` 检查 `user.MustChangePassword`；为 `true` 时，仅放行 `GET /api/session`、`DELETE /api/session`、`PUT /api/me/password`，其余所有 `/api/*` 返回 `403` 及 `Code: "PASSWORD_CHANGE_REQUIRED"`。
    - `GET /api/session` 与 `POST /api/session` 响应均包含 `MustChangePassword: user.MustChangePassword`。
  - **前端**：
    - `SessionProvider` 优先检查 `GET/POST /api/session` 返回的 `MustChangePassword` 标记；为 `true` 时**不调用 `GET /api/me` 也不启动 `usePolling`**，直接展示强制改密界面，改密成功后更新 CSRF 并进入正常界面（避免 403 死循环卡死）。
    - 个人门户与管理员个人连接页对本地账号（`!user.Source`）展示「修改密码」入口；管理员新建/重置本地账号弹窗增加「下次登录强制修改密码」勾选框。
- **验收标准**：
  - [ ] Given 管理员创建本地账号并勾选「下次登录强制修改密码」，when 该用户登录，then 前端直接展示强制改密界面（不触发 `/api/me` 403 卡死），且直接调用 `/api/me` 或 `/api/state` 返回 `403 PASSWORD_CHANGE_REQUIRED`；改密完成后正常进入系统。
  - [ ] Given 本地用户在设备 A 和设备 B 同时登录，且设备 A 正在并发轮询 `GET /api/me`，when 在设备 A 修改密码成功，then 设备 A 获得轮换后的新会话和 CSRF 不断线，设备 B 下一次请求返回 401。
  - [ ] Given LDAP 账号用户调用 `PUT /api/me/password`，when 提交请求，then 返回 400 拒绝。

#### FR-003：限时授权（Grant TTL 与到期自动撤权）

- **描述**：管理员对用户、部门或目录组授予资源访问权限时，可指定可选过期时间；到期后自动撤销权限并触发网关在线拦截。
- **技术设计**：
  - **Domain**：`domain.Grant` 新增 `ExpiresAt *time.Time`（`json:",omitempty"`，`nil` 表示永久），并提供 `SameKey(other Grant) bool` 与 `IsExpired(now time.Time) bool`。
  - **匹配语义与 `SetUserResources` 保护**：
    - 同一 `(Kind, SubjectID, ResourceID)` 为唯一授权键。`POST /api/grants` 按键幂等更新 `ExpiresAt`；`DELETE /api/grants` 按键删除，不比较 `ExpiresAt` 指针。
    - **`SetUserResources()` 必须保留已有直授资源的未过期 `ExpiresAt`**，禁止将限时授权静默覆盖为永久授权；已过期的直授记录自动跳过。
  - **策略编译与视图过滤双重保障**：
    - `policy.State` 增加 `Now time.Time`（零值取 `time.Now()`）；`indexGrants`、`UserResources`、`UserDestinations`、`userDetail` 与 `managementView` 统一过滤 `g.IsExpired(now)`。
  - **到期清理整合进 5 秒 `Reconcile()`**：
    - 新增 `application.Service.ExpireGrants(ctx, now) (int, error)`：仅在存在已过期授权时执行一次批量 `s.Update(ctx, "system", "grant.expire ...", ...)` 全部移除（无过期项时不写库、不递增策略版本）。
    - 在 `app.Reconcile(ctx)`（由 `cmd/openvpn-admin/server.go` 每 5 秒在 `a.mutation.Lock()` 下调用）中，于 `Publisher.PublishLatest(ctx)` 之前调用 `ExpireGrants`，确保最迟 5 秒内完成落库、审计与 `nftables` 在线撤权，无需额外锁耦合。
  - **校验**：`ExpiresAt` 须晚于当前时间且不超过当前时间 + 365 天，落库统一为 UTC。
  - **前端**：`GrantForm.tsx` 提供快捷有效期（永久 / 2 小时 / 8 小时 / 24 小时 / 7 天 / 自定义时间）；`GrantsTable.tsx` 展示到期时间与临期提醒标签。
- **验收标准**：
  - [ ] Given 管理员为用户授予限时资源权限，when 超过 `ExpiresAt` 且 `Reconcile` 执行后，then 授权记录被单事务批量移除、生成 `grant.expire` 审计记录、网关下发新策略版本并阻断已有在线流量。
  - [ ] Given 用户已有 2 小时限时直授资源 A，when 管理员在用户详情页通过 `PUT /api/users/{id}/resources` 新增资源 B，then 资源 A 保留原 2 小时 `ExpiresAt`，不会被静默转为永久授权。
  - [ ] Given 授权已过期但尚未清理，when 触发任意策略发布或查看 `GET /api/users/{id}`，then 快照与接口均不包含该已过期授权。
  - [ ] Given 提交早于当前时间或超过 365 天的 `ExpiresAt`，when 调用 `POST /api/grants`，then 返回 400。

#### FR-004：权限模拟与连通性诊断器（Policy Simulator）

- **描述**：管理员输入目标用户、目标 IPv4 及可选协议/端口，即时获取策略判定结论、命中路径、转发出口与设备就绪状态。
- **技术设计**：
  - **纯计算引擎**（`internal/policy/simulate.go`）：
    - 输入：`UserID string`, `TargetIP netip.Addr`, `Protocol string`（`""` / `"tcp"` / `"udp"` / `"icmp"`）, `Port uint16`（`0`–`65535`）。
    - 判定语义：
      - `Protocol == "tcp"` 或 `"udp"` 时要求 `Port` 在 `1..65535`；`Protocol == "icmp"` 时要求 `Port == 0`；`Protocol == ""` 时要求 `Port == 0`（不指定 L4：若命中的资源包含 L3 全放行则 `Allowed=true`；若仅命中带 L4 端口规则的资源则 `Allowed=true, PortRestricted=true` 并在 `Reason` 列出允许端口提示填入具体协议端口做精确核验）。
      - **映射地址与原始内网地址识别**：优先匹配 VPN 访问地址（含映射后地址）；若未命中访问地址但命中某映射节点的原始内网网段，明确在 `Reason` 中提示「该目标使用地址映射，请改用映射后的 VPN 访问地址 `<mappedIP>` 访问」。
      - **隧道地址池拦截提示**：若 `TargetIP` 落在 OpenVPN/WireGuard 隧道池且非隧道模式专用节点 `/32`，明确提示普通客户端互访已被防火墙禁止。
    - 输出 `SimulationResult`：`Allowed`、`PortRestricted`、`Reason`、`AccountBlocked`、`UserStatus`、`MatchedGrants`（资源、主体、部门继承链、有效期、L4 规则）、`RoutePath`（公网直达 / 接入节点名称、访问模式、映射状态、节点就绪状态）、`Devices`（每台设备的协议、名称、启用状态、WireGuard 路由覆盖、隔离状态）。
  - **严格模块权限与响应裁剪**：
    - `POST /api/policy/simulate` 要求调用者拥有 `domain.ModuleResources` 权限（保证能合法选择用户与查看资源授权）。
    - 响应按调用者模块裁剪（遵循 `managementView` 同等边界）：
      - 缺少 `ModuleAccounts` 时省略 `UserStatus` 细项（`SourceDisabled`/`NeedsReview`），仅保留 `AccountBlocked` 布尔结论；
      - 非 `SuperAdmin` 时隐藏设备敏感标识（`DeviceID`、`TunnelIP`、`Isolated` 详细列表），仅返回脱敏摘要（是否存在可用设备、WireGuard 导出路由是否覆盖目标）。
  - **前端**：在 `/admin/resources` 新增「权限模拟」标签页，直观展示判定结论、命中链、出口节点与设备就绪检查。
- **验收标准**：
  - [ ] Given 用户通过父部门获得带 `tcp:5432` 限制的资源授权，when 模拟 `10.0.0.13` `tcp:5432`，then 返回 `Allowed=true` 与完整部门继承链；when 模拟 `tcp:22`，then 返回 `Allowed=false` 并说明被 L4 端口规则拒绝。
  - [ ] Given 仅拥有 `ModuleResources`（无 `ModuleAccounts` 且非超管）的管理员调用 `POST /api/policy/simulate`，when 查询成功，then 响应不包含 `TunnelIP`、`DeviceID`、`Isolated` 或 `SourceDisabled` 等跨模块字段；仅拥有 `ModuleSessions` 的管理员调用返回 403。
  - [ ] Given 用户 WireGuard 设备导出路由未覆盖新增目标，when 模拟该目标，then 提示「WireGuard 客户端配置路由尚未覆盖该目标，需重新下载」。

---

### Phase 2：企业安全合规与自动化

#### FR-005：TOTP 2FA（含恢复码与强制策略）+ 标准 OIDC 登录

- **描述**：为平台所有账号（含本地、LDAP、OIDC）提供基于 RFC 6238 的 TOTP 两步验证及管理员强制策略；支持配置标准 OIDC Identity Provider 实现单点登录。
- **技术设计**：
  - **新增包 `internal/auth`**：
    - `totp.go`：纯 Go 实现 RFC 6238（HMAC-SHA1、6 位、30s 步长、±1 周期容错）、`otpauth://totp/...` URI 生成、8 组 ≥64-bit 随机熵恢复码（`XXXX-XXXX-XXXX` 格式，仅持久化 SHA-256 哈希）。
    - `oidc.go`：纯 Go 实现 OIDC Discovery（`.well-known/openid-configuration`）、PKCE（S256）、`state`/`nonce` 校验、Token Exchange、JWKS 拉取与缓存（支持 RS256 / ES256，未知 `kid` 带冷却刷新）。所有出站请求强制套用统一 SSRF 防护（禁用重定向、解析后校验 IP 禁环回/链路本地/元数据、1 MiB 响应上限、超时控制）。
  - **存储拆分（杜绝策略版本风暴与并发重放竞态）**：
    - 静态配置与安全策略存 `domain.State`：`SecurityPolicy{RequireAdminMFA bool}`、`OIDC *OIDCConfig`（`EncryptedClientSecret` 经 `SecretBox` 加密）。
    - **TOTP 密钥、待确认绑定态、已消费恢复码、`last_used_step` 及短时 `mfa_challenges` 全部存放在独立 SQL 表（迁移 `002_audit_and_mfa.sql`：`user_mfa`、`mfa_challenges`）**，通过 SQL 事务原子校验与更新，**绝不触发 `store.Commit` 递增 `desired_policies.version` 或重载 `nftables`**。
    - `DeleteUser()` 必须同步清理该用户在 `user_mfa` 与 `mfa_challenges` 中的记录，防止删号重建后继承旧密钥。
  - **加密前置条件**：
    - 启用 TOTP 绑定、开启 `RequireAdminMFA` 或保存 OIDC `ClientSecret` 时，**强制要求**后端已配置 `-encryption-key-file`（`SecretBox != nil`），否则返回 `409`；开启 `RequireAdminMFA` 时要求操作超管自身已绑定 2FA，避免自我锁死。
  - **完整 `/api/me/mfa/*` 契约**（全部加入 `personalRoute` 白名单，允许任意来源账号绑定，避免锁死 LDAP/OIDC 管理员）：
    - `POST /api/me/mfa/setup`：服务端生成随机 Secret（加密暂存服务端 10 分钟 TTL），返回 `Secret` 与 `OTPAuthURI`（前端用 AntD `QRCode` 渲染）。
    - `POST /api/me/mfa/confirm`：仅接收 `{Code}`（不接收客户端传 Secret），核验通过后原子激活 2FA 并一次性返回 8 组恢复码。
    - `POST /api/me/mfa/disable`：校验当前 TOTP 码（本地账号同时可校密码）；若 `user.Admin && SecurityPolicy.RequireAdminMFA` 则返回 `403` 禁止自行关闭。
    - `POST /api/me/mfa/recovery-codes`：校验当前 TOTP 码后重新生成 8 组恢复码并作废旧恢复码。
    - `DELETE /api/users/{id}/mfa`：**仅超级管理员可调用**，清空目标用户 MFA 与所有会话并写入审计。
  - **登录两步流与 OIDC 回调**：
    - `POST /api/session` 通过密码后若目标用户已启用 2FA：创建单次有效 5 分钟 `mfa_challenges` 记录（最多 5 次试错，超限作废），设置 `HttpOnly`、`SameSite=Lax` 短时 Cookie `openvpn_mfa_challenge`，返回 `{"MFARequired": true}`；前端调用 `POST /api/session/totp`（同源 `Origin` 校验 + 限流）消费 challenge 并原子检查 `last_used_step` / 恢复码，通过后清除 challenge Cookie 并签发正式 `SameSite=Strict` 会话 Cookie。
    - `GET /api/auth/providers`（未登录可访问，仅返回 `{LDAPEnabled, OIDCEnabled, OIDCDisplayName}`）。
    - `GET /api/auth/oidc/start?realm=personal|admin`：生成 PKCE + `state` + `nonce`，使用 `SecretBox` AEAD 加密写入 `SameSite=Lax`、`HttpOnly` 短时 Cookie `openvpn_oidc_tx`，302 跳转 IdP。
    - `GET /api/auth/oidc/callback`：读取并立即清除 `openvpn_oidc_tx` Cookie，验签 ID Token 与 `state`/`nonce`/`iss`/`aud`/`exp`；按配置 `MatchBy` + `AllowedSources` 查找平台内已存在且启用的用户（**必须精确唯一命中 `len(matches) == 1`**；当 `UsernameClaim == "email"` 时强制要求 `email_verified == true`；绝不自动建号或授予管理员权限）。若需 2FA 则设 `openvpn_mfa_challenge` Cookie 并 302 到固定字面量 `/?mfa=1` 或 `/admin?mfa=1`；否则签发正式会话 Cookie 并 302 到固定字面量 `"/"` 或 `"/admin"`。
    - 若用户为管理员且开启 `RequireAdminMFA` 但尚未绑定 2FA：`GET /api/session` 返回 `MFASetupRequired: true`，路由守卫仅放行 session、logout、改密与 `/api/me/mfa/*`，绑定完成自动恢复。
    - `GET/PUT /api/auth/oidc`、`POST /api/auth/oidc/test`、`GET/PUT /api/security/policy`：仅超级管理员可操作（前端导航增加 `superAdminOnly` 控制）。
- **验收标准**：
  - [ ] Given 用户绑定 TOTP 后，when 并发提交两次同一 6 位验证码，then 仅一次成功且不递增 `desired_policies.version`，第二次因 `last_used_step` 原子校验返回 401。
  - [ ] Given 用户使用未消费的恢复码登录，when 登录成功，then 该恢复码在事务中立即作废，二次提交返回 401。
  - [ ] Given 删除启用了 2FA 的本地账号并重新创建同名账号，when 新账号登录，then 不继承原账号的 2FA 密钥或恢复码。
  - [ ] Given OIDC 回调命中同名本地超管与 LDAP 用户两个账号，when 执行账号匹配，then 因歧义拒绝登录（401/403），绝不发生跨源账号接管。
  - [ ] Given 跨站从 IdP 302 跳转回 `/api/auth/oidc/callback`，when 浏览器携带 `SameSite=Lax` 事务 Cookie 完成校验，then 正常建立对应端会话或通过 `HttpOnly` Cookie 衔接 2FA。

#### FR-006：LDAP 定时自动同步与离职自动撤权

- **描述**：企业目录支持按周期自动后台同步，发现用户被禁用或移出授权目录组时自动触发网关策略重发布、在线断开/吊销及 Web 会话清除。
- **技术设计**：
  - `directory.LDAP` 新增 `SyncIntervalMinutes int`（`0` 关闭，合法非零范围 `5..1440`）。
  - 拆分 `directory.Fetch`（网络拉取）与 `directory.ApplySnapshot`（事务落库），**不在网络 I/O 期间持有 `app.mutation.Lock()`**，避免冻结写操作和 5 秒 `Reconcile()`。
  - 使用独立 `syncMu` + `syncRunning` 标志互斥手动与定时同步（重叠手动同步返回 409）。
  - 同步落库后统一执行：清除已禁用/已锁定用户的 Web 会话（修补原手动同步遗漏）→ `Publisher.PublishLatest` → 吊销未完成的已停用设备凭证 → 失败时触发 `ldap.sync_failed` 告警。说明：`NeedsReview`（上游消失但未显式禁用）沿用既有安全策略保留人工审核，仅对显式禁用（`SourceDisabled`）与移出目录组自动撤权。
  - 记录最近一次同步状态 `DirectorySyncStatus`（`Running`, `LastRunAt`, `LastSuccessAt`, `LastError`, `Trigger`, `UsersCount`, `DisabledCount`, `RevokedDevices`），通过 `GET /api/directory` 返回并在 `LDAPSettings.tsx` 展示。
- **验收标准**：
  - [ ] Given LDAP 配置 `SyncIntervalMinutes=15` 且上游禁用某用户，when 自动同步执行完成，then 该用户 `SourceDisabled=true`、Web 会话被清除、网关发布新策略拦截在线连接并吊销旧凭证。
  - [ ] Given LDAP 网络拉取耗时 10 秒，when 拉取期间管理员执行其他资源/账号修改，then 不被 `app.mutation.Lock()` 阻塞。
  - [ ] Given 上游 LDAP 超时，when 自动同步失败，then 记录 `LastError` 并触发 `ldap.sync_failed` 告警，不影响本地账号正常使用。

#### FR-007：审计多维筛选导出与关键事件 Webhook 告警

- **描述**：支持按时间、操作人、动作与关键词筛选并流式导出审计日志（CSV/JSON）；支持配置多渠道 Webhook 在关键安全/故障事件发生时异步推送告警。
- **技术设计**：
  - **固定宽度 UTC 时间戳修复与 SQL 迁移**（SQLite + PostgreSQL `002_audit_and_mfa.sql`）：
    - `store.Commit` 与 `store.Record` 改为写入固定宽度 `2006-01-02T15:04:05.000000000Z`（与 `sessions.go` 一致），迁移时规范化已有历史 `audit.created_at` 行，消除 `'Z' > '.'` 字典序比较错误。
    - 为 `audit` 表新增索引 `idx_audit_created_at(created_at)`、`idx_audit_actor(actor)`。
  - **审计查询与导出**：
    - `GET /api/audit` 支持 `actor`、`action`（动作前缀）、`from`/`to`（RFC3339 转固定宽度 UTC）、`q`（保留对渲染后中文操作人/动作/目标/详情的兼容检索，不回退现有中文搜索体验）。
    - `GET /api/audit/export?format=csv|json&...`（需 `ModuleAudit` 权限）：上限 50,000 条；CSV 导出先 `TrimLeft` 前导空白/换行后再检查 `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`，命中时前缀单引号防公式注入。
  - **Webhook 告警（`internal/notify`）**：
    - `State.Alerts []AlertWebhook`：`ID`, `Name`, `URL`, `Format`（`generic` / `feishu` / `dingtalk` / `wecom` / `slack`）, `EncryptedSecret`, `Events []AlertEvent`, `Enabled bool`。
    - `Secret` 存储要求 `SecretBox != nil`（否则返回 409）；`GET /api/alerts` 脱敏仅返回 `HasSecret: bool`；修改 `URL` 时要求重填 `Secret` 或清空，防止密钥泄露给新 URL。
    - 订阅事件与去重策略：
      - `policy.publish_failed`、`device.isolated`、`ldap.sync_failed`：5 分钟同指纹去重；
      - `gateway.unhealthy`：状态翻转触发（健康 → 不健康触发一次，恢复后重置）；
      - `cert.expiring`：24 小时同指纹去重（避免 30 天内每 5 分钟刷屏）；
      - `admin.role_changed`：每次变更立即推送。
    - **SSRF 防护**：仅允许 `https://`（可选允许管理员部署参数开启内网 HTTP，默认禁环回/链路本地/未指定/组播/广播及 IPv6 映射地址 `ip.Unmap()`）；**禁用自动跟随 30x 重定向**（`CheckRedirect` 返回 `http.ErrUseLastResponse`）；单次超时 5 秒、响应体上限 4 KiB；有界异步队列（128）+ 最多 3 次指数退避重试。
    - API：`GET/PUT /api/alerts`、`POST /api/alerts/test`（仅超级管理员）。
- **验收标准**：
  - [ ] Given 审计表含整秒（无小数位）与纳秒时间戳，when 按 `from`/`to` 筛选并导出 CSV，then 时间边界精确无漏行，且含前导空格 + `=SUM(A1)` 的字段被安全转义。
  - [ ] Given Webhook 目标指向 `http://169.254.169.254/` 或返回 302 指向 `http://127.0.0.1/`，when 保存或投递，then 被 SSRF 与禁重定向策略拦截。
  - [ ] Given 证书进入 30 天预警期，when 连续运行 24 小时，then 仅推送 1 次 `cert.expiring` 告警，不发生告警风暴。

---

### Phase 3：多设备、历史观测、Metrics 与 Split DNS

#### FR-008：双协议单账号多设备命名凭证管理

- **描述**：允许单个用户在 OpenVPN 和 WireGuard 协议下分别创建多台命名设备（如 `MacBook Pro`、`iPhone`），每台设备拥有独立凭证与独立隧道 IP，支持按单设备下载、观测、吊销与隔离。
- **技术设计**：
  - **Domain**：
    - `domain.Device` 新增 `CreatedAt time.Time`（`json:",omitempty"`），复用既有 `ID`, `Name`, `Protocol`, `UserID`, `TunnelIP`, `AccountProfile`, `Enabled`, `Pending`, `Revoked`, `ExportedRoutes`。
    - `domain.State` 新增 `MaxDevicesPerProtocol int`（`0` 表示默认 `3`，超管可在 `1..10` 内调整）。
    - **重要**：调低 `MaxDevicesPerProtocol` **不得导致 `ValidateVPNs()` 失败**，上限仅在创建新设备时校验，已超限旧设备允许继续使用与吊销。
  - **无缝迁移**：现有 `AccountProfile == true` 且 `Name == ""` 的设备保留原 `ID`、证书、WireGuard 公钥和隧道 IP，展示为「默认设备」，零断线。
  - **API 与安全防护**：
    - 兼容旧接口 `POST /api/me/profile`、`POST /api/me/wireguard/profile`（**显式兼容空请求体 `io.EOF`**）以及 `DELETE /api/me/wireguard/profile`（兼容吊销默认或指定设备）。
    - 新增 `GET /api/me/devices`、`POST /api/me/devices`（创建/重新下载指定协议命名设备）、`DELETE /api/me/devices/{id}`（强校验 `d.UserID == principal.ID && d.SiteID == ""`）。
    - 新增 `DELETE /api/users/{id}/devices/{deviceId}`（需 `ModuleAccounts` + `CanManageAccount` 校验 + 强校验 **`d.UserID == id && d.SiteID == ""`** 防 IDOR 删除接入节点或他人设备）。
    - `GET /api/me` 按设备列表返回各 OpenVPN 证书到期状态与各 WireGuard 设备的 `RoutesNeedUpdate`；`GET /api/users/{id}` 返回脱敏设备清单（不含 `PublicKey`）；`GET /api/sessions` 与 `GET /api/wireguard/peers` 附带 `DeviceName`。
- **验收标准**：
  - [ ] Given 老版本已存在单设备用户，when 升级后查看个人门户与网关策略，then 原设备无缝显示为「默认设备」，隧道 IP 与在线连接零中断。
  - [ ] Given `MaxDevicesPerProtocol=3`，when 用户创建 3 台 WireGuard 设备后尝试创建第 4 台，then 返回 400；吊销其中 1 台后其余 2 台不受影响且可再新建 1 台；超管将上限下调至 2 后其他管理写操作仍正常执行。
  - [ ] Given 普通管理员传参 `DELETE /api/users/{normalUserID}/devices/{siteOrAdminDeviceID}`，when 请求到达，then 因归属校验失败返回 403/404。

#### FR-009：连接历史记录（Session History）与 Prometheus `/metrics`

- **描述**：记录用户 VPN 会话上下线历史与流量统计，支持历史查询；提供可选、受保护的 Prometheus `/metrics` 指标端点供监控告警接入。
- **技术设计**：
  - **数据库迁移**（SQLite + PostgreSQL `003_session_history.sql`）：
    - SQLite `id INTEGER PRIMARY KEY` / PostgreSQL `id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY`；字段：`session_key TEXT NOT NULL UNIQUE`, `protocol`, `device_id`, `user_id`, `username`, `device_name`, `tunnel_ip`, `remote_addr`, `connected_at`, `last_seen_at`, `disconnected_at`, `duration_seconds`, `bytes_rx`, `bytes_tx`；索引 `idx_session_history_connected_at`、`idx_session_history_user_id`。时间戳统一使用固定宽度 UTC。
  - **会话采集器**（后台每 30 秒轮询，与 `/metrics` 共享缓存快照）：
    - 仅记录用户设备（`d.SiteID == ""`），不混入专用接入节点。
    - OpenVPN：`session_key` 使用 `openvpn:<device_id>:<connected_unix>:<client_id>` 避免同秒重连冲突。
    - WireGuard：内存中记录每个 peer 的上次原始累计字节基线，按增量累加 `bytes_rx`/`bytes_tx`（若新计数器小于基线则按重启清零处理，不将历史字节归入新窗口）；180 秒无新握手闭合会话。
    - **故障容错**：单次网关轮询失败时**绝不误关**在线会话；`openvpn-admin` 重启后的首次成功采样中，将残留的未关闭行以各自 `last_seen_at` 闭合（不以当前时间膨胀时长）。
    - 保留策略：默认 90 天（`-history-retention-days`），每日清理过期记录。
  - **Prometheus `/metrics`（防抓取放大 DoS）**：
    - 启动参数：`-metrics-addr`（默认空禁用，推荐 `127.0.0.1:9090`）、`-metrics-token-file`（可选；若配置则要求长度 ≥16 字节的非空 Token，常量时间校验 `Authorization: Bearer <token>`）；独立 `http.Server` 配置读写超时并随主 `ctx` 优雅关闭。
    - **纯内存快照读取**：`/metrics` 仅读取后台 30 秒采样器与发布钩子更新的内存快照，**严禁在每次 `/metrics` 请求时直连网关 socket 触发 `wg`/`ip` 子进程校验**。
    - 指标列表：`openvpn_active_sessions`、`wireguard_active_peers`、`vpn_users_total{status}`、`vpn_devices_total{protocol,status}`、`vpn_policy_desired_version`、`vpn_policy_active_version`、`vpn_policy_applied`、`vpn_isolated_devices`、`vpn_policy_publish_total{result}`、`vpn_policy_publish_duration_seconds`、`vpn_gateway_healthy`、`vpn_server_cert_expiry_seconds`、`vpn_directory_last_sync_success`、`vpn_directory_last_sync_timestamp_seconds`。
  - **API & 前端**：`GET /api/sessions/history`（分页 + 按用户/协议/时间筛选，需 `ModuleSessions` 权限）；`/admin/sessions` 新增「连接历史」标签页。
- **验收标准**：
  - [ ] Given 网关短暂返回 503，when 采样器运行，then 已在线的 `session_history` 记录保持开启不被误关闭；网关恢复且用户断开后正确闭合记录。
  - [ ] Given 对 `/metrics` 高频发起 100 次抓取，when 监控网关 socket 调用次数，then 不产生额外网关 RPC 调用。
  - [ ] Given 配置 `-metrics-token-file` 内容少于 16 字节，when 启动 `openvpn-admin`，then 启动校验拒绝并报错。

#### FR-010：双协议受控内网 Split DNS 可选下发

- **描述**：在严格保证「绝不接管公网默认路由，并如实区分各操作系统客户端 DNS 行为」前提下，规范 OpenVPN 已有 Split DNS 校验并为 WireGuard 增加可选的内网域名分流 DNS 配置。
- **技术设计**：
  - **同步文档约束**：更新 [AGENTS.md](../../../AGENTS.md) 描述为「个人配置不接管默认路由；OpenVPN 可选启用指定私有域名后缀的 Split DNS，WireGuard 可选按需在客户端下发受控内网 DNS 与后缀（仅 macOS/iOS 原生按域分流）」。
  - **OpenVPN 升级安全校验**：
    - **保持 `instance.Normalize()` / `Render()` 对已有磁盘配置文件的向后兼容**（防止已有含无后缀 `DNS` 的 `server.conf` 在升级时导致 `VerifyConfig()` 失败锁死转发屏障）。
    - 新增 `instance.ValidateSplitDNS(config)`，仅在管理员主动预览/保存配置（`POST /api/config/preview`、`PUT /api/config`、网关 `POST /config`）时执行：当 `len(DNS) > 0` 时要求 `len(DNSSearch) > 0`。
  - **WireGuard Split DNS**：
    - `domain.WireGuardConfig` 新增 `SplitDNS []netip.Addr`、`SplitDNSDomains []string`（`json:",omitempty"`，**空切片一律规范化为 `nil`** 并做去重/小写化，避免 `wireguard.Runtime.Verify()` 中 `reflect.DeepEqual` 误报 `[] != nil`）。
    - 校验：同为空或同时非空；`SplitDNS` 为合法单播 IPv4（1–3 个，禁环回/链路本地/未指定/组播/广播、不得等于 `PublicHost`、不得落入非隧道节点 `WireGuard.TunnelNetwork`）；`SplitDNSDomains` 为 1–16 个合法域名后缀。
    - **授权与导出边界**：
      - 专用接入节点（`peer.SiteID != ""`）绝不下发 DNS。
      - `wireguard.ProfileRequest` 新增 `DNS []netip.Addr`、`DNSDomains []string`。管理员/服务端校验用户对每个 `SplitDNS` IP 具备 **L3 放行或至少 `udp:53` L4 放行**；`GET /api/me` 返回 `WireGuard.SplitDNSConfigured` 与 `WireGuard.CanIncludeDNS`。
      - 当用户传 `IncludeDNS: true` 时：若未获授权访问 DNS IP 则**确定性返回 409** 并说明原因；获授权时网关 `Runtime.Profile` 校验请求 DNS/域名与当前生效策略一致，并在 `[Interface]` 输出 `DNS = <ip1>, ..., <domain1>, ...`。
      - **跨平台客户端提示**：个人下载页与二维码弹窗仅在 `SplitDNSConfigured && CanIncludeDNS` 时展示「包含内网 DNS 配置」勾选框（**默认不勾选**），并明确标注：**仅 macOS / iOS 官方 WireGuard 客户端按私有域名后缀分流；Windows、Android 及传统 Linux `resolvconf` 可能接管全局 DNS 解析，若内网 DNS 未开启公网递归转发请勿勾选**。
- **验收标准**：
  - [ ] Given 旧版部署 `server.conf` 仅含 `DNS` 不含 `DNSSearch`，when 升级启动网关并运行 `VerifyConfig()`，then 启动与现有流量不受阻断；when 管理员重新保存该配置，then 返回 400 要求补充私有域名后缀。
  - [ ] Given WireGuard 配置 `SplitDNS=[10.0.0.53]`、`SplitDNSDomains=["corp.internal"]`，when 仅获 `10.0.0.53` `tcp:443` 授权（无 `udp:53`）的用户传 `IncludeDNS: true`，then 返回 409；具备 `udp:53` 或 L3 授权的用户勾选后 `.conf` 输出 `DNS = 10.0.0.53, corp.internal`，不勾选时不含 `DNS` 行。
  - [ ] Given 接入节点导出 WireGuard 配置，when 即使全局启用了 Split DNS，then 节点 `.conf` 绝不包含 `DNS` 行。

---

## 4. 非功能需求（NFR）

- **NFR-001 安全性**：所有新增写接口继续执行 CSRF 校验、同源校验、模块权限每次请求重查与管理员角色防越权；敏感配置（TOTP Secret、OIDC ClientSecret、Webhook Secret）必须经 `secretbox` AES-256-GCM 加密，未配置主密钥时拒绝明文写入；所有出站 HTTP（OIDC Discovery/Token/JWKS、Webhook）均带 SSRF 与禁重定向保护。
- **NFR-002 兼容性与零停机迁移**：SQLite 与 PostgreSQL 迁移使用有序嵌入迁移执行器（`001` → `002` → `003`）且在事务/advisory lock 内幂等执行；旧版 `state` JSON 与已有 `server.conf` 无需手工修复即可直接升级运行。
- **NFR-003 性能与资源边界**：后台调度器（5s Reconcile 顺带清理过期授权、30s 会话与指标采样、LDAP 动态周期同步）与 Webhook 异步队列均接受 `ctx.Done()` 优雅退出；`/metrics` 仅读缓存快照不放大网关调用；审计导出与历史表均有上限与自动清理机制。
- **NFR-004 可维护性与文档同步**：所有新审计动作码同步补充 `internal/admin/audit.go` 中文渲染；每个 Phase 完成后同步更新管理端在线文档（`AdminGuidePage.tsx`）与受影响的设计/验收文档。

---

## 5. 非范围声明（Out of Scope）

- 不引入外部消息队列（Kafka/RabbitMQ）或外部缓存（Redis）；继续保持单进程 + SQLite/PostgreSQL 的轻量部署模型。
- 不支持多网关高可用集群（Active-Active）或 BGP 动态路由。
- OIDC 首版不支持 JIT 自动建号与外部组自动覆盖本地管理员角色（严格唯一匹配已有账号以守住最小权限边界）。
- 不为 OpenVPN 或 WireGuard 提供全局默认路由（`0.0.0.0/0`）或全流量代理模式。

---

## 6. 验证策略

每个 Phase 交付前均需完成：
1. 单元测试与并发竞态检查：`go test -race ./...`、`go vet ./...`、双二进制构建 `go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`。
2. 双数据库契约验证：SQLite 与真实 PostgreSQL 容器下运行 `internal/store` 测试。
3. 前端验证：`npm --prefix web run format:check`、`npm --prefix web run lint`、`npm --prefix web run build`。
4. Linux 隔离环境 / Docker 冒烟验证：涉及策略/网关/Split DNS 变更时执行真实 Linux `nft` 语法校验与 `deploy/docker/tests/smoke.py --db all`。
5. 每个 Phase 结束后进行独立代码安全与架构评审，修复全部问题后再提交并进入下一 Phase。
