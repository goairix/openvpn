# M5：企业身份与目录生态（方向二）设计规格

**日期**：2026-12-25
**状态**：已完成实现、全量回归与 PostgreSQL 17 Docker 迁移验收
**关联路线图**：[企业级演进总体架构路线图](2026-12-24-enterprise-evolution-roadmap.md)

---

## 1. 背景与目标

在 M1–M4 已具备零信任访问治理、数据面增强、IPv6 双栈、多网关高可用灾备与自动化生态的基础上，本里程碑（**M5 · 方向二**）补齐国内与国际化企业的身份目录与无密码认证生态：

1. **飞书 / 企业微信 / 钉钉企业目录同步**：
   - 与现有 LDAP 共用统一领域快照模型（`DirectorySnapshot` + `DirectorySyncPlanner`），按外部稳定 ID 映射账号与多层部门树，保护本地账号及其授权/设备；
   - 支持手动测试、手动立即同步、按分钟周期后台自动同步，以及离职/停用账号自动清理会话、撤权发布与设备吊销；
   - 所有 `AppSecret` / `CorpSecret` 使用现有 `secretbox`（AES-256-GCM）静态加密，绝不写入日志、审计或响应明文。
2. **SCIM 2.0 自动供号服务端（RFC 7643 / 7644）**：
   - 为 Okta、Microsoft Entra ID (Azure AD)、Keycloak、JumpCloud 等企业 IdP 提供标准 `/scim/v2/Users` 与 `/scim/v2/Groups` 实时推送接口；
   - 独立 Bearer Token 认证（仅存 SHA-256 哈希，一次性生成/轮换），严格隔离 `source="scim"`，严禁覆盖本地账号或授予管理员角色；用户禁用/删除或组成员变更实时触发策略发布与撤权。
3. **Passkeys / WebAuthn（FIDO2 无密码登录 + 硬件安全密钥）**：
   - 纯 Go 零外部依赖实现 WebAuthn Level 2 核心验签（内置最小 RFC 8949 CBOR 解码器，支持 COSE `ES256` / `RS256` / `EdDSA`）；
   - 用户可在个人门户绑定最多 10 把 Passkey / 硬件密钥（Touch ID、Windows Hello、YubiKey），登录页支持无密码一键登录（自动满足 MFA 强认证要求）。

---

## 2. 安全边界与架构不变量

1. **零外部新增依赖与 DDD 分层**：
   - 飞书/企微/钉钉连接器、SCIM 2.0 协议编解码、WebAuthn CBOR/COSE 验签均基于 Go 1.26 标准库实现；
   - 严守 4 层 DDD 分层并通过 `internal/arch_test.go`，改动 DI 后执行 `make wire`。
2. **账号隔离与最小权限守卫**：
   - 外部目录（飞书/企微/钉钉/SCIM）的 `Source` 相互隔离，绝不修改本地账号（`Source == ""`）或其他目录来源账号；
   - SCIM 2.0 禁止设置 `Admin` 或 `SuperAdmin`，且禁止删除/修改任何管理员账号；
   - WebAuthn 强制校验 `origin`、`rpIdHash`、单次消费 `challenge`（5 分钟 TTL）、`UP` 用户存在位与 `signCount` 防克隆递增检查（当设备返回非零 `signCount` 且倒退/停滞时拒绝登录）。
3. **密钥与凭证保护**：
   - 飞书/企微/钉钉 `AppSecret` 经 `secretbox` AES-256-GCM 静态加密（修改 `BaseURL`/`AppID` 时要求重填密钥防止凭证外泄）；
   - SCIM Token（`gax_scim_<48hex>`）仅存 SHA-256 哈希，明文仅创建/轮换返回一次。

---

## 3. 数据模型与迁移 `008_webauthn_passkeys.sql`

### 3.1 `webauthn_credentials` 表（SQLite & PostgreSQL 双库同步）
- `id TEXT PRIMARY KEY`（`pk-<16hex>`）
- `user_id TEXT NOT NULL`
- `name TEXT NOT NULL`
- `credential_id TEXT NOT NULL UNIQUE`（base64url）
- `public_key_cose TEXT NOT NULL`（base64url COSE 公钥）
- `algorithm INTEGER NOT NULL`（`-7` ES256 / `-257` RS256 / `-8` EdDSA）
- `sign_count INTEGER NOT NULL DEFAULT 0`
- `transports_json TEXT NOT NULL DEFAULT '[]'`
- `created_at TEXT NOT NULL`
- `last_used_at TEXT NOT NULL DEFAULT ''`

### 3.2 `statedoc` 扩展
- `State.CloudDirectories []CloudDirectoryConfig`：`ID`、`Provider`（`feishu`/`wecom`/`dingtalk`）、`Name`、`Enabled`、`AppID`、`EncryptedAppSecret`、`BaseURL`（可选私有化地址）、`RootDepartmentID`、`SyncIntervalMinutes`。
- `State.SCIM *SCIMConfig`：`Enabled`、`SourceID`（默认 `scim`）、`TokenPrefix`、`TokenHash`。

---

## 4. API 契约概览

| 分组 | 端点 | 权限 | 用途 |
| --- | --- | --- | --- |
| **云目录** | `GET /api/directory/cloud`、`PUT /api/directory/cloud`、`POST /api/directory/cloud/test`、`POST /api/directory/cloud/{id}/sync` | `ModuleDirectory` | 配置/测试/同步飞书、企业微信、钉钉目录 |
| **SCIM 管理** | `GET /api/scim/config`、`PUT /api/scim/config`、`POST /api/scim/token/rotate` | SuperAdmin | 启停 SCIM 2.0 供号并轮换 Bearer 密钥 |
| **SCIM 2.0** | `GET /scim/v2/ServiceProviderConfig`、`GET/POST /scim/v2/Users`、`GET/PUT/PATCH/DELETE /scim/v2/Users/{id}`、`GET/POST /scim/v2/Groups`、`GET/PUT/PATCH/DELETE /scim/v2/Groups/{id}` | SCIM Bearer Token | 标准 RFC 7643/7644 IdP 实时供号 |
| **WebAuthn 管理** | `GET /api/me/webauthn/credentials`、`POST /api/me/webauthn/register/begin`、`POST /api/me/webauthn/register/finish`、`DELETE /api/me/webauthn/credentials/{id}` | Personal / Admin | 绑定与管理个人 Passkey / 硬件密钥 |
| **WebAuthn 登录** | `POST /api/auth/webauthn/login/begin`、`POST /api/auth/webauthn/login/finish` | 公开（防暴力限流） | 无密码 Passkey 登录（直出已认证会话） |

---

## 5. 验收标准

1. `gofmt`、`make wire`、`go test -race ./...`、`go vet ./...`、`internal/arch_test.go` 全通过；
2. SQLite 与本机 Docker `postgres:17-alpine` 容器运行 `001`–`008` 双库迁移与 `webauthn_credentials` 契约测试全通过；
3. 飞书 / 企业微信 / 钉钉连接器 `httptest.Server` 集成测试覆盖分页拉取、多层部门树、离职停用与本地账号保护；
4. SCIM 2.0 端到端测试验证 User/Group CRUD、RFC 7644 `PatchOp` 停用即撤权、防提权与本地账号保护；
5. WebAuthn 纯 Go 核心测试使用真实 ECDSA P-256 与 Ed25519 密钥构造完整 CBOR `attestationObject` 与断言签名，验证注册、登录、origin 篡改拦截、challenge 重放拦截与 `signCount` 克隆检测；
6. `npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build` 全通过，三二进制（macOS + Linux `amd64`）编译通过。
