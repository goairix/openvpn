# M5：企业身份与目录生态（方向二）实施计划

**对应设计**：[2026-12-25-m5-identity-ecosystem-design.md](../specs/2026-12-25-m5-identity-ecosystem-design.md)

## 全局约束
- 严守 4 层 DDD 分层与 `internal/arch_test.go`；改动 DI 后运行 `make wire`；
- 零新增 Go / npm 第三方依赖；
- 本地 `main` 小步提交，每任务跑受影响包 `go test -race`。

## 任务拆解

1. **Task 1：飞书 / 企业微信 / 钉钉目录连接器与云目录同步服务**
   - 新增纯 Go 连接器 `internal/infrastructure/pkg/directory/{feishu,wecom,dingtalk}.go` + `httptest.Server` 单元测试
   - 扩展 `statedoc.CloudDirectoryConfig`、`internal/domain/identity/{model,repository,port}/cloud_directory.go`
   - 新增 `internal/application/identity/service/cloud_directory.go`（复用 `DirectorySyncPlanner`、AES-256-GCM 加密 `AppSecret`、定时周期同步 + 手动测试/同步 + 离职自动撤权）
   - 新增 `internal/interfaces/http/handler/identity/cloud_directory.go` + 路由 + `internal/di/` 装配 + `make wire`

2. **Task 2：SCIM 2.0 自动供号服务端（RFC 7643 / 7644）**
   - 扩展 `statedoc.SCIMConfig`、`internal/domain/identity/model/scim.go`
   - 新增 `internal/application/identity/service/scim.go`（User/Group CRUD、`PatchOp` 停用/改组、严格保护本地账号与管理员角色、禁用/删除触发策略发布与设备吊销）
   - 新增 `internal/interfaces/http/handler/identity/scim.go`（`/scim/v2/*` 独立 Bearer 鉴权 + `/api/scim/*` 超管配置路由）+ `internal/di/` 装配 + `make wire`
   - 补全 SCIM 2.0 完整单测

3. **Task 3：迁移 `008` + 纯 Go WebAuthn / Passkeys（FIDO2 无密码登录与硬件密钥）**
   - 新增 SQLite & PostgreSQL 迁移 `008_webauthn_passkeys.sql` 与 `store/webauthn.go`
   - 新增纯 Go `internal/infrastructure/pkg/webauthn/`（最小 RFC 8949 CBOR 解码器 + COSE ES256/RS256/EdDSA 验签 + `clientDataJSON` / `authData` / `signCount` 校验 + 完整真密钥加密单测）
   - 新增 `internal/domain/auth/{model,repository}/webauthn.go`、`internal/application/auth/service/webauthn.go`、`internal/interfaces/http/handler/auth/webauthn.go`
   - 路由接入 `/api/me/webauthn/*` 与 `/api/auth/webauthn/login/{begin,finish}`，扩展 `GET /api/auth/providers` 暴露 `PasskeyEnabled` + `make wire`

4. **Task 4：前端 UI（云目录、SCIM 2.0、Passkeys 绑定与登录）与在线文档**
   - 管理端「身份集成（`DirectoryPage.tsx`）」拆分多标签页：LDAP 目录、飞书/企微/钉钉云目录（`CloudDirectoryTab.tsx`）、SCIM 2.0 自动供号（`SCIMTab.tsx`）
   - 个人门户新增 `PasskeysModal.tsx`（调用浏览器原生 `navigator.credentials.create` 绑定与管理安全密钥）
   - 登录页（`LoginPage.tsx`）新增「使用 Passkey / 安全密钥无密码登录」按钮（调用 `navigator.credentials.get`）
   - 更新 `AdminGuidePage.tsx` 补充 M5 身份生态与 Passkeys 使用文档
   - 验证 `npm --prefix web run format:check && lint && build`

5. **Task 5：PostgreSQL 17 Docker `001`–`008` 验证、全量回归与收尾**
   - 扩展 `governance_migrations_test.go` 在本机 `postgres:17-alpine` 容器验证 `008_webauthn_passkeys.sql` 与 CRUD 契约
   - 运行 `gofmt`、`make wire`、`go test -race ./...`、`go vet ./...` 与三二进制（macOS + Linux `amd64`）编译
   - 更新 M5 设计规格与总体路线图状态
