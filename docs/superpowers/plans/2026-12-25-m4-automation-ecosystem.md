# M4：自动化集成与运维生态（方向五）实施计划

**对应设计**：[2026-12-25-m4-automation-ecosystem-design.md](../specs/2026-12-25-m4-automation-ecosystem-design.md)

## 全局约束
- 严守 4 层 DDD 分层与 `internal/arch_test.go`；修改 DI 后运行 `make wire` 并提交 `internal/di/wire_gen.go`；
- 零新增 Go / npm 第三方依赖；
- 所有任务均在本地 `main` 小步提交，每步跑受影响包 `go test -race`。

## 任务拆解

1. **Task 1：迁移 `007` + API Token 领域、仓储、应用服务与中间件 Bearer 鉴权**
   - 新增 SQLite & PostgreSQL 迁移 `007_automation_and_syslog.sql` 与 `store/api_tokens.go`
   - 新增 `internal/domain/auth/{model,repository}/api_token.go`、`internal/application/auth/service/api_token.go`
   - 扩展 `middleware/auth.go` 支持 `Authorization: Bearer gax_...`（Service Account 严格禁 SuperAdmin，Personal Sync 严格锁定 `/api/me/*` 只读/配置下载，无 Cookie 时免 CSRF）
   - 新增 `internal/interfaces/http/handler/auth/api_token.go` + 路由 + `internal/di/` 装配 + `make wire`
   - 补全单测（签发/轮换/吊销/过期/提权拒绝/个人令牌越权拒绝）

2. **Task 2：OpenAPI 3.1.0 规范端点（`GET /api/openapi.json`）**
   - 新增 `internal/interfaces/http/handler/state/openapi.go` 生成完整 OpenAPI 3.1.0 JSON（含 BearerAuth 与全量核心路径/Schema）
   - 路由注册与 RBAC（仅管理员或 SA Token 可读）+ 单测校验 JSON 结构完整性

3. **Task 3：Syslog RFC 5424 over TLS/TCP/UDP 实时外发与接入**
   - 扩展 `statedoc.SyslogConfig`、`internal/domain/observability/{model,port,repository}/syslog.go`
   - 新增纯 Go `internal/infrastructure/pkg/syslog/`（RFC 5424 格式化 + SD-VALUE 转义 + RFC 5425 TLS octet-counting + 2048 有界异步队列 + 长连接重连 + 统计计数）
   - 新增 `internal/application/observability/service/syslog.go`、`internal/interfaces/http/handler/observability/syslog.go` + 路由 + `internal/di/` 装配 + `make wire`
   - 挂钩审计记录、流量日志入库、安全异常检出与平台告警四大事件源
   - 补全 RFC 5424 TLS/TCP/UDP 回环单测与并发竞态测试

4. **Task 4：轻量级跨平台配置同步 CLI（`cmd/openvpn-sync`）**
   - 新增 `cmd/openvpn-sync/{main,client,sync,check}.go` 与端到端集成测试（连接真实 `router.New` 测试服务器验证 `sync`/`status`/`check`）

5. **Task 5：管理端与个人门户 UI + 在线文档**
   - 新增 `web/src/pages/security/ApiTokensTab.tsx`、`web/src/pages/security/SyslogTab.tsx` 并接入 `SecurityPage.tsx`
   - 个人门户（`PersonalPortal.tsx`）新增「CLI 同步令牌」管理弹窗与一键命令复制
   - 更新 `AdminGuidePage.tsx` 增加 M4 自动化集成、Syslog 与 `openvpn-sync` 使用文档
   - 验证 `npm --prefix web run format:check && lint && build`

6. **Task 6：全量回归、PostgreSQL 17 Docker 迁移验证与路线图收尾**
   - 运行本机 `postgres:17-alpine` 容器验证 `001`–`007` 迁移与 `api_tokens` 契约
   - 运行 `gofmt`、`make wire`、`go test -race ./...`、`go vet ./...` 与三二进制（macOS + Linux `amd64`）构建
   - 更新 M4 规格与总体路线图状态
