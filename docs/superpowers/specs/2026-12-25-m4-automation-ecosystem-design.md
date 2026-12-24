# M4：自动化集成与运维生态（方向五）设计规格

**日期**：2026-12-25
**状态**：已完成实现、全量回归与 PostgreSQL 17 Docker 迁移验收
**关联路线图**：[企业级演进总体架构路线图](2026-12-24-enterprise-evolution-roadmap.md)

---

## 1. 背景与目标

在 M1（零信任治理）、M2（数据面高级能力）、M2.5（IPv6 双栈）与 M3（多网关高可用与加密灾备）交付后，平台核心数据面与管理控制面已完备。本里程碑（**M4 · 方向五**）补齐**企业自动化集成、SOC/SIEM 实时对接与终端配置自动同步**三大能力：

1. **Service Account API Token + Personal Sync Token + OpenAPI 3.1**：
   - 支持细粒度模块授权的机器账号 Bearer Token（供 OA/工单系统、CI/CD、IaC 脚本自动化管理资源与授撤权）；
   - 支持个人最小权限同步令牌（供 `openvpn-sync` CLI 自动同步个人配置，避免脚本保存登录密码）；
   - 提供标准 OpenAPI 3.1.0 文档端点 `GET /api/openapi.json`。
2. **Syslog（RFC 5424 over TLS / TCP / UDP）实时外发**：
   - 将管理审计、NFLOG 流量日志、安全异常事件与平台告警经有界异步队列实时外发至企业 SIEM / SOC（Splunk、ELK、QRadar、Graylog 等）。
3. **轻量级跨平台配置同步 CLI（`cmd/openvpn-sync`）**：
   - 零外部依赖独立 Go 二进制，自动同步 WireGuard 路由变更与 OpenVPN 临期续签证书并原子落盘，内置一键连通性自检。

---

## 2. 安全边界与架构不变量

1. **最小权限与防提权**：
   - `service_account` 令牌（前缀 `gax_sa_`）由超级管理员签发，仅可绑定显式选择的普通管理模块（`accounts`、`resources`、`vpn`、`wireguard`、`sites`、`sessions`、`directory`、`audit`），**严禁赋予 `SuperAdmin` 角色**，无法升降级管理员、无法签发/吊销 API Token、无法修改安全/备份/Syslog/OIDC 全局策略；审计日志操作人记录为 `sa:<id>`。
   - `personal_sync` 令牌（前缀 `gax_me_`）由用户本人在个人门户签发（本人及超管可吊销），**强制绑定 `RealmPersonal`**，仅能访问个人配置与设备查询/签发接口（`/api/me`、`/api/me/devices`、`/api/me/profile`、`/api/me/wireguard/profile`），禁止改密、禁止关 MFA、禁止访问任何管理端接口。
2. **令牌存储与传输安全**：
   - 明文令牌仅在创建/轮换 HTTP 响应中返回一次，绝不落盘、不写入日志或审计；
   - 数据库 `api_tokens` 表仅存 `token_prefix`（前 12 字符用于辨识）与 `token_hash`（SHA-256 hex），校验采用常量时间比对；
   - 仅当请求携带 `Authorization: Bearer gax_...` 且非浏览器 Cookie 会话时绕过 CSRF 校验；浏览器 Cookie 会话的 CSRF/Realm/MFA/改密门禁完全不变。
3. **Syslog 防注入与非阻塞隔离**：
   - 严格按 RFC 5424 编码，对 SD-VALUE 特殊字符（`"`、`\`、`]`）与换行/控制字符做转义；
   - 异步有界队列（默认 2048 条，队列满直接丢弃并计入 `Dropped` 指标），绝不阻塞 HTTP 请求或策略发布事务；
   - TLS 模式默认校验证书（RFC 5425 octet-counting framing，最低 TLS 1.2），仅显式勾选自签跳过时允许免验。
4. **DDD 分层与零新增依赖**：
   - 严守 4 层 DDD 边界并通过 `internal/arch_test.go`；不引入第三方 Go 或 npm 依赖。

---

## 3. 数据模型与迁移 `007_automation_and_syslog.sql`

### 3.1 `api_tokens` 表（SQLite & PostgreSQL 双库同步）
- `id TEXT PRIMARY KEY`（`tok-<16hex>`）
- `kind TEXT NOT NULL`（`service_account` | `personal_sync`）
- `name TEXT NOT NULL`
- `owner_user_id TEXT NOT NULL DEFAULT ''`
- `token_prefix TEXT NOT NULL`
- `token_hash TEXT NOT NULL UNIQUE`
- `modules_json TEXT NOT NULL DEFAULT '[]'`
- `created_by TEXT NOT NULL`
- `created_at TEXT NOT NULL`
- `expires_at TEXT NOT NULL DEFAULT ''`
- `last_used_at TEXT NOT NULL DEFAULT ''`
- `last_used_ip TEXT NOT NULL DEFAULT ''`
- `revoked_at TEXT NOT NULL DEFAULT ''`

### 3.2 `statedoc.SyslogConfig`
挂在 `State.Syslog *SyslogConfig`（`json:",omitempty"`）：
- `Enabled bool`
- `Protocol string`（`tls` | `tcp` | `udp`）
- `Host string`、`Port uint16`
- `Facility int`（0–23，默认 16=`local0`）
- `AppName string`（默认 `openvpn-admin`）
- `TLSServerName string`、`CACertPEM string`、`InsecureSkipVerify bool`
- `Categories []string`（`audit`、`flow`、`anomaly`、`alert`）

---

## 4. API 契约概览

| 端点 | 权限 | 用途 |
| --- | --- | --- |
| `GET /api/tokens` | SuperAdmin | 列出全部 Service Account Token（脱敏，无明文/哈希） |
| `POST /api/tokens` | SuperAdmin | 创建 Service Account Token（一次性返回 `Token` 明文） |
| `POST /api/tokens/{id}/rotate` | SuperAdmin | 轮换令牌密钥（立即失效旧哈希，一次性返回新明文） |
| `DELETE /api/tokens/{id}` | SuperAdmin | 吊销令牌 |
| `GET /api/me/tokens` | Personal/Admin | 列出本人 `personal_sync` 令牌 |
| `POST /api/me/tokens` | Personal/Admin | 创建本人 `personal_sync` 令牌（每账号上限 5 个活跃） |
| `DELETE /api/me/tokens/{id}` | Personal/Admin | 吊销本人同步令牌 |
| `GET /api/openapi.json` | 任意管理员或 SA Token | 获取 OpenAPI 3.1.0 机器可读规范 |
| `GET /api/syslog` | SuperAdmin | 读取 Syslog 配置及外发统计（Sent/Dropped/Errors） |
| `PUT /api/syslog` | SuperAdmin | 保存并热重载 Syslog 目标配置 |
| `POST /api/syslog/test` | SuperAdmin（免互斥锁） | 同步发送测试 RFC 5424 消息并返回耗时 |

---

## 5. `cmd/openvpn-sync` CLI 设计

独立跨平台二进制（`GOOS=darwin/linux/windows`），核心子命令：
- `openvpn-sync sync -server <url> -token-file <path> [-out-dir <dir>] [-protocol all|openvpn|wireguard] [-include-dns] [-once | -interval 5m] [-insecure]`
  - 读取 `/api/me` 与 `/api/me/devices`；
  - 若目标协议尚无设备、本地配置文件缺失、WireGuard `RoutesNeedUpdate == true` 或 OpenVPN `ExpiringSoon == true`，自动拉取最新配置并以 `0600` 原子替换本地文件；
  - 支持 `-state-file` 记录上次同步摘要避免无效重写。
- `openvpn-sync status`：表格化展示账号、授权资源（含 IPv4/IPv6/端口）、各设备状态、证书剩余天数、WireGuard 路由同步状态与 Step-Up 状态。
- `openvpn-sync check -target <ip> [-proto tcp|udp] [-port 443] [-timeout 3s]`：校验目标 IP 是否命中本账号已授权资源及端口规则、WireGuard 路由是否已覆盖，并执行本机 TCP/UDP 拨号探测报告 RTT 与失败原因。

---

## 6. 验收标准

1. `gofmt`、`make wire`、`go test -race ./...`、`go vet ./...`、`internal/arch_test.go` 全通过；
2. SQLite 与本机 Docker `postgres:17-alpine` 容器运行 `001`–`007` 双库迁移与 `api_tokens` 契约测试全通过；
3. Syslog RFC 5424 TLS/TCP/UDP 本地自环测试验证帧格式、SD-VALUE 防注入、队列背压与断线重连；
4. `cmd/openvpn-sync` 端到端集成测试（对接真实 `httptest.Server` 路由）验证 `personal_sync` 令牌拉取/续签/路由同步、`service_account` 令牌 RBAC 边界与防提权拒绝；
5. `npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build` 全通过；
6. 三二进制（`openvpn-admin`、`openvpn-gateway`、`openvpn-sync`）本机与 Linux `amd64` 交叉构建通过。
