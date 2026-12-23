# 平台安全加固、持久化会话与能力升级设计

状态：待评审。对应实施计划：[2026-12-23-platform-hardening.md](../plans/2026-12-23-platform-hardening.md)。

## 目标与兼容边界

在不破坏现有 SQLite / PostgreSQL 数据库、Docker Compose 部署和已下发客户端配置的前提下，按优先级分三阶段解决当前架构中的高风险缺陷与扩展瓶颈：

1. **阶段 1（稳定性与会话基线）**
   - **独立登录限流与可信代理**：移除阻塞全局登录的 `loginMu` 与全局 `nextLogin` 冷却；按「客户端 IP + 账号」实施滑动窗口限流，支持可选受信任代理 CIDR 解析 `X-Forwarded-For`。
   - **Session 持久化**：将登录会话存入数据库 `sessions` 表（SQLite 与 PostgreSQL 均支持），容器重启不掉线，移除 128 全局硬上限，支持定时与按需清理过期会话及账号改密/停用即时失效。
   - **审计分页与历史策略清理**：审计日志从 `/api/state` 解耦为独立分页检索接口 `GET /api/audit`，`desired_policies` 在提交后按窗口清理过期历史快照（始终保留网关当前生效版本及最近 100 个版本）。
   - **证书生命周期完善**：`server.crt`（825 天）在剩余有效期低于 90 天时自动使用现有 CA 续签并安全重载 OpenVPN；个人 OpenVPN 证书支持在到期前 30 天内重新下载时自动提前续签，个人门户展示证书到期状态与提醒。
2. **阶段 2（安全加固与运维可观测性）**
   - **HTTPS 证书热加载**：`openvpn-admin` 使用 `tls.Config.GetCertificate` 监听证书/私钥文件变更并按 mtime/内容缓存重载，证书续期无需重启进程或踢出在线会话。
   - **LDAP 绑定密码静态加密**：支持可选 32 字节主密钥文件（`-encryption-key-file` / Docker `secrets/encryption-key`），使用 AES-256-GCM 对 `LDAPConfiguration` 中的 `Password` 做静态加密；未配置密钥时兼容明文并在管理页显示风险提示；配置密钥后自动兼容解密旧明文并在下次保存时升级为密文。
   - **网关运行态诊断视图**：网关 Unix Socket 新增只读 `/diagnostics` 接口，返回监听协议/端口、NAT 开关、内核 `tun`/`wireguard` 就绪状态、`server.crt` 剩余有效期及当前 `nftables` 规则摘要（不含私钥），管理端提供「网关自检」展示。
3. **阶段 3（L4 授权与前端拆包）**
   - **资源支持可选 L4 端口/协议规则**：资源支持可选端口规则（`tcp`/`udp` + 端口或端口段，默认空表示全协议全端口，100% 兼容既有 IPv4/CIDR 资源）。`nftables` 对含 L4 规则的设备生成带协议/端口匹配的正反向规则，并保留撤权即时拦截语义。
   - **前端路由懒加载拆包**：通过 `React.lazy` 拆分个人门户与各管理模块，缩减首屏包体积，解决 Vite > 500 kB 单块告警。

## 关键设计决策与边界

### 1. 登录限流与可信代理
- 不再使用全局 `loginMu` 锁住 LDAP 认证或全站 `nextLogin`。
- 新增独立 `loginLimiter`（并发安全，仅短暂持锁更新计数器，绝不跨网络 I/O 持锁）：
  - 单 IP 维度：每 5 分钟最多 30 次失败；
  - 单「IP + 账号」维度：连续失败达到 5 次后锁定 60 秒，成功登录清空该键计数；
  - 定期淘汰过期桶并限制最大条目数（如 4096），避免恶意随机 IP 撑爆内存。
- 新增可选命令行参数 `-trusted-proxies`（逗号分隔 CIDR，Docker 环境变量 `TRUSTED_PROXIES`，如 `127.0.0.1/32,172.16.0.0/12`）。仅当 `r.RemoteAddr` 落在受信任代理 CIDR 内时，才从右向左提取 `X-Forwarded-For` 中第一个非可信代理 IP；未配置时始终使用 `r.RemoteAddr`。

### 2. 持久化 Session
- 在 SQLite 与 PostgreSQL 初始化 DDL 中增量创建 `sessions` 表（`CREATE TABLE IF NOT EXISTS`），无需人工迁移脚本：
  - 字段：`token`（主键，只存 SHA-256 哈希后的十六进制摘要，**数据库不存明文 Cookie Token**）、`realm`（`personal` / `admin`）、`user_id`、`password_hash`、`csrf`、`expires_at`（RFC3339Nano UTC）、`created_at`。
  - 索引：`idx_sessions_expires_at`、`idx_sessions_user_id`。
- 兼容现有单元测试用的内存 mock store：`ManagementStore` 保持向后兼容或通过可选 `SessionStore` 接口注入（当 `DB` 实现 `SessionStore` 时持久化到 SQLite/PostgreSQL，未实现时退回内存存储，避免破坏全部既有单测 mock）。
- 登出删除对应 token 哈希；账号改密、停用、删除或 `PasswordHash` 变化时，鉴权校验立即拒绝并顺带删除失效记录；后台清理过期记录；移除 128 全局会话上限（可按单用户限制最多 16 个并发会话，超限时淘汰最早会话）。

### 3. 审计分页与 `desired_policies` 保留
- `store.Store` 新增 `AuditPage(ctx, query, page, pageSize)`（返回总数 `Total` 与按 `id DESC` 倒序分页后的事件），以及 `PrunePolicies(ctx, keepVersions, keepMinVersion)`。
- 管理端新增 `GET /api/audit?page=1&pageSize=20&q=...`（受 `ModuleAudit` 模块权限保护）；`GET /api/state` 不再默认返回全量 `Audit`（保留向后兼容字段可选或置空，前端 `AuditPage` 改用 `GET /api/audit` 服务端分页与防抖搜索）。
- `Publisher.PublishLatest` 成功确认网关已生效版本 `active.Version` 后，异步或同步触发安全清理 `desired_policies` 中小于 `min(active.Version, latest-100)` 的旧记录，确保恢复与回滚窗口不受影响。

### 4. 证书生命周期管理
- `PKI` 新增：
  - `ServerCertExpiry() (time.Time, error)` 与 `RenewServerCertIfNeeded(threshold time.Duration) (renewed bool, err error)`：当 `server.crt` 剩余有效期小于 `threshold`（默认 90 天）时，用现有 CA 重新签发 825 天 `server.crt`/`server.key` 并原子写入磁盘，同时返回 `renewed = true` 由 `vpn.Runtime` 触发受控重启/重载 OpenVPN 实例。
  - 客户端个人证书：`IssueProfile` 在 `cert.NotAfter.Before(time.Now().Add(30 * 24 * time.Hour))` 时自动重签 365 天新证书（保留同 `CommonName` 与同 `TunnelIP`，无需重新分配地址）；并新增只读方法 `DeviceCertExpiry(name string)` 供个人门户展示到期时间与「即将过期，请重新下载」提示。

### 5. HTTPS 证书热加载
- 新增 `internal/admin/tlsreload.go`（`certReloader`）：按需在 `tls.Config.GetCertificate` 中检查证书/私钥文件 `ModTime` 与大小（加 2 秒最小检查间隔防频繁 `stat`），文件变化时重新 `tls.LoadX509KeyPair`；加载失败时保留上一份有效证书并记录错误日志，避免错误替换导致服务中断。
- Docker 场景同步：将 `entrypoint.sh` 改为从 `/run/input-secrets/tls.crt` 同步权限后支持重载，或在文档中说明宿主机直接替换挂入证书时的生效路径（注意 `admin` 以 UID 10001 运行，热加载时需保持 `/run/admin-private/tls.crt` 可更新或直接只读挂载 `0640` 证书；为兼容现有 `0600` 宿主机 `secrets/`，保留 `admin-private` 拷贝机制，并在 `admin` 收到 `SIGHUP` 或检测到源文件变更且可读时重载，同时兼容 `docker compose restart admin` 零掉线，因为 Session 已持久化）。

### 6. LDAP 绑定密码静态加密
- 新增 `internal/secretbox` 包（纯 Go 标准库 `crypto/aes` + `crypto/cipher` + `crypto/rand` + `crypto/sha256`）：
  - 密文格式：`enc:v1:<base64(nonce || ciphertext)>`；
  - 读取主密钥文件（`-encryption-key-file`，Docker 可选 `secrets/encryption-key`）：对文件内容做 SHA-256 派生 32 字节 AES-256 密钥（或直接接受 32 字节/64 hex 密钥，统一派生避免格式门槛）；
  - 未配置密钥文件时：若数据库中是明文则直接读取并在 `/api/directory` 返回 `PasswordEncrypted: false` 提醒；若数据库中已是 `enc:v1:` 密文则明确报错「缺少主密钥文件，无法解密 LDAP 凭据」，绝不静默丢弃。
  - 配置密钥文件时：写入前加密 `Password`，读取时自动兼容旧明文并解密新密文。

### 7. 网关运行态诊断视图
- 网关 Unix Socket 新增 `GET /diagnostics`（仅返回非敏感运行态：OpenVPN 实例运行状态/监听地址/协议/端口/NAT 开关/`server.crt` 到期时间、WireGuard 接口与内核模块就绪状态、`tun` 设备存在与否、当前 `nftables` 生效版本/隔离设备数/规则设备数）。
- 管理端新增 `GET /api/diagnostics`（要求 `ModuleSessions` 或 `ModuleVPN` 权限），在管理端在线会话页或独立诊断卡片展示，帮助运维秒级定位 NAT、规则为空、模块未加载、证书临期等问题。

### 8. 资源 L4 端口/协议级授权
- 领域模型扩展（严格向后兼容）：
  - 资源除原有 `Resources map[string]ResourceAddresses` 外，新增可选 `ResourcePorts map[string][]PortRule`（`PortRule{Protocol string, From uint16, To uint16}`，`Protocol` 支持 `tcp`、`udp`；空切片表示允许全部协议和端口）。
  - `DevicePolicy` 新增可选 `Rules []PortDestination`（保留 `Destinations []netip.Prefix` 用于全端口目标，避免无 L4 限制时 `nftables` 规则膨胀）；`nftables.go` 对 `Destinations` 走现有高效 `set device_N`，对 `Rules` 生成精确的 `iifname ... ip saddr <ip> ip daddr <prefix> <proto> dport <from>-<to> accept` 及对应回包 `ct direction reply ct state established ... <proto> sport <from>-<to> accept` 和 NAT 规则。
  - 撤权隔离对比 `devicesLosingAccess` 同时比较 L3 与 L4 权限收缩，确保缩减端口权限失败时也会隔离受影响设备。
  - 前端 `ResourceForm` 增加可选「端口与协议限制（留空表示不限制）」，支持输入如 `tcp:5432`、`tcp:80,443`、`udp:53`、`tcp:8000-8080`。

### 9. 前端路由懒加载拆包
- `web/src/app/App.tsx` 与 `web/src/app/adminRoutes.ts` 改为 `React.lazy` + `Suspense` 动态导入个人门户与各管理页；
- `web/vite.config.ts` 配置合理的 `manualChunks`（如分离 `react`、`antd`、业务页面），显著降低个人门户首屏加载体积并消除构建大包警告。

## 全局约束与验收基线

- Go 版本以 `go.mod` 为准（Go 1.26.10），不引入新的第三方 Go 或 npm 依赖，优先使用标准库。
- 严格遵循 `AGENTS.md`：不泄露密码、私钥、Session Token 或 DSN 到日志/审计/错误响应；所有修改必须在主仓库检出中完成（不创建 worktree）。
- 每个任务独立提交，提交前运行 `gofmt`、受影响包 `go test -race`；全部完成后运行 `go test ./...`、`go vet ./...`、`go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`、`internal/store` PostgreSQL 契约测试、`npm --prefix web run lint`、`npm --prefix web run format:check`、`npm --prefix web run build` 及 `deploy/docker/tests/smoke.py --db all`。
- L4 端口规则的 Linux 真实 `nftables` 生效验证在隔离 Linux 容器中完成（与本机单元测试分开记录）。
