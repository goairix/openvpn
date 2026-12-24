# OpenVPN 管理系统开发约定

本文件适用于整个仓库。开发前阅读[首版设计](docs/superpowers/specs/2026-11-13-openvpn-management-design.md)和[实施计划](docs/superpowers/plans/2026-11-13-openvpn-management.md)。涉及产品行为、网关权限边界或部署拓扑的变更，同步更新受影响的设计与验收条件。

## 首版范围

- 后端使用 Go，数据仓储支持 SQLite 和 PostgreSQL，管理端使用 React、TypeScript、Vite 和 Ant Design。网关使用 OpenVPN Community Edition 和 nftables，部署基线为单台 Linux 网关、单个 OpenVPN 实例及可选的独立 WireGuard 主实例；地址映射节点可使用独立 namespace 和 UDP 端口。
- 管理员是具有管理角色的 VPN 用户。用户以本地或 LDAP 账号密码登录平台，获得资源授权的用户可以直接下载自己的 `.ovpn` 或 WireGuard `.conf`。超级管理员拥有全部模块权限，独占普通管理员升降级和模块授权；普通管理员只能访问和操作获授权的模块。普通管理员不能通过重置密码、停用或删除管理员账号绕过角色限制。本地账号的完整流程可以在企业目录未配置或不可用时运行。目录同步使用来源实例和外部稳定 ID 识别用户，保护本地账号及其授权和设备。
- OpenVPN 使用账号对应的客户端证书，WireGuard 使用独立的账号密钥对；两种身份共用资源授权。一个资源支持多个 IPv4 地址或 IPv4 CIDR，授权覆盖目标地址上的端口和协议。按用户、部门和目录组授权，部门授权包含所有下级部门，有效权限取并集。

- 专用接入节点使用独立凭证和固定隧道地址。WireGuard 支持隧道地址访问（仅节点本机 `/32`）与内网资源访问（原始 IPv4/CIDR），OpenVPN 保持内网模式；资源须显式关联节点，直连内网承载前缀不得重叠；WireGuard 内网模式可选地址映射，映射后的访问前缀须全局唯一。映射节点端口必须在配置范围（默认 52000–52199）内并在仓储事务中唯一预约，清理确认前不得释放。普通用户及管理员个人电脑只作为访问端，不得成为授权目标。节点地址预约独立于密钥，清理发布确认后才释放；部署标识由系统生成，不内置特定 LAN IP、服务名或业务端口。用户与节点转发必须经过 Linux 内核授权检查，禁止 client-to-client/DCO 绕过规则；节点不得主动访问用户或其他节点。Windows 与内网路由器的实机验收与 Linux 隔离验证分别记录。

## 实现约束

- 默认在主仓库检出中工作。只有用户明确要求时，才可创建或使用 Git worktree。

- 入口放在 `cmd/openvpn-admin` 和 `cmd/openvpn-gateway`，业务逻辑按四层 DDD 组织在 `internal/`，Linux 部署文件放在 `deploy/linux/`：
  - `internal/domain/{shared,identity,auth,network,access,credential,gateway,observability}`：纯领域模型、值对象、领域错误、领域服务与仓储/端口契约（不依赖 HTTP、SQL、外部 SDK 或外层包）。
  - `internal/application/{identity,auth,network,access,credential,gateway,observability}`：用例编排、DTO 与应用服务。
  - `internal/interfaces/http/{router,middleware,handler,dto}`：薄 HTTP 路由、Realm/CSRF/RBAC 中间件与响应映射。
  - `internal/infrastructure/`：`persistence/{store,uow,repository}` 承载 SQLite/PostgreSQL 与原子策略快照工作单元，`adapter/` 实现出站端口，`server/http/` 承载 HTTPS/TLS 热重载与 Metrics 服务，`runtime/{firewall,coordinator,vpn,wireguard,instance}` 承载 Linux 数据面与网关协调，`pkg/` 承载底层加解密/OIDC/LDAP/Webhook/凭证工具。
  - `internal/di/`：使用 `google/wire` 管理控制面依赖装配与启动回滚/优雅关闭生命周期；修改 Wire 装配后执行 `make wire` 并提交 `internal/di/wire_gen.go`。`internal/arch_test.go` 强制校验分层边界。以 `go.mod` 为工具链和依赖的依据，优先复用已有代码和标准库。
- 管理端源码放在 `web/`，通过同源 `/api/` 调用 Go 后端。会话、权限及请求校验由后端执行。模块权限在每次请求重新读取，默认拒绝未映射接口，响应按模块裁剪；不得仅隐藏前端菜单。保留至少一个可用的本地超级管理员。提交前端依赖锁文件，构建产物随部署交付。
- 遵守 Go 代码规范和仓库现有风格。重要的字段、变量、常量和枚举项应注明其业务含义、单位、取值或约束。复杂逻辑应说明设计原因、关键顺序和边界条件。修改行为时同步更新相关注释。
- 管理后台以普通账号运行。网关执行进程通过权限受限的本机 Unix Socket 接收结构化请求，只执行预定义操作。校验请求中的实例、地址和版本，禁止将外部输入拼接为 Shell 命令。
- 以证书或 WireGuard 公钥身份绑定账号凭证的隧道地址，由网关防火墙默认拒绝未授权流量。路由推送只负责选路。正向流量和回包均检查当前授权，已有连接放行和流量卸载不得绕过检查。
- 授权变更、期望策略版本和审计一并持久化。网关原子应用策略后，后台才报告生效。重试应幂等，旧版本不得覆盖新版本。撤权发布失败时尝试隔离受影响设备，并报告实际生效状态。网关启动时先建立默认拒绝，再加载有效策略。
- 私钥、含私钥的 `.ovpn`/`.conf`、目录密钥和下载令牌仅保存在有访问限制的位置，禁止写入 Git、日志或审计。测试使用专用凭证和隔离环境。

- WireGuard 与 OpenVPN 的 peer/路由和防火墙共同核验后才报告生效；两接口都受默认拒绝和发布屏障保护。个人配置不接管默认路由，不操作本项目之外的 VPN 客户端；OpenVPN 可选启用指定私有域名后缀的 Split DNS，WireGuard 可选按需在客户端下发受控内网 DNS 与后缀（仅 macOS/iOS 原生按域分流）。

## 验证与交付

- 修改 Go 代码后运行 `gofmt` 和受影响包的测试；修改 `internal/di/` 装配后运行 `make wire`。相关入口具备后，交付前运行 `go test ./...`、`go vet ./...` 和 `go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`。涉及并发状态的改动运行对应包的 `go test -race`。
- 修改管理端后运行 `npm --prefix web ci` 和 `npm --prefix web run build`，验证受影响的页面流程。
- 网关、隧道地址绑定或撤权逻辑变更，应在隔离的 Linux 环境验证。在线撤权验收以网关确认新策略为界，已有 TCP 和 UDP 流量的后续报文应被拦截，同一 VPN 会话仍能访问其他已授权资源。
- 文档改动核对链接、范围和验收条件。交付说明列出实际运行的检查及仍待验证的事项。
- 小步提交。每完成一个可独立验证的任务，完成相关检查后及时提交。每次提交聚焦单一目的，保持提交说明清晰，避免混入无关改动。推送和部署分别遵循用户授权。
