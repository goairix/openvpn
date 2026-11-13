# WireGuard 双访问模式与通用接入节点实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 专用接入节点支持隧道地址和原始内网地址两种访问方式，部署产物通用化，普通用户电脑不能成为被授权目标。

**Architecture:** 扩展现有 `Site`、资源关联和统一策略，不新建第二套身份系统。显式节点身份贯穿凭证、快照、运行时与 nftables；地址预约独立于密钥生命周期。保持现有 API、仓储契约与协议兼容。

**Tech Stack:** Go 1.26、SQLite/PostgreSQL、React/TypeScript/Ant Design、WireGuard/OpenVPN、nftables、PowerShell；不新增产品依赖。

**Spec:** [双模式设计](../specs/2026-11-14-wireguard-access-modes-design.md)。实施结果见[验收记录](../specs/2026-11-14-wireguard-access-modes-acceptance.md)。同一断言复用已有用例，部分测试名称与草案不同。

## 全局约束

- 普通用户电脑只能作为访问端，不能成为被授权访问的目标；管理员个人凭证同样不能自动成为节点。
- `AccessMode` 为 `lan`、`tunnel`，旧空值按 `lan`；隧道地址访问仅支持 WireGuard。保留 `Site`、`site-…` ID、`/api/sites` 和模块键 `sites`。
- 页面用“接入节点”“节点名称”“节点状态”“关联节点”“访问方式”；模式标签为“隧道地址访问”“内网资源访问”。
- 新部署标识使用 `wg-` 加 12 位随机十六进制，创建时检查冲突并持久化；不使用显示名生成命令或路径。不默认填写 LAN IP，不默认创建 RDP 3389 规则。
- 普通用户的资源路由只包含授权目标；不接管默认路由、DNS 或公司 VPN。私钥不进日志、审计、状态响应或 Git。
- 发布必须共同确认 peer、路由和防火墙；撤权检查覆盖已有 TCP/UDP 的后续报文。开发测试不修改真实 VPN 或生产服务器。
- 每项通过检查后独立提交，不自动推送或部署。执行中同步更新主设计、部署文档和验收记录，区分模拟、隔离 Linux 与真实 Windows 结果。
- 本机使用 `env GOTOOLCHAIN=local /Users/dysodeng/go/go1.26.10/bin/go`；不修改 Go 1.25 的全局 PATH、链接或 go env。下文 `task_go` 指向该命令，可在当前 shell 定义函数，不写入 shell 配置。

## 审查重点

1. 两个后台并发创建节点或用户领证，不能分配相同地址；重试迁移不能改名换地址（任务 1、3）。
2. 旧资源包含隧道池、历史快照缺少新字段时，不能靠兼容逻辑恢复用户互访；非法旧状态明确报错且不删数据（任务 1、2）。
3. 只有资源模块的管理员需要选择节点，但不能因此读取节点凭证、部署标识或其他管理配置（任务 4）。
4. 模式切换、删除、旧密钥撤销的确认丢失或进程中断，不得提前释放地址或让旧配置恢复授权（任务 3、7）。
5. Windows 名称相同但公钥不同、旧 `home-site` 已运行、安装中断及重复卸载，必须保护已有服务和原接口属性（任务 5）。

## 任务 1：节点模式、地址预约与旧状态兼容

**文件：** 修改 `internal/domain/site.go`、`internal/domain/wireguard.go`、`internal/application/sites.go`、`internal/application/wireguard.go`、`cmd/openvpn-admin/main.go`；新增 `internal/application/site_migration.go`；测试放在已有 `internal/domain/site_test.go`、`internal/application/sites_test.go`、`internal/store/repository_test.go`。

**接口：** 新增 `type SiteAccessMode string` 及 `SiteAccessLAN`/`SiteAccessTunnel`，`func (m SiteAccessMode) Effective() SiteAccessMode`；`Site` 增加 `AccessMode SiteAccessMode`、`TunnelAddress netip.Addr`、`DeploymentID string`。新增 `func AllocateWireGuardIP(state State) (netip.Addr, error)`，排除所有有效凭证及尚未释放的节点预约。新增 `func (s *Service) MigrateSites(ctx context.Context) error`，使用已有仓储事务，不新增 SQL 专用仓储接口。

- [x] 编写 `TestSiteAccessModes`、`TestSiteMigrationIdempotent`、`TestSiteAddressReservation`：断言空模式等于 `lan`；`tunnel`+OpenVPN、`tunnel`+非空前缀非法；有效旧节点保留原 IP/key；重复迁移的地址和标识相等；并发创建地址不重复；满池失败无半成品；与用户地址冲突和非法旧资源导致整笔事务回滚。
- [x] 运行 `task_go test ./internal/domain ./internal/application ./internal/store -run 'TestSite' -count=1`，确认新增行为测试失败。
- [x] 实现上述接口并扩展 `SaveSite`/`ValidateSites`/`ValidateVPNs`。迁移在启动发布之前执行，按稳定 ID 排序；先收集所有旧绑定，再给缺失绑定分配地址。无变更不写新审计/版本。节点模式/协议切换必须停用、无引用资源、旧凭证确认撤销；地址池检查同时考虑预约。
- [x] SQLite 和专用空 PostgreSQL 数据库运行迁移及仓储测试；使用 `OPENVPN_TEST_POSTGRES_DSN`，PostgreSQL SKIP 不算通过。运行受影响包测试并 gofmt。
- [x] 提交 `feat: model dedicated node access modes and address reservations`。此阶段不通过页面启用新模式。

## 任务 2：显式节点策略与双向网关授权

**文件：** 修改 `internal/domain/site.go`、`internal/domain/wireguard.go`、`internal/policy/policy.go`、`internal/gateway/policy.go`、`internal/gateway/wireguard_policy.go`、`internal/gateway/nftables.go`、`internal/runtime/wireguard/runtime.go`、`internal/runtime/wireguard/profile.go`、`internal/runtime/vpn/sites.go`；扩展各目录已有对应测试。

**接口：** `SitePolicy` 增加 `AccessMode`；`WireGuardPeer` 增加 `SiteID string`、`AccessMode SiteAccessMode`、`Destinations []netip.Prefix`（用户已授权路由，只用于公有策略元数据，不加入服务端 peer 的 AllowedIPs）。新增 `func (s SitePolicy) Destinations() []netip.Prefix`：`tunnel` 返回自身 `/32`，`lan` 返回承载前缀。保持 `BuildSnapshot`、`Profile` 和 `normalizeWireGuard` 现有签名。

- [x] 编写 `TestTunnelNodePolicy`、`TestTunnelNodeBindingValidation`、`TestTunnelNodeProfileRoutes`：断言专用节点 `/32` 获授权后可导出；用户/网关 `/32`、池 CIDR、不同节点 ID、伪造空前缀角色均被拒绝；回程必须匹配当前资源；未启用节点不进入有效资源。读取旧 LAN 快照可依据已有 SitePolicy 恢复身份，不能仅根据前缀为空赋予节点角色。
- [x] 运行 `task_go test ./internal/policy ./internal/gateway ./internal/runtime/wireguard ./internal/runtime/vpn -count=1`，确认新测试失败。
- [x] 实现显式身份交叉校验，将目标前缀与 peer 承载前缀分开：隧道节点目标为 `/32`，peer 不声明 LAN。配置导出需验证请求路由完全受当前已生效用户 `Destinations` 覆盖。验证读回包含这些元数据，避免内核配置相同但权限元数据陈旧。nftables 对隧道 `/32` 走节点授权链，禁止走普通资源旁路；OpenVPN 用户推送目标路由指向 WireGuard 接口。
- [x] 扩展 nftables 渲染、错误快照拒绝、profile 子集校验及元数据更新故障测试；全部通过且原 OpenVPN/LAN 测试通过后提交 `feat: enforce authorized access to WireGuard node addresses`。

## 任务 3：凭证与预约地址生命周期

**文件：** 修改 `internal/credential/wireguard.go`、`internal/credential/service.go`、`internal/application/sites.go`、`internal/admin/sites.go`；扩展 `internal/credential/wireguard_test.go`、`internal/application/sites_test.go`、`internal/runtime/gateway/coordinator_test.go`、`internal/publish/publish_test.go`。

**接口：** 保留 `DownloadForSite`、`DownloadForProtocol`、`Revoke`、`wireGuardRoutes`、`wireGuardRequest` 的签名。节点签发读取任务 1 的预约地址，用户签发使用 `AllocateWireGuardIP`。新增 `func (s *Service) ReleaseDeletedSiteAddress(ctx context.Context, actor, siteID string) error` 于 credential：仅删除节点、无引用、全部旧凭证已撤销且调用本次 `Publish` 成功后，在再次核对当前状态的事务内清空预约。

- [x] 编写 `TestNodeRotationKeepsAddress`、`TestDeletedNodeAddressRelease`、`TestConcurrentNodeDownloads`：断言轮换改变公钥但不改变地址；发布/RemoveKey 失败或确认丢失时预约保持；删除无凭证节点也必须确认发布；删除后旧授权不能随地址再利用转移到新节点；并发下载只有一个有效身份。
- [x] 运行 `task_go test ./internal/credential ./internal/application ./internal/publish ./internal/runtime/gateway -run 'Test(Node|DeletedNode|ConcurrentNode)' -count=1`，确认失败。
- [x] 复用已有先阻断、Publish、RemoveKey、标记 Revoked 顺序。删除 API 清理全部节点凭证后调用释放方法；重试时每一步幂等，已删除但待清理对象仍可重试。发布失败明确返回待确认，不能报告完成或复用地址。模式切换保留预约，不调用删除释放方法。
- [x] 运行相关完整测试和 `task_go test -race ./internal/credential ./internal/application ./internal/publish ./internal/runtime/gateway`，通过后提交 `feat: preserve node identity across credential lifecycle`。

## 任务 4：接入节点页面、资源选择与接口校验

**文件：** 修改 `internal/admin/sites.go`、`internal/admin/routes.go`、`internal/admin/access.go`、`internal/admin/audit.go`、`web/src/sites.tsx`、`web/src/main.tsx`、`web/src/navigation.tsx`、`web/src/access.ts`、`web/src/portal.tsx`；扩展 `internal/admin/sites_test.go`、`internal/admin/access_test.go`、`internal/admin/audit_test.go`、`web/tests/sites.cjs`、`web/tests/wireguard.cjs`。

**接口：** 节点保存沿用 `/api/sites`，接受 `AccessMode`；`TunnelAddress`/`DeploymentID` 只由服务端产生，拒绝调用者变更。资源保存沿用 `SiteID`/`Addresses`，隧道模式根据节点生成目标 `/32`，若请求另有不匹配地址则拒绝。`managementView` 在资源模块新增 `SiteOptions`（ID、Name、Protocol、AccessMode、TunnelAddress、Enabled），保留旧 `SiteNames`；不暴露公钥、凭证和部署标识。

- [x] 编写 `TestTunnelResourceTargetValidation`、`TestNodeOptionsRedaction`：断言用户隧道地址不论直接输入、关联 LAN 节点还是放大 CIDR 都被拒绝；只能关联存在的专用节点；只有资源模块能看必要选择信息，不能访问节点管理下载接口；客户端不能伪造节点地址；个人 token 不能调用管理接口。
- [x] 运行 `task_go test ./internal/admin -count=1` 确认新测试失败，再实现模式保存、资源生成与投影。审计展示改用“节点”，历史事件原文不改写。
- [x] 页面提供两种“访问方式”：WireGuard 新节点默认隧道方式，旧空值显示内网方式；隧道方式隐藏 LAN 前缀，OpenVPN 固定内网方式。列表显示访问方式、节点地址/承载网段；资源选择节点后展示只读实际地址；用户门户显示资源名称和详情地址，不允许用户创建目标。
- [x] 更新所有用户可见“站点”称谓及导航测试，下载提示按模式区别本机与内网用途。浏览器测试覆盖两个模式创建/编辑、资源选择、受限管理员、个人配置路由更新提示，不能只验证菜单文本。
- [x] 运行 `npm --prefix web ci`、`npm --prefix web run build`、两个受影响浏览器脚本及 admin 测试，全部通过后提交 `feat: expose dedicated access nodes and access modes`。

## 任务 5：通用、分模式的 Windows 部署包

**文件：** 修改 `deploy/windows/bundle.go`、`deploy/windows/README.txt`、`deploy/windows/tests/scripts.ps1`、`internal/admin/sites.go`、`internal/admin/windows_bundle_test.go`、`web/src/sites.tsx`、`web/tests/wireguard.cjs`；将 `deploy/windows/site.ps1` 改为 `install.ps1`，`wireguard-site-forwarding.ps1` 改为 `forwarding.ps1`。

**接口：** `windows.Config` 增加 `DeploymentID`、`AccessMode`，现有 `SiteID` 仍是身份字段，删除默认 RDP 所用的 `RemotePrefixes`。`Bundle(profile string, config Config) ([]byte, error)` 签名不变。`format=windows` 以模式决定是否要求 `LanAddress`；ZIP/配置名称均来自后端 Content-Disposition，前端不再猜测固定文件名。`install.ps1 -Action Install|Check|Uninstall` 保留生命周期入口。

- [x] 扩展 `TestWindowsBundle` 及 PowerShell 模拟用例：断言两个节点名称/目录/任务不同；元数据严格验证 15 字符部署标识；任意合规 LAN 地址可用；隧道方式不调用转发/弱主机设置、无 LAN 必填项、无 RDP 规则；ZIP 禁缓存且私钥只在配置文件。
- [x] 运行 admin 包测试与 `docker run --rm --platform linux/amd64 -v "$PWD/deploy/windows:/work:ro" mcr.microsoft.com/powershell:lts-ubuntu-22.04 pwsh -NoProfile -File /work/tests/scripts.ps1`，确认新行为失败。
- [x] 更新嵌入资源、元数据与脚本。服务、目录、任务、恢复记录按 DeploymentID 命名；元数据是数据，不拼接显示名称为脚本。内网方式显式传递 LAN 地址；隧道方式只管理官方服务及配置 ACL。保留初次备份、匹配公钥、安装失败重试及卸载恢复。
- [x] 同凭证其他名称服务（包括 `home-site`）拒绝自动接管并给出迁移说明。模拟测试覆盖外来同名服务、错误公钥、停止服务、半途失败、重复安装/卸载与原属性恢复；不能删除其他节点任务或用户规则。两个节点包可独立命名，不宣称任意重叠路由的多隧道拓扑都可并行工作。
- [x] 运行 PowerShell 模拟、admin 测试、前端 build 与 Windows 下载流程，通过后提交 `feat: generate generic mode-aware Windows node bundles`。

## 任务 6：通用部署说明与产品约定

**文件：** 修改 `docs/operations/wireguard.md`、`deploy/windows/README.txt`、`AGENTS.md`、`docs/superpowers/specs/2026-11-13-openvpn-management-design.md`、`docs/superpowers/specs/2026-11-13-wireguard-design.md`；新增 `docs/superpowers/specs/2026-11-14-wireguard-access-modes-acceptance.md`。

- [x] 将已实现的专用节点身份、两种模式和普通用户禁止成为目标写入主设计与 AGENTS；保持旧模式兼容条件。只在实现通过相应检查后将设计状态更新为已实现。
- [x] 部署文档分别写出“导入节点配置→授权节点资源→用户下载→访问节点隧道 IP”和“内网前缀→节点安装→回程→授权→原 IP 访问”的步骤。使用明确占位符或说明为示例的地址；移除通用步骤中的家庭专属默认值，保留历史现场证据。说明目标服务监听、本机业务防火墙、旧包卸载迁移及失败回退。
- [x] 全库检索 `home-site`、`192.168.10.10`、`站点`：生产默认值及当前页面不得残留；内部兼容类型、历史记录、迁移提示和专用测试夹具可保留，逐处核对而非全局替换。
- [x] 核对相对链接、命令对应的脚本和 flags、验收项状态及 `git diff --check`，提交 `docs: document generic node deployment and access boundaries`。

## 任务 7：真实流量、失败恢复与完整回归

**文件：** 扩展 `internal/gateway/openvpn_linux_test.go`、`internal/runtime/wireguard/runtime_linux_test.go`、`deploy/linux/tests/wireguard-systemd.py`，填写任务 6 新建验收记录。

- [x] 新增 `TestWireGuardTunnelNodeRevocation`，复用现有命名空间/回显服务，覆盖两用户、隧道节点和 LAN 节点、WG→WG 与 OpenVPN→WG。必须断言授权 TCP/UDP 可达、撤权后既有连接后续报文超时、另一授权仍可达；未授权用户、用户互访、节点主动连接、源地址冒用全部拒绝。正常可达基线失败时不能把全断网当作安全测试通过。
- [x] 在可丢弃 Linux 环境运行 `sudo env WIREGUARD_INTEGRATION=1 OPENVPN_INTEGRATION=1 go test -count=1 -v ./internal/gateway ./internal/runtime/wireguard`，核对目标用例 PASS 且无相关 SKIP。生产主机不得运行这些隔离/故障测试。
- [x] 扩展 `wireguard-systemd.py` 在指定测试 VM 内对两种模式执行 prepare、重启、verify、fault 阶段；覆盖 peer/route/nft 元数据失败、发布确认丢失、旧版本重试、删除释放中断恢复、网关先拒绝后恢复。记录实际命令和结果，失败不得标为验收完成。
- [x] 完成 `task_go test ./...`、`task_go vet ./...`、`task_go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`，相关 race、真实 PostgreSQL 仓储、前端 ci/build、节点/下载/权限浏览器流程。新增修改失败时修复后重跑对应检查。
- [ ] 有实机条件时分别验证 Windows 两种模式的安装、卸载、接口重建、无人登录重启和真实服务访问；Mac 公司 Connect 保持连接，核对 `/32` 路由及公司业务。缺少环境或执行结果时明确标记待验收，不用模拟或历史 RDP 成功代替新版本验证。
- [x] 提交 `test: verify node access isolation and recovery`，交付已实现范围、提交列表、实际检查及待实机验证项。

## 执行交接

建议当前会话顺序执行，原因是地址预约、策略身份和下载契约相互依赖，需要保持一致；每项验证后小步提交，最后整体审查。另一选择为逐任务子代理实现与独立审查。书面计划评审和执行方式确定后再开始产品代码修改。
