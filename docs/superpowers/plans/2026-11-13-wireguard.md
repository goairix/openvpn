# WireGuard 并行接入 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 公司 OpenVPN Connect 保持连接，用户通过独立 WireGuard 隧道访问家庭资源，并复用现有账号、资源授权和管理权限。

**Architecture:** 同一 Linux 网关运行现有 OpenVPN 和新增 WireGuard，控制面共用 domain/application/store，数据面共用一个 nftables 发布与隔离边界。两种协议分别管理身份、地址池和接口，站点资源支持同协议及跨协议访问。家庭 Windows Server 通过 WireGuard 主动连接公网，VyOS 提供回程。

**Tech Stack:** Go（以 go.mod 为准）、SQLite/PostgreSQL、Linux WireGuard/wireguard-tools/iproute2/nftables/systemd、React/TypeScript/Vite/Ant Design、macOS WireGuard、Windows Server 2025、VyOS。

**Spec:** [已确认设计](../specs/2026-11-13-wireguard-design.md)。结合[首版设计](../specs/2026-11-13-openvpn-management-design.md)、[站点设计](../specs/2026-11-13-site-access-design.md)和 [AGENTS.md](../../../AGENTS.md)执行。

状态：实施中；完成项及验证记录见各任务复选框。任务按依赖顺序排列；每项通过自己的检查后单独提交。建议在当前会话逐项执行，避免同时改动共享凭证和发布接口。

## Global Constraints

- 用户的 macOS OpenVPN Connect 始终连接公司 VPN；不主动断开、切换、重启或修改它，不修改公司 DNS、路由和安全策略。
- 家庭 Windows Server 2025 为 `192.168.10.10`，VyOS 为 `192.168.10.1`，家庭网段为 `192.168.10.0/24`。公网服务器和 Windows 尚未部署本项目，开发期间不远程修改它们。
- IPv4 only；用户配置 Address 为单一 `/32`，AllowedIPs 仅为有效资源前缀，不生成 `0.0.0.0/0`、`::/0`、DNS 或任意脚本钩子。遇到无法安全导出的范围，明确拒绝下载，不能静默扩大或截断授权。
- 生产地址池与公网端点由部署信息确定；不复用演示 OpenVPN 地址池，不将测试地址作为生产默认值。地址池与两协议地址、站点、网关本地网络冲突时拒绝配置。
- 相同账号每种协议各有一个可重复下载的凭证；同名本地/LDAP 账号仍是不同身份。站点只有一种协议归属，切换前须停用并确认旧凭证吊销。
- domain 保留仓储契约，继续使用现有 JSON 状态持久化和事务，不另建账号、授权或 WireGuard 数据库。旧缺省协议解释为 OpenVPN，原证书、密码和授权不得被迁移或重置。
- 网关固定管理接口 `wg-vpn`；后台只通过现有受限 Unix Socket 发送结构化请求。私钥仅留在网关受限文件和即时下载响应中，不写数据库、日志、审计或命令行参数。
- 一个协调器串行发布两协议状态和防火墙；peer、路由、规则全部读回确认才报告生效。撤权、失败隔离、启动默认拒绝覆盖两接口，回滚不能恢复旧权限或旧密钥。
- 保留现有个人端/管理端独立 token、CSRF、模块权限、中文审计及 OpenVPN 操作流程；不把管理角色当作资源授权。
- 开发验证与 Windows/VyOS/macOS 实机验收分开记录；没有执行证据不能勾选通过。不得为了测试公司 VPN 共存而自动切换用户网络。

## Review Focus

1. 升级时旧快照摘要变化会导致同版本冲突：缺省/显式 OpenVPN 规范化保持旧摘要，SQLite/PostgreSQL 旧数据原样恢复（任务 1、2）。
2. 一次新增或撤销授权同时涉及两协议：旧配置不得保留访问权，新增路由提示不能冒称已在客户端导入，跨接口回复不能绕过撤权（任务 2、5、7、8）。
3. peer 已更新而 nftables 未更新，或成功响应丢失：不得仅凭 nftables 版本宣告成功，重启也不能恢复已吊销 key（任务 3、4、8）。
4. 家庭路由消失、接口被重建或源地址伪造：不得走公网默认出口、借另一接口冒用身份，NAT 不得隐藏站点回程问题（任务 2、3、8）。
5. 双 VPN 聚合路由、相同目标 IP、公网端点自路由及 Windows 未登录启动：配置安全不等于实机可达，必须保留独立的共存与重启验收（任务 3、7、9）。

---

## 文件与接口分工

| 层/职责 | 新增文件 | 主要修改文件 |
| --- | --- | --- |
| 协议、实例、公开 peer 模型 | `internal/domain/wireguard.go`、`internal/application/wireguard.go` | `internal/domain/{state,site,access}.go`、`internal/application/{service,sites}.go`、`internal/store/repository_test.go` |
| 统一授权和接口规则 | — | `internal/policy/policy.go`、`internal/gateway/{policy,nftables}.go`、所有 NewFirewall/PolicyBatch 调用处 |
| WireGuard 密钥、配置和内核运行时 | `internal/runtime/wireguard/{runtime,keys,profile}.go` | `internal/gateway/socket.go`（复用 Client.Do，不另建传输） |
| 发布阶段与恢复 | `internal/runtime/gateway/coordinator.go` | `internal/gateway/{policy,socket}.go`、`internal/runtime/vpn/sites.go`、`internal/publish/publish.go`、`cmd/openvpn-gateway/main.go` |
| 凭证生命周期 | `internal/credential/wireguard.go` | `internal/credential/{service,sites}.go`、`internal/admin/routes.go`、`cmd/openvpn-admin/main.go` |
| API/页面 | `internal/admin/wireguard.go`、`web/src/wireguard.tsx`、`web/tests/wireguard.cjs` | `internal/admin/{routes,access,sites,sessions,audit}.go`、`web/src/access.ts`、`web/src/{navigation,main,portal,sites,users}.tsx` |
| 验证/交付 | `internal/gateway/wireguard_linux_test.go`、`deploy/linux/tests/wireguard-systemd.py`、`docs/operations/wireguard.md`、`docs/superpowers/specs/2026-11-13-wireguard-acceptance.md` | 现有 Go 测试、`deploy/linux/openvpn-gateway.service`、部署手册、README、AGENTS.md、首版/站点设计 |

不另建插件框架或通用 VPN 平台抽象。下列接口是任务之间的交接契约；未列出的内部函数沿用所在包风格。

### Task 1：协议模型、配置用例与持久化兼容

**Files:** 新增 `internal/domain/wireguard.go`、`internal/domain/wireguard_test.go`、`internal/application/wireguard.go`、`internal/application/wireguard_test.go`；修改分工表中的模型/用例文件及 `internal/store/repository_test.go`。

**Interfaces:**

- `type VPNProtocol string`；`ProtocolOpenVPN = "openvpn"`、`ProtocolWireGuard = "wireguard"`；`func (p VPNProtocol) Effective() VPNProtocol` 仅将空值解释为 OpenVPN，其他未知值必须校验拒绝。
- `WireGuardConfig{Enabled bool; Port uint16; PublicHost string; TunnelNetwork netip.Prefix; MTU int}`；`State.WireGuard *WireGuardConfig`，`Device.Protocol`、`Site.Protocol` 使用 VPNProtocol，`Device.PublicKey string` 只用于 WireGuard。新字段均 `omitempty`。
- `WireGuardPeer{DeviceID,PublicKey string; TunnelIP netip.Addr; SitePrefixes []netip.Prefix}`；`WireGuardPolicy{Config WireGuardConfig; Peers []WireGuardPeer}`，不含私钥。`Snapshot.WireGuard *WireGuardPolicy`、`DevicePolicy.Protocol`、`SitePolicy.Protocol` 均 `omitempty`。
- `func (s State) ValidateVPNs() error`；`func (s *application.Service) SaveWireGuard(ctx context.Context, actor string, config domain.WireGuardConfig) error`，走现有 Update 事务。新增 `ModuleWireGuard = "wireguard"`，旧普通管理员不自动授权。

- [x] **先写失败测试** `TestWireGuardStateCompatibility`、`TestWireGuardValidation`、`TestWireGuardRepository`：旧 JSON 无新字段仍按 OpenVPN；两种 SQL 往返保存公钥和协议；事务失败不留下配置/版本/审计中的任意一项。断言形式：
  ```go
  if old.Devices[0].Protocol.Effective() != domain.ProtocolOpenVPN { t.Fatal("legacy protocol") }
  if err := overlapping.ValidateVPNs(); err == nil { t.Fatal("overlapping pools accepted") }
  if oldAdmin.Can(domain.ModuleWireGuard) { t.Fatal("implicit module grant") }
  ```
- [x] **观察失败：** `go test ./internal/domain ./internal/application ./internal/store -run 'TestWireGuard' -count=1`；预期因模型/用例尚不存在或缺少校验失败。
- [x] **实现模型与用例：** 保留 `domain.Repository` 契约；Update 在生成快照前验证两池、站点和身份。复用 AllocateTunnelIP，未确认 Revoked 的地址不可再分配；WireGuard-only 站点不要求 State.Instance 存在。MTU 初值 1420、允许 1280–1500，端口必填且非零；地址池沿用现有 `/8`–`/29` 分配限制。拒绝地址池变更时仍有未吊销凭证、协议未知、有效 peer 公钥重复、站点协议与凭证不一致；停用实例保留配置供清理及重新启用。
- [x] **验证：** gofmt 后运行上述测试及 `TestRepositoryContract`；以专用空 PostgreSQL 测试库设置 `OPENVPN_TEST_POSTGRES_DSN` 重跑仓储测试。两数据库必须真实通过，不把 PostgreSQL skip 算通过。
- [x] **提交：** `feat: model WireGuard instances and protocol identities`，仅暂存本任务文件。

### Task 2：双协议授权快照与统一防火墙

**Files:** `internal/policy/{policy,policy_test}.go`、`internal/application/service.go`、`internal/gateway/{policy,nftables,nftables_test,sites_test}.go`；新增 `internal/gateway/wireguard_policy_test.go`；更新 `rg 'NewFirewall\(|PolicyBatch\('` 找到的全部调用和测试。

**Interfaces:**

- `policy.State.WireGuard *domain.WireGuardConfig`；保留 `BuildSnapshot(version uint64, state State) (gateway.Snapshot,error)`。根据启用身份填充任务 1 的 WireGuardPolicy，资源并集只计算一次。
- `gateway.Interfaces{OpenVPN,WireGuard string}`；`NewFirewall(interfaces Interfaces) (*Firewall,error)`、`PolicyBatch(interfaces Interfaces,snapshot Snapshot,replace bool) (string,PolicyStatus,error)`。WireGuard 非空只能是 `wg-vpn`，不从 API 获取接口名。
- 保留 `SnapshotDigest(Snapshot) (string,error)`；规范化显式 OpenVPN 为省略值，旧快照字节顺序和旧摘要保持一致。`Snapshot.NAT` 继续只代表原 OpenVPN 出口；新增 WireGuard 采用路由方式，不新增无需求的 NAT 配置。

- [x] **先写失败测试** `TestWireGuardSharedGrants`、`TestLegacySnapshotDigest`、`TestDualProtocolPolicy`：同用户两身份继承相同用户/子部门/目录组并集；停用实例或账号不生成有效 peer；未知协议拒绝。用旧版已知快照/摘要作为固定 fixture，而非在测试里自算预期值。
  ```go
  if !reflect.DeepEqual(ovpn.Destinations, wg.Destinations) { t.Fatal("grant divergence") }
  if digest != legacyDigest { t.Fatal("legacy digest changed") }
  if strings.Contains(wgRules, "masquerade") { t.Fatal("unexpected WireGuard NAT") }
  ```
- [x] **观察失败：** `go test ./internal/policy ./internal/gateway -run 'Test(WireGuardSharedGrants|LegacySnapshotDigest|DualProtocolPolicy)' -count=1`，预期缺少新模型映射或接口规则。
- [x] **实现快照及规则：** peer 用户 AllowedIPs 只允许分配 `/32`，站点为 `/32` 加承载前缀；快照校验 peer、公钥、地址、站点归属与 DevicePolicy 一致。防火墙匹配入接口、用户源 IP、当前目标集合与正确站点出接口，覆盖 tun→tun、wg→wg、tun→wg、wg→tun。回复同时检查方向、连接状态、原用户绑定和当前资源权限；其余用户互访/站点主动访问/本机访问拒绝。站点目的地址不能落入普通出口规则，接口/路由缺失仍拒绝。两接口的 input/output/forward、启动屏障、配置屏障、隔离均更新。
- [x] **验证：** `go test ./internal/policy ./internal/application ./internal/gateway`；本任务规则渲染通过不代表真实内核授权通过，真实流量在任务 8 验收。
- [x] **提交：** `feat: enforce shared grants across VPN interfaces`。

### Task 3：WireGuard 密钥、运行时与安全配置导出

**Files:** 新增 `internal/runtime/wireguard/{runtime,keys,profile}.go` 及各自 `_test.go`。暂不接通对外业务入口。

**Interfaces:**

- `Open(root string) (*Runtime,error)`；`(*Runtime).Register(mux *http.ServeMux)` 注册本机结构化 API。
- `EnsureKey(ctx context.Context,id string) (string,error)` 返回公钥；`RemoveKey(ctx context.Context,id string) error` 确认 peer 已移除才删除对应私钥。
- `Apply(ctx context.Context,desired *domain.WireGuardPolicy) error`；`Verify(ctx context.Context,desired *domain.WireGuardPolicy) error`，nil/停用表示清除本项目 WG peer 和路由；不触碰其他接口。
- `ProfileRequest{DeviceID string; PublicKey string; Address netip.Addr; Endpoint string; AllowedIPs []netip.Prefix; KeepaliveSeconds int}`；`Profile(ctx context.Context,request ProfileRequest) (string,error)`。
- `PeerStatus{DeviceID string; LastHandshake time.Time; ReceiveBytes,TransmitBytes uint64}`；`Peers(ctx context.Context) ([]PeerStatus,error)`。只读公开观测，不返回私钥。
- 本机路由固定为 `POST/DELETE /wireguard/keys/{id}`、`POST /wireguard/profile`、`GET /wireguard/peers`；新增 `wireguard.Client{Socket *gateway.Client}`，提供与 Runtime 同签名的 EnsureKey/RemoveKey/Profile/Peers，通过已有 Client.Do 调用。Apply/Verify 只由发布协调器调用，不另开可绕过发布的 HTTP 接口。

- [x] **先写失败测试** `TestWireGuardKeyLifecycle`、`TestWireGuardProfileRoutes`、`TestWireGuardRuntimeValidation`：重复 EnsureKey 不换 key，0600 文件/0700 目录，拒绝路径穿越和软链接；部分写入重开不生成第二身份；拒绝错误 key、换行注入、IPv6、默认路由及端点落入 AllowedIPs。
  ```go
  if public1 != public2 { t.Fatal("identity changed on retry") }
  if strings.Contains(profile, "DNS") || strings.Contains(profile, "PostUp") { t.Fatal("unexpected client side effect") }
  if strings.Contains(profile, "Address = 10.90.0.0/24") { t.Fatal("pool route exported") } // 测试地址，不作生产默认值。
  ```
- [x] **观察失败：** `go test ./internal/runtime/wireguard -count=1`，预期运行时/导出功能缺失。
- [x] **实现受限运行时：** 使用标准库 crypto/ecdh 的 X25519、crypto/rand 和 Base64 生成密钥，服务端密钥单独持久化，重启及停用/启用不得重生。利用 `exec.CommandContext` 固定参数调用 ip/wg；配置经 0600 临时文件交付 syncconf，成功或失败均清理，不将密钥拼到 argv。按期望集清理遗留 peer，显式管理接口地址和站点路由；同名接口不是本项目创建时拒绝接管。验证只读公开字段，不打印含私钥 dump。网关实际接口地址参与地址池冲突检查；站点导出包含已配置的用户池，排除本站 LAN，keepalive 为 25 秒。
- [x] **验证：** `go test ./internal/runtime/wireguard`；断言实际生成的用户配置 `Address = <分配地址>/32`、仅资源路由，站点配置可承载 OpenVPN/WireGuard 两种用户池。设置默认路由资源时明确失败；域名端点不能假定永不变化，部署检查单独保留。任务 8 以真实 wg 验证 key 和配置兼容性。
- [x] **提交：** `feat: manage WireGuard keys peers and profiles`。

### Task 4：统一发布、失败隔离与启动恢复

**Files:** 新增 `internal/runtime/gateway/{coordinator,coordinator_test}.go`；修改 `internal/gateway/{policy,socket}.go`、`internal/runtime/vpn/{sites,sites_test}.go`、`internal/publish/{publish,publish_test}.go`、`cmd/openvpn-gateway/main.go`。

**Interfaces:**

- `gateway.RuntimeStatus{Version uint64; Digest string; Pending bool}`；`PolicyStatus.Runtime *RuntimeStatus` 为可选新字段。WireGuard 快照必须确认 runtime 的版本/摘要匹配且 Pending=false，旧网关缺此字段不得报告 WG 已生效。
- `gatewayruntime` 为 `internal/runtime/gateway` 的导入别名，用于和现有 `internal/gateway` 区分。`gatewayruntime.Open(root string,openVPN *vpn.Runtime,wg *wireguard.Runtime,barrier func(context.Context,bool) error) (*Coordinator,error)`；`Prepare(ctx context.Context,snapshot domain.Snapshot) (bool,error)`、`Complete(ctx context.Context) error`、`Status(ctx context.Context) (gateway.RuntimeStatus,error)`。
- Firewall 的 PrepareSites/CompleteSites 替换为同签名 PrepareRuntime/CompleteRuntime，并新增 `ReadRuntime func(context.Context) (RuntimeStatus,error)`；沿用 ApplyPolicy/ReadPolicy/Isolate 与 publish.Gateway，不新增第二个发布器。

- [x] **先写失败测试** `TestWireGuardPublishStages`、`TestWireGuardLostAcknowledgement`、`TestWireGuardRecovery`：单元测试覆盖持久化、peer、读回失败与进程重开；路由、nft 和屏障命令的真实故障注入在任务 8 执行；模拟同版本重试、旧版本请求、nft 成功但 peer 不匹配。
  ```go
  if result.State == "applied" && (actual.Runtime == nil || actual.Runtime.Pending) { t.Fatal("false confirmation") }
  if staleApplied || revokedPeerRestored { t.Fatal("revocation rolled back") }
  ```
- [x] **观察失败：** `go test ./internal/runtime/gateway ./internal/publish ./internal/gateway -run 'TestWireGuard' -count=1`，预期新状态确认/恢复能力缺失。
- [x] **实现阶段协调：** 网关受限目录持久化完整无私钥期望快照及阶段：待准备→已准备→已核验→已完成。现有 Firewall 锁内先开启屏障，再调用两个运行时准备，再替换 nft，读回两协议配置/路由和摘要后解除屏障。调用 vpn.PrepareSites/CompleteSites 时，内部只允许保持屏障，最终解除由协调器负责；禁止回调重新获取 Firewall 锁。ReadPolicy 实时结合 runtime 核验，不能只返回旧成功收据；任何失败保留阶段供幂等重试。Publisher 的成功条件必须同时要求 Blocked=false、ConfigPaused=false、无隔离及 runtime 确认，不能用 ApplyPolicy 未返回错误来豁免屏障检查。
- [x] **补齐恢复行为：** 启动先封锁两接口，再恢复阶段并等待控制面最新期望；不自动打开旧快照流量。权限失败隔离按两协议所有失权地址执行；纯授权变更无需改 peer 或重启 OpenVPN。WG-only 启动不要求配置 OpenVPN；已有 OpenVPN 站点配置流程保持受统一屏障保护。配置回退沿用旧监听设置时，重新套用当前 peer/授权，禁止简单恢复包含旧 key 的整份文件。
- [x] **验证：** `go test ./internal/runtime/gateway ./internal/runtime/vpn ./internal/publish ./internal/gateway`，以及这些包的 `go test -race`；测试屏障已存在但只覆盖旧接口时必须补齐另一接口，不能按“表存在”跳过升级。
- [x] **提交：** `feat: coordinate dual VPN publication and recovery`。

### Task 5：用户/站点签发、重复下载与吊销

**Files:** 新增 `internal/credential/{wireguard,wireguard_test}.go`；修改 `internal/credential/{service,sites}.go`、`internal/admin/routes.go` 的 Reconcile、`cmd/openvpn-admin/main.go`；补充 `internal/application/users_test.go`、`internal/directory/directory_test.go`。

**Interfaces:**

- 保留 `DownloadForUser(ctx,userID)` 默认 OpenVPN；新增 `DownloadForProtocol(ctx context.Context,userID string,protocol domain.VPNProtocol) (Delivery,error)`。`DownloadForSite(ctx,actor,id)` 读取站点协议，不接受客户端覆盖。
- `Delivery` 新增 `Protocol domain.VPNProtocol`；`Revoke(ctx,deviceID,actor)` 按保存的协议路由，先发布撤权再确认撤销；重置为完成 Revoke 后重新下载，无需增加“临时断开”语义。
- credential.Service 新增 `WireGuard` 依赖，接口仅含任务 3 的 EnsureKey/RemoveKey/Profile，由现有 gateway.Client.Do 适配。`Device.ExportedRoutes []netip.Prefix`（omitempty）记录最近生成并提供下载的 WG 路由，不代表客户端已安装。

- [x] **先写失败测试** `TestWireGuardCredentialLifecycle`、`TestWireGuardDownloadRace`、`TestDisableUserRevokesBothProtocols`：同账号分别签发且各自重复下载不换 key；同名不同来源隔离；无授权/停用拒绝；停用/删除/目录停用撤销两协议；单 WG 吊销保留 OpenVPN；站点切换受前置条件约束。
  ```go
  if ovpnID == wgID || wgID != downloadedAgain.DeviceID { t.Fatal("identity reuse boundary") }
  if oldWGPeerPresent || !validOpenVPNStillAllowed { t.Fatal("single protocol revoke") }
  if downloadReturned && authorizationChangedDuringPublish { t.Fatal("stale download") }
  ```
- [x] **观察失败：** `go test ./internal/credential ./internal/application ./internal/directory -run 'Test(WireGuard|DisableUserRevokesBothProtocols)' -count=1`。
- [x] **实现凭证状态机：** 事务预留 Pending 地址→网关生成 key→事务写公钥并激活→统一发布→再次核对身份/权限→生成下载。失败保留可重试身份且不返回可用配置；并发变更不能产生第二个有效 key。Reconcile 对不同协议分别确认吊销，再设置 Revoked；更换 key 前必须确认旧 peer 已移除，旧地址不能提前复用。最近导出路由记录不能引发无意义网络重启；计算差集识别新增未导出范围。
- [x] **验证：** `go test ./internal/credential ./internal/application ./internal/directory`，`go test -race ./internal/credential ./internal/application`；用例覆盖 RemoveKey 失败后重开、导出前撤权、配置生成失败不更新 ExportedRoutes。HTTP 交付无法证明客户端收到或导入，任何路径均不得显示“客户端已更新”。
- [x] **提交：** `feat: reuse account grants for WireGuard credentials`。

### Task 6：管理 API、权限、公开状态与审计

**Files:** 新增 `internal/admin/{wireguard,wireguard_test}.go`；修改 `internal/admin/{routes,access,sites,sessions,audit}.go` 及对应测试、`internal/admin/session_realms_test.go`、`cmd/openvpn-admin/main.go`。

**Interfaces:**

- `GET/PUT /api/wireguard` 返回/保存配置与发布状态，要求 ModuleWireGuard；`GET /api/wireguard/peers` 返回任务 3 的观测及必要用户名称，要求 ModuleSessions。
- `POST /api/me/wireguard/profile` 只导出当前用户 `.conf`；`DELETE /api/me/wireguard/profile` 只吊销当前用户 WG 凭证。现有 `/api/sites/{id}/profile` 根据站点协议下载/吊销，仍要求 ModuleSites。
- `GET /api/me` 增加 `WireGuard` 信息：Configured、CredentialState、RoutesNeedUpdate；已下载但新增路由未包含时 RoutesNeedUpdate=true，说明是“需要重新下载并导入”，不声称能检测实际导入。
- 以上私密下载均 POST+CSRF+no-store；响应文件名按协议固定扩展名，普通配置/状态只含公钥。Options 注入 WG 公开状态能力；站点模块只读自己站点观测，不因此开放全部用户 peer。

- [x] **先写失败测试** `TestWireGuardAccess`、`TestWireGuardProfileRealm`、`TestWireGuardStatusRedaction`：普通用户/无模块管理员拒绝管理接口；个人端超级管理员 token 也拒绝；模块撤回立即生效；普通管理员不能借凭证操作影响受保护管理员；请求伪造 userID/siteID 不得获取他人 key。
  ```go
  if personalAdminManagementResponse.Code != http.StatusForbidden { t.Fatal("realm bypass") }
  if strings.Contains(stateBody, privateKey) || strings.Contains(auditBody, privateKey) { t.Fatal("secret leak") }
  if profile.Header().Get("Cache-Control") != "no-store" { t.Fatal("cacheable profile") }
  ```
- [x] **观察失败：** `go test ./internal/admin -run 'TestWireGuard' -count=1`，预期新接口/权限尚不存在。
- [x] **实现接口和裁剪：** 显式添加路由→模块映射，复用现有角色保护、事务和中文错误呈现；审计记录配置变更、签发、下载、吊销、失败/确认结果，不写配置正文。WG 仅显示握手时间及收发累计量；网关不可达显示未知，不能包装成 OpenVPN 会话，也不提供会误导的“断开会话”按钮。
- [x] **验证：** `go test ./internal/admin`、`go test -race ./internal/admin`；检查既有 `/api/me/profile`、站点 `.ovpn`、登录端隔离及中文审计回归。
- [x] **提交：** `feat: expose protected WireGuard management and downloads`。

### Task 7：Ant Design 配置、站点和个人门户

**Files:** 新增 `web/src/wireguard.tsx`、`web/tests/wireguard.cjs`；修改 `web/src/access.ts`、`web/src/{navigation,main,portal,sites,users}.tsx`、必要的 `web/src/style.css`；扩展 `web/tests/{portal,sites}.cjs`。

**Interfaces:** 消费任务 6 的 API。网络配置新增“WireGuard配置”；站点表单新增协议字段；个人门户分别显示 OpenVPN 和 WireGuard 下载卡片，资源仍以名称展示。

- [x] **先写失败浏览器用例：** 在现有 fixture 模式加入 `wireguard.cjs`，检查有/无模块权限、WG-only、两协议同时启用、待发布/失败/未知、导出路由更新、站点协议切换及文件下载；不在浏览器 fixture 中控制真实 VPN。
  ```js
  assert.equal(wireGuardConfigVisibleForUnauthorizedAdmin, false);
  assert.equal(downloadedFilename.endsWith('.conf'), true);
  assert.equal(portalText.includes('公司 OpenVPN Connect 保持连接'), true);
  assert.equal(staleHandshakeText.includes('已离线'), false);
  ```
- [x] **观察失败：** 沿用浏览器测试所需 `NODE_PATH`、`CHROME_PATH`、`OPENVPN_TEST_URL` 环境运行 `node web/tests/wireguard.cjs`，预期缺少页面/下载入口；未准备浏览器依赖时先准备隔离测试站点，不使用用户生产账号。
- [x] **实现交互：** 表单说明 UDP 监听、公网端点、独立地址池和 MTU；不展示任意脚本/DNS 输入。下载卡片明确只连接家庭资源、配置含私钥、路由变化需重新导入；继续使用原本账号来源 Tab、两端登录和菜单风格。站点及运行监控标注协议、最近握手与流量，不按 peer 存在推断在线。销毁 key 的操作说明影响且需要明确操作确认。
- [x] **验证：** `npm --prefix web ci`、`npm --prefix web run build`，运行新增及受影响的 portal/sites 浏览器测试；检查窄屏、键盘操作、表单错误、权限动态撤回和普通用户不请求管理 API。
- [x] **提交：** `feat: add WireGuard configuration and personal access UI`。

### Task 8：真实 Linux 数据路径与 systemd 故障验收

**Files:** 新增 `internal/gateway/wireguard_linux_test.go`、`deploy/linux/tests/wireguard-systemd.py`、`docs/superpowers/specs/2026-11-13-wireguard-acceptance.md`；扩展现有 `internal/gateway/openvpn_linux_test.go` 共享测试辅助代码，修改 `deploy/linux/openvpn-gateway.service`。

**Interfaces:** 集成用例使用 `WIREGUARD_INTEGRATION=1` 显式开启，仅 Linux root/隔离 namespace 执行；systemd 脚本沿用 `site-systemd.py` 的专用 VM 主机名保护，并提供 `prepare`、`verify` 两个子命令供重启前后调用。

- [x] **先写失败流量测试：** `TestWireGuardOnlineRevocation`、`TestWireGuardMixedProtocols`、`TestWireGuardRecoveryLinux`。使用两用户、两站点和专用业务端点；每种协议组合建立持续双向 TCP/UDP 后撤去一个资源，记录网关确认时刻后的应用序号及超时，断言被撤资源阻断而另一授权资源仍持续可达。测试断言须来自真实应用报文，不只比对 nft 文本。
  ```go
  if revokedTCPAfterConfirm > 0 || revokedUDPAfterConfirm > 0 { t.Fatal("revocation leaked") }
  if remainingResourcePackets == 0 { t.Fatal("unrelated authorized traffic stopped") }
  if spoofPackets > 0 || fallbackWANPackets > 0 || siteInitiatedPackets > 0 { t.Fatal("boundary bypass") }
  ```
- [x] **观察并修复失败：** 在隔离 Linux 运行 `sudo unshare --mount --net env WIREGUARD_INTEGRATION=1 OPENVPN_INTEGRATION=1 go test -count=1 -v ./internal/gateway -run 'Test(WireGuard|SiteOpenVPNRevocation|OpenVPNOnlineRevocation)'`。实际 Linux 内核/wg/ip/nft/OpenVPN 版本和完整退出码留存；缺依赖或 skip 不能视为验收通过。
- [x] **覆盖攻击与异常路径：** 用户/站点伪造其他源、站点主动探测、网关本机访问、同/跨接口、站点接口消失、路由移除、宽泛 established 规则、流量卸载检查；持续流量下停用账号、吊销与换 key，旧 key 均不可恢复。grant-only 不重启已有隧道，公网发出的加密 WG 握手不被管理接口规则误阻断。
- [x] **真实 systemd：** 专用 VM 运行 `sudo python3 deploy/linux/tests/wireguard-systemd.py prepare`，记录 nft/peer/路由阶段故障和丢失响应后的安全状态；重启该 VM 后运行 `sudo python3 deploy/linux/tests/wireguard-systemd.py verify`。验证双接口启动默认拒绝、最新策略恢复、私钥不重生、旧 peer 不复活、WG-only 启动以及 OpenVPN 原有 systemd 回归。脚本不得在用户公网服务器上运行。
- [x] **全量检查：** `go test ./...`、`go vet ./...`、`go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`；相关有状态包 race，SQLite/PostgreSQL 契约，前端 ci/build 和受影响浏览器流程。安全用例失败继续修复，记录各次小步提交，不以 mock 代替真实验收。
- [x] **提交：** `test: verify WireGuard isolation revocation and boot recovery`；记录已通过与待实机项目。

### Task 9：部署文档、Windows/VyOS 命令与双 VPN 实机验收

**Files:** 新增 `docs/operations/wireguard.md`；更新 `docs/operations/deployment.md`、`docs/operations/site-windows-server.md`、`README.md`、`AGENTS.md`、首版/站点设计及任务 8 验收记录。

**Interfaces:** 沿用两个 Go 入口和现有 systemd/Unix Socket 路径。部署文档定义 `WG_ENDPOINT_HOST`、`WG_PORT`、`WG_POOL` 为部署者填写的参数，不能带未核实的生产默认值；Windows 隧道服务名固定为文档配置名 `home-site` 对应的 `WireGuardTunnel$home-site`。

- [x] **先准备可复核检查单：** 编译交付→Linux 依赖与 UDP 防火墙→管理端配置→家庭站点签发→Windows→VyOS→外部 Mac→维护/回退；缺部署条件的步骤标记“待部署后验收”。以下为实机必须满足的断言，不预先勾选：
  ```text
  公司 VPN：家庭隧道开启前/开启后/关闭后，既有公司业务与 DNS 均正常，未操作 Connect。
  家庭 VPN：外部网络可访问 192.168.10.10 和另一台已授权 LAN 设备；未授权地址不可达。
  Windows：重启后无人登录桌面，WireGuard 服务与转发恢复；旧 key/旧授权仍无效。
  ```
- [x] **编写可执行步骤：** Windows 官方客户端 `/installtunnelservice <配置路径>`、受限配置文件和服务检查；通过实际接口名/地址查询定位隧道与 LAN，不硬编码索引。配置 IPv4 转发、必要的本机防火墙及弱主机收发检查；解释本机目标与经 LAN 转发的差异，保留重连后的接口核验步骤，不全局关闭防火墙。
- [x] **提供 VyOS 命令和回退：** 先查看现有静态路由；`configure` → `set protocols static route <WG_POOL> next-hop 192.168.10.10` → `compare` → `commit` → `save`。回退仅删除本次新增下一跳，不删除其他路由；跨协议用户访问 WG 家庭站点时同步列出 OpenVPN 用户池的回程要求，解释同 LAN 回程和 VyOS 状态规则检查。
- [x] **补齐日常维护：** WG peer/握手/计数、路由及 nft 发布状态诊断；peer 没握手不直接判定服务故障。备份数据库和网关私钥目录需一致且受限；恢复先封锁再核对最新吊销和授权。升级/回退不覆盖当前 key 与授权；旧二进制不认识 WG 状态时禁止直接降级放行，先在屏障下清理 WG 并验证撤权。公开端点域名解析后不得进入 AllowedIPs，真实网段重叠明确记为限制。
- [x] **核对文档并提交：** 检查所有链接、参数和命令与实际代码一致；将 WireGuard 加入已实现范围的时机必须晚于任务 8 开发验收。提交 `docs: document WireGuard deployment and operations`；未部署仍可交付文档，但不能宣称实机验收完成。
- [ ] **部署后实机验收：** 在用户准备好外部网络及真实部署信息后，按上述检查单验证；公司 Connect 全程维持原连接。分别记录 Linux、Windows/VyOS、macOS 共存证据和限制，补交验收记录。用户未授权实际部署前不修改公网/家庭主机。

## 计划自检与完成定义

- 设计中的路由共存由任务 3/7/9覆盖；旧数据、账号、模块由任务 1/5/6覆盖；同/跨协议授权由任务 2/8覆盖；密钥及阶段恢复由任务 3/4/5/8覆盖；页面、维护及家庭拓扑由任务 7/9覆盖。
- 五类 Review Focus 均有对应测试或独立实机断言；任务间沿用同一组类型、方法和 API，现有 OpenVPN 默认入口保持兼容。
- 任务 1–8完成只能称“开发与隔离 Linux 验收完成”。Windows/VyOS 和 macOS 公司 VPN 共存必须按任务 9 留存实际证据，缺一项就列为待验收。
- 本轮不实现家庭分流 DNS、IPv6、重叠地址转换、多网关、高可用、设备登记或自研客户端。
