# OpenVPN 管理系统首版实施计划

> 按下列任务顺序执行。每项先写回归测试并观察预期失败，再实现并复跑对应命令。按项目 Git 约定获得授权后提交每项已验证的改动。

**目标**　管理员可以配置 OpenVPN、直接创建本地 VPN 账号、同步企业目录、签发和吊销设备证书，并按用户、部门和目录组控制在线设备可访问的 IPv4 资源。

**架构**　Go 后台以 SQLite 保存业务状态及待发布版本。独立网关进程通过本机 Unix Socket 接收结构化操作，管理一个 OpenVPN 实例及其专用 nftables 表。

**技术栈**　React、TypeScript、Vite、Go、SQLite、Linux systemd、OpenVPN Community Edition、nftables。

**设计**　[OpenVPN 管理系统首版设计](../specs/2026-11-13-openvpn-management-design.md)

## 约束与实施基线

- 单 Linux 网关和单实例。设备通过证书建立 IPv4 TUN 连接。资源粒度为 IPv4 或 CIDR，授权不区分端口及协议。
- 部门授权包含所有下级部门。用户、部门及目录组的有效授权取地址并集。没有授权的 VPN 流量默认拒绝。
- 网关确认策略版本前，管理员界面显示发布中或失败。网关确认生效后，既有连接的后续报文也按新规则检查。
- 企业目录是可选配置。本地 VPN 用户的创建、授权、发证及停用可在只部署本地账号的环境完成。
- LDAP 暂作首接目录基线，可用本地测试目录验证完整流程。若已有可用的飞书或企微测试组织且希望优先上线，替换任务 5 的适配器。统一目录模型和后续任务保持适用。
- 在隔离 Linux 虚机或 CI 环境固定 OpenVPN、nftables 与内核版本并记录。涉及权限的验证用专用网关和业务端点，测试结果包含版本和执行证据。

## 任务 1　验证并实现网关数据路径

**文件**　`go.mod`、`cmd/openvpn-gateway/main.go`、`internal/gateway/policy.go`、`internal/gateway/nftables.go`、`internal/gateway/openvpn.go`、`internal/gateway/source.go`、`internal/gateway/nftables_test.go`、`test/integration/gateway_test.go`、`deploy/linux/`。

**契约**　`gateway.Snapshot{Version uint64, Devices []gateway.DevicePolicy}`，其中 `DevicePolicy{TunnelIP netip.Addr, Destinations []netip.Prefix}`。`ApplyPolicy(ctx context.Context, snapshot Snapshot) (PolicyStatus, error)`，`PolicyStatus{Version uint64, Digest string, Isolated []netip.Addr}`。`ReadPolicy(ctx context.Context) (PolicyStatus, error)`。设备身份配置 `DeviceConfig{ID string, CommonName string, TunnelIP netip.Addr}`。

- [ ] `TestOnlineRevocation` 在 Linux 上创建两台 VPN 客户端和两个 IPv4 业务端点。建立持续的双向 TCP 和 UDP 流后，撤掉 A 对业务端点 X 的权限。以网关确认的版本作为采样界线，断言 X 的新报文无法通过，A 到 Y 的流量和 B 的访问继续。`TestTunnelSourceBinding` 验证设备只能使用分配给自身证书的隧道 IPv4。`TestBootPolicy` 验证有效策略未加载时业务流量被拦截。
- [ ] 先用实际 OpenVPN 证明证书到源地址的绑定。以唯一证书 CN、`ccd-exclusive` 和 `ifconfig-push` 分配固定地址，关闭客户端内部互转和 DCO。`learn-address` 在新增或更新时校验 CN 与 IPv4 是否匹配设备配置，删除操作允许清理。若目标构建不能可靠阻止地址冒用，先修正数据路径再继续。 [OpenVPN 地址校验与客户端专属配置](https://build.openvpn.net/man/openvpn-2.6/openvpn.8.html)
- [ ] `TestPolicyBatch` 验证非法 IPv4、重复设备地址、旧版本和同版本不同内容被拒绝，策略为空时仍默认拒绝，批次只修改本项目专用表。用固定 TUN 接口约束转发与本机访问，对两个方向检查当前授权。确保 VPN 转发路径没有 flowtable 快速转发，并验证外部 `established,related` 规则无法跳过专用检查。 [nftables 原子规则替换](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement) · [Linux flowtable 数据路径](https://docs.kernel.org/networking/nf_flowtable.html)
- [ ] 用同一事务写入规则、版本和内容摘要。保留独立的隔离状态供读取，并验证启动防火墙先于 OpenVPN 放行流量。运行 `go test ./internal/gateway` 和 `sudo env OPENVPN_INTEGRATION=1 go test -count=1 -v ./test/integration -run 'Test(OnlineRevocation|TunnelSourceBinding|BootPolicy)'`。只有实际执行过的集成用例才记录为通过。

## 任务 2　资源与权限计算

**文件**　`internal/policy/policy.go`、`internal/policy/policy_test.go`。

**契约**　`NormalizeResource(value string) (netip.Prefix, error)`，`BuildSnapshot(version uint64, state State) (gateway.Snapshot, error)`。`State` 由用户与设备状态、资源、授权和目录快照组成，授权主体为用户、部门或目录组，ID 按来源实例区分。

- [ ] `TestNormalizeResource` 覆盖 IPv4、含主机位的 CIDR、IPv6 和无效地址。`TestInheritedGrants` 验证父部门授权贯穿多层子部门、用户同时属于两个部门、跨目录同名主体互不影响。`TestOverlappingResources` 验证只撤销实际失去的地址，停用用户没有有效设备授权。`TestInvalidDepartmentTree` 验证循环与悬空父节点返回错误。
- [ ] `NormalizeResource` 将单地址映射到 `/32`，CIDR 使用掩码后的地址。`BuildSnapshot` 为启用用户的有效设备生成确定顺序的地址并集，消除重复和已被覆盖的前缀，按固定隧道 IP 关联策略。运行 `go test ./internal/policy`。

## 任务 3　持久化、发布及恢复

**文件**　`internal/store/migrations/001_initial.sql`、`internal/store/store.go`、`internal/store/store_test.go`、`internal/publish/publish.go`、`internal/publish/publish_test.go`、`internal/gateway/socket.go`。

**契约**　`CreateLocalUser(ctx context.Context, username, displayName string) (User, error)` 保存本地 VPN 用户，返回独立的内部用户 ID。`publish.Gateway` 提供任务 1 的 `ApplyPolicy`、`ReadPolicy` 以及 `Isolate(ctx context.Context, version uint64, ips []netip.Addr) (gateway.PolicyStatus, error)`。`PublishLatest(ctx context.Context) error` 串行发布 SQLite 中最新期望版本。

- [ ] `TestCreateLocalUser` 验证未配置目录时可以持久化本地用户，空账号名和重复本地账号名被拒绝。同名目录账号通过来源实例与外部 ID 独立存储。创建时记录审计，领证资格由管理员授予。

- [ ] `TestMutationAtomicity` 证明授权变更、策略版本及审计一起提交或回滚。`TestLostAck` 证明网关已应用但确认丢失时按版本和摘要恢复结果。`TestStaleVersion` 证明旧版本无法重新开放撤掉的权限。`TestFailedRevocation` 覆盖旧策略仍生效、受影响设备隔离成功及隔离失败告警三种结果。
- [ ] 保存每次变更的完整期望快照和状态。以最后确认的有效策略和最新期望快照的地址差异找出需要撤权的设备。提交结果不明时先读网关状态。失败后隔离受影响地址，隔离只在确认替代策略生效后释放。若确认隔离结果也失败，显示「撤权未生效」。权限发布与重试使用同一串行执行路径。
- [ ] Socket 接口只接受固定操作及限制大小的请求，使用系统账号和文件权限隔离。使用临时 SQLite 文件验证进程重启后恢复发布，运行 `go test ./internal/store ./internal/publish ./internal/gateway`。

## 任务 4　实例配置、设备签发与吊销

**文件**　`internal/instance/config.go`、`internal/instance/config_test.go`、`internal/credential/service.go`、`internal/credential/service_test.go`、`test/integration/credential_test.go`、`deploy/linux/`。

**契约**　`instance.Config{ListenIP netip.Addr, Port uint16, TunnelNetwork netip.Prefix, Routes []netip.Prefix, DNS []netip.Addr}`。`PublishConfig(ctx context.Context, config Config) error`。`Issue(ctx context.Context, userID, deviceName string) (Delivery, error)` 和 `Revoke(ctx context.Context, deviceID string) error`。`Delivery` 包含设备 ID、下载引用和有效期。

- [ ] `TestConfigRollback` 覆盖新配置无法启动、恢复上一版配置后吊销与授权继续有效。`TestConfigNetworkValidation` 覆盖业务路由与隧道网段重叠，以及含有效设备地址的网段迁移。首版拒绝改变仍有设备占用的隧道网段。`TestIssue` 覆盖领证资格、设备地址分配、临时材料过期和审计内容。
- [ ] 用受限字段生成配置，校验后部署并检测 OpenVPN 进程与管理接口。设备记录与地址分配在同一个数据库事务完成。凭证可下载前，确认设备的客户端专属配置和网关状态。安装受限权限的签发材料与撤销列表，配置提交失败可重试且不能回退证书撤销。
- [ ] `TestDeviceRevocation` 在 Linux 实测单设备撤权、会话断开与旧配置重连失败，验证同用户另一设备继续连接。凭证吊销按移除网关权限、发布撤销列表、移除客户端配置、断开会话的顺序重试。旧凭证和会话都失效后才允许地址再分配。运行 `go test ./internal/instance ./internal/credential` 和 `sudo env OPENVPN_INTEGRATION=1 go test -count=1 -v ./test/integration -run TestDeviceRevocation`。

## 任务 5　首接企业目录

**文件**　`internal/directory/directory.go`、`internal/directory/ldap.go`、`internal/directory/directory_test.go`、`test/integration/directory_test.go`。

**契约**　`Source.Fetch(ctx context.Context) (Snapshot, error)`。`Snapshot` 包含来源 ID、外部用户 ID、显式停用状态、部门父子关系、用户部门关系与组成员关系。读取错误或分页未完成时返回错误。目录同步服务使用任务 3 的事务保存完整快照并发布受影响策略。

- [ ] `TestDirectorySync` 覆盖分页读取中断、相同外部 ID 改名、部门调动、显式停用、用户暂时不可见和不同来源 ID 冲突。验证不完整快照不落库，人员消失进入待核查，显式停用或管理员确认离职走设备吊销流程。同步同名目录账号后，验证本地用户的 ID、状态、授权与设备均保持原值。
- [ ] LDAP 连接支持普通 LDAP、StartTLS 与 LDAPS；TLS 模式校验证书，StartTLS 失败不降级，普通模式显示明文传输提示。通过部署配置映射稳定 ID、部门层级、组与停用状态，在本地测试目录用固定样本验证。首次成功同步后可按目录组或部门授权。按目录来源串行应用快照。运行 `go test ./internal/directory` 和配置测试目录后的 `go test -count=1 -v ./test/integration -run TestDirectorySync`。

## 任务 6　管理界面与端到端验收

**文件**　`cmd/openvpn-admin/main.go`、`internal/admin/routes.go`、`internal/admin/routes_test.go`、`web/package.json`、`web/package-lock.json`、`web/vite.config.ts`、`web/src/`、`deploy/linux/`、`README.md`、`.gitignore`。

**契约**　React 管理端通过同源 `/api/` 提供 OpenVPN 配置发布、本地账号创建与停用、目录同步、资源和授权、设备签发与吊销、策略状态与审计操作。账号列表标注本地或目录来源。资源、主体与设备使用稳定 ID。Go API 负责变更与敏感下载的会话校验，并校验变更请求的 CSRF 令牌。

- [ ] `TestAdminAccess` 验证未登录不能读取凭证、无效 CSRF 不能修改授权、过期下载不可用。`TestRevocationStatus` 验证页面准确显示发布中、已生效、隔离及撤权未生效。`TestCredentialDownload` 验证实际下载记录审计且响应禁止缓存。
- [ ] 在 `web/` 实现 React 页面。开发环境通过 Vite 代理 `/api/`，生产环境由 Go 进程提供 `web/dist` 的静态产物及同源 API。提交 npm 锁文件并忽略 `web/node_modules/` 和 `web/dist/`。部署说明写明前端构建、管理员初始化、TLS、系统账号、回程路由、目录字段映射和测试命令。确认日志及数据库审计没有私钥或交付令牌。
- [ ] 运行 `npm --prefix web ci` 和 `npm --prefix web run build`，验证 TypeScript 检查和生产构建，并在浏览器验证登录、本地账号开户、资源授权、下载和撤权状态。
- [ ] 执行 `go test ./...`、`go vet ./...` 和 `go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`。在目标 Linux 运行全部集成用例。先在无目录配置的环境从管理界面创建本地账号、授予领证和资源权限、签发凭证并连接 VPN。停用本地账号后验证全部设备失去访问且无法重连。再单独走目录同步、授权、领证、在线撤权和设备吊销流程，留存各步结果与发布版本。

## 评审重点

- 既有 TCP／UDP 流量和回包必须使用最新授权，见任务 1。
- 未经证书绑定的隧道源地址不得获得其他设备权限，见任务 1。
- 网关先成功、后台后超时，重试或重启不得降级到旧版本，见任务 3。
- 配置回滚和地址再分配不得恢复旧凭证的访问，见任务 4。
- 目录读取失败与可见范围变化不得误判离职，见任务 5。


## 已实施扩展：管理员分级与模块权限（2026-11-13）

- [x] domain 定义模块能力、超级管理员和受保护账号规则；application 负责角色、启停和模块授权的事务，SQLite／PostgreSQL 持久化。
- [x] 一次性迁移现有本地 `admin`，保留密码和 VPN 权限；其他历史管理员清空模块授权，重启不重复迁移。
- [x] 接口按模块默认拒绝，管理状态和用户详情按权限裁剪，防止账号操作、LDAP 认证配置成为越权途径。
- [x] 页面显示三类角色，超级管理员操作普通管理员升降级和模块分配；普通管理员按权限显示菜单和按钮。
- [x] 验证旧会话即时撤权、禁止越权升降级／授权／重置管理员密码／删除管理员、最后超级管理员保护及数据库存储。浏览器验收结果见[权限验收记录](../specs/2026-11-13-admin-access-acceptance.md)。
