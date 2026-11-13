# 远端站点接入实施计划

> 执行方式：在当前任务内使用 executing-plans 技能逐项实现、检查并小步提交。本计划已获用户批准；开发和隔离验证结果见[验收记录](../specs/2026-11-13-site-access-acceptance.md)，家庭实机验收待部署后进行。不启用额外子代理。

**目标：** 外部用户通过公网 OpenVPN，按资源授权访问由家庭 Windows Server 2025 承载的 `192.168.10.0/24`。

**架构：** 复用单公网实例、PKI、仓储与策略发布机制；站点具有独立身份和承载前缀，用户与站点流量在 Linux 内核接受 nftables 检查。Windows 开启路由，VyOS 配置回程；不使用 OpenVPN 内部 client-to-client 绕过权限检查。

**技术栈：** Go、SQLite/PostgreSQL、OpenVPN Community 2.6、nftables、React/Ant Design、Windows Server 2025、VyOS。

**设计依据：** [站点接入设计](../specs/2026-11-13-site-access-design.md)。

## 全局约束

- 不改变普通账号单一隧道源地址约束；站点仅能使用分配的隧道地址和其承载前缀。
- 站点资源仍需用户/部门/目录组授权；站点不自动获得主动访问其他用户或站点的权限。
- TLS/PKI 和私钥处理沿用现有边界，私钥不得进入审计或普通状态响应。
- 撤权在新策略确认后对已有 TCP/UDP 生效；回滚不得恢复已撤权限。
- 旧 SQLite/PostgreSQL 状态兼容；不自动移动现有资源到家庭站点。
- 外部来源不固定；首轮不自动映射重叠地址，不承诺任意同网段环境可直连。
- Windows/VyOS 不远程自动配置；先给出可审阅命令和维护入口，再由用户配合实机验证。

## 重点风险

1. 同接口转发不能被旧的 tun→tun 拒绝规则全部挡住，也不能因为删除此规则而开放所有客户端互访。
2. learn-address 对主机与 CIDR 的回调语义、iroute 的来源归属必须通过真实 OpenVPN 证明；防止站点盗用普通用户地址。
3. 站点离线和路由失效后，家庭网段不能沿公网默认路由泄漏；站点自身不能收到其 LAN 的反向推送路由。
4. 站点变更涉及多个文件与规则；失败和重启需保持可重试、默认拒绝，并保留最新吊销状态。
5. Windows 本机目标与 LAN 后方目标路径不同；同 LAN 的 Windows→设备→VyOS→Windows 回程可能被 VyOS 状态规则拦截。

## 任务 1：域模型、资源归属和仓储兼容

**文件：** 新增 `internal/domain/site.go`、`internal/application/sites.go`、`internal/application/sites_test.go`；修改 `internal/domain/state.go`、模块权限定义、`internal/store/repository_test.go`、`internal/policy/policy.go` 与对应测试。

- [x] 定义 Site：ID、名称、启用/删除标记、承载 IPv4 前缀、独立凭证引用和固定隧道地址；生命周期明确区分待发证、有效、待吊销和已吊销。资源到站点通过独立映射关联，缺省为公网网关可达，避免改写既有多地址序列化结构。
- [x] 用例沿用 Service.Update 事务：CreateSite、UpdateSite、DisableSite、DeleteSite；授权、期望策略与审计同时提交。地址分配复用并扩展现有分配器，账号与站点共用互斥地址池。
- [x] 先写失败测试：站点前缀重叠、占用隧道网段、资源不属于站点、一个资源跨站点、删除被引用站点、停用后权限消失、地址池冲突。
- [x] 实现最小逻辑，不要求站点是本地用户，不引入站点登录密码。
- [x] 在 SQLite 与专用 PostgreSQL 库执行仓储往返与事务检查，验证共用地址池及凭证复用，运行相关 race；加载旧状态后原授权结果不变。
- [x] 检查通过后提交模型与仓储改动。

## 任务 2：站点凭证、路由与来源绑定

**文件：** `internal/credential/pki.go`、新增 `internal/credential/sites.go`；`internal/gateway/source.go`、`internal/gateway/openvpn.go`；`internal/runtime/vpn/runtime.go`、新增 `internal/runtime/vpn/sites.go`；`internal/instance/config.go` 及对应测试。

- [x] 将站点凭证命名与普通用户凭证区分；下载、重置、吊销复用现有证书存储与 CRL，校验服务端传入的站点身份和网段。
- [x] 为站点 CCD 写固定地址与 iroute；主配置写对应 route，客户端推送不回送本站 LAN 前缀。生成账号配置行为保持原样。
- [x] 扩展 learn-address 校验，只接受站点绑定前缀及其地址；普通用户仍只允许固定 IP。校验回调 CIDR 必须精确匹配允许前缀，不能据重叠关系允许更大范围。
- [x] 测试失效证书、错误 CN、目录路径、前缀越界、重复地址及已有账号证书兼容。服务重启重新打开 PKI 不生成新 CA。
- [x] 配置文件和路由候选以可回滚方式应用；不在此任务开放站点转发。提交检查通过的配置/凭证能力。

## 任务 3：内核权限路径与隔离 Linux 验证

**文件：** `internal/gateway/nftables.go`、`internal/gateway/policy.go`、策略快照校验；`internal/gateway/nftables_test.go`、`internal/gateway/openvpn_linux_test.go`；新增 `internal/gateway/sites_linux_test.go`。

- [x] 快照包含站点路由身份与资源归属，纳入版本摘要、非法前缀检查及旧版本拒绝。
- [x] 精确处理 tun→tun 的用户到站点流量；回包检查连接方向、原用户和当前资源集合。保持其他客户端互访、网关本机访问和站点主动访问默认拒绝。
- [x] 公网 NAT 仅用于原本直接可达资源，站点流量不误 masquerade；停用、隔离和离线优先拒绝。
- [x] 先运行规则单测，再在隔离 Linux 中搭建公网服务、两个用户、两个站点和站点后业务端点，使用真实 OpenVPN 建连。
- [x] 验证合法访问、无权限拒绝、来源冒用拒绝、CIDR 回调、站点自身推送排除、离线无默认路由泄漏。
- [x] 用持续 TCP/UDP 流验证撤一个资源不影响另一个资源；双向数据必须在网关确认新策略后被阻断。
- [x] 任一安全用例不通过则继续修复，不通过隐藏页面或标记实验性来绕过验收。通过后提交数据路径。

## 任务 4：发布、停用、吊销与故障恢复

**文件：** `internal/publish/publish.go`、`internal/publish/publish_test.go`、`internal/admin/routes.go` 的 Reconcile；新增 `internal/application/sites_lifecycle_test.go`、runtime 站点生命周期测试。

- [x] 按设计串行协调期望状态、隔离、CCD/路由、证书与 nftables；用户权限发布与站点发布共用互斥边界。
- [x] 减少网段/停用先阻断，再处理路由与断连；失败报告未完成，重试幂等。重置证书时不允许新旧身份同时有效。
- [x] 测试丢失响应、写文件失败、OpenVPN 重启失败、撤权发布失败、旧版本重试、后台/网关重启及中途终止。
- [x] 更新实际连接状态与发布状态，离线不等同于已吊销；恢复不会复活旧资源授权或证书。
- [x] 执行相关 race 和隔离 Linux 恢复用例后提交。

## 任务 5：管理接口和页面

**文件：** 新增 `internal/admin/sites.go`、`internal/admin/sites_test.go`、`web/src/sites.tsx`、`web/tests/sites.cjs`；修改 `internal/admin/access.go`、`internal/admin/audit.go`、`web/src/access.ts`、`web/src/navigation.tsx`、`web/src/main.tsx`、资源表单与详情。

- [x] 映射站点模块权限；测试普通用户与未授权管理员无法读取/修改站点、下载私钥或绕过资源权限。
- [x] 新增站点列表/表单、网段、在线连接与发布状态、启停、配置下载、证书重置和吊销操作，破坏性动作明确影响范围。
- [x] 资源表单选择公网网关或站点，显示归属；普通个人门户继续显示资源名称及既有下载入口。
- [x] 中文审计覆盖站点修改/凭证操作，不输出密钥；网页“在线”不宣称所有资源可达。
- [x] 浏览器验证权限、表单校验、失败恢复、移动端和既有门户流程；运行 npm ci/build 后提交。

## 任务 6：Windows Server 与 VyOS 接入交付

**文件：** 新增 `docs/operations/site-windows-server.md`、`docs/superpowers/specs/2026-11-13-site-access-acceptance.md`；更新部署手册、首版设计和 README。

- [x] 提供 Windows Server 2025 客户端安装、独立配置、服务开机启动、固定 LAN IP、接口路由、Windows 防火墙和检查步骤；以实际安装版本确定驱动及服务名称，不硬编码未知接口索引。
- [x] 生成 VyOS 回程命令：实际 VPN 地址池经 `192.168.10.10`；包含现有路由核查、compare、commit/save 与仅删除新增下一跳的回退步骤。
- [ ] 验证 Windows `192.168.10.10` 本机服务，以及另一个 LAN 设备；检查 VyOS 同接口回程、防火墙和 Windows 重启后恢复。由用户提供实际部署条件，不能假装远程执行成功。
- [ ] 测试不同外部网络与已知重叠网络，文档明确重叠限制及诊断；不承诺无条件“有网就能访问”。
- [x] 执行 Go 全量 test/vet/build、相关 race、前端 ci/build 与 Linux 权限回归，记录实测版本和证据。
- [x] 小步提交文档与最终修正。Windows 实机未完成时将其明确列为待验收，不能将整体任务宣称完成。
