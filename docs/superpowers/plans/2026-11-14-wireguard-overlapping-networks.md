# WireGuard 可选内网映射实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** 允许专用 WireGuard 节点使用重叠真实内网，通过独立访问网段授权；映射节点端口由管理员在配置范围内填写。

**Architecture:** 原用户和直连节点保留共享 WireGuard 接口，映射节点使用独立 namespace、WireGuard 接口和 UDP 端口。节点 namespace 执行地址转换，主命名空间保持双向逐包授权；复用现有 domain 仓储、发布屏障和凭证生命周期。

**Tech Stack:** Go、SQLite/PostgreSQL、Linux network namespace、WireGuard、nftables、React/Ant Design。

**Spec:** [设计与验收边界](../specs/2026-11-14-wireguard-overlapping-networks-design.md)。状态：已实施；产品代码、隔离 Linux 和 systemd 验收完成。实际证据及未验收范围见[验证记录](../../operations/wireguard-overlap-validation.md)。

## Global Constraints

- 映射默认关闭，只适用于 WireGuard 内网模式。原账号、资源 ID、授权、个人密钥及未切换节点配置不变。
- 配置推荐范围为 UDP **52000–52199**，含首尾，共 200 个；页面从后端读范围，不能写死两份校验规则。
- 节点端口由管理员填写，必须为范围内整数；事务内排除其他节点预约及平台现有 UDP 服务端口。停用、轮换不释放，删除清理确认后才释放。
- 普通用户电脑不可成为目标；跨节点、节点主动访问、源冒用和撤权后既有连接默认拒绝。
- 不修改公司 VPN、用户本地路由或生产部署；网络验收使用隔离 Linux。Windows/macOS 实测单独记录。
- Go 使用 `env GOTOOLCHAIN=local /Users/dysodeng/go/go1.26.10/bin/go`，不更改全局工具链。每项验证通过后小步提交。

## Review Focus

- 两个管理员并发使用同一端口：SQLite 和 PostgreSQL 均只允许一笔预约成功（任务 2）。
- 已删除但清理失败的节点：保留端口及访问前缀，不被新节点复用（任务 2、4）。
- 不同节点转换后五元组完全相同：conntrack 隔离，回复不会串到另一节点（任务 1、4）。
- 旧数据缺少新字段：默认范围不触发监听或同版本摘要变化，旧凭证和授权完整保留（任务 2、6）。
- 外部程序抢占已预约端口：发布失败并保持封锁，不终止外部进程或偷偷换端口（任务 4）。

## 任务 1：隔离 Linux 数据路径验证

**文件：** 新建 `deploy/linux/tests/wireguard-overlap.py`；记录结果到 `docs/operations/wireguard-overlap-validation.md`。

**接口：** 测试脚本仅创建带专用前缀的 namespace/interface；退出清理自己的对象。产出实际拓扑、命令、内核/nft/WireGuard 版本和验收结果，供任务 4 固化运行时行为。

- [x] 创建两个相同真实网段、相同目标 IP 的 WireGuard 节点和一个原直连节点，使用 52000、52001 监听端口；未配置隔离映射时确认重叠测试不能通过。
- [x] 用 namespace、veth、前缀 DNAT 验证同一客户端同源端口同时访问两个节点的 TCP/UDP，分别返回不同固定内容；读取实际路由与 AllowedIPs，确认根命名空间不承载重叠真实前缀。
- [x] 验证 WireGuard socket 留在创建命名空间；明确内部 veth 地址方案及主机路由、节点真实网段冲突检查规则，将实际验证的方案补入设计再推进任务 2。不得借用 VPN 身份地址。
- [x] 验证双向撤权后旧 TCP/UDP 不再通过、另一授权保持；验证用户伪造路由、节点主动发包、源冒用均被拒绝。
- [x] 在隔离 Linux 执行 `python3 deploy/linux/tests/wireguard-overlap.py`，要求以上断言全部通过；记录尚未完成的 Windows 实机验证，提交脚本与证据。

## 任务 2：映射模型与端口事务预约

**文件：** `internal/domain/site.go`、`internal/domain/wireguard.go`、`internal/application/sites.go`、`internal/application/wireguard.go`、`internal/store/` 现有事务测试及对应包测试。

**接口：** 增加 `UDPPortRange{Start, End uint16}`、`WireGuardConfig.MappingPorts *UDPPortRange`；nil 的有效范围为 52000–52199。增加 `PrefixMapping{Real, Access netip.Prefix}`、`Site.Mappings []PrefixMapping`、`Site.MappingPort uint16`；空映射保持旧语义。`Site.AccessPrefix(real netip.Prefix) (netip.Prefix, error)` 负责保留主机偏移的转换。现有 `SaveSite`、`SaveWireGuard` 签名不变。

- [x] 先添加失败测试：52000、52199 成功；51999、52200、缺省节点端口拒绝；同节点原端口可保存，其他节点端口重复拒绝。负数、小数和大于 65535 在 API 解码边界拒绝。
- [x] 添加 SQLite/PostgreSQL 并发事务争用 52000 测试，断言只有一个节点保存成功；包含停用、删除待清理、范围缩小及主 WireGuard/OpenVPN UDP 端口冲突。
- [x] 实现事务校验及持久化，不信任前端传入的占用判断。映射一一覆盖真实前缀且长度相等；访问前缀全局唯一，只有映射节点真实前缀可跨节点重叠。
- [x] 测试旧状态缺字段读取后账号、授权、密钥和已发布摘要保持不变；默认范围使用有效值读取，不能隐式改写旧快照。如需要策略元数据迁移，使用一次性新版本迁移。
- [x] 运行 domain/application/store 测试及涉及并发的 race 测试，实际启动测试 PostgreSQL 执行对应集成用例后提交。

## 任务 3：策略转换与网关授权

**文件：** `internal/policy/policy.go`、`internal/domain/site.go`、`internal/domain/wireguard.go`、`internal/gateway/nftables.go`、`internal/gateway/wireguard_policy.go` 及对应测试。

**接口：** `SitePolicy` 和节点 `WireGuardPeer` 携带 `Mappings`、`MappingPort` 及稳定部署标识。`SitePolicy.Destinations()` 对映射节点返回访问前缀；`policy.UserDestinations` 在按资源关联节点转换后再合并授权，保持已有入口签名。

- [x] 先写失败测试：两个节点真实资源均为 192.168.10.10/32，授权分别转换为 172.22.102.10/32、172.22.103.10/32；/25 子资源不扩大为 /24。未关联该节点的资源不得套用映射。
- [x] 编译快照只将映射 peer 放到独立运行时，不把真实重叠前缀加入共享 WireGuard AllowedIPs。保持 OpenVPN 用户访问映射资源及原直连资源的授权语义。
- [x] 扩展授权与发布屏障到托管 veth；检查节点接口归属和用户源地址，正向/回包均按当前授权检查。禁止通用放行、全局 SNAT 或 established 规则绕过节点规则。
- [x] 覆盖只有 A 授权却走 B、节点间流量、普通用户作为目标等失败测试；运行 policy/gateway/domain 测试后提交。

## 任务 4：运行时隔离、发布与清理

**文件：** 新建 `internal/runtime/wireguard/mapped_nodes.go` 与测试；修改 `internal/runtime/wireguard/runtime.go`、`internal/runtime/gateway/coordinator.go`、`internal/credential/sites.go` 及测试。

**接口：** 保留 Runtime 的 `Apply`/`Verify` 和协调器 `Prepare`/`Complete` 契约，将映射节点对象纳入同一快照验证。现有 `ReleaseDeletedSiteAddress` 在确认清理后同时释放端口预约；关闭映射但保留节点时不提前回收预约。

- [x] 添加 Linux/systemd 故障验证：namespace 身份不符或含外部接口时拒绝清理，端口被占、移动接口失败时保持封锁，NAT/路由漂移读回失败，以及发布响应丢失后的幂等恢复。
- [x] 实现任务 1 验证的数据路径，使用结构化进程参数和确定的所有权标识；启动封锁持久化及遗留对象，恢复/重试幂等。聚合各节点握手与流量状态。
- [x] 清理映射变化的本节点 conntrack，不清空其他节点；删除确认必须包含 peer、NAT、路由、namespace 和 UDP socket。失败保留预约；重启继续清理。
- [x] 通过真实隔离 Linux 重跑任务 1 的并发 TCP/UDP 和在线撤权用例，增加外部进程占用 52000 的测试；确认进程未被终止、未监听范围外端口。
- [x] 运行 runtime/gateway/credential 测试和并发 race 测试后提交。

## 任务 5：配置导出、API 与管理页面

**文件：** `internal/credential/wireguard.go`、`internal/runtime/wireguard/profile.go`、`internal/admin/sites.go`、`internal/admin/wireguard.go`、`internal/admin/audit.go`、`web/src/sites.tsx`、`web/src/wireguard.tsx`、资源/个人资源类型与视图及对应测试。

**接口：** WireGuard 配置响应提供有效端口范围；节点模块响应提供范围及最少端口占用信息。沿用节点保存接口提交 `Mappings` 和 `MappingPort`，服务端保留模块权限检查，不暴露其他模块配置。

- [x] 添加 API/浏览器失败测试：WireGuard+内网方式才显示映射和端口字段，表单显示“允许范围：52000–52199”；范围来自响应，超界/小数/重复端口拒绝，同节点原值允许。
- [x] 实现映射配置与范围输入，清楚提示现有节点切换需停用并吊销凭证；服务端冲突错误回显到端口字段。仅节点权限的管理员能操作而不能读取私钥。
- [x] 节点导出 Endpoint 使用自身预约端口，普通节点和个人配置继续使用原主端口；个人资源显示实际访问地址并提示路由更新。保留现有 Windows 部署标识及服务归属检查。
- [x] 对映射和端口变更记录中文审计，审计不记录密钥；测试资源 ID/授权不变，个人凭证不轮换，旧配置不能越权访问其他同网段节点。
- [x] 运行受影响 Go 测试、`npm --prefix web ci`、`npm --prefix web run build` 和 sites/wireguard 浏览器用例，确认实际表单流程后提交。

## 任务 6：升级、部署说明与最终验收

**文件：** `docs/operations/wireguard.md`、相关部署/升级文档、`docs/operations/wireguard-overlap-validation.md`、`deploy/linux/tests/wireguard-systemd.py`、`AGENTS.md` 和首版设计中的拓扑约束。

- [x] 补充安全组和主机防火墙放行 UDP 52000–52199、范围调整及端口冲突处理；说明实际监听仅来自已配置节点，放行范围本身不会创建监听器。保留原主端口。
- [x] 补充旧版备份/升级/回退和单节点维护窗口切换步骤；明确只有主动启用映射的节点需要新 Endpoint 和客户端路由，原回程路由/节点转发仍然必要。
- [x] 用 SQLite 旧版隔离 VM 副本核对原账号、授权、节点字段和密钥；SQLite/PostgreSQL 验证旧 JSON 数据兼容及不隐式改写，实际 PostgreSQL 验证端口并发预约。systemd 验证创建中断后的服务重启、删除待清理时硬断电、启动默认拒绝及重新恢复。
- [x] 运行 Go 全量 test/vet/build、受影响并发包 race、前端构建/浏览器、隔离 Linux 测试。记录确实执行的命令和结果；Windows/macOS 未实测则明确列为待验收。
- [x] 核对所有设计验收条件、文档链接及升级兼容边界，提交。推送和生产部署按用户另行授权执行。

## 实施调整与剩余实机验收

- 任务 2、3 共用模型与策略转换，合并为一次提交；最终审查发现的 namespace 创建中断恢复及公网端点重叠校验分别通过回归测试后修复。namespace 名称增加持久化随机归属标识。
- PostgreSQL 使用专用空测试库和旧格式 JSON；未接触用户生产数据库。测试套件要求空库，重复使用有残留的库曾导致用户计数断言失败，换新库全量重跑通过。
- [ ] Windows 节点与 macOS 官方客户端的映射模式端到端实机验收；本轮未操作用户公司 VPN。
- [ ] 生产部署、安全组放行及真实目标系统/防火墙联调。200 是可配置端口数量，不是已压测的并发节点容量。
