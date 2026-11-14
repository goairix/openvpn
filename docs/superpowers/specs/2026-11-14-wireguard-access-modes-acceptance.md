# 通用接入节点与双模式验收记录

> 历史设计与验证记录。部署操作以[当前运维手册](../../operations/deployment.md)为准；文中网络示例已通用化，不代表实际部署信息。

日期：2026-11-14。对应[设计](2026-11-14-wireguard-access-modes-design.md)、[实施计划](../plans/2026-11-14-wireguard-access-modes.md)与[部署说明](../../operations/wireguard.md)。

## 已执行

- Go 1.26.10 显式路径运行 `go test ./...`、`go vet ./...`、两个入口 `go build`；未修改全局工具链。
- domain/application/credential 测试：旧模式兼容、幂等迁移、地址预约与耗尽、非法资源/用户池目标拒绝、轮换地址不变、删除发布确认失败保留预约、权限与 token 隔离。
- SQLite 和独立 PostgreSQL 16 空测试库仓储测试；8 个并发节点创建的地址与部署标识互不重复。整套 PostgreSQL 测试修正了新用例对前序测试管理员账号的依赖。
- application、credential、publish、runtime/gateway、runtime/wireguard 的 race 测试通过。
- 前端 `npm ci`、`npm run build`；浏览器 sites、wireguard、portal 脚本通过，覆盖新建模式、只读节点资源地址、下载文件名、模块限制和个人资源详情。构建仍有已有的 bundle 大小提示。
- PowerShell 在隔离 Linux 容器运行 Windows cmdlet 模拟：内网接口定位/恢复、隧道模式零转发改动、两个标识的包文件名、重复安装、安装中断重试、停止/外来身份拒绝、旧名称同凭证冲突、卸载与重复卸载保护；无默认业务防火墙规则。

## 真实 Linux 网络验证

使用本次创建的可丢弃特权容器和独立网络命名空间，未接触生产网关或 macOS VPN。安装实际 OpenVPN、WireGuard、iproute2、nftables，编译测试二进制后执行：

```sh
unshare -n sh -c 'ip link set lo up; WIREGUARD_INTEGRATION=1 OPENVPN_INTEGRATION=1 GATEWAY_TEST_BINARY=/tmp/gateway /tmp/gateway.test -test.v'
unshare -n sh -c 'ip link set lo up; WIREGUARD_INTEGRATION=1 /tmp/wireguard.test -test.v'
```

网关全部用例通过；runtime 首次发现节点 ID 错用了 `dev-*` 密钥文件名校验，补充 `TestDedicatedNodeRoleValidation` 复现并修复后，runtime 真实 Linux 全部用例通过，无相关 SKIP。

`TestWireGuardTunnelNodeRevocation` 的 WireGuard 和 OpenVPN 两条路径均通过：两个用户、一个隧道地址节点和一个内网节点，授权 TCP/UDP 可达；版本 2 确认后既有连接后续报文阻断，另一授权继续可达；用户互访、节点主动访问、源冒用和失效节点泄漏被拒绝。既有 LAN 同/跨协议、路由/NAT 撤权回归也通过。

## systemd 恢复与故障

使用既有测试镜像的新 QCOW2 覆盖层，独立 QEMU VM `openvpn-systemd-test`，仅更新测试机二进制。运行 `deploy/linux/tests/wireguard-systemd.py prepare`，通过：

- 同时存在内网节点和隧道地址节点；peer、路由、nftables、屏障释放故障均保持两协议阻断，同版本重试恢复。
- 丢弃发布响应后的确认恢复、节点密钥轮换及固定地址保持。
- 删除失败后网关进程重启，再次删除完成；确认丢失期间地址保留另由 credential 单测直接断言。
- 独立 systemd 服务证明 WireGuard-only 启动/重启不依赖 OpenVPN 配置。
- 后台停止后重启网关先默认拒绝。

真实 VM 重启后运行 `verify` 通过：启动前默认拒绝、服务恢复、两种节点策略/路由、公钥持久化、撤销密钥未复活，以及节点固定地址、部署标识和显式访问模式读回。OpenVPN 服务保持 active。

## 待实机验证

- 新包在真实 Windows Server 上两种模式的安装、服务启动、接口重建、无人登录重启、卸载恢复和目标服务连通。
- 实际 LAN 路由器（含 VyOS）回程、其他内网设备防火墙，以及外网 macOS 保持既有 OpenVPN Connect 时的既有业务/DNS 与节点访问。
- 历史 Windows LAN 地址 RDP 成功只作为旧行为现场证据，不替代本次新包或隧道地址模式验收。没有重启或重新配置生产客户端、节点或网关。

## 最终审查与回归

- 节点列表布局整理后执行 `npm ci`、前端构建和 sites/wireguard 浏览器回归；1440、1024、390 像素宽度检查无整页横向溢出、地址不拆行、仅一处刷新。覆盖“更多”菜单的 Windows 部署包、吊销取消/确认和删除失败重试；截图人工检查桌面与窄屏布局。测试使用模拟接口，未操作生产节点。

- 独立审查未发现明确的授权绕过或地址提前释放问题。发现删除清理失败后节点从列表消失，现保留“删除待清理”状态和“重试删除”入口；后端与浏览器测试先复现，再验证失败、刷新、重试成功的完整流程。
- Windows 下载弹窗原先仍提示已移除的 `site.ps1`，会阻断安装操作，按重要问题修正为 `install.ps1`，并按两种模式分别说明安装内容。浏览器回归通过。
- 补充两个独立 Service 共用仓储和密钥运行时的并发下载测试，验证仅存在一个有效节点身份，地址仍为预约地址；竞态检查通过。
- 修复后重新通过 Go 全量测试、vet、两个入口构建、credential/admin 竞态测试、前端构建及 sites/wireguard 浏览器回归。
- 审计展示补充回归：`node.migrate` 显示“升级接入节点配置”，`node.address.release` 显示“释放节点隧道地址”，后者优先显示节点名称（含已删除节点）；名称缺失时显示“节点（名称未留存）”。原始事件保留，新增测试先复现未知事件再验证中文展示及名称回退。没有承诺同一 Windows 主机任意重叠网段的多隧道部署。

## 实现判断

保留内部 Site/API 标识，界面称“接入节点”，避免破坏已有调用；旧模式为空时按内网方式迁移。启动的一次性 NodeVersion 迁移也刷新没有节点的旧策略，使新增的授权路由元数据使用新版本，不发生同版本摘要冲突。旧服务及手工任务不自动删除；停止的旧同凭证服务需迁移时人工检查，避免后来重复启动。
