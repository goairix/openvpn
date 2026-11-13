# 远端站点接入验收记录

日期：2026-11-13。对应[站点设计](2026-11-13-site-access-design.md)及[实施计划](../plans/2026-11-13-site-access.md)。

## 交付范围

- 新增独立站点身份、站点专用证书与共享隧道地址池；站点不属于平台登录用户。
- 资源关联一个站点，IPv4 地址/CIDR 必须完整属于该站点；站点之间、站点与地址池之间不得重叠。公网网关资源与站点前缀也不能重叠，以免绕过归属检查。
- CCD 固定 IP + `iroute`、主配置 `route` 和用户路由推送；站点配置带 `route-nopull`，不接收自身 LAN 的反向路由。
- nftables 对同 TUN 转发进行用户授权与返回方向检查；非 TUN 出口禁止站点资源流量，站点主动访问用户或其他站点默认拒绝。
- 管理接口和“网络配置 → 站点接入”页面，包括创建/编辑/启停/删除、连接状态、凭证下载和吊销。凭证重置采用“吊销 → 重新下载”，旧凭证不可复用。
- “资源授权”选择所属站点；站点管理权限独立，资源管理员只能读取站点名称。中文审计记录站点变更和下载，不保存私钥。

## 已执行的自动检查

| 范围 | 结果 |
|---|---|
| Go 全量 | `go test ./...`、`go vet ./...`、两个命令入口 build 通过 |
| 并发 | admin、application、credential、gateway、runtime/vpn、publish 的 race 检查通过 |
| 数据库 | SQLite 和独立 PostgreSQL 16 数据库仓储契约通过；站点与资源归属往返、事务边界与旧数据兼容 |
| 边界与生命周期 | 前缀重叠、隧道冲突、资源越界、删除依赖、停用、凭证复用/吊销后换新、模块权限测试通过 |
| 文件与重试 | 标记文件写入失败、服务重启失败后保持暂停；网关重新打开状态后重试成功；相同站点发布幂等 |
| 前端 | `npm --prefix web ci`、`npm --prefix web run build` 通过；保留已有 Vite 大包提示 |
| 浏览器 | API fixture 驱动真实 React 页面，验证创建、下载、资源归属、模块可见性、移动端表单；个人门户和审计回归通过 |

浏览器 fixture 测试不代表实际网关连接成功；后端和真实隧道另行验证。没有使用用户账号密码、没有重置用户管理员密码、没有为家庭环境生成或安装真实站点凭证。

## Linux 真实 OpenVPN

环境：独立 QEMU Ubuntu 22.04.5 ARM64，内核 5.15 系列，OpenVPN 2.6.22、nftables 1.0.2、systemd 249。测试在单独 network/mount namespace 中运行，不修改本地演示网关的转发表。

测试入口：`internal/gateway/openvpn_linux_test.go`、`nftables_linux_test.go`。网络包含两个用户、两个站点及站点后的 TCP/UDP 服务；使用临时测试 CA、真实 OpenVPN 客户端和服务端。

```sh
# 仅在可丢弃的 Linux 验收主机内运行，需 root、TUN、iproute2、nftables、OpenVPN、OpenSSL、Python3 和 Go。
sudo unshare -m -n sh -c '
  mount --make-rprivate /
  sysctl -w net.ipv4.ip_forward=1
  OPENVPN_INTEGRATION=1 go test ./internal/gateway \
    -run "TestApplyPolicyLinux|TestSitePublicationBarrierCallbacks|TestOpenVPNOnlineRevocation|TestSiteOpenVPNRevocation" \
    -count=1 -v -timeout 5m
'
```

本次在 macOS 交叉编译 Linux ARM64 测试二进制，在 VM 中通过 `GATEWAY_TEST_BINARY` 指定同版本网关二进制运行。该环境变量仅用于隔离测试，未进入服务端运行参数。

验证覆盖：

- 原有公网网关直连资源的 route/NAT 流程回归。
- 双隧道访问站点后资源；路由和 NAT 配置均不破坏站点回程。
- 未授权地址、交叉站点授权、用户互访、站点主动访问用户/其他站点被拒绝。
- 普通用户冒用另一用户/站点地址、站点冒用用户地址无法把报文送达目标。
- TCP/UDP 已有连接撤一个资源立即阻断，同一会话另一资源仍可访问。
- 站点离线，以及站点路由被替换为非 TUN 出口时，流量不能泄漏到该出口。
- 同版本幂等、旧版本拒绝、启动默认拒绝、发布屏障不被策略替换清除。

## systemd 发布恢复

专用 `openvpn-systemd-test` VM，安装仓库 systemd 单元与本次二进制。可重复脚本：[site-systemd.py](../../../deploy/linux/tests/site-systemd.py)。脚本限制主机名，并会修改服务、注入失败及使用验收账号；**不得用于生产或本地日常演示容器**。

步骤：

1. `prepare`：经真实 HTTPS API 创建站点、签发配置；检查站点路由进入 OpenVPN 主配置，真实 systemd 重启成功。
2. `fault`：通过临时 systemd drop-in 强制 OpenVPN 启动失败，再更新站点前缀；HTTP 不报告成功，旧主配置恢复，`sites.pending` 与转发拒绝屏障保留。
3. 移除故障注入，发布重试；新网段生效，暂停标记清除。
4. VM 实际 reboot 后运行 `verify`：比较 CA 摘要、站点路由和已生效策略，最后吊销测试凭证并删除测试站点。

只记录测试状态，不输出配置中的私钥。核对结果后清理专用数据库容器；VM 保留可复用的验收安装。

本地演示已同步前后端并通过健康检查：策略版本 53 已生效、OpenVPN ready、HTTPS 可用。未更改本地账号、授权或家庭网络配置。

## 尚待家庭实机验收

用户确认公网服务器和 Windows 主机均已运行，但尚未部署 VPN。本次不对这些主机做远程修改。以下必须部署后完成，当前不标为通过：

- Windows Server 2025 的实际 OpenVPN Community/驱动版本、服务名与安装路径。
- 重启无人登录时的开机连接，LAN/TUN 转发与弱主机设置持久性。
- `192.168.10.10` 本机业务服务和另一台真实家庭设备的访问。
- VyOS 实际版本、同接口回程及现有防火墙规则。
- 外部不同网络、网络重叠、真实在线撤权与断线重连。

对应操作、预期与回退步骤见[Windows Server / VyOS 接入手册](../../operations/site-windows-server.md)。本次完成软件开发与隔离环境验证，**不等于家庭链路已部署或验收**。
