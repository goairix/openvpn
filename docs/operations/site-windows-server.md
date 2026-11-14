# OpenVPN 接入节点：Windows Server 部署

本指南说明如何使用 Windows Server 专用节点，将远端内网接入公网 OpenVPN 网关。节点可部署在物理机或虚拟机中，不依赖特定虚拟化平台或路由器。Linux 隔离测试不能代替目标 Windows 和内网环境验收。

本文使用 OpenVPN 接入；需要通过 WireGuard 连接节点时，参阅 [WireGuard 部署手册](wireguard.md)。

## 1. 网络与准备

```text
外部电脑 ── OpenVPN ── 公网 Linux 网关
                         │ OpenVPN（节点主动建立）
                         ▼
                    Windows 192.168.50.10 ── 内网设备 192.168.50.0/24
                                                          │ 回包
                    Windows ◀── 内网路由器 192.168.50.1 ◀───┘
```

以上为虚构示例：节点 LAN 地址 `192.168.50.10/24`，内网网关 `192.168.50.1`，承载网段 `192.168.50.0/24`。执行命令前替换为实际地址。节点使用固定地址或 DHCP 保留，并准备带外控制台，避免调整路由时失去维护入口。

- 公网 Linux 按[部署手册](deployment.md)编译并安装本项目、OpenVPN 2.6、nftables 和 systemd 服务。
- “VPN配置”中的客户端连接地址填写**实际公网域名或 IP**；不得使用演示环境的 `127.0.0.1`。云安全组与服务器防火墙开放选定的 VPN 监听端口；管理端 HTTPS 按部署手册限制来源。
- 确认实际 VPN 地址池不与远端内网及常用外部网络重叠。下文以 `10.8.0.0/24` 为例，生产值不同必须替换全部示例。
- 远端内网节点主动向公网连接，上游 NAT 设备无需为它配置入站端口映射；远端内网出站策略须允许连接实际 VPN 地址与端口。
- 本方案使用路由转发，保留 VPN 用户源地址；不启用 Windows ICS/NAT，不打开 OpenVPN `client-to-client`。公网网关的 NAT 配置不会对站点间的隧道流量做源地址转换。

## 2. 平台配置顺序

1. 超级管理员，或获“接入节点”权限的管理员，在 **网络配置 → 接入节点** 添加“分支网络”，承载网段 `192.168.50.0/24`，启用。
2. 下载站点专用 `site.ovpn`。首次签发会发布站点路由并重启 OpenVPN，现有用户短暂重连；等待发布状态“已生效”。此配置仅安装到 `192.168.50.10`，不要分发给普通用户。
3. 在“资源授权”创建资源，所属站点选择“分支网络”。例如“Windows 运维”=`192.168.50.10/32`，“文件服务”=**实际 NAS 地址**。也可创建整个 `192.168.50.0/24`，但该授权将允许访问全网段。
4. 将资源授权给指定用户。用户从个人门户下载自己的 `client.ovpn`，与站点凭证各自独立。
5. 普通管理员若同时维护站点和资源，需要分别获授“接入节点”“资源授权”。资源管理员只能选择已有站点，不因此获得站点私钥下载权限。

站点网段互不重叠，资源必须完整落在所属站点内。已有“公网网关”资源与新站点重叠时，创建会报错；先记录其授权、调整资源范围，再创建站点并迁移资源，不会自动搬迁或扩展授权。

## 3. Windows 安装与开机连接

站点使用 **OpenVPN Community 2.6 Windows 版**，安装自动服务及 TAP-Windows6 适配器。外部电脑仍可使用 OpenVPN Connect。安装包从 [OpenVPN 官方社区下载页](https://openvpn.net/community-downloads/)获取，核对签名；此处不固定未来会变化的安装包版本。

安装后在管理员 PowerShell 检查实际路径、版本和服务：

```powershell
& "$env:ProgramFiles\OpenVPN\bin\openvpn.exe" --version
Get-CimInstance Win32_Service | Where-Object PathName -Match 'openvpnserv2\.exe' |
    Select-Object Name, State, StartMode, PathName
Get-NetAdapter | Format-Table Name, InterfaceDescription, ifIndex, Status
Get-ItemProperty 'HKLM:\SOFTWARE\OpenVPN' |
    Select-Object autostart_config_dir, log_dir
```

确认自动服务使用的目录。默认是 `C:\Program Files\OpenVPN\config-auto`，每个 `.ovpn` 启动一个进程；不要把个人配置或旧站点配置混入该目录。服务机制见 [OpenVPN 官方说明](https://openvpn.net/community-docs/running-openvpn-as-a-windows-service/)。

将下载文件放入该目录，使用唯一文件名，例如 `branch-node.ovpn`。下文命令使用此示例名称，应与实际文件名保持一致。在文件开头保留系统生成的 `route-nopull`，并为本 Windows 节点加入：

```text
windows-driver tap-windows6
disable-dco
persist-key
persist-tun
```

`dev tun` 保持原样。这里选用持久 TAP-Windows6 适配器承载三层隧道，以便对固定接口配置 Windows 转发；不是以太网桥接。不要增加远端内网网段的 `route`，该网段已由 LAN 直连。不要删除内嵌证书或私钥。

限制配置文件 ACL（路径以实际安装目录为准；SID 不依赖操作系统语言）：

```powershell
$siteFile = "$env:ProgramFiles\OpenVPN\config-auto\branch-node.ovpn"
icacls $siteFile /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)'
$siteService = @(Get-CimInstance Win32_Service | Where-Object PathName -Match 'openvpnserv2\.exe')
if ($siteService.Count -ne 1) { throw '请先确认唯一的 OpenVPN 自动服务，勿操作交互服务' }
Set-Service -Name $siteService[0].Name -StartupType Automatic
Start-Service -Name $siteService[0].Name
Get-Service -Name $siteService[0].Name
Get-Content "$env:ProgramFiles\OpenVPN\log\branch-node.log" -Tail 50
Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceAlias, InterfaceIndex, IPAddress
```

日志应出现 `Initialization Sequence Completed`。管理端应显示站点“在线”和固定隧道 IP，但这仅表示隧道已连接，不等于远端内网资源已验证可达。如果日志目录已被修改，使用上面注册表查询到的值。

## 4. Windows 路由与本机服务

安装并启用 Windows Server 路由角色，已有 RRAS 配置时先检查并保留，不重复初始化：

```powershell
Get-WindowsFeature RemoteAccess, Routing
Install-WindowsFeature RemoteAccess, Routing -IncludeManagementTools
# 仅在尚未配置 RRAS 的专用节点上执行：
Install-RemoteAccess -VpnType RoutingOnly
Get-Service RemoteAccess
```

该模式来自 [Microsoft 的 LAN 路由说明](https://learn.microsoft.com/en-us/windows-server/remote/remote-access/remote-access)。如果安装提示需要重启，使用带外控制台安排重启后再继续，不要在唯一远程连接上直接操作。

隧道连上后，按实际 IP 找到两个接口；`$siteTunnelIP` 从站点页面抄录，不用猜接口索引：

```powershell
$siteTunnelIP = '替换成站点页面的隧道IPv4'
$lan = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '192.168.50.10')
$tun = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $siteTunnelIP)
if ($lan.Count -ne 1 -or $tun.Count -ne 1) { throw '请检查 LAN 地址和已连接的站点隧道地址' }
$indices = @($lan[0].InterfaceIndex, $tun[0].InterfaceIndex)
Get-NetIPInterface -AddressFamily IPv4 | Where-Object InterfaceIndex -In $indices |
    Format-Table InterfaceAlias, InterfaceIndex, Forwarding, WeakHostSend, WeakHostReceive
foreach ($index in $indices) {
    Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Forwarding Enabled
}
# 允许经隧道访问这台 Windows 自身的 LAN 地址；不修改 LAN 接口的弱主机设置。
Set-NetIPInterface -InterfaceIndex $tun[0].InterfaceIndex -AddressFamily IPv4 `
    -WeakHostReceive Enabled -WeakHostSend Enabled
Get-NetRoute -AddressFamily IPv4 | Sort-Object DestinationPrefix |
    Format-Table DestinationPrefix, NextHop, InterfaceAlias
```

记录修改前的 Forwarding/WeakHost 设置以便回退。Windows 接口相关属性参见 [Set-NetIPInterface](https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipinterface?view=windowsserver2025-ps)。必须在重启、断线重连后再次检查；若适配器被重装，应重新定位接口并应用设置。

访问 Windows 自身的 RDP 需要本机启用 RDP，并允许 VPN 地址池到本机服务。以下仅新增限定于 VPN 地址池、隧道接口的 TCP 3389 入站规则：

```powershell
New-NetFirewallRule -Name 'OpenVPN-Site-RDP' -DisplayName 'OpenVPN 站点 RDP' `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 `
    -LocalAddress '192.168.50.10' -RemoteAddress '10.8.0.0/24' `
    -InterfaceAlias $tun[0].InterfaceAlias -Profile Any
```

其他远端内网设备需在各自防火墙允许 VPN 地址池访问所需服务。Windows RRAS 入站/出站过滤器若已有默认拒绝规则，要对 VPN 地址池 ↔ 远端内网网段增加限定规则；不要关闭 Windows 防火墙来排障。

## 5. 内网返回路由

在内网设备的实际回程网关配置静态路由：目的网段为 VPN 用户地址池，下一跳为接入节点的 LAN 地址。其他品牌路由器采用等价配置。以下以 VyOS 为命令示例，执行前核对版本、地址和既有路由：

```text
show version
show ip route 10.8.0.0/24
show configuration commands | match "10.8.0.0/24"
```

确认实际 VPN 地址池为 `10.8.0.0/24`，且无已有冲突下一跳，再执行：

```text
configure
set protocols static route 10.8.0.0/24 next-hop 192.168.50.10
compare
commit
save
exit
show ip route 10.8.0.0/24
```

`compare` 只能包含本次修改；不要覆盖其他人的待提交配置，也不要追加到已有不同 next-hop 形成 ECMP。命令依据 [VyOS 静态路由文档](https://docs.vyos.io/en/1.4/configuration/protocols/static.html)。远端内网设备默认网关应指向 VyOS；设备使用其他网关时需在其实际回程路径配置对应路由。

**同接口回程：** Windows 直接把请求送到远端内网设备，设备回复经 VyOS 回到 Windows。VyOS 可能只看到回包，不能仅依赖 `established` 匹配。如果回包被丢弃，检查当前版本的 forward/zone 规则及计数，对远端内网网段 → VPN 地址池的实际回程接口配置限定放行。防火墙语法与部署策略相关，应按实际规则添加限定放行，避免覆盖现有策略。

## 6. 联调验收

使用手机热点等**不与远端内网重叠**的网络，外部电脑登录个人门户、导入个人配置后依次验证：

| 检查 | 合格条件 |
|---|---|
| 站点在线 | Windows 服务连接成功，管理端显示对应站点 |
| Windows 本机 | 获授权用户可访问 `192.168.50.10` 的实际业务服务，如 TCP 3389 |
| LAN 后方设备 | 可访问另一个获授权远端内网设备的实际服务，不只测试 ping |
| 权限边界 | 未授权用户、未授权远端内网地址均不能访问 |
| 在线撤权 | 保持 TCP/UDP 流量，撤销一个资源；发布确认后该流量被阻断，另一资源仍可访问 |
| 节点恢复 | Windows 重启且无人登录后自动连接；接口转发、本机服务和 LAN 访问恢复 |
| 故障恢复 | 站点断开时访问失败；恢复后重新可达，旧吊销凭证不能重连 |
| 地址冲突 | 外部网络也为 `192.168.50.0/24` 时记录冲突，不把失败误判为授权问题 |

OpenVPN 内网模式不自动解决同网段冲突。可换手机热点或调整一侧网段；仅提高路由优先级不能保证访问外部本地网关与远端内网同地址设备都正确。

定位顺序：公网 OpenVPN 会话 → 公网路由/防火墙 → Windows 隧道收包 → Windows LAN 发包 → 目标服务 → VyOS 回程 → Windows 隧道回包。查看 [部署手册的运维章节](deployment.md)，以及 Windows 日志、`Get-NetRoute`、RRAS 过滤器和目标设备服务监听。不要把含 `<key>` 的配置上传到聊天或日志。

## 7. 维护与回退

- **暂停远端内网访问：** 管理端停用站点。授权保留，但有效策略移除站点资源访问并吊销凭证。重新启用后下载新站点配置，替换 Windows 旧文件并重启实际自动服务。
- **私钥丢失：** 在站点页面“吊销凭证”，等待发布与吊销成功后再下载；旧身份不会复用。节点配置只能保存在受限目录。
- **改网段：** 先处理相关资源，更新站点，再发布；会重启 OpenVPN，安排维护窗口。
- **备份恢复：** 同时备份后台数据库和网关完整状态目录，包括 PKI、CRL、CCD、`server.conf`、`sites.json`、`sites.pending`（若存在）。不得单独恢复旧策略/CRL来撤销最新吊销；发布故障保留屏障，按当前数据库期望状态重试。
- **卸载站点：** 先停用，确认阻断/吊销；停止 Windows 站点服务并移走该配置（共享自动服务目录时避免影响其他连接），清理本次新增的防火墙规则，恢复记录的接口设置。不要卸载其他业务依赖的 RRAS。

仅在确认这条 next-hop 由本次新增后，删除 VyOS 回程：

```text
configure
delete protocols static route 10.8.0.0/24 next-hop 192.168.50.10
compare
commit
save
exit
```

Windows 本次新增的规则可单独删除：

```powershell
Remove-NetFirewallRule -Name 'OpenVPN-Site-RDP'
```

Windows 与内网路由器的验证边界见[验收记录](../superpowers/specs/2026-11-13-site-access-acceptance.md)。每个实际部署都需完成上述检查。
