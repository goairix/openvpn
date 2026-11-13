# WireGuard 家庭接入部署与维护

日期：2026-11-13。复用现有 Go 后端、SQLite/PostgreSQL、账号和资源授权，Linux 网关增加 `wg-vpn`。公司 OpenVPN Connect 全程保持原连接；家庭 WireGuard 独立使用。公网和家庭尚未部署，Windows/VyOS/macOS 的结果须按[验收记录](../superpowers/specs/2026-11-13-wireguard-acceptance.md)实测后填写。

## 1. 编译和 Linux 部署

沿用[正式部署手册](deployment.md)的编译、TLS、数据库、普通账号、systemd 和备份步骤。同一版本同时交付两个 Go 二进制与 `web/dist`；不要仅升级页面。编译前运行 `go test ./...`、`go vet ./...`；前端执行 `npm --prefix web ci` 和 `npm --prefix web run build`。WireGuard 没有额外的数据库服务，仓储契约不变，旧凭证仍为 OpenVPN。

在目标 Linux 安装并检查依赖（Ubuntu/Debian，root）：

```bash
apt-get update
apt-get install -y wireguard-tools iproute2 nftables
modprobe wireguard
wg --version
ip -Version
nft --version
sysctl net.ipv4.ip_forward
```

内核须支持 WireGuard，IPv4 forwarding 为 1。`openvpn-gateway` 以 root 管理固定接口、密钥、nft 和路由；不另建 `wg-quick@wg-vpn` 服务，不手工接管该接口。仍安装 OpenVPN 2.6 以保持现有协议能力。只有 WireGuard 时，可以不配置 OpenVPN 实例；`openvpn-managed` 有配置存在条件，无须伪造 `server.conf`。

云安全组、Linux 已有防火墙放行实际 **UDP** 端口（下文示例 51820），HTTPS 访问按总手册限制来源。WireGuard 端口无需 TCP。不得在隧道路径配置 flowtable/offload，或启用绕过 Linux nft 检查的 OpenVPN client-to-client/DCO。不要清空现有防火墙。

更新运行中的二进制前停止管理后台、网关并安装新文件，再启动网关和后台。重启网关可能因 systemd 的依赖关系同时停止后台，所以必须检查并启动两者：

```bash
systemctl start openvpn-gateway openvpn-admin
systemctl is-active openvpn-gateway openvpn-admin
journalctl -u openvpn-gateway -u openvpn-admin -n 60 --no-pager
```

## 2. 平台配置和地址规划

链路：外部 Mac → 公网 Linux `wg-vpn` → Windows Server 2025 `192.168.10.10` → 家庭 `192.168.10.0/24`；回包经 VyOS `192.168.10.1` 返回 Windows。

1. 超级管理员进入 `/admin`。普通管理员需分别获得“WireGuard配置”“站点接入”“资源授权”；旧管理员不会自动获得新模块。
2. **网络配置 → WireGuard配置**：启用，填写实际公网 IP/域名、UDP 端口、独立 IPv4 池及 MTU（初始 1420）。本文以 `10.90.0.0/24` 为说明值，须先核对公司实际地址、家庭、公网服务器和现有 OpenVPN 池；不是可以直接照用的生产分配。已有未吊销 WG 凭证时不能改池。
3. 等待策略“已生效”。失败时保留屏障，处理原因后重试发布。不要通过关闭 TLS/防火墙绕过错误。
4. **站点接入**添加“家庭网络”：协议 WireGuard、前缀 `192.168.10.0/24`、启用；下载 `home-site.conf`，记下站点固定隧道 IP。只安装到家庭 Windows。
5. **资源授权**创建资源并显式选择家庭站点，如“运维主机”=`192.168.10.10/32`、“NAS”=实际 NAS 地址。一个资源支持多个 IPv4/CIDR。授权给用户、部门或目录组；管理角色本身不授予网络资源。
6. 普通用户或管理员从根路径登录个人端，下载 `home.conf`，与站点配置各自独立。个人端 token 不能进入管理端；账号同名时按本地/LDAP 来源区分。

客户端配置不含默认路由、DNS 或脚本；仅包含授权的资源范围。服务器端仍逐包检查授权，用户自行扩大 AllowedIPs 不会获得额外权限。新增资源范围后提示重新下载导入；撤权无需等待用户更新配置。公网端点为域名时，部署时解析其全部当前 IPv4，确认都不落入 AllowedIPs，后续地址变化也须检查。

更换站点协议：先停用站点，等待旧凭证已吊销，再修改协议并启用、下载新配置。原资源关联保留。跨协议访问时，OpenVPN 站点 `.ovpn` 会包含当前 WireGuard 池回程路由；已下载的旧站点文件需重新下载安装。WireGuard 站点 AllowedIPs 包含已配置的两个用户池，不含自身 LAN；新增另一协议池后也需重新下载站点配置。

## 3. 家庭 Windows 服务与转发

### 推荐：下载 Windows 部署包

在管理端「站点接入」找到已启用的 WireGuard 站点，点击「Windows 部署包」，填写该 Windows 的内网 IPv4（本例 `192.168.10.10`）。后端验证地址属于站点承载网段，复用站点专用凭证，并将配置和部署脚本打包下载；权限仍属于「站点接入」模块，普通用户和个人门户不能下载。

Windows 安装官方 WireGuard 后，将 ZIP 解压到仅管理员可访问的目录，以管理员身份在该目录运行：

```powershell
.\site.ps1 -Action Install
```

脚本自动定位两张网卡、保存安装前属性、配置转发与本机回程、安装或复用 `home-site` 服务，并注册 SYSTEM 开机/每分钟恢复任务。恢复任务按隧道公钥校验身份。接口修改只写 ActiveStore，由任务在重启及重连后恢复，不覆盖原有持久接口设置。已有 RDP 监听时，添加仅限用户隧道池通过 `home-site` 访问本机 TCP 3389 的规则；不自动开启 RDP，不修改其他防火墙规则、默认路由、DNS 或公司 VPN。

已存在的 `home-site` 必须正在运行且公钥匹配；复用时不替换其原配置。部署目录、任务或本工具规则存在但没有归属记录时拒绝覆盖。重复安装同一站点保留初次备份；更换站点、凭证或 LAN 地址前先用已安装的脚本卸载。若安装中途失败，保留受限目录内的恢复记录，可修正环境后重试或卸载，不能直接删除记录冒充全新安装。

```powershell
& "$env:ProgramData\OpenVPNManagement\WireGuardSite\site.ps1" -Action Check
& "$env:ProgramData\OpenVPNManagement\WireGuardSite\site.ps1" -Action Uninstall
```

卸载仅删除本工具的恢复任务、RDP 规则和创建的隧道服务，恢复接口属性与被复用服务的启动类型；原先存在的匹配隧道保留。卸载前核对后续业务是否依赖这些属性。停用已被复用的隧道后需先启动以校验身份；卸载不等于在管理端吊销凭证。

本包脚本未签名，遵守本机执行/签名策略；按组织流程审核、签名或允许脚本，不自动降低策略。安装副本在受限 ProgramData 目录内，成功后删除含私钥的下载包和解压副本。已有手工安装的恢复任务应核查，避免两个任务互相覆盖。

此流程配置 Windows 节点，不能替代 VyOS 的回程配置或其他 LAN 设备防火墙；请继续完成第 4、5 节。首次安装与重启恢复必须实机验收，检查命令和握手不能替代实际资源访问。

### 手动部署与迁移参考


Windows Server 2025 Datacenter 24H2，固定 LAN `192.168.10.10`，网关 `192.168.10.1`。保留 PVE 控制台入口。家庭主动发起 UDP，无需光猫/VyOS 入站端口映射。

从[WireGuard 官方安装页](https://www.wireguard.com/install/)安装官方 Windows 客户端。管理员 PowerShell 中，将站点文件复制到受限目录，再安装独立隧道服务：

```powershell
$siteDir = 'C:\ProgramData\OpenVPN-Management\WireGuard'
New-Item -ItemType Directory -Path $siteDir -Force
icacls $siteDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)'
# 将下载的 home-site.conf 复制到上面的目录，不要复制个人 home.conf。
$siteFile = Join-Path $siteDir 'home-site.conf'
icacls $siteFile /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)'
& "$env:ProgramFiles\WireGuard\wireguard.exe" /installtunnelservice $siteFile
$siteService = 'WireGuardTunnel$home-site'
Set-Service -Name $siteService -StartupType Automatic
Start-Service -Name $siteService
Get-Service -Name $siteService
& "$env:ProgramFiles\WireGuard\wg.exe" show home-site latest-handshakes
& "$env:ProgramFiles\WireGuard\wg.exe" show home-site transfer
```

服务名称由文件名确定；不要在单引号服务名中把 `$home` 当变量。独立隧道服务可无人登录运行，见[官方服务文档](https://git.zx2c4.com/wireguard-windows/about/docs/enterprise.md)。文件含私钥，保持 ACL；不要运行会输出私钥的 `showconf`/`dump`，不要启用任意脚本钩子。

按[现有 Windows 路由章节](site-windows-server.md#4-windows-路由与本机服务)安装 RRAS 的 RoutingOnly；已有 RRAS 时先核对，不重复初始化或打开 NAT/ICS。然后定位实际接口并记录修改前属性：

```powershell
$siteTunnelIP = '替换为站点页面的实际隧道IPv4'
Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceAlias,InterfaceIndex,IPAddress
Get-NetIPInterface -AddressFamily IPv4 | Format-Table InterfaceAlias,InterfaceIndex,Forwarding,WeakHostReceive,WeakHostSend
```

将交付中的 [wireguard-site-forwarding.ps1](../../deploy/windows/wireguard-site-forwarding.ps1) 放入同一受限目录，先手动执行，`home-site` 必须与实际隧道接口别名匹配：

```powershell
$forwardScript = Join-Path $siteDir 'wireguard-site-forwarding.ps1'
icacls $forwardScript /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)'
& $forwardScript -TunnelAddress $siteTunnelIP -LanAddress '192.168.10.10' -TunnelAlias 'home-site'
```

脚本只对这两个已定位接口启用 IPv4 转发；在隧道上开启弱主机接收和发送，在 LAN 接口上额外开启弱主机发送，以便访问 Windows 自身的 LAN 地址。仅设置隧道不够：以 LAN 地址为源的 RDP 回复可能仍从 LAN 默认网关发出，而不是回到 WireGuard。不要在其他网卡上批量开启这些属性。属性含义见 [Microsoft Set-NetIPInterface](https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipinterface?view=windowsserver2025-ps)。WireGuard 重建接口时属性可能丢失，注册 SYSTEM 任务在启动及每分钟重新核对；不依赖桌面登录：

```powershell
$taskArgs = '-NoProfile -NonInteractive -File "' + $forwardScript + '" -TunnelAddress "' + $siteTunnelIP + '" -LanAddress "192.168.10.10" -TunnelAlias "home-site"'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $taskArgs
$triggers = @(
    (New-ScheduledTaskTrigger -AtStartup),
    (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1))
)
Register-ScheduledTask -TaskName 'WireGuard-Home-Forwarding' -Action $action -Trigger $triggers -User 'SYSTEM' -RunLevel Highest
Get-ScheduledTaskInfo -TaskName 'WireGuard-Home-Forwarding'
```

遵守本机脚本执行/签名策略；如被策略拦截，应签名或按组织流程允许该文件，不全局降低执行策略。转发恢复最多有约一分钟等待，实机需验证 Windows 重启、隧道重连、任务结果与接口属性。

仅为需要的本机业务加规则，例如 RDP（替换实际用户池）：

```powershell
New-NetFirewallRule -Name 'WireGuard-Home-RDP' -DisplayName 'WireGuard 家庭 RDP' `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 `
    -LocalAddress '192.168.10.10' -RemoteAddress '10.90.0.0/24' `
    -InterfaceAlias 'home-site' -Profile Any
```

RDP 本身须已启用。访问其他 LAN 设备时还要检查 Windows RRAS 过滤器、目标设备防火墙和回程；不要关闭防火墙。跨协议用户访问此站点时，规则的远端范围还需包含实际 OpenVPN 用户池。

### 本机 RDP 回程排障

若公网网关已将请求转发到站点，Windows 抓包也收到 SYN，但 SYN-ACK 从普通以太网卡发出，重点检查 LAN 接口的 `WeakHostSend`。2026-11-14 在 Windows Server 2025 实机中确认：隧道弱主机收发已开启、LAN 弱主机发送关闭时，回复经 LAN 网关返回后被丢弃；开启 LAN 弱主机发送后，Mac 经 WireGuard 访问 `192.168.10.10:3389` 成功。

查询回程时指定实际业务源地址，例如 `Find-NetRoute -LocalIPAddress '192.168.10.10' -RemoteIPAddress '10.68.0.3'`（替换实际用户隧道 IP）。不指定源地址可能选用隧道 IP，不能代表 RDP 回复的选路。实机修改后此查询曾报“找不到请求的对象”，但 TCP 连接成功；不能只凭该查询报错判定业务失败，应结合目标路由、实际连接及抓包验证。

临时诊断使用 `-PolicyStore ActiveStore` 的修改不能作为重启恢复保证。优先使用 Windows 部署包更新安装；手动部署时将更新后的站点脚本替换到上述受限目录，执行并确认 SYSTEM 任务指向该文件；按检查单验证重启和隧道重建。当前只访问 Windows 本机成功，不代表其他家庭设备的转发、VyOS 回程或公司业务/DNS 共存已验收。

## 4. VyOS 回程与回退

以下 `10.90.0.0/24` 全部替换为实际 WG 池。先检查已有静态路由，避免形成 ECMP 或覆盖他人配置：

```text
show version
show ip route 10.90.0.0/24
show configuration commands | match "10.90.0.0/24"
configure
set protocols static route 10.90.0.0/24 next-hop 192.168.10.10
compare
commit
save
exit
```

命令参考 [VyOS 静态路由](https://docs.vyos.io/en/1.4/configuration/protocols/static.html)。家庭设备默认网关应为 `192.168.10.1`。请求可能从 Windows 直接到设备，回复却经 VyOS，因此 VyOS 可能只看到回包；现有 forward/zone 防火墙不能仅依赖 established，须对家庭网段→用户池的回程做限定放行。没有实际 VyOS 版本和防火墙配置，不能提供覆盖现有规则的通用命令。

若本项目 OpenVPN 用户也访问这个家庭站点，还须为实际 OpenVPN 池增加同样经 `192.168.10.10` 的返回路由，并检查 Windows 站点配置包含该池。这与公司 OpenVPN 服务的池无关，不为公司 VPN 添加回程。

卸载前先停用站点并确认吊销，再停止家庭服务/任务。仅删除本次新增下一跳：

```text
configure
delete protocols static route 10.90.0.0/24 next-hop 192.168.10.10
compare
commit
save
exit
```

```powershell
Unregister-ScheduledTask -TaskName 'WireGuard-Home-Forwarding' -Confirm:$false
& "$env:ProgramFiles\WireGuard\wireguard.exe" /uninstalltunnelservice home-site
Remove-NetFirewallRule -Name 'WireGuard-Home-RDP'
```

恢复此前记录的 LAN/隧道属性，保留其他服务依赖的 RRAS。妥善删除或保管含私钥的文件。

## 5. 外部 macOS 联调

全程保持公司 OpenVPN Connect 连接。在非家庭 LAN 的外部网络安装官方 WireGuard，导入个人 `home.conf`；不要把 `home-site.conf` 导入 Mac。

开启家庭 WireGuard 前后记录公司业务服务和 DNS 是否正常；用 `route -n get <家庭资源IP>` 确认家庭目标走新接口，`route -n get <公司业务IP>` 仍走公司路径。实际访问 Windows RDP 和另一台家庭设备服务，不用 ping 代替业务验收。撤销一个资源后，原 TCP/UDP 后续流量应被阻断，另一资源继续可达；关闭家庭 WireGuard 后公司业务不变。

如果外部本地/公司实际使用相同 `192.168.10.x` 地址，不能靠同时启用两种协议区分两个目标。更精确的 /24 通常能覆盖公司聚合路由，但公司客户端也可能施加其他策略；本版本不实现重叠地址映射，不修改公司安全策略。家庭域名分流 DNS 不在本轮范围。

## 6. 日常维护、备份与升级回退

Linux 只查看公开状态：

```bash
systemctl is-active openvpn-gateway openvpn-admin
wg show wg-vpn public-key
wg show wg-vpn peers
wg show wg-vpn latest-handshakes
wg show wg-vpn transfer
wg show wg-vpn allowed-ips
ip -j -d link show wg-vpn
ip -N -4 route show dev wg-vpn
nft list table inet openvpn_management
nft list table inet openvpn_config_barrier
```

最后一条在正常运行时应不存在该表。网关拥有的路由协议编号为 186（某些 iproute2 显示为 bgp，`-N` 显示数字，并不运行 BGP）。无握手不等于离线：客户端闲置、网络不通、未导入配置都可能如此；检查最近握手和流量变化，再按公网 UDP→Windows 服务→接口转发→目标设备→VyOS 回程排查。

网关保存 `wireguard/server.key`、用户/站点 key、`wireguard/applied.json`、`publication.json`，密钥文件 0600、目录 0700。数据库保存公钥、绑定和最近导出路由，不保存 WG 私钥。后台生成配置经 HTTPS 临时交付且 no-store；“已导出”不证明用户已导入。

停用账号、目录停用或删除账号会撤销两种协议；个人页吊销 WireGuard 只影响该账号的 WG 凭证。站点凭证在站点页管理。轮换必须先确认吊销，再下载新配置；失败保持待吊销，不复用旧身份或地址。

按总手册一致备份数据库与完整网关目录，包含两种协议的身份和发布阶段；不要仅备份 `server.conf`。恢复前封锁流量，核对备份之后的吊销/授权变更，再由控制面发布当前期望。不得把旧 `applied.json` 或旧 peer 文件覆盖进运行接口以“恢复连接”。

升级保留数据库与密钥目录。回退配置时保持当前 peer/授权；修改公网端点、端口或 MTU 后客户端需重新下载。旧二进制不理解 WG 状态，**禁止直接降级运行**：先停用/吊销 WG 并确认清理接口与访问权限，在维护屏障下使用经过兼容验证的数据迁移和回退步骤。不能还原旧数据库使已撤销 key 复活。
