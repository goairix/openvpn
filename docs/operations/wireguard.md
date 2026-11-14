# WireGuard 接入节点部署与维护

更新：2026-11-14。账号、资源和授权与 OpenVPN 共用；独立节点使用独立凭证。本文适用于通用部署，所有地址和名称均应以管理端实际配置为准。检查结果见[双模式验收记录](../superpowers/specs/2026-11-14-wireguard-access-modes-acceptance.md)，历史问题及验证范围见[早期验收记录](../superpowers/specs/2026-11-13-wireguard-acceptance.md)。

## 1. 编译和 Linux 部署

沿用[正式部署手册](deployment.md)的 Go 版本、编译、HTTPS、数据库、systemd 和备份步骤。同一版本同时交付两个二进制和 `web/dist`。升级前备份数据库与完整网关目录；升级时停止后台和网关，替换文件后启动两者。启动迁移为旧节点补齐模式、固定地址和部署标识，不替换有效密钥。迁移发现冲突时拒绝启动，不删除旧数据。

Ubuntu/Debian root 执行：

```bash
apt-get update
apt-get install -y wireguard-tools iproute2 nftables
modprobe wireguard
wg --version
sysctl net.ipv4.ip_forward
```

内核须支持 WireGuard，IPv4 forwarding 为 1。网关进程管理 `wg-vpn`、密钥、nftables 和路由，不另建 `wg-quick@wg-vpn` 服务。保留 OpenVPN 2.6 依赖；只启用 WireGuard 时无需伪造 OpenVPN 的 server.conf。云安全组和已有主机防火墙放行实际 UDP 监听端口（例如 51820），HTTPS 按总手册配置。不要清空已有防火墙，隧道路径不得使用绕过授权检查的 flowtable/offload、OpenVPN client-to-client 或 DCO。

```bash
systemctl start openvpn-gateway openvpn-admin
systemctl is-active openvpn-gateway openvpn-admin
journalctl -u openvpn-gateway -u openvpn-admin -n 60 --no-pager
```

## 2. 选择访问方式

| 访问方式 | 访问目标 | 需配置的内容 |
| --- | --- | --- |
| 隧道地址访问 | 专用接入节点本机服务，使用其固定 WireGuard IP | 导入节点配置、授权对应资源、本机服务监听和防火墙 |
| 内网资源访问 | 节点承载的原始 IPv4/CIDR，包括节点自身 LAN 地址 | 内网前缀、LAN 地址、节点转发、回程路由、目标服务防火墙 |

**个人电脑只作为访问端，不能成为授权目标。** 管理员个人配置也不能充当节点。由有“接入节点”模块权限的管理员创建专用节点；管理角色不隐含网络访问权。

先在 `/admin` 的「网络配置 → WireGuard配置」启用协议，填写公网域名/IP、UDP 端口、独立 IPv4 池和 MTU（可从 1420 开始），等待“已生效”。地址池必须与客户端本地网络、其他 VPN 网络、节点内网前缀和本项目 OpenVPN 池错开。存在有效凭证或节点地址预约时不能直接改池。

公网端点为域名时，确认它解析的全部 IPv4 不在客户端资源路由范围内，后续 DNS 变更也需复查。个人配置仅分流授权资源，不接管默认路由或 DNS。用户扩大 AllowedIPs 不会扩大网关授权。

## 3. 隧道地址访问：连接节点本机

1. 在「接入节点」新建节点，自定义名称，协议选 WireGuard，访问方式选「隧道地址访问」，启用。无需填写内网网段。
2. 记录系统分配的节点隧道 IPv4，下载 `<部署标识>.conf`，只导入该专用主机的官方 WireGuard 客户端。Windows 若需服务和无人登录启动，可使用下节部署包。
3. 在「资源授权」新建命名资源并关联该节点，系统自动使用其隧道 `/32`，不能改成其他用户或整个 VPN 池。
4. 将资源授权给用户、部门或目录组。用户从根路径登录个人端，下载自己的 WireGuard 配置并导入；这是另一份个人凭证。
5. 访问**节点隧道 IP**上的目标服务。服务须监听该 IP 或全部地址，本机防火墙放行所需业务及本平台用户地址池。不会自动打开 RDP 或所有端口。

此模式不需要 LAN IP、LAN 转发、弱主机设置或内网路由器回程。节点仍需能主动连接公网 UDP 端点。节点 IP 独立于密钥，轮换密钥后保持不变。

## 4. 内网资源访问：连接原始地址

1. 创建节点时选择「内网资源访问」，填写由它承载的 IPv4/CIDR。直连节点前缀不得重叠；重复内网可按下面的地址映射步骤接入。
2. 在节点主机安装其专用配置。Windows 下载部署包时填写该主机实际 LAN IPv4，地址必须属于承载范围。
3. 配置节点转发和 LAN 路由器回程。Windows 部署包处理指定接口属性，路由器配置由管理员执行。
4. 创建资源，填写实际原始 IP/CIDR 并关联节点，再授予用户。用户下载个人配置后通过原地址访问。

跨协议访问时，节点配置包含本平台支持的用户池回程。新增另一协议的池后需重新下载节点配置；其他 OpenVPN 的地址池不属于本平台，不为其添加回程。

### 可选地址映射：多个节点使用相同内网

现有两种方式继续可用，映射默认关闭。只在「WireGuard + 内网资源访问」下开启；节点仍使用官方 WireGuard 客户端，地址转换在公网 Linux 网关完成。

1. 在「网络配置 → WireGuard配置」设置**映射节点 UDP 端口范围**，建议 **52000–52199**（含首尾，共 200 个）。范围保存到平台数据库，对应 `MappingPorts: {"Start":52000,"End":52199}`。保留原主监听端口。
2. 云安全组新增 UDP 52000–52199 入站规则；主机防火墙放行相同范围。若现有防火墙由 UFW 管理，可执行 `sudo ufw allow 52000:52199/udp`；使用其他防火墙时修改其现有输入链，**不要清空平台 nftables 表或修改转发授权链**。放行范围不会自动创建 200 个监听器，只在有效映射节点启用时监听所选端口。
3. 添加节点，选择 WireGuard、内网资源访问、开启「地址映射」。填写真实承载网段、对应的 VPN 访问网段以及范围内未占用端口。网段逐行对应、前缀长度相同；访问网段应与平台现有地址以及用户实际本地网络错开。

| 节点 | 真实承载网段 | VPN 访问网段 | 节点 UDP 端口 | 访问真实设备 `.10` |
| --- | --- | --- | --- | --- |
| 节点 A | 192.168.50.0/24 | 172.22.102.0/24 | 52000 | 172.22.102.10 |
| 节点 B | 192.168.50.0/24 | 172.22.103.0/24 | 52001 | 172.22.103.10 |

上表仅为示例，不会自动写入配置。创建资源时仍填写**真实** IP/CIDR，并明确关联 A 或 B；系统计算实际访问地址。分别授权给对应用户即可，同一用户被授权两个节点时也能分别访问。节点列表、资源页及个人资源详情会展示 VPN 访问地址。

4. 下载每个节点配置，其 Endpoint 使用节点所选端口。个人客户端与非映射节点仍用主端口，无需为每个节点建立一个个人隧道。用户下载新的个人配置，按资源页的映射地址连接。
5. **内网侧 IPv4 转发和回程路由仍然需要配置**：回程目的为本平台 VPN 用户地址池，下一跳为节点 LAN IP；不要把映射访问网段当成回程目的。Windows 部署包及目标防火墙操作与原内网模式相同。

端口占用以后台事务校验为准，两个管理员同时提交同一个端口只会成功一个。停用、密钥轮换、关闭映射和删除待清理均保留端口预约，删除并确认清理后才释放。缩小范围不能排除已有预约。外部程序抢占端口时发布失败且保持封锁；处理该程序的监听冲突后重试发布，不会自动改端口或终止外部进程。

公网服务器须具备 Linux WireGuard、network namespace、veth、nftables 前缀 NAT 与 conntrack 支持。系统保留 `openvpn-map-<端口>-<随机归属标识>` namespace 和 `wgm-<端口>` 接口命名，不要手动创建同名对象。内部互联使用按端口计算的 `198.18.0.0/15` 中单个 `/31`（52000 对应 `198.19.150.64/31`），只使用实际分配段；与主机或配置网络冲突时拒绝发布。不要手工删除 `wireguard/mapped.json` 所有权记录。

### 现有节点切换映射与版本回退

- 先按[升级章节](deployment.md#10-版本升级与回滚)备份数据库、完整网关状态和现有二进制/前端。升级程序本身不启用映射，不替换个人或旧节点密钥。
- 需要切换的节点安排维护窗口：停用并确认凭证已吊销 → 保持原节点及资源 ID，填写映射/端口并保存 → 启用 → 下载新节点配置安装。用户重新下载个人配置更新访问路由；个人密钥无需轮换。Windows 使用原安装包卸载旧服务后再安装新包，不能用新配置覆盖归属不明的已有服务。
- 关闭映射或修改端口也需上述流程；关闭前检查恢复直连后的网段冲突。未切换节点和资源授权保持原样。
- 回退到**不支持映射的旧二进制**前，必须用新版本清理所有映射节点运行时并确认成功，或在停服后恢复升级前完整备份并重启 Linux 主机清除易失网络对象，再启动旧服务。仅替换旧二进制会留下无法管理的 namespace/路由，不是受支持的回退方式。恢复旧备份会丢失备份后的修改，先保留当前完整备份。

### Windows 部署包

安装[官方 Windows 客户端](https://www.wireguard.com/install/)，在「接入节点」下载 Windows ZIP，解压到仅管理员可访问的目录，管理员 PowerShell 执行：

```powershell
.\install.ps1 -Action Install
$node = Get-Content -Raw .\node.json | ConvertFrom-Json
$installed = Join-Path $env:ProgramData ('OpenVPNManagement/Nodes/' + $node.DeploymentID)
& (Join-Path $installed 'install.ps1') -Action Check
```

系统生成 `wg-` 加 12 位十六进制部署标识；配置文件、安装目录、服务和任务按此标识隔离，改显示名称不改变它。官方服务名称由配置文件名生成，见[WireGuard 服务文档](https://git.zx2c4.com/wireguard-windows/about/docs/enterprise.md)。

- 隧道地址模式只安装/复用官方隧道服务及受限配置，不修改转发、弱主机，不创建恢复任务。
- 内网模式按 LAN/隧道 IP 定位两张接口，备份原属性；启用转发、隧道弱主机收发及 LAN 弱主机发送。后者用于以 LAN 地址为源的本机服务回包。只修改 ActiveStore，并注册节点专属 SYSTEM 开机/每分钟恢复任务，隧道重建后最多约一分钟恢复。
- 两种模式均不创建业务防火墙规则，不开启 RDP，不修改默认路由/DNS。RRAS 已有路由过滤策略须由运维核对；需要 RRAS 的部署可参考[Windows 路由章节](site-windows-server.md#4-windows-路由与本机服务)。

已有同名服务必须运行且公钥匹配，复用时不替换原配置。重复安装保留初次备份。安装中断保留受限目录和归属记录，修正环境后重试或卸载，不直接删除记录。脚本未签名，遵守组织签名/执行策略；不会自动降低策略。安装后删除含私钥的下载副本。

卸载前核对其他业务是否依赖这些设置：

```powershell
& (Join-Path $installed 'install.ps1') -Action Uninstall
```

卸载恢复保存的属性，只删除本工具拥有的任务和新建服务；原有匹配服务保留并恢复启动类型。卸载不等于平台吊销凭证。更换 LAN 地址、凭证或访问方式前，先用已安装脚本卸载。

### 内网回程路由（仅内网模式）

在目标内网的回程网关添加静态路由：目的为 VPN 用户地址池，下一跳为节点 LAN 地址。以下以 VyOS 为示例，其他路由器配置等价路由即可。将下面两个占位符替换为**本平台实际用户池**和**节点实际 LAN IPv4**。先查看已有路由，避免覆盖现有下一跳或引入 ECMP：

```text
show version
show ip route <VPN用户池CIDR>
show configuration commands | match "<VPN用户池CIDR>"
configure
set protocols static route <VPN用户池CIDR> next-hop <节点LAN_IPv4>
compare
commit
save
exit
```

若支持两种用户协议，为两个池分别配置。LAN 设备的默认网关应能经此路由返回节点。路由器可能只看到回包，需检查现有 forward/zone 规则，不能单靠 established 放行。语法见[VyOS 静态路由文档](https://docs.vyos.io/en/1.4/configuration/protocols/static.html)。回退时仅删除本次创建的下一跳：

```text
configure
delete protocols static route <VPN用户池CIDR> next-hop <节点LAN_IPv4>
compare
commit
save
exit
```

## 5. 旧节点迁移与模式切换

旧数据空模式按内网模式读取，有效凭证沿用原地址和密钥。后台升级不会更名或停止已安装的旧版节点服务。新包发现同凭证已在另一名称运行会拒绝接管：先用旧包的卸载工具恢复其管理的设置，按旧归属记录处理保留下来的既有服务/手工任务，再安装新包。也须检查停止的旧服务，避免以后启动两份相同凭证。不自动删除第三方服务或防火墙规则。

切换协议或访问方式前，先停用节点、移除引用资源并确认旧凭证已吊销；再修改并启用、下载新配置、重新授权。停用、吊销和轮换均保留地址预约。删除必须先处理引用资源，并确认旧 peer/路由清理完成后才能释放地址；失败时重试删除，不手动删除数据库记录。两个节点的名称隔离不表示同一机器上重叠路由的多隧道可以并行工作。

## 6. 联调和排障

若需与其他 VPN 共存，保持既有连接，在外部网络启用个人 WireGuard。macOS 检查 `route -n get <授权目标IPv4>` 指向 WireGuard 接口，既有业务地址仍走原路径，再连接实际业务端口。隧道模式目标使用节点 IP；内网模式使用原 IP。未授权的隧道 IP 本来就不应可达，不以任意 ping 失败判定故障。

有握手只证明密钥和端点曾通信。按公网 UDP → 网关当前策略/peer → 节点收包 → 本机监听/防火墙 → 回程顺序定位。内网模式访问 Windows 自身 LAN 地址时，额外检查 LAN WeakHostSend；仅改隧道一侧不足以保证本机回包。

本地或其他 VPN 网络与目标资源使用相同地址时，不能仅凭该目标 IP 区分不同网络；可按前述 WireGuard 地址映射方案为节点配置唯一访问网段。新增授权超出旧 AllowedIPs 时重新下载个人配置，撤权无需用户更新。验证原有 TCP/UDP 撤权后阻断、其他授权继续，再验证重启和既有业务/DNS。

## 7. 运维与回退

Linux 只查询公开状态，勿使用输出私钥的 showconf/dump：

```bash
systemctl is-active openvpn-gateway openvpn-admin
wg show wg-vpn peers
wg show wg-vpn latest-handshakes
wg show wg-vpn transfer
wg show wg-vpn allowed-ips
ip -N -4 route show dev wg-vpn
nft list table inet openvpn_management
nft list table inet openvpn_config_barrier
```

最后一张屏障表正常时应不存在，发布失败时不能手动删除绕过保护。路由协议编号 186 属于本项目管理标记，不表示运行 BGP。

一致备份数据库与完整网关目录，包括 `wireguard/server.key`、凭证密钥、`applied.json` 和 `publication.json`。私钥目录 0700、文件 0600；下载通过 HTTPS 且禁止缓存。“已导出”不能证明用户已安装。

停用/删除账号会撤销两种协议；个人页吊销 WireGuard 只影响自身 WG 身份。节点凭证在节点页管理。恢复备份先封锁流量，核对备份后的撤权记录后发布当前期望，不能覆盖旧 peer 或恢复已吊销密钥。旧二进制不理解新节点模式，禁止直接降级运行；回退需经过兼容验证的数据迁移，不能靠还原旧数据库恢复连接。
