Windows 专用接入节点部署包

1. 安装官方 WireGuard for Windows，将本包解压到只有管理员可访问的目录。
2. 管理员 PowerShell 进入解压目录，执行：
   .\install.ps1 -Action Install
3. 从本包 node.json 读取部署标识，检查已安装节点：
   $node = Get-Content -Raw .\node.json | ConvertFrom-Json
   $installed = Join-Path $env:ProgramData ('OpenVPNManagement/Nodes/' + $node.DeploymentID)
   & (Join-Path $installed 'install.ps1') -Action Check
4. 卸载并恢复本工具保存的原设置：
   & (Join-Path $installed 'install.ps1') -Action Uninstall

隧道地址访问：只安装独立隧道服务，不配置 LAN、转发、弱主机或恢复任务。
内网资源访问：根据下载时填写的 LAN 地址定位接口，设置转发和弱主机属性，
注册节点专属 SYSTEM 开机/每分钟恢复任务。其他内网设备还需路由器回程路由。
两种模式均不自动开启业务服务或开放 RDP 等端口；目标服务须监听实际访问地址，
其本机防火墙须允许所需业务及本平台用户地址池。脚本不修改默认路由和 DNS。

服务名为 WireGuardTunnel$<部署标识>，配置名为 <部署标识>.conf。
部署标识由系统生成，显示名称可自由修改，不影响服务和地址。
已存在同名服务须运行且公钥匹配；复用时保留原配置。若同一凭证已在其他名称
（包括旧 home-site）运行，先用旧安装脚本恢复设置并迁移旧服务。请检查停止的
旧服务和手工恢复任务，避免日后启动重复凭证；程序不自动删除这些外部配置。
重复安装保留初次备份，安装失败保留恢复记录供重试或卸载；不要直接删除记录。
更换凭证、访问方式或 LAN 地址前，先用已安装脚本卸载，再安装新下载包。
两个节点拥有独立名称，不代表同一机器上重叠路由的多隧道可以并行使用。

遵守 Windows 脚本执行/签名策略。本包未签名，不自动降低系统策略。
包含私钥：保护 ZIP 和 .conf，安装成功后删除下载和解压副本。
安装副本限 SYSTEM/Administrators 访问；卸载不代替平台中的凭证吊销。

本机检查和最近握手不等于业务可达。实际验证授权服务、重启、隧道重连与撤权。
内网模式接口重建后的恢复任务最多等待约一分钟。卸载前核对其他业务是否依赖
安装后启用的接口属性。部署与回程示例见 docs/operations/wireguard.md。
