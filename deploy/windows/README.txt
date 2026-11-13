Windows 站点部署包（仅安装到家庭/分支 Windows 网关）

1. 安装官方 WireGuard for Windows。将本包解压到只有管理员可访问的目录。
2. 以管理员身份打开 PowerShell，进入解压目录，执行：
   .\site.ps1 -Action Install
3. 检查：
   & "$env:ProgramData\OpenVPNManagement\WireGuardSite\site.ps1" -Action Check
4. 卸载并恢复安装前接口设置：
   & "$env:ProgramData\OpenVPNManagement\WireGuardSite\site.ps1" -Action Uninstall

安装自动定位 LAN/隧道接口，设置转发和弱主机属性，安装或复用 home-site 服务，
注册 SYSTEM 开机/每分钟恢复任务；已启用远程桌面时，仅为支持的用户池放行本机 TCP 3389。
不会关闭防火墙、开启 RDP、修改默认路由或 DNS、操作其他 VPN。
已存在的 home-site 必须正在运行且公钥匹配；复用时不替换其原配置。
现有手工配置的防火墙规则和任务不会自动删除，迁移时请检查重复任务。
重复安装同一站点保留初次备份；更换凭证/内网地址前先卸载，重新下载并安装。

必须遵守 Windows 脚本执行/签名策略。本包脚本未签名，不自动降低系统策略。
若受组织策略限制，请由管理员审核并按组织流程签名或允许这些脚本。

包含私钥：请妥善保护 ZIP 和 home-site.conf；成功后删除下载和解压副本。
安装副本限制在 SYSTEM/Administrators 可访问的 ProgramData 子目录。
访问其他内网设备还需 LAN 路由器将 VPN 地址池经本 Windows 的 LAN 地址返回，
以及目标服务防火墙允许；路由器命令见部署文档，Windows 安装不会修改路由器。

检查输出和最近握手不等于远端业务可达。请实际连接已授权资源，并验证重启、
隧道重连（恢复任务最多等待约一分钟）、撤权和公司 VPN 共存。
卸载恢复安装前设置，先检查安装后是否有其他业务依赖这些接口属性。
