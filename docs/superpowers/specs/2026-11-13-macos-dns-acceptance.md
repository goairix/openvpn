# macOS OpenVPN Connect DNS 验收

> 历史设计与验证记录。部署操作以[当前运维手册](../../operations/deployment.md)为准；文中网络示例已通用化，不代表实际部署信息。

2026-11-13 在 macOS 27.0.1、OpenVPN Connect 3.4.1（OpenVPN core 3.6.7）及本地 Linux 网关执行。使用账号凭证连接 UDP 1194，临时 DNS 服务位于独立 Docker 网络的 10.30.0.53，测试区域为 vpn-accept.example，A 记录返回文档保留地址 192.0.2.123。测试 DNS 同时提供 UDP 和 TCP 53。

## 问题与修复

原先仅下发 DOMAIN-SEARCH。客户端日志出现 Unknown pushed DHCP option，系统未安装该域名的解析器，测试 DNS 被设为默认 DNS。

现在同时下发 DOMAIN，保留 DOMAIN-SEARCH，并将第一个域名作为 ADAPTER_DOMAIN_SUFFIX 下发。实测 macOS 为测试区域安装 Supplemental 解析器，默认解析器恢复使用连接前的 DNS。该指令用法与 OpenVPN 官方的域名分流说明一致。[官方说明](https://openvpn.net/as-docs/v3/tutorials/tutorial--split-dns-access-server/)

## 实测结果

| 项目 | 结果 |
| --- | --- |
| 配置下发 | 客户端日志确认收到 DNS、DOMAIN、DOMAIN-SEARCH 和 ADAPTER_DOMAIN_SUFFIX |
| macOS 系统解析 | Python socket.gethostbyname 调用系统解析器，随机完整域名返回 192.0.2.123，DNS 服务端记录对应查询 |
| 域名分流 | scutil --dns 显示测试域专用解析器，默认 DNS 保持原值。公网 example.com 解析成功，测试 DNS 没有收到其完整域名查询 |
| DNS 传输 | dig 指定测试 DNS，UDP 和 TCP 查询均返回预期地址 |
| 授权边界 | 未授权时查询超时，授权后成功。同一在线会话撤权后查询超时，恢复授权后成功 |
| 断开恢复 | 断开客户端后，scutil --dns 输出与连接前逐行一致 |
| 短名称 | 当前客户端虽收到适配器后缀，系统仍没有可用搜索后缀。短名称解析失败，完整域名成功 |

上述客户端版本存在短名称限制，验收使用完整域名。DNS 服务器须有隧道路由和资源授权。多域名实际解析、其他客户端版本和操作系统仍需分别验收。

验收结束已恢复原 VPN 配置，移除临时资源、授权、DNS 容器及测试网络，客户端处于断开状态。修复后的网关程序已安装到本地演示环境。Go 回归用例覆盖多个域名的兼容指令和首个适配器后缀，完整 Go 测试、vet 和两个服务构建通过。
