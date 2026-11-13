# WireGuard 开发验收与待部署检查

日期：2026-11-13。对应[设计](2026-11-13-wireguard-design.md)、[实施计划](../plans/2026-11-13-wireguard.md)及[部署文档](../../operations/wireguard.md)。本记录区分隔离开发验收与用户实际网络验收。

## 已执行检查

| 范围 | 实际检查与结果 |
|---|---|
| Go | `go test ./...`、`go vet ./...`、两个入口 build 通过；admin、credential、application、runtime/wireguard、runtime/gateway、runtime/vpn、gateway、publish、policy 的 race 通过 |
| 仓储 | SQLite 和专用 PostgreSQL 16 容器的 `TestRepositoryContract`、`TestWireGuardRepository` 通过，PostgreSQL 实际运行，未跳过 |
| 前端 | npm ci（隔离缓存）和 build 通过；wireguard、sites、portal、disconnect 四个浏览器流程通过；窄屏检查、键盘协议选择、下载文件名、个人/管理端与模块限制覆盖。构建仍有大包提示 |
| 密钥与运行时 | 真 Linux `TestWireGuardRuntimeLinux` 通过：生成 key 被 wg 接受；实际 syncconf、接口/路由/peer 读回、站点配置导出、路由丢失检测及修复、重开/撤销/停用；仅修改公网端点、元数据写盘失败后重试、新端点配置下载通过 |
| 真实流量 | `TestWireGuardOnlineRevocation` 与 `TestWireGuardMixedProtocols` 通过，分别覆盖 WG→WG、OVPN→WG、WG→OVPN；复用两用户两站点、独立网络命名空间、真实 OpenVPN/WireGuard 和应用 TCP/UDP 回显 |
| 在线撤权 | 保持已有 TCP/UDP；撤销资源 A，记录版本 2 确认时间，此后应用报文超时阻断；资源 B 的 TCP/UDP 保持可达。第二用户/站点不受影响 |
| 身份边界 | 用户冒用其他用户/站点源地址、站点冒用用户、用户互访、站点主动跨站点均拒绝；站点消失和错误出口路由不能泄漏流量；宽泛 established 规则不能绕过检查，测试路径不存在 flowtable |
| 吊销与换 key | 真隧道移除 peer 后原流量阻断；新公钥安装后旧私钥不能恢复访问；替换客户端 key 后仅当前授权恢复 |
| OpenVPN 回归 | `TestOpenVPNOnlineRevocation` 与 `TestSiteOpenVPNRevocation` 的 route/nat 子用例、实际 nft 发布/启动屏障回归通过；`site-systemd.py prepare/fault` 验证真实 OpenVPN 配置重启、失败回滚保留屏障和重试恢复 |
| systemd 故障 | `wireguard-systemd.py prepare` 四处故障注入（peer、route、nft、解除屏障）均保持两个接口阻断；同版本重试恢复。丢弃 HTTP 响应后读回恢复，旧 peer 吊销/换 key，WG-only 独立 systemd 服务重启通过 |
| systemd 重启 | 实际重启专用 QEMU VM，控制面先停用以检查启动默认拒绝，再启动控制面；`verify` 通过，server key 摘要不变、已吊销 peer 未复活、站点路由及发布恢复、OpenVPN 服务 active |

隔离环境：Ubuntu 22.04.5 ARM64，Linux 5.15.0-203-generic、OpenVPN 2.6.22、wireguard-tools 1.0.20210914。所有命名空间、systemd 故障和重启都在 hostname=`openvpn-systemd-test` 的专用虚拟机运行；未修改用户公网/家庭服务器、公司 OpenVPN Connect、macOS 路由或 DNS。

真实测试发现并修复：iproute2 在创建接口时忽略 alias（改为单独设置并核验）；wg AllowedIPs 输出以空格分隔；iproute2 将路由协议 186 显示为名称（强制数字读回）；OpenVPN 站点下载补上 WireGuard 用户池回程。测试回显服务使用 IP_PKTINFO 保留 UDP 目标资源地址，避免误把另一资源的回包当作同一资源。

复跑命令（仅隔离 Linux，具备 Go 时）：

```bash
sudo unshare --mount --net env WIREGUARD_INTEGRATION=1 OPENVPN_INTEGRATION=1 \
  go test -count=1 -v ./internal/gateway \
  -run 'Test(WireGuard|SiteOpenVPNRevocation|OpenVPNOnlineRevocation|ApplyPolicyLinux|SitePublicationBarrierCallbacks)'
sudo unshare --mount --net env WIREGUARD_INTEGRATION=1 \
  go test -count=1 -v ./internal/runtime/wireguard -run TestWireGuardRuntimeLinux
sudo python3 deploy/linux/tests/wireguard-systemd.py prepare
# 只重启专用 VM；源码/脚本放在持久目录，不放 /tmp。
sudo reboot
sudo python3 deploy/linux/tests/wireguard-systemd.py verify
```

本次在 macOS 交叉编译 Linux ARM64 测试二进制和 gateway，通过 SSH 传到上述 VM，再在 unshare 内执行相同测试入口；进程退出码为 0，无 skip。systemd 脚本在首次失败时有人工修正测试编排（响应 Status 包装、异步 socket 等待、新命名空间 version=0 默认拒绝），最终 prepare/verify 完整通过。没有把测试脚本故障当作产品通过证据。

## 2026-11-14 Windows 本机 RDP 实机联调

- 环境：Windows Server 2025，站点 `home-site`（`10.68.0.2`），LAN `192.168.10.10`；Mac 用户 `10.68.0.3`。Mac 当前位于家庭 LAN，公司 OpenVPN 保持连接，未切换外部网络。
- 失败证据：公网 IPv4 forwarding 为 1，站点 AllowedIPs 和授权正确，抓包确认 SYN 从 `wg-vpn` 进入并发出。Windows WireGuard 接口收到 SYN，RDP 在 IPv4 3389 监听并生成 SYN-ACK，但回复从 VirtIO LAN 接口发送，随后从 LAN 返回被标记 `Not locally destined` 丢弃。
- 定位：未指定源地址的路由查询选择 WireGuard；指定业务源 `192.168.10.10` 后选择 LAN 默认路由 `192.168.10.1`。仅在隧道启用 WeakHostReceive/WeakHostSend 不足以完成本机服务回程。
- 修正：用户在 Windows 按 LAN IP 唯一定位接口，临时启用该接口的 WeakHostSend。修改后的带源地址 Find-NetRoute 查询报错，但不影响随后真实连接成功。
- 通过：助手直接在用户 Mac 确认 `route -n get 192.168.10.10` 使用 `utun7`，`nc -vz -G 3 192.168.10.10 3389` 成功，用户独立复测成功。结合公网与 Windows 抓包，验证了经公网隧道访问 Windows 本机 TCP 3389，非 LAN 直连。
- 脚本同步：站点脚本补齐 LAN WeakHostSend，沿用现有 SYSTEM 启动/周期任务。完整更新脚本及任务尚未部署到用户 Windows，也未验证重启恢复。
- 未验收：RDP 登录、其他家庭设备转发、外部网络、公司业务/DNS、真实链路撤权与重启恢复。不能据本次单端口成功勾选下列整项验收。

## 2026-11-14 Windows 部署包开发验证

- 在现有站点下载接口增加 ZIP 格式与 LAN IPv4 参数；普通配置保持原行为。
- API 测试覆盖个人会话/无模块权限拒绝、站点范围外地址、IPv6、命令片段、网络/广播地址拒绝；ZIP 内文件权限、凭证只存在于配置文件、响应禁止缓存及普通下载回归。
- PowerShell 在隔离 Linux 容器中进行语法检查和模拟 Windows cmdlet 测试：接口精确选择、LAN 回程属性、隧道属性、错误别名/同一网卡拒绝、新建/复用匹配隧道、重复安装保留原备份、卸载恢复、不同公钥拒绝及检查设置缺失时明确失败。
- Go 全量 test/vet、双入口本机与 Linux amd64 build、admin race 通过；前端 npm ci/build、WireGuard 与站点浏览器流程通过，覆盖部署包必填校验、请求参数、ZIP 文件名及原配置下载回归。构建仍有已有的大包提示。文档相对链接与 diff 检查通过。
- 完整安装包尚未在用户 Windows 安装；真实服务/ACL/任务调度、重启后无人登录恢复、其他 LAN 设备转发仍列为待验收。

## 待实际部署后验收

以下尚未执行，不能据 Linux 结果勾选：

- [ ] 公网真实域名/IP、UDP 安全组、独立用户池确认；域名全部解析结果不落入客户端 AllowedIPs。
- [ ] 家庭 Windows Server 2025 安装服务，密钥 ACL 与签名/执行策略正确，SYSTEM 转发任务实际运行。
- [ ] Windows 重启且无人登录后隧道建立，转发与弱主机设置在接口重建后恢复；访问本机 `192.168.10.10` 和另一台真实家庭设备。
- [ ] VyOS `192.168.10.1` 实际版本/过滤器核验；用户池经 `192.168.10.10` 回程正确，重启后路由保留。
- [ ] macOS 在非家庭 LAN 的外部网络，**公司 Connect 全程维持连接**；开启/关闭家庭 WireGuard 前后公司业务与 DNS不变，家庭授权资源正确选路。
- [ ] 实际 Windows/VyOS 链路中保持 TCP/UDP 后撤权、保留其他授权资源、吊销旧 key、站点断线恢复。

限制：IPv4、单 WG 接口、每账号每协议一份凭证；不自动处理目标地址重叠，不实现家庭 DNS 分流，不推送新增 WireGuard 路由。新增范围/端点变更需重新下载导入。Windows 修正命令已实机验证，完整脚本和计划任务仍待实机执行，必须完成上述剩余验收。

## 独立审查

完整分支审查发现一项 Important：仅修改 WireGuard 公网端点时，内核状态不变，原核验跳过了导出所依赖的持久化元数据，导致新配置下载失败。现将端点和 peer 身份绑定元数据纳入生效核验；真实 Linux 测试先复现失败，再验证端点更新、元数据写入故障与重试恢复。修复后全量 Go 测试、vet、两个入口 build 及 `runtime/wireguard` 与 `runtime/gateway` 的 race 通过。没有延期处理的 Minor 项。

实施决策：沿用当前功能分支；技能脚本不可执行时手工记录验证；OpenVPN 区分下发路由与本机站点路由，避免跨协议出口冲突；内核故障验收集中在隔离 Linux；导出范围记录复用现有事务及确认发布，避免增加仓储接口；Windows 接口重建后由 SYSTEM 定时任务重设转发。前述选择分别需要保持工作区不混入无关改动、保留验收记录、验证跨协议选路、区分隔离与实机证据、确保发布幂等，以及在 Windows 实机核验任务与接口行为。
