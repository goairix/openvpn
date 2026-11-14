# WireGuard 重叠网段验证记录

2026-11-14：产品实现、页面、隔离 Linux 数据路径与 systemd 故障恢复验收通过。未连接生产服务器或修改其他 VPN。Windows/macOS 映射模式仍需实机验收。

## 环境

- 专用容器 `openvpn-overlap-test`：Linux 7.0.12-linuxkit、nftables 1.1.3、wireguard-tools 1.0.20210914，使用真实内核 WireGuard。
- 独立 QEMU 写时复制磁盘：Ubuntu 22.04.5、Linux 5.15.0-203-generic、nftables 1.0.2、systemd 249。从旧版测试 VM 复制，原磁盘未改动。
- SQLite 临时数据库及独立 PostgreSQL 16 容器；PostgreSQL 测试必须使用专用空数据库。重复使用有残留的库曾造成用户数量断言失败，换新库全量重跑通过。
- Go 1.26.10 使用绝对路径和 `GOTOOLCHAIN=local`，未修改机器原 Go 工具链。

## 隔离测试网络与授权

本节地址来自专用测试脚本的合成网络，不对应实际部署。

先执行原型脚本的 `--without-nat` 分支，预期 TCP 超时；开启转换后通过。最终使用 `--product` 调用产品 `Runtime.Apply/Verify` 和 `Firewall.ApplyPolicy`，不是仅测试手工规则。

```sh
# Linux arm64 测试二进制；不要在生产主机运行网络验收。
GOOS=linux GOARCH=arm64 go test -c -o /tmp/wg.test ./internal/runtime/wireguard
WIREGUARD_INTEGRATION=1 /tmp/wg.test -test.run 'Test(WireGuardRuntimeLinux|MappedRuntimeLinux)$' -test.v
python3 deploy/linux/tests/wireguard-overlap.py --product
```

脚本要求专用容器主机名 `openvpn-overlap-test`，需要 root、iproute2、nftables、WireGuard、conntrack、Python 3，测试二进制置于 `/tmp/wg.test`。退出清理自身网络对象。

| 验证项 | 结果 |
| --- | --- |
| 两个隔离测试节点的目标均为 `192.168.10.10`，访问地址分别为 `172.22.102.10`、`172.22.103.10`，节点端口 52000/52001 | 同一用户使用相同源端口同时建立 TCP/UDP，分别返回 A/B，未串线 |
| 原直连目标 `192.168.20.10` | 同时返回 D，保持兼容 |
| 撤销 A 授权 | 已有 TCP/UDP 后续报文被阻断；B 和直连 D 继续可用 |
| 共享接口 AllowedIPs、根命名空间路由 | 不含映射节点重叠真实前缀 |
| 用户访问未映射真实地址、伪造用户源地址、节点主动访问用户或其他节点 | 被拒绝 |
| WireGuard socket 在根命名空间创建，接口移入节点 namespace | 节点通信正常；删除接口后释放 socket，重复创建可用 |

内部 veth 按端口从 `198.18.0.0/15` 计算独立 `/31`：基址加 `2 × port`，根端为偶数地址，隔离端为下一地址。52000 对应 `198.19.150.64/31`；只添加实际分配段。域校验及运行时检查拒绝已知配置网络、主机地址和路由冲突，不覆盖现有主机路由。

## 故障、恢复与升级

实际 Linux 测试通过：

- 模拟 namespace 创建后归属身份读取失败，重试能清理并恢复。最终审查发现该窗口原先无法恢复，已用先持久化随机归属名称、同步目录的方式修复。
- namespace 身份不符或含外部接口时拒绝清理，不破坏原映射；端口被其他进程占用时失败，外部 socket 保持可用。
- 映射路由被删除、NAT 表被清空后验证失败；重新应用后恢复。活动映射密钥不能直接删除。
- 进程重新打开持久化状态后校验成功；节点删除后可释放密钥。

实际 systemd VM 按以下阶段执行，阶段之间在宿主机终止**专用测试 VM**进程模拟硬断电，再用同一测试磁盘启动：

```sh
sudo python3 deploy/linux/tests/wireguard-systemd.py mapping-prepare
# 仅在宿主机对专用测试 VM 执行硬断电并重新启动。
sudo python3 deploy/linux/tests/wireguard-systemd.py mapping-verify
```

脚本只允许 `openvpn-systemd-test` 主机，使用既有隔离服务、8443 测试管理端和测试凭证。它会修改测试服务/节点，严禁在真实部署执行。

- 接口移动阶段注入失败，发布屏障覆盖 `wgm-*`；网关服务重启先默认拒绝，恢复后正常发布。
- 发送完整策略后主动丢弃 HTTP 响应，重试仍可恢复已生效状态。
- 删除清理注入失败，节点保留删除待清理状态和 52000 预约；硬断电启动后，管理端尚未启动时网关保持默认拒绝。
- 恢复管理端并完成清理后，52000 可重新绑定，另一个映射节点 52001、访问路由和导出 Endpoint 恢复。OpenVPN managed 服务仍为 active。
- 旧版 VM 升级前后原账号、资源、授权、目录配置、密码哈希以及既有节点/凭证原字段保持，网关原密钥文件 SHA-256 不变。较早版本缺失的节点部署标识、地址预约元数据由既有迁移补齐，不改变原地址和密钥。
- SQLite/PostgreSQL 旧 JSON 缺少映射字段时有效默认范围为 52000–52199；读取不会写回数据库或给旧配置序列化增加字段。两个独立仓储实例并发预约同一端口只有一次成功。

以上为具体故障点与一次硬断电流程的实测，不代表穷举所有指令间断电窗口。

## API、页面与代码检查

- `go test ./...`、`go vet ./...`、两个服务入口 `go build` 通过。
- application、store、runtime/gateway、runtime/wireguard、credential、gateway 的 `go test -race` 通过；store 在实际 PostgreSQL 空库重跑通过。
- `npm --prefix web ci`、`npm --prefix web run build` 通过。构建仍提示现有大 JS 分包警告。
- 浏览器用例 `sites.cjs`、`wireguard.cjs`、`mapping.cjs` 通过。页面测试使用 mock API；API 边界由 Go 测试独立覆盖。
- 浏览器验证自定义范围 53000–53009、条件字段、删除待清理端口冲突、小数拒绝、上边界成功、同节点原端口可保存、仅节点模块管理员权限及 1440/390 宽布局。
- API 验证负数、小数、超过 65535、范围外值及缺少节点端口被拒绝；中文审计不含密钥。映射范围覆盖已知字面量公网端点时在保存事务中拒绝。

## 尚未验证

- Windows 节点 + macOS 官方 WireGuard 客户端的完整映射连接、用户真实安全组/路由器/目标防火墙，以及生产数据库升级。
- 本轮未使用真实 OpenVPN 客户端访问映射资源；已有策略测试与 systemd 服务回归不替代该端到端验收。
- 200 个同时活跃映射节点的容量和性能。200 仅为推荐端口范围数量。

部署和单节点切换见 [WireGuard 运维文档](wireguard.md#可选地址映射多个节点使用相同内网)，升级与备份见[部署文档](deployment.md#10-版本升级与回滚)。
