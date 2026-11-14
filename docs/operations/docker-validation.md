# Docker 全新部署验收

日期：2026-11-15。范围是 [Compose 全新部署](../../deploy/docker/README.md)，不包含旧服务器迁移，不合并管理员数据权限实验分支。

## 环境与构建

- 本机 Docker Desktop 的隔离 Linux arm64 容器，内核 `7.0.12-linuxkit`。
- Go 1.26.10、Node.js 22；Debian Trixie 用户空间、OpenVPN 2.6、nftables 1.1.3、wireguard-tools 1.0.20210914。
- Docker Hub 下载被本机网络重置，实际构建使用受信任内部镜像源的 Go/Node 镜像；运行层暂以 Debian Trixie 的 Go 镜像替代官方 `debian:trixie-slim`，npm 使用已有完整性校验缓存。Dockerfile 中声明的运行依赖全部按相同步骤安装。
- 默认官方基础镜像组合在此网络中未能直接拉取验证；目标 amd64 服务器、正式证书和真实公网客户端未在本次环境验收。不能把本记录等同于生产网络验收。

## 自动检查

1. `docker compose config --quiet`、Bash/sh 语法、Python 编译检查与 `git diff --check`。
2. Dockerfile 完整多阶段构建：`npm ci`、TypeScript/Vite 构建及两个 Go 可执行文件编译。保留现有前端 bundle 大小提示。
3. `go test ./...`、`go vet ./...`、两个入口 `go build`、`go test -race ./internal/runtime/wireguard`。均用独立的 Go 1.26.10 执行，未改全局 Go 1.25。
4. `TestMappedNamespacesEmptyInstallation`：先复现新系统没有 `/run/netns` 时的空输出解析失败，再验证空输出/空数组/已有 namespace/损坏 JSON/命令失败各分支。

## Compose 流程

运行 `python3 deploy/docker/tests/smoke.py openvpn-management:docker-test`，使用随机命名的测试项目、独立数据卷和临时密码/证书。覆盖：

- 干净卷启动、真实本地账号登录、管理 API 以 UID 10001 运行、Socket 权限 `0660:10001`。
- 仅配置 WireGuard 时重建容器，主接口与策略恢复。
- OpenVPN 配置发布、WireGuard 映射节点建立、节点凭证下载、创建用户和资源授权、用户下载包含映射地址的配置。
- 用真实 UDP 监听制造 OpenVPN 端口冲突，候选配置启动失败，恢复此前配置且网关重新就绪。
- 强制重建容器后，账号、授权、资源、设备公钥身份、CA/服务器密钥及映射运行时保持。
- 杀死网关进程后，容器自动重启，OpenVPN 与 WireGuard 策略重新生效；运行时 namespace 标记放入 tmpfs，避免重启残留。

测试结束只删除本次创建的项目和卷，未停止原有本地体验容器。

## 实际数据通路

在独立容器中使用与 Compose 网关一致的权限：NET_ADMIN、SYS_ADMIN、AppArmor unconfined、systempaths unconfined、TUN 和 IPv4 转发。没有使用 privileged 或 host 网络。

- `TestApplyPolicyLinux`、`TestSitePublicationBarrierCallbacks`。
- `TestOpenVPNOnlineRevocation`、`TestSiteOpenVPNRevocation`：路由与 NAT 模式的实际 OpenVPN、TCP/UDP 流量及在线撤权。
- `TestWireGuardOnlineRevocation`、`TestWireGuardMixedProtocols`、`TestWireGuardTunnelNodeRevocation`：双协议转发、隧道节点访问、撤权、密钥轮换与旧密钥拒绝。
- `TestWireGuardRuntimeLinux`、`TestMappedRuntimeLinux`：实际 peer/route 同步、映射端口与 namespace 所有权、故障清理及恢复。
- `deploy/linux/tests/wireguard-overlap.py --product` 使用生产运行时测试入口：两节点相同原始网段的独立 TCP/UDP 回包、在线撤权后其他授权仍可达、节点主动访问/未映射目标/伪造用户源地址被拒绝。探测所需 `iputils-ping` 仅装在一次性测试容器中。

## 部署约束

镜像依赖 Linux 内核的 WireGuard、TUN、nftables 和 network namespace 能力；容器不会替代宿主机内核模块。映射能力要求高权限网关，系统路径保护放宽仅施加于网关。Compose 发布端口和管理页面端口必须一致。远端节点的本机防火墙、转发与回程路由仍需单独验收。
