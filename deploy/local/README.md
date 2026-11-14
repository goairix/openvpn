# 本地 Docker 演示环境

仅用于本机功能体验，正式部署使用 [Docker Compose 指南](../docker/README.md)或 [Linux systemd 手册](../../docs/operations/deployment.md)。这里的 `systemctl` 是单个 OpenVPN 实例的演示适配脚本，不是真实 systemd，也不能用它验收生产配置回滚。

准备权限为 `0700` 的持久目录并挂载到 `/demo`，其中包含 Linux 目标架构的 `openvpn-admin`、`openvpn-gateway`，本目录的三个脚本，以及 `password`、`tls.crt`、`tls.key`。口令和私钥使用 `0600` 权限。已有环境保留数据库、证书与口令，不能重新初始化。另将网关数据目录持久挂载到 `/var/lib/openvpn-demo`，将前端构建目录只读挂载到 `/web`。

以有 Bash、apt 的 Debian 镜像启动；缺少运行依赖时，启动脚本会安装 OpenVPN、nftables、OpenSSL 和 Python 3。以下路径与镜像变量应先设置为本机实际值：

```sh
docker run -d --init --name openvpn-management-local \
  --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -p 127.0.0.1:1194:1194/udp -p 127.0.0.1:18443:8443/tcp \
  --mount "type=bind,src=$DEMO_DIR,dst=/demo" \
  --mount "type=bind,src=$VPN_STATE_DIR,dst=/var/lib/openvpn-demo" \
  --mount "type=bind,src=$WEB_DIST_DIR,dst=/web,readonly" \
  --health-cmd 'python3 /demo/healthcheck.py' \
  --health-interval 5s --health-timeout 10s \
  --health-start-period 60s --health-retries 2 \
  "$DEMO_IMAGE" bash /demo/start.sh
```

访问 `https://127.0.0.1:18443`。示例只映射 UDP 1194；修改 VPN 监听端口或切换 TCP 后，必须相应调整容器端口映射。

启动顺序为网关恢复防火墙策略、启动已保存的 OpenVPN 配置、启动管理端。网关或管理进程退出时容器退出；OpenVPN 失去就绪状态时健康检查失败。健康检查同时验证期望策略已生效、无隔离/配置暂停、真实 OpenVPN 就绪与会话查询、HTTPS 页面与未登录 API 拒绝访问，不能仅凭网页能打开判断成功。

```sh
docker exec openvpn-management-local python3 /demo/healthcheck.py
docker inspect --format '{{.State.Status}} {{.State.Health.Status}}' openvpn-management-local
```

升级旧演示容器时，先停容器并备份数据库及 `/var/lib/openvpn-demo`，把原网关目录完整复制到持久目录后再替换容器。保留旧容器作为停止状态的备份，避免丢失原来仅保存在容器内的 CA、证书和 VPN 配置。
