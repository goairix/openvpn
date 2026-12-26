# Docker Compose 全新部署

适用于全新的 Linux 服务器，使用 Docker Engine 与 Compose v2。默认使用 SQLite，同时支持 **Compose 内置 PostgreSQL** 和 **外部 PostgreSQL**。前端、Go 程序及运行依赖在镜像内构建、安装；服务器不需要 Go、Node.js 或 systemd 单元。本方案不迁移现有服务。

管理端和网关使用同一镜像、两个容器：管理 API 以 UID/GID `10001` 运行；网关通过共享卷中的 Unix Socket 接收结构化操作，运行 OpenVPN、WireGuard 和 nftables。仅网关拥有网络管理权限。OpenVPN 由 Supervisor 管理，容器内的 `systemctl` 适配器只接受该实例的三种固定操作，不依赖宿主机 systemd 或 Docker Socket。

## 1. 准备服务器与端口

- Linux 内核支持 TUN、WireGuard、nftables、network namespace。宿主机先执行 `sudo modprobe tun wireguard`，确认 `test -c /dev/net/tun` 成功；模块加载由宿主机负责。
- 安装 Docker Engine 和 Compose v2：`docker version`、`docker compose version` 均可用。使用普通 Docker Engine，不使用 rootless Docker。
- 把域名解析到服务器公网 IPv4。HTTPS 证书必须覆盖该域名。
- 确认服务器未运行另一套使用同端口的 VPN 服务。Docker 网关使用独立网络 namespace，不接管宿主机的 `tun-vpn`、`wg-vpn` 或 nftables 表。

默认需要放行：

| 用途 | 端口 |
| --- | --- |
| 个人门户、管理端与 ZTNA | TCP 443 |
| OpenVPN | UDP 1194；切换 TCP 时放行 TCP 1194 |
| WireGuard 个人客户端、普通节点 | UDP 51820 |
| WireGuard 地址映射节点 | UDP 52000–52199，仅使用地址映射时需要 |
| 原生 IPsec / IKEv2 | UDP 500、UDP 4500，仅启用 IPsec 时需要 |

Compose 同时发布 OpenVPN 的 TCP/UDP 端口；实际仅配置的协议监听。端口必须同时满足 Compose、管理页面、云安全组/服务器防火墙三处配置。Docker 发布端口可能绕过部分主机防火墙前端规则，来源限制应结合云安全组和 Docker 转发链规则核验。

macOS/Windows Docker Desktop 可以用于功能体验，但实际隧道和转发在其 Linux 虚拟机内，不能代替 Linux 服务器网络验收。内核缺少 WireGuard 或 namespace 能力时，安装客户端软件不能补足内核能力。

## 2. 准备配置、初始密码和证书

准备部署目录（使用官方 GHCR 预构建镜像时只需 `compose.yaml` 与 `.env.example` 两个文件；如需本地源码构建请克隆完整仓库），后续所有 Compose 命令均在此目录执行：

```bash
cd openvpn/deploy/docker
cp .env.example .env
mkdir -p secrets
chmod 700 secrets
```

编辑 `.env`，至少设置 `VPN_PUBLIC_HOST`（例如 `vpn.example.com`，不带 `https://`、端口或路径）。默认使用官方多架构镜像 `IMAGE_NAME=ghcr.io/goairix/openvpn`、`IMAGE_TAG=latest`（生产建议固定为具体发布标签如 `IMAGE_TAG=v1.2.1`）；默认管理网页使用 HTTPS 443，如冲突可改 `HTTPS_PORT=8443`。

在 Bash 中输入初始管理员密码（至少 8 个字符，不会回显）：

```bash
umask 077
read -r -s -p '初始管理员密码: ' initial_admin_password
printf '\n'
printf '%s\n' "$initial_admin_password" > secrets/admin-password
unset initial_admin_password
```

从证书平台下载 **Nginx 格式**，复制证书链 PEM 和私钥；示例路径需替换为实际文件路径：

```bash
install -m 600 /path/to/certificates/fullchain.pem secrets/tls.crt
install -m 600 /path/to/certificates/privkey.pem secrets/tls.key
```

`tls.crt` 应包含服务器证书和中间证书链，`tls.key` 为对应的未加密 PEM 私钥。可参照[正式证书说明](../../docs/operations/domain-tls.md)核验域名、有效期和密钥匹配。证书用于管理网页；OpenVPN CA 与 WireGuard 密钥由平台独立生成。

密码与私钥不放入 `.env` 或镜像。`secrets/` 已忽略，构建上下文采用允许列表，不包含该目录。管理容器启动时将输入文件复制到内存目录并限制为 UID 10001、0600；原文件仍须妥善保管。初始密码只用于首次创建 `admin`，之后改密码使用管理页面，修改该文件不会重置已有账号密码。

安全、监控与反向代理配置：

- **静态加密主密钥（强烈建议生产开启）**：在 `secrets/encryption-key` 写入至少 16 字节随机主密钥（权限 `0600`，例如 `openssl rand -base64 32 > secrets/encryption-key`），容器启动时自动启用 AES-256-GCM 静态加密，用于保护 TOTP 2FA 密钥、OIDC ClientSecret、Webhook HMAC 签名密钥、LDAP / 飞书 / 企微 / 钉钉目录密钥、加密备份口令与 S3 Secret，以及多网关管理平面 mTLS CA 私钥。
- **Prometheus `/metrics` 监控与会话历史留存**：可在 `.env` 中设置 `METRICS_ADDR`（如 `127.0.0.1:9090`；非回环监听地址强制要求提供至少 16 字节的 `secrets/metrics-token` 启用 Bearer Token 鉴权，并自动复用 HTTPS 证书保护传输）及 `HISTORY_RETENTION_DAYS`（默认 `90` 天）。
- **前置 Nginx / 反向代理**：在 `.env` 设置 `TRUSTED_PROXIES=127.0.0.1/32,172.16.0.0/12`，使登录限流正确识别 `X-Forwarded-For` 中的真实客户端 IP。
- **持久化会话**：登录会话以 SHA-256 哈希持久化在 SQLite 或 PostgreSQL `sessions` 表中，重启 `admin` 容器不会丢失在线会话。
- **内置 strongSwan（原生 IPsec / IKEv2）**：网关镜像已预装 `strongswan-swanctl` 与 `strongswan-charon`（由 `supervisord` 托管，默认空闲不接受任何连接），Compose 默认映射 `IPSEC_IKE_PORT=500/udp` 与 `IPSEC_NATT_PORT=4500/udp`。在「VPN 配置 → 原生 IPsec / IKEv2 网关」中启用后即可直接生效（需宿主机内核支持 `xfrm_interface`）。

### 数据库后端选择（SQLite / 内置 PostgreSQL / 外部 PostgreSQL）

默认使用 SQLite（`DB_DRIVER=sqlite`），无需额外配置。若需使用 PostgreSQL，请按实际拓扑二选一：

#### 方案 A：内置 PostgreSQL（Compose 编排）

适用于单机容器化部署、由 Compose 托管 PostgreSQL 实例。数据库仅在 Compose 内部网络可达，不对外暴露宿主机端口。

1. 在 `.env` 中启用 PostgreSQL 驱动和内置服务 profile：
   ```env
   DB_DRIVER=postgres
   COMPOSE_PROFILES=postgres
   # 按需调整镜像与库名（默认 postgres:16-alpine；16/17 使用 /var/lib/postgresql/data，升级到 18 需注意 PGDATA 路径变更）
   # POSTGRES_IMAGE=postgres:16-alpine
   # POSTGRES_USER=openvpn
   # POSTGRES_DB=openvpn
   ```
2. 生成或输入内置数据库密码并写入 `secrets/postgres-password`（不要同时保留 `secrets/db-dsn`，否则会优先使用 `secrets/db-dsn`）：
   ```bash
   umask 077
   read -r -s -p 'PostgreSQL 数据库密码: ' pg_password
   printf '\n'
   printf '%s\n' "$pg_password" > secrets/postgres-password
   unset pg_password
   ```

`postgres` 容器仅挂载 `secrets/postgres-password`，不会接触管理员密码或 HTTPS 私钥；`admin` 容器启动时自动对密码做 URL 编码并在内存目录 `/run/admin-private/db-dsn` 生成连接串。

#### 方案 B：外部 PostgreSQL

适用于已有独立 PostgreSQL / 云数据库（RDS）的场景。

1. 预先在外部 PostgreSQL 创建专用角色与空数据库（权限要求见[部署手册 PostgreSQL 章节](../../docs/operations/deployment.md#42-postgresql)）。
2. 在 `.env` 中设置 `DB_DRIVER=postgres`，保持 `COMPOSE_PROFILES` 注释/未设置（不会启动内置 `postgres` 容器）。
3. 将完整连接串写入 `secrets/db-dsn`（权限 `0600`；URI 中密码特殊字符需百分号编码；远程连接建议使用 `sslmode=verify-full`）：
   ```bash
   umask 077
   cat > secrets/db-dsn <<'EOF'
   postgres://openvpn:替换为经过URI编码的密码@db.example.com:5432/openvpn?sslmode=verify-full&sslrootcert=/run/admin-private/pg-ca.crt
   EOF
   chmod 600 secrets/db-dsn
   ```
4. 若外部数据库使用自签或私有 CA，将 CA 证书保存为 `secrets/pg-ca.crt`（权限 `0600`），容器启动时会自动复制到 `/run/admin-private/pg-ca.crt`（UID 10001 可读）。

> 切换数据库驱动不会自动迁移旧 SQLite 数据，切勿把空 PostgreSQL 库当成旧 SQLite 的替代品直接启动；也不要让多个 `admin` 实例共享同一个业务库。

## 3. 拉取镜像并启动（或本地源码构建）

### 方式 A：直接拉取 GHCR 官方多架构镜像（推荐）

每次推送 `v*` 版本标签时，GitHub Actions 会自动构建并推送支持 `linux/amd64` 与 `linux/arm64` 的多架构镜像至 `ghcr.io/goairix/openvpn`（含 `<tag>`、`<major>.<minor>` 与 `latest` 标签），无需在服务器本地编译：

```bash
docker compose config --quiet
docker compose pull
docker compose up -d --wait --wait-timeout 180
docker compose ps
```

### 方式 B：从源码本地构建（自定义改动或离线镜像源场景）

Compose 使用仓库根目录作为构建上下文。[Dockerfile](Dockerfile) 采用 `FROM --platform=$BUILDPLATFORM` 多阶段构建（Node.js 22 + Go 1.26 + Debian Trixie），按包编译 `./cmd/openvpn-admin` 和 `./cmd/openvpn-gateway` 并自动注入版本、Git Commit 与 UTC 构建时间。如需本地构建，在 `.env` 中可将 `IMAGE_NAME=openvpn-management`、`IMAGE_TAG=local`，然后执行：

```bash
docker compose config --quiet
docker compose build
docker compose up -d --wait --wait-timeout 180
docker compose ps
```

若访问 Docker Hub、Go 模块代理、npm 或 Debian 软件源不畅，可使用受信任的镜像源并不要禁用 TLS 校验：

- 基础镜像：Dockerfile 支持通过 `--build-arg` 替换 `GO_IMAGE`、`NODE_IMAGE`、`RUNTIME_IMAGE`，例如 `docker compose build --build-arg GO_IMAGE=registry.example.com/golang:1.26`。
- 依赖源：支持在 `.env`（或 `--build-arg`）中配置 `GOPROXY`（如 `https://goproxy.cn,direct`）、`NPM_REGISTRY`（如 `https://registry.npmmirror.com`）和 `APT_MIRROR`（如 `http://mirrors.aliyun.com`，因 `ca-certificates` 尚待该步骤安装，需使用 `http://`，APT 仍通过 Debian 密钥环校验包签名）。
- 版本与运行概览核验：启动后可执行 `docker compose exec admin openvpn-admin version` 与 `docker compose exec gateway openvpn-gateway version` 核对构建元信息。登录管理端首页 **「运行概览」** 时，系统会自动识别为 `Docker 容器` 环境，并通过共享 `gateway.sock`（只读 `/net-metrics`）采集展示 **网关侧** 的真实网络接口（`eth0`、`tun-vpn`、`wg-vpn`、`xfrm-vpn` 等）及实时 VPN 流量。

以下以 `vpn.example.com` 为例，替换为实际域名后打开：

- 个人门户：`https://vpn.example.com/`
- 管理端：`https://vpn.example.com/admin`

账号为 `admin`，来源选择“本地账号”，密码为刚才输入的值。如果修改了 HTTPS_PORT，在 URL 上带对应端口。两个入口分别登录。

新安装尚未配置 VPN，没有在线用户属于正常情况。`gateway` 健康表示本地网关接口可用、已配置的 OpenVPN 实例就绪；`admin` 健康还要求数据库期望策略已生效、没有隔离或发布屏障、HTTPS 与未登录接口校验正常。

## 4. 在管理页面配置 VPN

只使用 WireGuard 时可跳过 OpenVPN 配置。

1. **VPN配置**：公网地址填实际域名；监听地址 `0.0.0.0`；端口与 `.env` 的 `OPENVPN_PORT` 一致。选择不与业务网络冲突的 VPN 地址池，预览、保存并发布。
2. **WireGuard配置**：启用，公网地址填实际域名，端口与 `WIREGUARD_PORT` 一致；地址池不要与 OpenVPN/业务网段重叠。映射端口范围必须与 `MAPPING_PORT_RANGE` 对应。
3. 添加专用接入节点、资源和账号，分配资源后由用户登录个人门户下载配置。节点配置在接入节点页面下载。
4. 验证客户端连接、授权访问以及在线撤权，确认页面策略为“已生效”。

`.env` 中的端口只控制 Docker 对外发布，不会覆盖数据库里的 VPN 配置。修改监听端口时需同步修改 `.env` 与页面配置，再执行 `docker compose up -d --wait`；客户端需要下载新配置。公网域名变更也需要更新已保存的 VPN 配置。

容器内 IPv4 转发由 Compose 开启。访问**远端节点承载的内网**时，仍需在节点开启转发，并配置内网返回 VPN 地址池的路由，或在节点使用适当的 SNAT；Docker 不会自动修改远端路由器。访问节点本机隧道 IP 不需要配置其内网路由。参阅[WireGuard 手册](../../docs/operations/wireguard.md)。

若资源直接位于公网网关可达的网络，须考虑 Docker bridge 的额外一跳。NAT 模式较易部署；路由模式需同时规划宿主机、业务网络到容器/VPN 地址池的回程路由，不要只在上游添加一条指向宿主机的路由就认为配置完成。

## 5. 状态、日志与重启

```bash
docker compose ps
docker compose logs --tail=100 admin gateway
docker compose exec admin openvpn-admin version
docker compose exec gateway openvpn-gateway version
docker compose exec admin healthcheck.py admin
docker compose exec gateway healthcheck.py gateway
docker compose exec gateway supervisorctl -c /etc/openvpn-supervisord.conf status
docker compose restart
docker compose up -d --wait --wait-timeout 180
```

日志输出到 Docker 日志，默认每容器最多保留 3 个 10 MB 文件。审计仍保存在数据库。`restart: unless-stopped` 用于 Docker/主机重启后恢复，手动停止的容器不会自动启动。仅 `unhealthy` 不会触发 Docker 自动重启，应查看日志、策略状态和实际故障；网关主进程或 Supervisor 退出会让网关容器退出并重启，OpenVPN 意外退出由 Supervisor 重启。

没有配置 OpenVPN 时，Supervisor 中的 OpenVPN 启动包装进程会等待配置，这是正常行为。管理页面配置回滚由现有运行时执行，Supervisor 负责真正停止和重新启动对应进程。

## 6. 持久化、备份与镜像更新

| Compose 卷 | 内容 |
| --- | --- |
| `admin-data` | SQLite 数据库：账号、授权、配置、审计等（`DB_DRIVER=sqlite` 时使用） |
| `postgres-data` | 内置 PostgreSQL 数据目录（`COMPOSE_PROFILES=postgres` 时使用） |
| `gateway-data` | CA、证书、WireGuard 私钥、下载材料、发布状态与 VPN 配置 |
| `gateway-socket` | 网关通信 Socket 与锁文件，无需作为业务备份 |

默认项目名是 `openvpn-management`，实际卷名带这个前缀。不要随意修改 Compose 项目名，否则会指向一组新卷。**不要执行 `docker compose down -v` 或删除上述数据卷。** 普通 `down` 后再 `up` 会保留数据，但会中断 VPN。

进行一致性备份时停止两项服务，连同密钥、`.env` 和 secrets 一起保护：

```bash
mkdir -p backups
chmod 700 backups
backup_stamp=$(date +%Y%m%d-%H%M%S)
docker compose stop
docker compose run --rm --no-deps --user root --entrypoint tar \
  -v "$PWD/backups:/backup" admin \
  -czf "/backup/admin-$backup_stamp.tar.gz" -C /var/lib/openvpn-admin .
docker compose run --rm --no-deps --user root --entrypoint tar \
  -v "$PWD/backups:/backup" gateway \
  -czf "/backup/gateway-$backup_stamp.tar.gz" -C /var/lib/openvpn-management .
tar -czf "backups/config-$backup_stamp.tar.gz" .env secrets
chmod 600 backups/*"$backup_stamp"*.tar.gz
docker compose up -d --wait --wait-timeout 180
```

备份包含私钥，需放入受限、加密的备份存储。恢复时停止容器，在原卷中恢复**同一时间点**的数据库和网关备份，保持文件属主/权限，然后启动；不要混用不同时间的两份备份。

若使用**内置 PostgreSQL**，停止 `admin` 和 `gateway`（保持 `postgres` 运行以便逻辑导出），在同一停写窗口执行 `pg_dump` 并归档 `gateway-data` 与配置：

```bash
mkdir -p backups
chmod 700 backups
backup_stamp=$(date +%Y%m%d-%H%M%S)
docker compose stop admin gateway
docker compose exec -T postgres sh -c 'pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB"' \
  > "backups/postgres-$backup_stamp.pgdump"
docker compose run --rm --no-deps --user root --entrypoint tar \
  -v "$PWD/backups:/backup" gateway \
  -czf "/backup/gateway-$backup_stamp.tar.gz" -C /var/lib/openvpn-management .
tar -czf "backups/config-$backup_stamp.tar.gz" .env secrets
chmod 600 backups/*"$backup_stamp"*
docker compose up -d --wait --wait-timeout 180
```

若使用**外部 PostgreSQL**，同样先执行 `docker compose stop admin gateway`，在该停写窗口内对外部数据库做 `pg_dump` 或一致性快照，并与 `gateway-data` 归档成套保管。恢复 PostgreSQL 时应恢复到新建空库（例如 `pg_restore --no-owner --no-privileges`），再与同一时间点的 `gateway-data` 配套启动。

全新 Docker 部署后的版本更新：先备份，修改 `.env` 中的 `IMAGE_TAG`（例如升级到 `v1.2.1`；保留旧标签便于回退），拉取新镜像后重建容器：

```bash
# 官方 GHCR 镜像升级（修改 .env 中的 IMAGE_TAG 后执行）：
docker compose pull
docker compose up -d --wait --wait-timeout 180

# 如为本地源码自建镜像，将 docker compose pull 替换为 docker compose build
```

更新会短暂中断连接。日常重建可使用不带 `-v` 的 `docker compose down && docker compose up -d`（仅删除容器与网络，保留全部数据卷）；**严禁执行带 `-v` 参数的 `docker compose down -v`**，因为 `-v` 会永久删除 `admin-data`、`postgres-data` 与 `gateway-data` 中的全部数据库与 VPN CA/私钥。数据库迁移后不要只切回旧镜像；需要回退时还原更新前的配套数据备份。

证书续期：替换 `secrets/tls.crt` 和 `secrets/tls.key` 后执行 `docker compose restart admin`（`openvpn-admin` 原生部署也支持证书文件热加载，无需重启；Docker 部署因 `admin` 重启保留数据库持久化会话，重启同样不会导致在线用户掉线），再核验证书有效期；无需重启网关或重建 VPN 凭证。

## 7. 企业高级特性部署补充（IPv6 / 私有 DNS / ZTNA / IPsec / 加密灾备 / 多网关 mTLS）

- **启用 IPv6 双栈**：在宿主机已开启 IPv6 且网络支持的情况下，可在 `compose.override.yaml` 为 `gateway` 补充 `sysctls`（`net.ipv6.conf.all.disable_ipv6: "0"` 与 `net.ipv6.conf.all.forwarding: "1"`），随后在管理端 OpenVPN / WireGuard 配置页填写 ULA/GUA `/48`–`/96` 隧道地址池即可启用双栈 `table inet` 访问控制与 `ifconfig-ipv6` / `AllowedIPs` 推送。
- **网关内置私有 DNS 代理与无客户端 ZTNA**：在 **「安全与告警 → 私有 DNS 代理」** 开启网关隧道口 `:53` 权限感知 Split-Horizon DNS 解析与查询审计；在 **「无客户端应用（ZTNA）」** 发布内网 HTTP/HTTPS/WebSocket 应用，用户无需安装 VPN 客户端即可通过 `https://<域名>/ztna/<app-id>/...` 受控访问。
- **WireGuard PQ-PSK、WG-over-TLS 443 与受控出口 / 站点互联**：在 **「WireGuard 配置」** 可为 Peer 一键轮换抗量子预共享密钥并启用 443 WebSocket 抗封锁中继（配合 `openvpn-sync tunnel` 使用）；在 **「安全与告警 → 出口节点（Exit Node）」** 与 **「接入节点 → 站点互联」** 可按需开启固定公网出口和受控 Site-to-Site 策略。
- **原生 IPsec / IKEv2**：网关镜像已预装 strongSwan `charon` / `swanctl` 并映射 `500/udp` 与 `4500/udp`，在 **「VPN 配置 → 原生 IPsec / IKEv2」** 启用后即可在个人门户导出 Apple `.mobileconfig` 或 Windows PowerShell 配置脚本（需宿主机内核支持 `xfrm_interface`）。
- **平台内置加密备份与离线校验**：在管理端 **「网关集群 → 加密备份与灾备」** 可配置定时本地或 S3 兼容对象存储（MinIO / R2 / OSS）的 **Argon2id + AES-256-GCM** 加密归档（`.ovpnbackup`）。离线校验或恢复命令：
  ```bash
  docker compose exec admin openvpn-admin restore \
    -archive /var/lib/openvpn-admin/backups/xxx.ovpnbackup \
    -passphrase-file /path/to/passphrase.txt -verify-only
  ```
- **横向扩展远程 mTLS 网关节点**：在管理端 **「网关集群 → 多网关集群与 mTLS」** 注册远程网关并签发一次性 mTLS 凭证包后，在远端 Linux 节点启动：
  ```bash
  openvpn-gateway serve \
    -mtls-listen 0.0.0.0:9443 \
    -mtls-ca /etc/openvpn-gateway/mtls-ca.crt \
    -mtls-cert /etc/openvpn-gateway/gateway.crt \
    -mtls-key /etc/openvpn-gateway/gateway.key \
    tun-vpn /run/openvpn-management/gateway.sock /var/lib/openvpn-management vpn-edge.example.com
  ```
- **个人同步 CLI / AI 运维治理（`openvpn-sync`）与企业身份集成**：用户在个人门户签发 `gax_me_*` 个人同步令牌后，可通过 `openvpn-sync sync`、`probe`（多网关测速）、`tunnel`（WG-over-TLS 中继）和 `check` 管理连接；超级管理员可在 **「安全与告警 → API 令牌与 OpenAPI」** 签发**只读模式（`ReadOnly`）** `gax_sa_*` 服务令牌并配合 `openvpn-sync mcp` 与 `skills/vpn-ops/SKILL.md` 接入 Antigravity / Codex / WorkBuddy / Claude / Cursor（详见 [AI 运维治理指南](../../docs/operations/ai-governance.md)）；同时支持 LDAP、飞书/企微/钉钉、**SCIM 2.0（`/scim/v2/*`）**、OIDC 与 Syslog RFC 5424 外发。

## 权限与实现边界

网关使用 `NET_ADMIN` 管理隧道与规则；地址映射使用 `ip netns`，需要 `SYS_ADMIN` 及取消该容器的默认 AppArmor 限制。`systempaths=unconfined` 允许在新网络 namespace 内设置 IPv4 转发，否则 Docker 默认只读的 `/proc/sys` 会使映射发布失败。没有使用 `privileged`、宿主机网络/PID namespace、宿主机根目录或 Docker Socket。取消系统路径保护会扩大网关对内核接口的访问面，因此这仍是高权限容器，镜像和管理员账号须可信；不要给管理端容器相同权限。

默认 Compose 使用 SQLite；设置 `DB_DRIVER=postgres` 可切换为 PostgreSQL，配合 `COMPOSE_PROFILES=postgres` 使用内置 PostgreSQL 容器，或提供 `secrets/db-dsn` 连接外部 PostgreSQL。内置 `postgres` 容器仅挂载 `secrets/postgres-password` 且只接入 Compose 内部网络，不对外发布端口。`admin` 健康检查通过非特权 `openvpn-admin -print-desired-version` 以只读方式核对 SQLite 或 PostgreSQL 中的期望策略版本，不泄露连接串。生产部署请在目标 Linux 上完成真实客户端验收，不能只看网页或容器健康状态。

参考：[Compose 启动顺序](https://docs.docker.com/compose/how-tos/startup-order/)、[Docker Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/)、[Supervisor 配置](https://supervisord.org/configuration.html)。

## 开发验收

拉取或构建镜像后可运行 `python3 deploy/docker/tests/smoke.py ghcr.io/goairix/openvpn:latest`（或本地自建镜像 `openvpn-management:local`，默认验证 SQLite），或通过 `--db sqlite|postgres-builtin|postgres-external|all` 分别或全量验证 SQLite、内置 PostgreSQL 与外部 PostgreSQL 模式（内置/外部 PostgreSQL 模式可通过 `--postgres-image` 指定镜像，默认 `postgres:16-alpine`）。脚本只创建随机名称 `openvpn-docker-test-*` 的项目、网络与数据卷，测试结束自动清理这些专用测试资源，不访问已有部署。需要空闲的本机 18445/TCP、1196/TCP+UDP、51829/UDP、52200–52201/UDP；不要修改脚本项目名指向现有部署。测试会注入 OpenVPN 端口冲突、杀掉测试网关进程并重建容器。

构建和实际执行的检查、环境差异见 [Docker 验收记录](../../docs/operations/docker-validation.md)。
