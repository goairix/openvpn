# GoAirix OpenVPN 部署与运维手册

文档更新日期：2026-12-27（适用版本 **v1.3.0**）。适用于本仓库当前实现：Go 管理后台（4 层 DDD + SQLite WAL / PostgreSQL）、React 管理界面与运行概览仪表盘、单台 Linux 网关（OpenVPN Community 2.6 + 可选 WireGuard / 原生 IPsec IKEv2 + 私有 DNS 代理 + 无客户端 ZTNA + 443 边缘复用/反向穿透/托管代理 + 轻量 SD-WAN），并可按需扩展多台远程 TLS 1.3 mTLS 网关节点。本文以 Debian/Ubuntu、systemd 和 IPv4 为操作基线；其他发行版需调整软件包名称和路径。

本文示例域名、地址、版本号均需按实际环境替换。Linux 安装、服务操作和备份命令在目标服务器的 root Bash 中执行；编译命令在源码根目录以普通用户执行。除明确标注外，不在正在运行的生产服务器上执行测试环境命令。

WireGuard 接入节点、Windows 服务、内网回程和双 VPN 共存步骤见 [WireGuard 部署补充](wireguard.md)。两协议共用账号、资源授权和发布屏障。

已有专属域名和正式 SSL/TLS 证书时，参阅[正式域名与 HTTPS 配置](domain-tls.md)：包含 DNS、完整证书链与私钥核验、8443/443 配置、个人与管理入口、VPN 域名及证书续期步骤。

需要全新容器部署时，使用 [Docker Compose 部署](../../deploy/docker/README.md)：镜像内编译、分容器运行、独立数据卷和 HTTPS 证书挂载。本文以下仍为 Linux systemd 部署步骤。

## 1. 部署结构与前置规划

```text
浏览器 ── HTTPS 8443 ── openvpn-admin（普通系统账号）── SQLite / PostgreSQL
                               │
                        本机 Unix Socket
                               │
                      openvpn-gateway（root）
                         │              │
                      nftables      systemd / PKI
                                        │
VPN 客户端 ── UDP/TCP 指定端口 ── openvpn-managed ── 业务网络
```

| 项目 | 规划要求 |
| --- | --- |
| 操作系统 | Linux，PID 1 为 systemd；提供 `/dev/net/tun`、nftables 和 IPv4 转发能力 |
| VPN 软件 | OpenVPN Community 2.6；发行版软件包若仍为 2.5，需先通过受信任的软件源安装 2.6 |
| 管理地址 | 例如 `https://vpn-admin.example.com:8443`；TLS 证书必须匹配访问域名 |
| VPN 地址 | 例如 `vpn.example.com`；公网或内网均可，但客户端必须能访问 |
| VPN 端口 | 例如 UDP 1194；协议与配置页保持一致 |
| 隧道网段 | 选择与服务器、业务网络、客户端常用网络不重叠的 IPv4 网段 |
| 数据库 | 单机默认 SQLite；需要独立数据库服务时使用 PostgreSQL，已有契约测试覆盖 PostgreSQL 16 |
| 网络方式 | NAT 或路由转发；路由模式必须在业务网络配置返回隧道网段的路由 |
| 时间 | 网关与数据库保持时间同步，避免证书验证和审计时间异常 |

防火墙和云安全组需允许客户端访问实际 VPN 端口，允许指定运维来源访问管理端 TCP 8443。若普通用户也通过公网下载配置，应允许他们访问个人门户所需的 HTTPS 地址。数据库只向管理服务开放；网关 Socket 不通过 TCP 暴露。

管理网页可访问不代表 VPN 数据通路正常；上线前必须完成第 7 节的实际连接和撤权验收。容量没有固定的已验证上限，应按并发连接、吞吐、资源规则数量及审计增长进行压测。

## 2. 获取发布包与源码编译

### 2.1 直接下载 GitHub Releases 预编译发布包（推荐，免装 Go / Node.js）

每次推送 `v*` 版本标签时，GitHub Actions 会自动构建并发布完整的 Linux 服务端安装包（同时包含 `bin/openvpn-admin`、`bin/openvpn-gateway`、`bin/openvpn-sync`、`web/` 前端产物、`systemd/` 单元、`skills/vpn-ops/SKILL.md` 与 `SHA256SUMS`）：

```bash
# 以 v1.2.0、linux/amd64 为例（ARM64 将 amd64 改为 arm64）
TAG=v1.2.0
ARCH=amd64
PACKAGE="goairix-openvpn-${TAG}-linux-${ARCH}.tar.gz"

curl -fSLO "https://github.com/goairix/openvpn/releases/download/${TAG}/${PACKAGE}"
curl -fSLO "https://github.com/goairix/openvpn/releases/download/${TAG}/SHA256SUMS.txt"
grep " ${PACKAGE}$" SHA256SUMS.txt | sha256sum -c -
```

校验通过后可直接跳至第 3 节安装。此外，GitHub Releases 还会同步发布两类轻量专用包：
- **独立边缘网关包**（仅部署 `openvpn-gateway`，适用于多网关集群中的远程 TLS 1.3 mTLS 网关节点）：`goairix-openvpn-gateway-${TAG}-linux-{amd64,arm64}.tar.gz`（安装步骤见 [3.5 节](#35-仅安装独立边缘网关节点只部署-openvpn-gateway不装-admin)）；
- **独立客户端 CLI / AI MCP 包**（个人电脑使用）：`openvpn-sync-${TAG}-{darwin,linux,windows}-{amd64,arm64}.{tar.gz,zip}`（见 [AI 运维治理指南](ai-governance.md)）。

### 2.2 从源码自行编译：构建工具

- Go：以 `go.mod` 为准，当前要求 Go 1.26.0 或兼容的更新版本，构建使用 Go 1.26.10。
- Node.js：可使用 Node.js 22，配套 npm；使用仓库的 `web/package-lock.json` 安装依赖。
- Git，以及访问 Go 模块和 npm 镜像源的网络条件。不要通过关闭 TLS 校验解决下载失败。

需要与其他项目使用不同 Go 版本时，可指定独立安装的工具链，例如：

```bash
GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" version
GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test ./...
GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" build ./cmd/openvpn-admin ./cmd/openvpn-gateway
```

按实际安装位置调整路径；`GOTOOLCHAIN=local` 仅作用于当前命令。不需要修改全局 `go env -w`、PATH 或默认 Go 的符号链接。

记录源码版本和工具链版本：

```bash
git rev-parse HEAD
git status --short
go version
node --version
npm --version
```

正式构建应使用已提交且工作区干净的版本。不要把本地数据库、密码文件、私钥、`.conf` 或 `.ovpn` 放入发布包。

### 2.3 检查、编译与打包

三个入口均由各自目录下的多个 Go 文件组成。构建时传入包路径 `./cmd/openvpn-admin`、`./cmd/openvpn-gateway` 与 `./cmd/openvpn-sync`，以包含完整的启动代码。下面第一条 `go build` 只检查能否编译，带 `-o` 的交叉编译命令才会把二进制写入发布目录。

下面以 Linux amd64 为例；ARM64 服务器把 `TARGET_ARCH` 改为 `arm64`。不需要在运行服务器安装 Node.js 或 Go。

```bash
set -euo pipefail
TARGET_ARCH=amd64
RELEASE_ID=$(git rev-parse --short=12 HEAD)
COMMIT_SHORT=$(git rev-parse --short HEAD)
BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)
BUILD_PKG=github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo
LDFLAGS="-s -w -X ${BUILD_PKG}.Commit=${COMMIT_SHORT} -X ${BUILD_PKG}.BuildTime=${BUILD_TIME}"
RELEASE_DIR="release/goairix-openvpn-${RELEASE_ID}-linux-${TARGET_ARCH}"

go test ./...
go vet ./...
go build ./cmd/openvpn-admin ./cmd/openvpn-gateway ./cmd/openvpn-sync
npm --prefix web ci
npm --prefix web run build

mkdir -p "$RELEASE_DIR/bin" "$RELEASE_DIR/web" "$RELEASE_DIR/systemd" "$RELEASE_DIR/docs" "$RELEASE_DIR/skills/vpn-ops"
CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_ARCH" go build -trimpath -ldflags "$LDFLAGS" -o "$RELEASE_DIR/bin/openvpn-admin" ./cmd/openvpn-admin
CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_ARCH" go build -trimpath -ldflags "$LDFLAGS" -o "$RELEASE_DIR/bin/openvpn-gateway" ./cmd/openvpn-gateway
CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_ARCH" go build -trimpath -ldflags "$LDFLAGS" -o "$RELEASE_DIR/bin/openvpn-sync" ./cmd/openvpn-sync
cp -R web/dist/. "$RELEASE_DIR/web/"
cp deploy/linux/*.service "$RELEASE_DIR/systemd/"
cp skills/vpn-ops/SKILL.md "$RELEASE_DIR/skills/vpn-ops/SKILL.md"
cp README.md CHANGELOG.md LICENSE "$RELEASE_DIR/"
cp docs/operations/*.md "$RELEASE_DIR/docs/"
git rev-parse HEAD > "$RELEASE_DIR/REVISION"
(cd "$RELEASE_DIR" && shasum -a 256 bin/openvpn-admin bin/openvpn-gateway bin/openvpn-sync web/index.html > SHA256SUMS)
tar -C release -czf "${RELEASE_DIR}.tar.gz" "$(basename "$RELEASE_DIR")"
(cd release && shasum -a 256 "$(basename "$RELEASE_DIR").tar.gz" > "$(basename "$RELEASE_DIR").tar.gz.sha256")
```

本地快速编译也可直接使用 `make build`（自动通过 `-ldflags` 注入当前 Git Commit 与 UTC 构建时间）；部署后可执行 `openvpn-admin version` 与 `openvpn-gateway version` 核对打入二进制的版本、提交、构建时间、Go 版本及平台信息。

跨平台编译成功不等于目标服务器验收通过。涉及并发实现时补跑受影响包的 `go test -race`；网关变更还需在隔离 Linux 环境执行：

```bash
OPENVPN_INTEGRATION=1 WIREGUARD_INTEGRATION=1 go test -count=1 -v ./internal/infrastructure/runtime/firewall ./internal/infrastructure/runtime/wireguard
```

该测试需要 OpenVPN、nftables、iproute2、OpenSSL、Python 3、TUN 和网络命名空间权限，不能直接在生产网关上运行。PostgreSQL 契约测试使用专用空测试库，通过 `OPENVPN_TEST_POSTGRES_DSN` 配置，不得指向生产库。

前端目前可能提示单个 JS 文件超过 500 KB；这属于构建体积提示，不代表构建失败。交付时必须包含 `web/` 的完整构建目录，而不只是 `index.html`。

## 3. 服务器准备与安装

### 3.1 安装运行依赖

```bash
apt-get update
apt-get install -y openvpn nftables iproute2 openssl ca-certificates curl jq sqlite3 python3
openvpn --version
nft --version
ps -p 1 -o comm=
test -c /dev/net/tun
```

确认 OpenVPN 为 2.6，再继续。仓库单元依赖 `/usr/sbin/openvpn` 和 `/usr/bin/test`；路径不同需调整单元文件。`openvpn-managed` 是本系统唯一管理的 OpenVPN 服务，不要同时启动另一个监听相同端口或使用相同隧道的发行版实例。

```bash
getent group openvpn-admin >/dev/null || groupadd --system openvpn-admin
id openvpn-admin >/dev/null 2>&1 || useradd --system --gid openvpn-admin --home-dir /var/lib/openvpn-admin --no-create-home --shell /usr/sbin/nologin openvpn-admin
install -d -o root -g openvpn-admin -m 0750 /etc/openvpn-management
install -d -o root -g root -m 0755 /usr/local/share/openvpn-management/web
```

`openvpn-admin` 使用普通系统账号；网关与托管 OpenVPN 服务按仓库单元以 root 运行。不要把管理后台改成 root，也不要把管理账号加入其他高权限组。

### 3.2 解包并安装

上传发布包及校验文件到服务器同一目录，校验后解包。下列 `PACKAGE` 填写实际文件名，不能原样使用占位值。

```bash
set -euo pipefail
PACKAGE="goairix-openvpn-v1.2.0-linux-amd64.tar.gz"
# 若来自 GitHub Releases，用 SHA256SUMS.txt 校验；若本地自建包，用 "${PACKAGE}.sha256" 校验
if [ -f SHA256SUMS.txt ]; then
  grep " ${PACKAGE}$" SHA256SUMS.txt | sha256sum -c -
elif [ -f "${PACKAGE}.sha256" ]; then
  sha256sum -c "${PACKAGE}.sha256"
fi
install -d -m 0755 /opt/openvpn-management/releases
tar -xzf "$PACKAGE" -C /opt/openvpn-management/releases
RELEASE_PATH="/opt/openvpn-management/releases/${PACKAGE%.tar.gz}"
(cd "$RELEASE_PATH" && sha256sum -c SHA256SUMS)
install -m 0755 "$RELEASE_PATH/bin/openvpn-admin" /usr/local/bin/openvpn-admin
install -m 0755 "$RELEASE_PATH/bin/openvpn-gateway" /usr/local/bin/openvpn-gateway
install -m 0755 "$RELEASE_PATH/bin/openvpn-sync" /usr/local/bin/openvpn-sync
rm -rf /usr/local/share/openvpn-management/web
install -d -m 0755 /usr/local/share/openvpn-management/web
cp -R "$RELEASE_PATH/web/." /usr/local/share/openvpn-management/web/
chown -R root:root /usr/local/share/openvpn-management/web
chmod -R a+rX /usr/local/share/openvpn-management/web
install -m 0644 "$RELEASE_PATH/systemd/"*.service /etc/systemd/system/
openvpn-admin version
openvpn-gateway version
```

保留发布目录和完整压缩包，以便追溯版本及回滚。首次部署时执行上述安装；已有实例升级请使用第 10 节，先备份、停服务再覆盖文件。

### 3.3 管理端 HTTPS 与初始密码

已有正式证书时，先按[域名与证书核验](domain-tls.md#2-准备与核验正式证书)确认域名、证书链和私钥匹配。默认 HTTPS 端口为 8443；需要不带端口的域名访问，按[标准 443 配置](domain-tls.md#4-可选改为标准-https-443)设置普通账号的监听权限，并将本文后续 HTTPS 地址中的 8443 替换为 443。

将签发好的 HTTPS 证书链和私钥放到以下路径，证书链文件应包含叶证书及必要中间证书：

```bash
install -o root -g openvpn-admin -m 0644 /安全暂存目录/fullchain.pem /etc/openvpn-management/admin.crt
install -o root -g openvpn-admin -m 0640 /安全暂存目录/privkey.pem /etc/openvpn-management/admin.key
openssl x509 -in /etc/openvpn-management/admin.crt -noout -subject -issuer -dates
```

管理端 HTTPS 证书与 VPN 内部 CA/客户端证书是两套不同材料。VPN PKI 由网关首次启动自动生成，无需使用 Easy-RSA 单独初始化。

在 root Bash 中交互写入初始密码，避免把密码字面量放入命令历史：

```bash
umask 077
read -r -s -p '初始 admin 密码（至少 8 字符，最多 72 字节）: ' INITIAL_ADMIN_PASSWORD
printf '\n'
printf '%s\n' "$INITIAL_ADMIN_PASSWORD" > /etc/openvpn-management/admin-password
unset INITIAL_ADMIN_PASSWORD
chown root:openvpn-admin /etc/openvpn-management/admin-password
chmod 0640 /etc/openvpn-management/admin-password
```

启动时该文件必须存在且内容合法。首次初始化创建本地超级管理员 `admin`；后续修改文件不会重置数据库里已有账号的密码。平台密码修改走账号管理功能；当前没有独立的离线管理员密码重置命令，应保留可用的本地超级管理员及受控的凭据托管流程。

### 3.4 网关地址与 IPv4 转发

```bash
cat > /etc/openvpn-management/gateway.env <<'ENV'
OPENVPN_PUBLIC_HOST=vpn.example.com
ENV
chown root:openvpn-admin /etc/openvpn-management/gateway.env
chmod 0640 /etc/openvpn-management/gateway.env
cat > /etc/sysctl.d/90-openvpn-management.conf <<'SYSCTL'
net.ipv4.ip_forward=1
SYSCTL
sysctl -p /etc/sysctl.d/90-openvpn-management.conf
```

公网地址只填写域名或 IPv4，不带协议、路径和端口。实际客户端连接地址也可通过 VPN配置页设置。公网 DNS、端口映射、云安全组需与其一致。

本系统维护自己的 nftables 表。不要将 `nft flush ruleset`、清空防火墙或手工放行隧道作为故障修复方法。若已有 UFW、firewalld、Docker 或其他 nftables 管理器，必须检查规则叠加与重载顺序，避免重载覆盖本系统表；业务转发链也必须允许已经通过本系统授权的流量。不要对 VPN 转发路径启用绕过逐包检查的 flowtable/offload。

### 3.5 仅安装独立边缘网关节点（只部署 `openvpn-gateway`，不装 `admin`）

在**多网关集群**部署中，只需保留 1 台主控机运行 `openvpn-admin`；其余地域或主备边缘网关节点**无需安装 `openvpn-admin`、数据库或 Web 前端**，直接下载轻量级纯网关包 `goairix-openvpn-gateway-<tag>-linux-{amd64,arm64}.tar.gz` 即可。

1. **在主控端登记网关并导出 mTLS 证书包**：
   登录主控机管理端，进入 **「集群与灾备 → 多网关集群」**，新增远程边缘网关（填写该节点控制地址如 `https://<边缘网关IP>:9443`）并点击 **「签发/下载 mTLS 部署包」**，获取 `ca.crt`、`server.crt`、`server.key`。

2. **在边缘网关 Linux 主机安装运行依赖并下载纯网关包**：
   ```bash
   set -euo pipefail
   apt-get update
   apt-get install -y openvpn nftables iproute2 wireguard-tools openssl ca-certificates curl
   # 如该节点需要启用原生 IPsec / IKEv2，再追加安装 strongSwan：
   # apt-get install -y strongswan-swanctl strongswan-charon libstrongswan-standard-plugins libcharon-extra-plugins

   TAG=v1.2.0
   ARCH=amd64   # ARM64 改为 arm64
   PKG="goairix-openvpn-gateway-${TAG}-linux-${ARCH}"

   curl -fSLO "https://github.com/goairix/openvpn/releases/download/${TAG}/${PKG}.tar.gz"
   curl -fSLO "https://github.com/goairix/openvpn/releases/download/${TAG}/SHA256SUMS.txt"
   grep " ${PKG}.tar.gz$" SHA256SUMS.txt | sha256sum -c -

   install -d -m 0755 /opt/openvpn-management/releases
   tar -xzf "${PKG}.tar.gz" -C /opt/openvpn-management/releases
   GW_DIR="/opt/openvpn-management/releases/${PKG}"
   (cd "${GW_DIR}" && sha256sum -c SHA256SUMS)

   # 仅需创建 openvpn-admin 系统组供 systemd 单元目录属组使用
   getent group openvpn-admin >/dev/null || groupadd --system openvpn-admin
   install -m 0755 "${GW_DIR}/bin/openvpn-gateway" /usr/local/bin/openvpn-gateway
   install -m 0644 "${GW_DIR}/systemd/openvpn-gateway.service" /etc/systemd/system/
   install -m 0644 "${GW_DIR}/systemd/openvpn-managed.service" /etc/systemd/system/
   openvpn-gateway version
   ```

3. **部署 mTLS 证书、写入 `gateway.env` 并启动纯网关服务**：
   ```bash
   install -d -m 0750 /etc/openvpn-management /etc/openvpn-management/mtls
   install -m 0644 /安全暂存目录/ca.crt     /etc/openvpn-management/mtls/ca.crt
   install -m 0644 /安全暂存目录/server.crt /etc/openvpn-management/mtls/server.crt
   install -m 0600 /安全暂存目录/server.key /etc/openvpn-management/mtls/server.key

   cat > /etc/openvpn-management/gateway.env <<'ENV'
   OPENVPN_PUBLIC_HOST=gw-edge-1.example.com
   GW_MTLS_LISTEN=0.0.0.0:9443
   GW_MTLS_CA=/etc/openvpn-management/mtls/ca.crt
   GW_MTLS_CERT=/etc/openvpn-management/mtls/server.crt
   GW_MTLS_KEY=/etc/openvpn-management/mtls/server.key
   GW_MTLS_CLIENT_CN=openvpn-admin
   ENV
   chmod 0640 /etc/openvpn-management/gateway.env

   cat > /etc/sysctl.d/90-openvpn-management.conf <<'SYSCTL'
   net.ipv4.ip_forward=1
   # net.ipv6.conf.all.forwarding=1
   SYSCTL
   sysctl -p /etc/sysctl.d/90-openvpn-management.conf

   systemctl daemon-reload
   systemctl enable --now openvpn-gateway.service openvpn-managed.service
   systemctl status openvpn-gateway.service --no-pager
   ```

4. **防火墙与验收**：
   - 在边缘节点云安全组中，**`TCP 9443` 仅对主控机 `openvpn-admin` 的公网/内网 IP 放行**，对外按需放行 VPN 数据端口（如 `UDP 1194` / `UDP 51820` / `UDP 500,4500`）。
   - 回到主控端「集群与灾备 → 多网关集群」点击 **「测试连通性」** 与 **「发布策略」**，确认该节点状态变为在线且策略版本一致。

## 4. 数据库选择

### 4.1 SQLite（默认）

仓库单元使用 `/var/lib/openvpn-admin/openvpn.db`，systemd 创建状态目录并交给 `openvpn-admin`。服务启动时自动启用 **WAL 模式（`journal_mode=WAL`、`synchronous=NORMAL`）** 与并发安全连接器以保障读写并发稳定性。仅运行一个管理服务实例；不要直接修改业务表，也不要在服务运行时单独拷贝 `.db` 文件（忽略 `-wal`/`-shm`）作为完整备份。

### 4.2 PostgreSQL

由数据库管理员创建专用角色和空数据库。例如在数据库主机使用 `sudo -u postgres psql` 交互执行：

```sql
CREATE ROLE openvpn LOGIN;
\password openvpn
CREATE DATABASE openvpn OWNER openvpn;
```

应用角色需要在该数据库创建、读写应用表的权限，不需要 PostgreSQL 超级用户权限。远程连接必须配置网络访问控制，并使用 `sslmode=verify-full`；在管理服务器安装数据库 CA。

创建 `/etc/openvpn-management/postgres-dsn`，内容示意如下，密码及地址使用实际值；使用编辑器填入，不要把真实连接串写进 Git 或终端共享记录。URI 中密码的特殊字符需百分号编码。

```text
postgres://openvpn:替换为经过URI编码的密码@db.example.com:5432/openvpn?sslmode=verify-full&sslrootcert=/etc/openvpn-management/postgres-ca.crt
```

```bash
chown root:openvpn-admin /etc/openvpn-management/postgres-dsn
chmod 0640 /etc/openvpn-management/postgres-dsn
install -d -m 0755 /etc/systemd/system/openvpn-admin.service.d
cat > /etc/systemd/system/openvpn-admin.service.d/database.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/local/bin/openvpn-admin -listen 0.0.0.0:8443 -db-driver postgres -db-dsn-file /etc/openvpn-management/postgres-dsn -password-file /etc/openvpn-management/admin-password -web /usr/local/share/openvpn-management/web -tls-cert /etc/openvpn-management/admin.crt -tls-key /etc/openvpn-management/admin.key
UNIT
```

切换驱动只会改用目标数据库，不会自动迁移 SQLite 数据。已运行实例切库须先制定并演练数据迁移方案；不得把空 PostgreSQL 库当成原 SQLite 的替代品直接启动。不要运行多个管理实例或旧版程序共同操作同一个业务库。

## 5. 启动与首次初始化

```bash
systemctl daemon-reload
systemctl enable openvpn-gateway.service openvpn-admin.service openvpn-managed.service
systemctl start openvpn-gateway.service
systemctl start openvpn-admin.service
systemctl start openvpn-managed.service
systemctl status openvpn-gateway.service openvpn-admin.service openvpn-managed.service --no-pager
```

首次还没有 `/var/lib/openvpn-management/server.conf` 时，`openvpn-managed` 会因条件不满足跳过启动，这是预期行为。先登录管理端发布 VPN 配置；发布过程会启动 OpenVPN。完成配置后，三个服务应均处于 active。

- 管理入口：`https://vpn-admin.example.com:8443/admin`（登录后默认进入「运行概览」首页，展示宿主机资源、网卡流量、服务健康及部署模式）。
- 个人入口：`https://vpn-admin.example.com:8443/`。
- 选择“本地账号”，使用 `admin` 和初始密码登录管理端。
- 两端账号共用、登录会话独立（会话令牌以 SHA-256 哈希持久化保存在数据库 `sessions` 表中，重启 `openvpn-admin` 不会丢失有效登录会话）；登录个人端不会自动登录管理端。

### 5.1 发布 VPN 配置

进入「网络配置 → VPN配置」，依次确认：

1. 对外地址、监听地址、UDP/TCP 与端口。
2. 隧道网段、业务路由；不要与已有网段重叠。
3. NAT 或路由转发。路由模式需在业务网络添加“隧道网段经 VPN 网关内网地址返回”的路由；NAT 模式业务系统通常看到网关地址。
4. DNS 地址和分流域名。DNS 地址必须包含在下发路由内，并作为资源授权给使用者。
5. TLS、数据加密、连接上限、保活和 MTU。按客户端兼容性选择并预览差异。
6. 发布后确认页面报告已生效，并执行第 7 节检查。

发布会重启 OpenVPN、断开现有连接；失败时尝试恢复上一版配置。不要仅凭 HTTP 请求成功判定 VPN 可用，应确认实例 ready、策略生效和实际客户端访问。地址、协议、端口或 MTU 变更后通知用户重新下载配置。

### 5.2 账号与权限

在「用户管理」添加本地账号；在「资源授权」创建命名资源，可填多个 IPv4/CIDR，再给用户或组织授权。管理员自身使用 VPN 也需要资源授权。

超级管理员可提升普通用户为普通管理员，再分配管理模块。管理员角色与 VPN 资源权限是两套独立权限。保留至少一个可用本地超级管理员。用户在个人门户下载自己的 `.ovpn` 后导入 OpenVPN Connect；配置内含私钥，不得共享给其他人。

## 6. LDAP 接入

可不配置 LDAP，本地账号流程独立工作。优先通过「系统配置 → 身份集成」配置；保存后的数据库配置优先于部署环境变量。

| 模式 | 地址示例 | StartTLS 开关 | 说明 |
| --- | --- | --- | --- |
| 普通 LDAP | `ldap://ldap.example.com:389` | 关闭 | 密码明文传输，仅用于可信网络 |
| StartTLS | `ldap://ldap.example.com:389` | 开启 | 先升级 TLS 再绑定，失败直接终止 |
| LDAPS | `ldaps://ldap.example.com:636` | 关闭 | 直接 TLS；不能同时启用 StartTLS |

TLS 模式验证系统信任链及 SAN 中的域名/IP。私有 CA 可在 Debian/Ubuntu 放入 `/usr/local/share/ca-certificates/` 的 `.crt` 文件，再执行 `update-ca-certificates` 并重启管理服务。证书只写 CN、没有匹配 SAN 时，仅导入 CA 仍不足以通过校验。页面目前没有上传自定义 CA 或跳过验证功能。

填写绑定 DN、密码、Base DN。Base DN 每段须包含属性名，例如 `cn=Members,ou=Users,dc=example,dc=com`；如果用户和组位于不同分支，可使用共同根 `dc=example,dc=com`。更改地址、StartTLS 或绑定账号需重新输入密码。

默认用户过滤器 `(objectClass=inetOrgPerson)`，用户 ID `entryUUID`，登录名 `uid`，显示名 `cn`；可按目录改为 `cn` 登录、`givenName` 显示。不要将 `(cn=%(user)s)` 这类登录模板作为本系统的同步过滤器；本系统登录时会自动加上登录名条件。

目录组默认为 `groupOfNames` / `member` / `dn`；POSIX 组使用 `(objectClass=posixGroup)`、`memberUid` 和 `username`。部门默认 `organizationalUnit` / `ou`，空部门映射只匹配直接父 DN，不会跨过中间容器自动寻找祖先部门。字段映射如下，属性名应与实际目录 schema 一致：

| 映射项（配置字段） | 默认值 | 含义 |
| --- | --- | --- |
| 用户稳定 ID（`UserID`） | `entryUUID` | 关联目录身份，必须非空且唯一 |
| 登录名（`Username`） | `uid` | 用户登录平台时填写的账号 |
| 显示名（`UserName`） | `cn` | 页面展示名称 |
| 用户部门（`UserDepartment`） | 空 | 留空按用户 DN 的直接父目录匹配部门；自定义属性值为部门 ID |
| 部门稳定 ID（`DepartmentID`） | `entryUUID` | 部门唯一标识 |
| 部门名称（`DepartmentName`） | `ou` | 页面展示名称 |
| 上级部门（`DepartmentParent`） | 空 | 留空按部门 DN 的直接父目录匹配；自定义属性值为上级部门 ID |
| 组稳定 ID（`GroupID`） | `entryUUID` | 目录组唯一标识 |
| 组名称（`GroupName`） | `cn` | 页面展示名称 |
| 组成员（`GroupMember`） | `member` | 包含成员引用的多值属性 |
| 成员引用方式（`GroupMemberBy`） | `dn` | 可选 `dn`、`id`、`username`，分别按用户 DN、稳定 ID、登录名匹配 |
| 停用属性（`Disabled`） | `pwdAccountLockedTime` | 与停用值配套配置 |
| 停用值（`DisabledValue`） | `000001010000Z` | 精确匹配才判定停用；不代表任意临时锁定 |

按「测试连接 → 保存配置 → 立即同步」执行。同步后核对人数、停用状态、组和部门，再授予资源权限。当前没有部署层定时同步配置，日常需按组织变更执行同步，不能假设离职状态会自动即时生效。身份源 ID 和外部稳定 ID 映射不得随意更换，否则会改变身份关联。

同名本地账号与 LDAP 账号相互独立，密码、角色、授权、证书不自动合并。迁移到 LDAP 时先验证新账号权限和连接，再停用旧账号。删除账号有持久化删除标记，后续目录同步不会自动恢复。

## 7. 上线验收与健康检查

### 7.1 主机与服务

```bash
systemctl is-active openvpn-gateway openvpn-admin openvpn-managed
systemctl is-enabled openvpn-gateway openvpn-admin openvpn-managed
sysctl net.ipv4.ip_forward
ip -4 address show tun-vpn
ss -lntup
journalctl -u openvpn-gateway -u openvpn-admin -u openvpn-managed -n 100 --no-pager
curl --fail --silent --show-error https://vpn-admin.example.com:8443/ -o /dev/null
```

生产检查不使用 `curl -k`。自建 CA 用 `--cacert` 指定受信任 CA。HTTPS 首页返回 200 仅证明静态服务可用，还需检查网关：

```bash
/usr/local/bin/openvpn-admin version
/usr/local/bin/openvpn-gateway version
curl --fail --silent --show-error --unix-socket /run/openvpn-management/gateway.sock http://gateway/ready
curl --fail --silent --show-error --unix-socket /run/openvpn-management/gateway.sock http://gateway/policy | jq '.Status'
curl --fail --silent --show-error --unix-socket /run/openvpn-management/gateway.sock http://gateway/sessions | jq '.Sessions'
curl --fail --silent --show-error --unix-socket /run/openvpn-management/gateway.sock http://gateway/net-metrics | jq '{Network, InterfaceCount: (.Interfaces | length)}'
nft list table inet openvpn_management
```

`/ready` 在首次尚未配置时返回 503；完成上线后应返回 200。策略的 `Blocked`、`ConfigPaused` 不应为 true，`Isolated` 不应存在未处理隔离项。`Status.Version` 应等于管理端期望版本，不能只检查“有版本号”。SQLite 可只读查询期望值：

```bash
sqlite3 -readonly /var/lib/openvpn-admin/openvpn.db 'SELECT COALESCE(MAX(version),0) FROM desired_policies;'
```

PostgreSQL 用专用只读连接执行同一 SQL。Socket 查询需 root 或受限的 `openvpn-admin` 组权限，不向普通终端用户开放。

### 7.2 实际业务验收

- 本地用户登录个人门户、下载 `.ovpn`、连接 VPN；在线会话显示正确用户和隧道 IP。
- 已授权 IPv4 资源可达，未授权目标不可达；业务路由存在但未授权时仍须被拒绝。
- 建立 TCP 与 UDP 流量后撤销一个资源，以页面确认新策略生效为界，后续流量被拒绝；同一会话仍能访问其他授权资源。
- 测试 DNS 完整域名解析。macOS OpenVPN Connect 3.4.1 的已知限制是短名称后缀未自动生效，应使用完整域名，详见[DNS 验收记录](../superpowers/specs/2026-11-13-macos-dns-acceptance.md)。
- 测试停用账号会吊销凭证并断开；仅点击“断开连接”不会撤权，客户端可能自动重连。
- 维护窗口重启服务器，复查三个服务、策略版本、VPN 连接和资源访问。

权限撤销失败时，页面会报告失败或隔离状态；不能把审计中的“已记录”当成网关已生效。应处理发布失败、确认实际权限后再结束变更。

## 8. 日常运维

| 频率/事件 | 操作与判断 |
| --- | --- |
| 每日 | 服务状态、ready、期望与实际策略版本、隔离/暂停状态、磁盘空间、异常日志、备份成功记录 |
| 每周 | 在隔离环境抽检备份可读性；检查账号、管理员模块与资源授权；检查数据库和审计增长 |
| 人员变更 | 同步 LDAP，核对停用和组织变更；按需撤权、停用账号并确认网关生效 |
| 每次升级前 | 记录源码版本、在线会话、当前配置和策略；取得成套一致备份 |
| 定期演练 | 从备份恢复到隔离主机，验证原账号、原客户端配置和撤权状态 |
| 证书临近到期 | 更换 HTTPS 证书；VPN CA/服务端证书没有完整自动轮换流程，必须提前安排专项维护 |

建议提前至少 30 天告警：

```bash
openssl x509 -in /etc/openvpn-management/admin.crt -noout -enddate -checkend 2592000
openssl x509 -in /var/lib/openvpn-management/server.crt -noout -enddate -checkend 2592000
openssl x509 -in /var/lib/openvpn-management/ca.crt -noout -enddate -checkend 2592000
openssl crl -in /var/lib/openvpn-management/crl.pem -noout -lastupdate -nextupdate
df -h /var/lib/openvpn-admin /var/lib/openvpn-management
journalctl --disk-usage
```

网关周期刷新 CRL，但这不等于自动续期 VPN 服务端证书或 CA。不要直接删除 `pki.json` 触发重建，否则现有客户端可能失效。`openvpn-admin` 支持 HTTPS 证书文件热加载（替换证书与私钥后无需重启，即便重启管理端也会保留数据库持久化会话），且不需要为此重启 VPN。完整核验、备份和失败恢复步骤见[HTTPS 证书续期](domain-tls.md#6-证书续期与失败恢复)。

审计与日志不是同一回事：页面审计用于业务操作追溯，journal 用于进程故障排查。当前没有审计自动归档/清理功能，不能自行删除数据库行；应监控容量并在有验证方案后维护。

## 9. 备份与灾难恢复

### 9.1 必须成套备份的内容

| 路径/内容 | 用途 |
| --- | --- |
| `/var/lib/openvpn-admin/` 或 PostgreSQL 逻辑备份 | 用户、密码哈希、LDAP 设置与绑定密码、授权、期望策略、审计及凭证关联 |
| `/var/lib/openvpn-management/` | `pki.json`、CA/服务端材料、CRL、CCD、`server.conf`、实例配置等；含私钥 |
| `/etc/openvpn-management/` | 环境配置、HTTPS 证书私钥、初始化密码、数据库 DSN |
| `/etc/systemd/system/openvpn-*.service` 及本系统 drop-in | 实际启动参数与数据库驱动 |
| `/etc/sysctl.d/90-openvpn-management.conf` | IPv4 转发配置 |
| 当前发布包、REVISION 与外部防火墙/路由变更记录 | 同版本恢复与环境重建 |

不备份 `/run` 中的 Socket；运行时重建。其他位置的自定义 CA、私钥引用、systemd drop-in 和主机网络配置也应纳入企业备份。备份含真实密钥，按密钥材料管理，限制读取、加密存储并保留异机副本。本文生成的 tar.gz/pgdump 本身未加密；必须通过企业加密备份存储或受控加密工具保护后再异机留存。

### 9.2 SQLite 一致性备份（计划停机）

为了让数据库与 PKI、配置处于同一时间点，本文采用维护窗口停服备份。会断开全部 VPN 连接。仅对 SQLite 执行以下流程；不要漏掉后面的重新启动。

```bash
set -euo pipefail
umask 077
BACKUP_DIR="/var/backups/openvpn-management/$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$BACKUP_DIR"
systemctl stop openvpn-admin openvpn-managed openvpn-gateway
# 三个服务均应处于 inactive/failed，不得仍在写入。
systemctl is-active openvpn-admin openvpn-managed openvpn-gateway || true
test "$(sqlite3 /var/lib/openvpn-admin/openvpn.db 'PRAGMA integrity_check;')" = ok
tar --exclude='*.sock' -C / -czf "$BACKUP_DIR/state.tar.gz" \
  var/lib/openvpn-admin var/lib/openvpn-management etc/openvpn-management \
  etc/systemd/system/openvpn-admin.service etc/systemd/system/openvpn-gateway.service \
  etc/systemd/system/openvpn-managed.service etc/sysctl.d/90-openvpn-management.conf
# 有 drop-in 时一并存档。
for UNIT in openvpn-admin openvpn-gateway openvpn-managed; do
  if test -d "/etc/systemd/system/${UNIT}.service.d"; then
    tar -C / -czf "$BACKUP_DIR/${UNIT}-dropins.tar.gz" "etc/systemd/system/${UNIT}.service.d"
  fi
done
(cd "$BACKUP_DIR" && sha256sum *.tar.gz > SHA256SUMS)
systemctl start openvpn-gateway
systemctl start openvpn-managed
systemctl start openvpn-admin
```

若中途命令失败，服务可能仍保持停止；检查并修复备份错误，再手动启动和执行第 7 节检查。复制整个停止写入的状态目录，而不是遗漏 SQLite 的 WAL/SHM 文件。记录备份对应的发布版本，测试归档可读后复制到异机受控存储。

### 9.3 PostgreSQL 备份

同样先停止三个服务，确保没有其他应用实例写入，再同时备份实例目录和数据库。安装兼容目标数据库版本的 `pg_dump`/`pg_restore`。下面假设已为备份账号配置受限权限的 libpq service `openvpn-backup`（包含数据库、主机、TLS 参数），密码由权限 0600 的 `.pgpass` 提供：

```bash
pg_dump --dbname='service=openvpn-backup' --format=custom --file="$BACKUP_DIR/openvpn.pgdump"
pg_restore --list "$BACKUP_DIR/openvpn.pgdump" > "$BACKUP_DIR/postgres-contents.txt"
```

`BACKUP_DIR` 使用本次备份目录；按第 9.2 节创建备份目录并停服，但跳过 SQLite 的 `PRAGMA integrity_check` 命令；复用其中的目录归档和 drop-in 备份命令。PostgreSQL dump 与归档必须来自同一停写窗口。校验文件还应包含 `openvpn.pgdump` 的摘要。确认成功后按网关、VPN、管理后台顺序启动。生产库大、停机时间受限时，应另行设计数据库一致性快照与 PKI 协调备份流程；单独 `pg_dump` 无法保证跨文件一致性。

### 9.4 恢复流程

先在隔离主机演练；恢复生产需要维护窗口。恢复旧备份可能恢复当时尚未撤销的授权或证书，因此恢复完成并核对备份之后的离职、撤权、吊销记录前，不要向客户端开放 VPN 入口。

1. 保留故障现场副本；停止三个服务。准备同架构、与备份兼容的发布包和运行依赖。
2. 校验备份摘要。将归档解压到临时目录检查，确认包含数据库、PKI、配置和部署文件。
3. 将当前 `/var/lib/openvpn-admin`、`/var/lib/openvpn-management` 和配置目录移到受限的故障保留目录，再恢复归档；不要把旧备份直接叠加到新数据上，避免残留 CCD 或 WAL。恢复匹配的单元及 drop-in，并核对是否存在备份中没有的旧 drop-in。
4. SQLite 恢复后检查 `PRAGMA integrity_check;`。PostgreSQL 恢复到新建空库，例如：

```bash
pg_restore --dbname='service=openvpn-restore' --no-owner --no-privileges --exit-on-error /备份目录/openvpn.pgdump
```

`openvpn-restore` 必须指向新建的空恢复库，并以目标应用角色或能正确赋予所有权的账号连接；不要指向在线生产库。恢复后更新受限 DSN 文件，并验证角色权限。

5. 核对所有权：管理状态目录归 `openvpn-admin:openvpn-admin`，权限 0700；网关状态目录维持 root 所有且权限 0700；密码和私钥不得放宽为全员可读。Socket 不从备份恢复。
6. `systemctl daemon-reload`，应用 IPv4 转发，先启动网关，再启动 VPN，最后启动管理后台。网关会先建立默认拒绝，后台重放期望策略。重新登录平台。
7. 执行完整健康检查与权限验收，核对原 `.ovpn` 能连接、未授权流量被拒绝、吊销记录有效。补齐备份之后的安全变更，再恢复对外 VPN 入口。

不要同时让原主机与恢复主机使用同一套 PKI 对外服务。丢失 `pki.json` 时，不能仅凭数据库恢复原客户端身份；需要专项重新签发和客户端迁移方案。

## 10. 版本升级与回滚

### 10.1 升级

1. 阅读目标版本说明，在隔离环境验证数据库兼容性、原客户端连接、重启恢复和撤权。
2. 记录原发布版本与实际 systemd 配置，下载并校验新发布包。通知维护窗口并记录在线会话。
3. 按第 9 节执行成套备份，保持服务停止。保存旧二进制和完整前端目录。
4. 安装新二进制，整体替换前端目录，避免旧 `index.html` 与新资源混用。保留数据目录、PKI、密码、环境文件和数据库 DSN。
5. 比较新旧 systemd 单元；确有变更再更新，并保留现场 drop-in。执行 `systemctl daemon-reload`。
6. 依次启动网关、VPN、管理后台，执行第 7 节全部验收；刷新浏览器并重新登录。记录最终源码版本与检查结果。

升级重启网关会通过 systemd 依赖关系影响管理端与 VPN；不要只执行一次 `restart openvpn-gateway` 就认为其他服务一定已恢复，应显式启动并检查三个服务。

### 10.2 回滚

区分两类回滚：

- **VPN 配置发布失败**：程序尝试恢复之前的 `server.conf` 并重启。查看配置页、journal、`/ready` 和策略暂停状态；必要时通过页面重新发布已知正常配置。不要自行删除暂停或隔离规则。
- **应用版本回滚**：停止服务，恢复完整的旧二进制和前端；只有确认数据库与文件格式兼容才可保留当前数据。发生数据格式或权限模型变化时，必须使用与旧程序匹配的成套备份，并评估恢复旧授权的风险。

已有超级管理员/模块权限模型升级，旧版不识别权限限制，不能与新版混用或未经兼容验证直接降级。页面没有任意历史版本一键恢复功能；自动回滚也不是完整灾备替代品。

## 11. 故障排查

| 现象 | 检查与处理 |
| --- | --- |
| 管理网页无法访问 | 检查 `openvpn-admin`、8443 监听、证书链/域名、证书私钥权限、云安全组；先看 journal |
| 页面提示网关不可用或 Socket connection refused | 检查网关服务和 journal，确认 nftables/TUN/运行目录权限；恢复网关后显式启动另外两个服务。不要对仍在运行的 Socket 手工删除 |
| 首次 VPN 服务未启动 | 检查是否尚未在页面发布配置；没有 `server.conf` 时单元会跳过 |
| 发布后失败/转发暂停 | 检查端口占用、配置兼容、回滚日志、`/ready` 与 `ConfigPaused`；通过管理端重新发布正常配置 |
| VPN 连不上 | 检查对外地址、UDP/TCP、端口映射与监听、客户端时间、证书有效期及吊销状态；重新下载与当前配置匹配的 `.ovpn` |
| 已连接但业务不可达 | 检查用户有效授权、策略版本、业务路由、返回路由/NAT、其他防火墙、目标服务；路由存在不等于资源获授权 |
| DNS 不通 | DNS IP 必须有路由与资源授权；检查完整域名解析、服务器实际可达性及客户端 DNS 接收情况 |
| LDAP 证书 IP SAN 错误 | TLS 地址与证书 SAN 不匹配；使用匹配的域名并保证解析，或重签含所需 IP SAN 的证书 |
| LDAP unknown authority | 在管理服务实际运行环境安装正确 CA，重启管理服务；不要只在个人电脑信任 |
| 普通 LDAP 已有系统可用，新系统失败 | 核对是否同为 `ldap://:389` 且 StartTLS 关闭，再检查绑定密码、完整 Base DN、筛选与字段映射 |
| LDAP 测试有用户但登录失败 | 先保存并同步；核对登录名映射、同步稳定 ID、账号启用状态，登录页选择 LDAP；绑定账号密码不等于用户密码 |
| 同名账号重复 | 按本地/LDAP 来源区分，不自动合并；检查授权是否给到了实际登录的账号 |
| 网页登录会话失效 | 检查会话是否过期、是否更换数据库或清理了 `sessions` 表；正常重启 `openvpn-admin` 会保留持久化会话。管理端与个人门户使用独立会话，需分别登录 |
| 磁盘满或数据库写入失败 | 暂停继续变更，保留日志和备份；释放非业务缓存、检查磁盘，不删除 PKI 或随意清理业务表 |

排障常用命令：

```bash
systemctl cat openvpn-admin openvpn-gateway openvpn-managed
journalctl -u openvpn-admin -u openvpn-gateway -u openvpn-managed --since '30 minutes ago' --no-pager
ip -4 route
ss -lntup
nft list table inet openvpn_management
```

分享诊断信息前去除口令、Cookie、LDAP 绑定密码、DSN、客户端私钥和 `.ovpn`；日志不应包含这些密钥，也不要通过 `cat` 整个 `pki.json` 来排查证书。

## 12. 版本范围与交付记录

平台默认以单网关、单实例为最简部署基线，当前 **v1.3.0** 已原生支持：
- **三协议与下一代网络**：OpenVPN 2.6（含 `tls-crypt-v2`）、WireGuard（含 Per-Peer PQ-PSK、WG-over-TLS 443 WebSocket 抗封锁中继与重叠网段 `netns` 映射）、原生 IPsec / IKEv2（strongSwan `swanctl` + `xfrm-vpn`）、IPv4/IPv6 双栈、网关内置私有 DNS 代理（`:53` Split-Horizon + DNS 审计）、资源级 ICMP 开关、受控 Exit Node 与 Site-to-Site 站点互联；
- **统一边缘入口与轻量 SD-WAN**：443 端口 TLS SNI 透明多路复用、出向 443 反向穿透连接器（L7 HTTP(S) / L4 TCP/UDP）、托管零信任 HTTP CONNECT / SOCKS5 正向代理、多网关 `wg-mesh` 加密骨干、多出口动态策略路由（PBR）与链路 SLA 探测/迟滞自动切流；
- **无客户端 ZTNA 与零信任治理**：`/ztna/<app-id>/...` 反向代理、资源组 / 模板、条件访问与离线 GeoIP、JIT 临时权限审批、Step-Up 重认证、定期权限复核与策略模拟器；
- **运行概览与数据面可观测**：管理端运行概览仪表盘（CPU/内存/磁盘/网络/接口/部署环境自动探测、容器模式下网关侧 `/net-metrics` 叠加）、NFLOG 连接级流量审计、异常自动熔断隔离、QoS 限速；
- **集群高可用、加密灾备与开放生态**：多网关 TLS 1.3 mTLS 集群、接入节点 HA、Argon2id + AES-256-GCM 定时加密备份与 S3 归档、`gax_sa_*` API 令牌 / OpenAPI 3.1 / Syslog RFC 5424 / `openvpn-sync` CLI、以及飞书 / 企微 / 钉钉目录同步 / SCIM 2.0 / OIDC / WebAuthn Passkeys。

SQLite 与 PostgreSQL 均通过幂等迁移脚本 `001`–`012` 自动升级表结构（不支持跨数据库引擎自动迁移）。

本手册依据仓库入口参数、systemd 单元、配置/PKI 实现与已有验收记录编写。已有真实 systemd 开机恢复及配置回滚结果见[Linux 验收记录](../superpowers/plans/2026-11-13-storage-and-linux-acceptance.md)，企业级各里程碑规格与实测记录见[企业级演进路线图](../superpowers/specs/2026-12-24-enterprise-evolution-roadmap.md)与 [M6–M8 设计规格](../superpowers/specs/2026-12-25-m8-ztna-and-ipsec-design.md)。Docker 本地体验流程见[本地说明](../../deploy/local/README.md)，其 `/demo` 路径和模拟 systemctl 不适用于本文生产部署。

每次正式部署应留存：源码提交号（`openvpn-admin version` 输出）、构建工具版本、包摘要、服务器架构与 OpenVPN 版本、数据库类型、配置变更、备份位置、验收结果、执行人及时间。文档中的命令需在目标环境核对后执行；历史测试结果不替代生产部署验收。

## 13. 企业高级特性运维补充（M1–M8）

### 13.1 IPv6 双栈启用

- 宿主机开启 IPv6 转发：`sysctl -w net.ipv6.conf.all.forwarding=1` 并持久化至 `/etc/sysctl.d/99-openvpn-management.conf`。
- 在管理端 OpenVPN 与 WireGuard 配置中填写互不重叠的 `/48`–`/96` IPv6 隧道池后，网关自动在 `tun-vpn` 下发 `ifconfig-ipv6 <gw6>/<bits> <gw6>` + `push "tun-ipv6"`（兼容 `server ... nopool` 与 CCD 逐设备固定分配），在 `wg-vpn` 绑定 `<gw6>/128` 与 IPv6 路由，并在 `table inet openvpn_management` 中同步生效 IPv6 放行、隔离与 NAT66 规则。

### 13.2 多网关远程 TLS 1.3 mTLS 节点

- 需为控制面配置 `-encryption-key-file`（至少 16 字节随机主密钥）以保护独立管理平面 mTLS CA 私钥（严禁与 VPN 客户端 CA 混用）。
- 在管理端 **「网关集群」** 注册远程网关并签发凭证包后，在远端 Linux 网关执行：
  ```bash
  openvpn-gateway serve \
    -mtls-listen 0.0.0.0:9443 \
    -mtls-ca /etc/openvpn-gateway/mtls-ca.crt \
    -mtls-cert /etc/openvpn-gateway/gateway.crt \
    -mtls-key /etc/openvpn-gateway/gateway.key \
    tun-vpn /run/openvpn-management/gateway.sock /var/lib/openvpn-management vpn-edge.example.com
  ```

### 13.3 平台内置加密备份与 `openvpn-admin restore`

- 在管理端 **「网关集群 → 加密备份与灾备」** 可按日/按周生成 `.ovpnbackup`（Argon2id + AES-256-GCM 认证加密，含 SHA-256 文件清单）并同步至本地目录或 S3 兼容对象存储。
- 离线校验或恢复 SQLite / PKI：
  ```bash
  # 仅解密校验清单（不修改任何文件）
  openvpn-admin restore -archive /var/backups/xxx.ovpnbackup -passphrase-file /etc/openvpn-admin/backup.pass -verify-only

  # 停服后恢复 SQLite 与网关 PKI 目录
  openvpn-admin restore \
    -archive /var/backups/xxx.ovpnbackup \
    -passphrase-file /etc/openvpn-admin/backup.pass \
    -db /var/lib/openvpn-admin/openvpn.db \
    -pki-dir /var/lib/openvpn-management
  ```

### 13.4 自动化集成、AI 运维治理（MCP）与客户端 CLI（`openvpn-sync`）

- **OpenAPI 3.1 与 Service Account 令牌**：超级管理员可在 **「安全与告警 → API 令牌与 OpenAPI」** 签发按模块受限的 `gax_sa_*` Bearer 令牌（支持勾选**「只读模式」**在服务端物理拦截所有写操作，专供 AI 巡检与监控接入），并通过 `GET /api/openapi.json` 获取规范。
- **Syslog SIEM 实时外发**：支持 RFC 5424/5425（TLS / TCP / UDP）异步队列外发审计、流量、异常与告警事件。
- **AI 运维治理（MCP Server + `vpn-ops` Skill）**：`openvpn-sync mcp` 内置纯 Go stdio MCP Server（默认只读，提供 12 个高语义诊断/巡检工具，支持 Antigravity / Codex / WorkBuddy / Claude / Cursor）；详见 [AI 运维治理与 MCP / Skill 接入指南](ai-governance.md)。
- **客户端同步工具 `openvpn-sync`**：
  ```bash
  export OPENVPN_SYNC_SERVER="https://vpn.example.com"
  export OPENVPN_SYNC_TOKEN="gax_me_..."
  openvpn-sync status
  openvpn-sync sync -protocol all -out-dir ~/.vpn-profiles
  openvpn-sync check -host 10.200.1.10 -port 443 -protocol tcp
  # AI 运维 MCP Server（配合只读 gax_sa_* 令牌文件）：
  openvpn-sync mcp -server https://vpn.example.com -token-file ~/.config/goairix-openvpn/mcp.token
  ```

### 13.5 企业目录、SCIM 2.0 与 Passkeys

- **云目录同步**：在 **「身份集成 → 飞书 / 企微 / 钉钉目录」** 配置应用凭据（`AppSecret` 经 AES-256-GCM 加密存储）与周期同步，离职停用自动撤权。
- **SCIM 2.0 自动供号**：在 **「身份集成 → SCIM 2.0 自动供号」** 轮换 `gax_scim_*` Bearer 令牌并启用 `/scim/v2/{Users,Groups,ServiceProviderConfig}`，对接 Okta / Entra ID / Keycloak（严格隔离独立来源，禁止越权操作本地与管理员账号）；常与 **OIDC 单点登录** 配合使用。
- **WebAuthn / Passkeys**：要求通过 HTTPS 或 `localhost` 访问门户；用户可在个人门户绑定最多 10 把 Passkey / 硬件安全密钥（ES256 / RS256 / EdDSA），登录页支持无密码一键登录。

### 13.6 私有 DNS 代理、WG-over-TLS、Exit Node、ZTNA 与原生 IPsec（M6–M8）

- **网关内置私有 DNS 代理**：在 **「安全与告警 → 私有 DNS 代理」** 启用后，网关在隧道口监听 `:53`，结合当前账号实时授权执行 Split-Horizon 过滤（未授权私有域名返回 `NXDOMAIN`）并将查询写入 `dns_query_logs`（迁移 `009`）。需确保宿主机未有 `systemd-resolved` 等其他服务占用隧道接口的 `53/udp` / `53/tcp`。
- **WireGuard PQ-PSK 与 WG-over-TLS 443**：在 **「WireGuard 配置」** 可一键轮换每台设备的抗量子预共享密钥（PQ-PSK），并开启 443 WebSocket 抗封锁中继；客户端通过 `openvpn-sync tunnel` 建立本地 UDP→WSS 隧道，或通过 `openvpn-sync probe` 对多网关进行 RTT/MTU 测速选路。
- **受控出口节点（Exit Node）与站点互联（Site-to-Site）**：在 **「安全与告警 → 出口节点」** 为指定用户/部门/组开放受控公网出口（`nftables` 严格阻断 RFC 1918 / ULA 私网绕过）；在 **「接入节点 → 站点互联」** 声明节点间显式 L3/L4 单向或双向互通策略。
- **无客户端 ZTNA 应用网关**：在 **「无客户端应用（ZTNA）」** 注册内网 HTTP/HTTPS/WebSocket 应用，复用既有资源授权、TTL、条件访问与 Step-Up 重认证；应用入口挂载于管理端同源路径 `/ztna/<app-id>/...`，无需额外暴露端口。
- **原生 IPsec / IKEv2（strongSwan）**：
  - 宿主机需安装 `strongswan-swanctl`、`strongswan-charon`（及标准/扩展插件）并确保内核支持 `xfrm_interface`，防火墙/安全组放行 `UDP 500` 与 `UDP 4500`。
  - 建议配置 `/etc/strongswan.d/z-openvpn-management.conf` 关闭 strongSwan 自动装路由（`charon { install_routes = no }`），由网关统一管理 `xfrm-vpn` 路由与 `nftables` 授权规则。
  - 在 **「VPN 配置 → 原生 IPsec / IKEv2」** 启用并发布后，用户可在个人门户导出 Apple `.mobileconfig` 或 Windows PowerShell 配置脚本。

### 13.7 统一网络边缘入口：443 SNI 复用、反向穿透连接器与托管代理（M9）

- **443 TLS SNI 透明多路复用**：
  - 单机 / Docker 统一入口：为 `openvpn-admin` 增加 `-enable-sni-mux` 参数，并在 **「网络配置 → 边缘入口与穿透 → 443 SNI 多路复用」** 选择「单机统一 443」并配置透传路由（支持直连内网 L4 TLS、反向连接器透传及本机 WSTunnel/OpenVPN TCP 回环转发）。
  - 多网关独立边缘入口：为远程 `openvpn-gateway serve` 增加 `-edge-listen 0.0.0.0:443`（或环境变量 `GW_EDGE_LISTEN`），在控制台切换至「多网关边缘 443」即可随策略快照同步 SNI 路由。
- **纯出站 443 反向穿透连接器（无公网 IP 接入）**：
  - 在 **「边缘入口与穿透 → 反向穿透连接器」** 注册连接器并保存一次性 `gax_cn_*` 令牌，在无公网 IP 主机运行：
    ```bash
    openvpn-sync connector -server https://vpn.example.com -token-file /etc/openvpn-sync/conn.token
    ```
  - 支持发布 L7 HTTP(S) 与 L4 TCP/UDP 服务，提供 **零信任鉴权**（绑定受管资源，L4 通过 `openvpn-sync forward <service-id> -listen 127.0.0.1:15432` 访问）与 **受控公开**（受超级管理员全局开关 `AllowPublicTunnels`、来源 CIDR 白名单、每 IP 限流与自动过期时间保护）双模式；连接器本地强制校验控制面下发的目标白名单。
- **托管零信任代理（HTTP CONNECT / SOCKS5）**：
  - 在 **「边缘入口与穿透 → 托管代理」** 按需启用 HTTP CONNECT 与 SOCKS5（RFC 1928/1929），使用个人同步令牌（`gax_me_*`）或服务令牌（`gax_sa_*`）认证。所有连接先单次 DNS 解析并校验防重绑定，严禁借公网出口逃逸至未授权 RFC 1918 / CGNAT / 云元数据地址，访问记录统一写入 `edge_access_logs`（迁移 `011`）。

### 13.8 轻量 SD-WAN：多网关骨干网、多出口策略路由与链路 SLA 智能切路（M10）

- **多网关加密骨干网（`wg-mesh`）**：在 **「网络配置 → 出口与智能路由 → 多网关骨干网」** 启用并配置骨干网段（默认 `100.127.0.0/16` / `fd00:b0::/48`）与 UDP 端口（默认 `51821`）。每台 `openvpn-gateway` 在本地受限目录（mode `0600`）自动维护独立 X25519 密钥对，仅通过 `/mesh/public-key` 暴露公钥；`nftables` 维持默认拒绝隔离，禁止未授权横向流量穿越骨干网。
- **多出口节点与域名/GeoIP 策略路由（PBR）**：在 **「出口与智能路由 → 多出口与策略路由」** 创建命名出口（自动分配唯一 `RouteTableID` `101–249` 与 `fwmark`）并编排分流规则。网关内核态 `vpn_pbr_prerouting` 链强制优先跳过 `@exit_private_v4`/`@exit_private_v6`（零私网逃逸），域名规则由内置 `dnsproxy` 联动注入带 `[60s, 3600s]` TTL 钳位的 `nftables` 动态集合，OpenVPN / WireGuard / IPsec 与托管代理全协议零改造统一生效。
- **主动链路质量探针与防抖切路（SLA）**：网关内置 `linkprobe` 周期采集骨干与节点 RTT、抖动与滑动丢包率（`GET /link-quality`），控制面结合连续劣化次数、防抖冷却期与延迟裕量安全切路，采样与切路记录落盘至 `link_quality_samples` / `link_failover_events`（迁移 `012`）。

## 远端内网接入

公网网关不必与目标资源处于同一 LAN。通过专用接入节点连接远端网络，资源选择关联节点后继续按用户授权。OpenVPN 节点的安装、服务启动、路由、回退及验收见[Windows Server 接入节点](site-windows-server.md)。站点发布会重启单个 OpenVPN 实例，安排维护窗口。备份网关完整状态目录时必须包含 `sites.json` 和存在时的 `sites.pending`；故障恢复不得删除暂停标记来强行开放转发。

### WireGuard 重叠内网映射升级补充

可选功能需同步升级两个二进制与前端；端口范围和节点预约保存在原数据库，网关目录新增运行时所有权记录，无需重建数据库或重新初始化账号。完整操作、UDP 52000–52199 放行、节点受控切换与旧版回退限制见 [WireGuard 地址映射部署](wireguard.md#可选地址映射多个节点使用相同内网)。未启用映射的节点与个人客户端保持原 Endpoint。
