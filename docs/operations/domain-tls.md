# 正式域名与 HTTPS 证书配置

本文适用于已经持有域名、正式服务器证书及其匹配私钥的部署。先按[部署手册第 3 节](deployment.md#3-服务器准备与安装)创建系统账号、安装程序和 systemd 单元。以下命令在目标 Linux 服务器的 **root Bash** 中执行；域名、IP 和文件路径均为示例，需要替换。本文不需要修改程序代码或安装反向代理。

## 1. 域名与端口规划

以 `vpn.example.com` 为例，可同时用于以下入口：

| 用途 | 默认配置 | 选择标准 HTTPS 端口后 |
| --- | --- | --- |
| 用户登录与下载配置 | `https://vpn.example.com:8443/` | `https://vpn.example.com/` |
| 管理后台 | `https://vpn.example.com:8443/admin` | `https://vpn.example.com/admin` |
| OpenVPN 连接 | `vpn.example.com`，例如 UDP 1194 | 相同，单独配置 VPN 端口 |
| WireGuard 连接 | `vpn.example.com`，例如 UDP 51820 | 相同，单独配置 WireGuard 端口 |

个人端和管理端共用 HTTPS 证书，但登录会话独立。同一域名不代表共用同一个端口；HTTPS、OpenVPN 和 WireGuard 的协议与监听端口分别配置。HTTPS 占用 TCP 443 时，同一监听地址的 OpenVPN TCP 实例不能再占用 TCP 443。

在域名服务商处添加 A 记录，将域名指向 VPN 服务器的公网 IPv4。若服务器在端口映射后面，还需映射相应端口。该域名同时作为 VPN 端点时应使用直接 DNS 解析，不启用仅支持网页的 CDN/HTTP 代理。

```bash
VPN_DOMAIN=vpn.example.com
getent ahostsv4 "$VPN_DOMAIN"
```

确认结果是实际公网 IPv4。本文单元使用 IPv4 监听；没有配置并验证 IPv6 服务时，不要为此入口发布指向不可达地址的 AAAA 记录。云安全组与主机防火墙放行所选 HTTPS **TCP** 端口及实际 VPN 端口；用户下载配置也需要访问 HTTPS，不能只允许管理员的来源地址。

## 2. 准备与核验正式证书

从证书提供方取得 **PEM 格式完整证书链**和**未加密的 PEM 私钥**。有的下载包称为 Nginx 格式，可以使用其中的 PEM 证书和 key，不表示必须安装 Nginx。

- `fullchain.pem`：服务器域名证书在前，签发它的中间证书依次在后，通常不附根证书。只有域名证书时，按签发方提供的顺序补齐中间证书。
- `privkey.pem`：申请证书时产生的匹配私钥。只有证书文件无法启动 HTTPS；PFX/P12/JKS 文件也不能直接传给本程序。
- 证书 SAN 必须覆盖实际访问的域名。`*.example.com` 不覆盖 `example.com` 或 `a.b.example.com`。访问时使用证书覆盖的域名，不使用公网 IP 代替。

把证书和私钥通过受控方式上传到 root 可读的暂存目录，不放入代码仓库或 `web/` 静态目录。以下检查不会输出私钥：

```bash
set -euo pipefail
VPN_DOMAIN=vpn.example.com
TLS_CERT_SOURCE=/path/to/certificates/fullchain.pem
TLS_KEY_SOURCE=/path/to/certificates/privkey.pem

# 查看 SAN、签发者和有效期，确认 SAN 覆盖 VPN_DOMAIN。
openssl x509 -in "$TLS_CERT_SOURCE" -noout -subject -issuer -dates -ext subjectAltName
# 验证系统信任链、有效期、服务器用途和域名。
openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt \
  -untrusted "$TLS_CERT_SOURCE" -purpose sslserver \
  -verify_hostname "$VPN_DOMAIN" "$TLS_CERT_SOURCE"
# 空口令只用于确认私钥无需交互解密；失败时请提供适合无人值守服务的私钥。
openssl pkey -in "$TLS_KEY_SOURCE" -passin pass: -check -noout
CERT_PUBLIC_KEY=$(openssl x509 -in "$TLS_CERT_SOURCE" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256)
KEY_PUBLIC_KEY=$(openssl pkey -in "$TLS_KEY_SOURCE" -passin pass: -pubout -outform DER | openssl dgst -sha256)
test "$CERT_PUBLIC_KEY" = "$KEY_PUBLIC_KEY"
```

`verify` 应返回 `OK`，两个公钥摘要必须相同。CA 文件路径适用于 Debian/Ubuntu；其他发行版使用实际系统信任库。SAN 和证书有效期检查参数见 [OpenSSL 官方说明](https://docs.openssl.org/3.0/man1/openssl-x509/)。

## 3. 安装证书，沿用默认 8443

首次部署执行下面的安装；已有服务更换证书先按第 6 节备份。

```bash
install -d -o root -g openvpn-admin -m 0750 /etc/openvpn-management
install -o root -g openvpn-admin -m 0644 "$TLS_CERT_SOURCE" /etc/openvpn-management/admin.crt
install -o root -g openvpn-admin -m 0640 "$TLS_KEY_SOURCE" /etc/openvpn-management/admin.key
runuser -u openvpn-admin -- test -r /etc/openvpn-management/admin.crt
runuser -u openvpn-admin -- test -r /etc/openvpn-management/admin.key
```

默认 `openvpn-admin.service` 已配置：

```text
-listen 0.0.0.0:8443
-tls-cert /etc/openvpn-management/admin.crt
-tls-key /etc/openvpn-management/admin.key
```

文件的扩展名不影响内容格式，PEM 链可以安装为 `admin.crt`。管理服务以 `openvpn-admin` 账号读取私钥，不需要将私钥放宽为全员可读。补齐[初始管理员密码和网关配置](deployment.md#33-管理端-https-与初始密码)后，按主手册启动；已经在运行的服务只需 `systemctl restart openvpn-admin.service` 重新加载证书。

## 4. 可选：改为标准 HTTPS 443

希望直接访问 `https://vpn.example.com` 时采用本节。先确认 TCP 443 没有被 Nginx、其他网站或 OpenVPN TCP 实例占用：

```bash
ss -lntp 'sport = :443'
systemctl cat openvpn-admin.service
```

使用 `systemctl edit openvpn-admin.service` 编辑 drop-in。下面是**默认 SQLite 部署**的内容；**已使用 PostgreSQL或自定义数据库路径时，复制当前实际 ExecStart，只把 `-listen` 的端口改为 443，保留数据库及其他参数**，不要粘贴成 SQLite。若已有 drop-in，合并现有配置，不覆盖其中其他设置。

```ini
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ExecStart=
ExecStart=/usr/local/bin/openvpn-admin -listen 0.0.0.0:443 -db /var/lib/openvpn-admin/openvpn.db -password-file /etc/openvpn-management/admin-password -web /usr/local/share/openvpn-management/web -tls-cert /etc/openvpn-management/admin.crt -tls-key /etc/openvpn-management/admin.key
```

`CAP_NET_BIND_SERVICE` 允许普通服务账号监听低端口，仍保留 `User=openvpn-admin`，不需要改成 root 或给二进制设置永久文件 capability。参见 [systemd 能力设置](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#AmbientCapabilities=)。

```bash
systemctl daemon-reload
systemctl show openvpn-admin.service -p User -p ExecStart -p AmbientCapabilities -p CapabilityBoundingSet
systemctl restart openvpn-admin.service
systemctl is-active openvpn-admin.service
ss -lntp 'sport = :443'
```

核对最终 ExecStart 的端口、数据库类型和路径。多个 drop-in 按文件名顺序合并，后面的 ExecStart 重置会覆盖前面的设置；以 `systemctl show` 为准。主手册后续检查命令里的 `:8443` 同步替换为 `:443` 或省略端口。确认 443 可用后可关闭旧 8443 的对外放行。本程序不监听 HTTP 80，也不会自动将 HTTP 跳转为 HTTPS，请直接使用 `https://` 地址。

## 5. 验证 HTTPS 与填写 VPN 域名

从能够访问公网入口的客户端检查，以下示例使用 443；沿用默认端口时改为 8443：

```bash
VPN_DOMAIN=vpn.example.com
HTTPS_PORT=443
curl --fail --silent --show-error "https://${VPN_DOMAIN}:${HTTPS_PORT}/" -o /dev/null
curl --fail --silent --show-error "https://${VPN_DOMAIN}:${HTTPS_PORT}/admin" -o /dev/null
openssl s_client -connect "${VPN_DOMAIN}:${HTTPS_PORT}" -servername "$VPN_DOMAIN" \
  -verify_hostname "$VPN_DOMAIN" -verify_return_error </dev/null
```

不要使用 `curl -k` 或在浏览器忽略证书错误。确认客户端信任证书、域名匹配、链验证成功，再分别登录个人端和管理端。上述检查仅验证 HTTPS，VPN 数据通路仍按[上线验收](deployment.md#7-上线验收与健康检查)执行。

若 DNS 尚未切换，可先从外部客户端使用下面的命令测试指定服务器，同时保留正确的域名和 TLS SNI：

```bash
# 203.0.113.10 替换为实际公网 IPv4。
curl --fail --silent --show-error --resolve "${VPN_DOMAIN}:${HTTPS_PORT}:203.0.113.10" \
  "https://${VPN_DOMAIN}:${HTTPS_PORT}/admin" -o /dev/null
```

VPN 端点另行填写：

1. 首次部署的 `/etc/openvpn-management/gateway.env` 中设置 `OPENVPN_PUBLIC_HOST=vpn.example.com`，再启动网关。已有实例优先在管理页面修改对外地址，避免为修改环境文件单独重启网关造成 VPN 中断。
2. 「网络配置 → VPN配置」的对外地址填写 `vpn.example.com`，协议和端口填实际 OpenVPN 配置；这是生成 `.ovpn` 的连接端点。
3. 「网络配置 → WireGuard配置」的公网端点填写 `vpn.example.com`，UDP 端口单独填写，例如 51820。

上述三个地址字段都只填域名，不填 `https://`、`:443` 或 `/admin`。已有用户和站点的 VPN 连接端点变更后，需要重新下载并导入配置；仅续期网页 HTTPS 证书无需重新下载 VPN 配置。正式 HTTPS 证书不替换网关生成的 OpenVPN CA/客户端证书，也不用于 WireGuard 密钥认证。

## 6. 证书续期与失败恢复

程序启动时加载 HTTPS 证书，目前没有证书文件热加载或自动续期功能。到期前向签发方续期，使用新文件重复第 2 节的完整检查，再安装；不要直接覆盖后才检查。

先保留当前可用证书对：

```bash
umask 077
TLS_BACKUP_DIR="/var/backups/openvpn-https/$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$TLS_BACKUP_DIR"
cp -p /etc/openvpn-management/admin.crt /etc/openvpn-management/admin.key "$TLS_BACKUP_DIR/"
```

把 `TLS_CERT_SOURCE` 和 `TLS_KEY_SOURCE` 指向核验通过的新文件，执行第 3 节的安装命令，然后：

```bash
systemctl restart openvpn-admin.service
systemctl is-active openvpn-admin.service
journalctl -u openvpn-admin.service -n 50 --no-pager
```

重新执行第 5 节客户端验证，检查实际提供的是新证书。管理服务重启会清空个人端和管理端的网页登录会话，需要重新登录；无需重启 `openvpn-gateway` 或 `openvpn-managed`，现有 VPN 隧道不会因这次管理端重启被主动断开。

若新证书导致启动或校验失败，且备份证书仍有效，可恢复：

```bash
install -o root -g openvpn-admin -m 0644 "$TLS_BACKUP_DIR/admin.crt" /etc/openvpn-management/admin.crt
install -o root -g openvpn-admin -m 0640 "$TLS_BACKUP_DIR/admin.key" /etc/openvpn-management/admin.key
systemctl restart openvpn-admin.service
```

恢复后再次检查 HTTPS。备份包含私钥，按[密钥备份要求](deployment.md#91-必须成套备份的内容)限制访问和加密保存。续期只替换证书文件时不需要 `daemon-reload`；修改 systemd 启动参数才需要。
