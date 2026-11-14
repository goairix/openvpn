# OpenVPN 管理系统

管理单个 OpenVPN Community Edition 2.6 实例。管理端使用 React 和 Ant Design，后台使用 Go，仓储支持 SQLite 和 PostgreSQL，网关以 nftables 执行 IPv4 资源授权。管理员可直接创建本地 VPN 用户，也可接入只读 LDAP。

正式安装、升级和维护请参阅[部署与运维手册](docs/operations/deployment.md)，涵盖编译打包、systemd、SQLite/PostgreSQL、LDAP、备份恢复、巡检及故障排查。

全新服务器可以直接使用 [Docker Compose 部署](deploy/docker/README.md)：准备域名、HTTPS 证书和初始密码，在镜像内完成编译，通过两个容器运行管理端与网关，数据卷保存账号、授权和 VPN 凭证。

已有专属域名和正式证书：按[域名与 HTTPS 配置指南](docs/operations/domain-tls.md)安装证书，选择 8443 或标准 443 入口，并配置 VPN 连接域名。

## 构建与检查

需要 Go 1.26.0 或更新版本；本机默认 Go 1.25 需保留时，可使用独立的 Go 1.26.10，见[多版本工具链用法](docs/operations/deployment.md#21-构建工具)。

```sh
go test ./...
go test -race ./...
go vet ./...
go build -o bin/ ./cmd/openvpn-admin ./cmd/openvpn-gateway
npm --prefix web ci
npm --prefix web run build
```

在隔离 Linux 环境启用 IPv4 转发，安装 OpenVPN、nftables、iproute2、OpenSSL 和 Python 3，提供 TUN 设备及创建网络命名空间的权限，再运行网关集成测试。

```sh
OPENVPN_INTEGRATION=1 go test -count=1 -v ./internal/gateway
```

## 单网关部署

本机 Docker 体验环境参见[演示启动与健康检查](deploy/local/README.md)，重启故障修复与验证见[本地网关恢复验收](docs/superpowers/specs/2026-11-13-local-gateway-recovery-acceptance.md)。

1. 在 Linux 创建系统账号和组 `openvpn-admin`。安装 `bin/` 下的两个可执行文件到 `/usr/local/bin/`，将 `web/dist/` 的内容安装到 `/usr/local/share/openvpn-management/web/`。
2. 创建 `/etc/openvpn-management/gateway.env`，写入 `OPENVPN_PUBLIC_HOST=vpn.example.com`。配置管理端 TLS 证书 `admin.crt`、私钥 `admin.key` 和管理员口令文件 `admin-password`。口令至少 8 个字符，最多 72 字节，限制私钥和口令文件只允许管理服务读取。
3. 安装 [systemd 单元](deploy/linux/)，启用 IPv4 转发。选择路由转发时，业务网络需要返回 VPN 网段的路由。VPN 转发路径需经过 nftables 策略，避免对该路径启用 flowtable。启用三个单元后，访问 HTTPS 8443 端口的 `/admin` 路径进入管理端。首次启动使用口令文件初始化本地账号 `admin`，以后用该账号及其密码登录。
4. 在管理端发布 OpenVPN 配置，创建本地账号，添加 IPv4 资源并授权。用户用账号和密码登录，在「我的连接」直接下载自己的 `.ovpn`。同一账号重复下载复用账号凭证。撤销资源授权后，网关立即拦截对应流量。停用账号时，系统吊销其凭证并断开会话。

「网络配置 → VPN配置」提供 UDP/TCP 监听、IPv4 分流、路由/NAT、DNS、TLS、数据加密、会话和 MTU 设置。预览可查看生效值与候选值的差异。发布会重启 OpenVPN 并断开在线会话。客户端连接地址、端口、协议或 MTU 变更后，请重新下载凭证。发布失败会尝试恢复上一版，转发仍处于暂停状态时可从配置页重新发布。

账号角色分为超级管理员、普通管理员和普通用户。默认本地 `admin` 是超级管理员；在「用户管理」列表的更多操作中将用户提升为普通管理员后，点击「模块权限」分配在线会话、用户管理、资源授权、VPN配置、站点接入、身份集成或操作审计权限。普通管理员初始没有管理模块权限，不能升降角色或分配管理权限，也不能重置管理员密码、停用和删除管理员。个人 VPN 资源授权与管理权限独立。

升级会一次性将原有本地 `admin` 迁移为超级管理员，其余管理员需要重新分配模块权限，密码和 VPN 凭证不变。旧版程序不识别这些限制，不要与新版混用或直接降级运行。身份源包含管理员账号时，仅超级管理员可修改其认证配置。详见[权限验收记录](docs/superpowers/specs/2026-11-13-admin-access-acceptance.md)。

「在线会话」读取网关实时连接，每 10 秒更新。超级管理员及获授该模块的普通管理员，可在连接行点击「断开连接」并确认；只终止选中的会话，保留账号、凭证和资源授权，客户端可能自动重连。需要持续禁止连接时应停用账号。断开请求和结果会记录审计，列表过期时拒绝操作并刷新。详见[主动断开会话验收](docs/superpowers/specs/2026-11-13-session-disconnect-acceptance.md)。「我的连接」按资源名称显示当前有效授权，可展开查看 IPv4 地址或 CIDR。一个资源可以填写多个地址或网段（每行一个或逗号分隔），编辑后对已授权用户统一生效。

「用户管理」支持按来源和角色筛选、打开用户详情、设置直接资源授权和删除用户。详情区分直接授权与部门／目录组继承权限，保存直接授权不会修改组织授权。删除用户会使会话失效、吊销凭证并断开 VPN；LDAP 同步不会恢复已删除用户，最后一个可用本地超级管理员不能删除。详见[多地址与账号操作验收](docs/superpowers/specs/2026-11-13-multi-resource-user-acceptance.md)。

DNS 服务器地址需要包含在业务路由内，并作为资源授权给使用者。macOS OpenVPN Connect 3.4.1 已实测支持下发 DNS 和按域名分流。该版本忽略 `DOMAIN-SEARCH`，服务端同时下发 `DOMAIN` 以兼容分流解析，并以首个域名下发适配器后缀。当前客户端实测仍无法自动补全短名称，请使用完整域名。只设置 DNS 而未设置域名时，客户端会将其用于默认解析。详见 [macOS DNS 验收](docs/superpowers/specs/2026-11-13-macos-dns-acceptance.md)。

LDAP 为可选配置。管理员可在「身份集成」保存 LDAP 连接和字段映射，测试后同步用户。LDAP 用户在登录页选择 LDAP 并使用目录密码。部署也可在 `/etc/openvpn-management/directory.env` 设置 `OPENVPN_LDAP_URL`（`ldap://` 默认 389 端口，`ldaps://` 默认 636 端口）、`OPENVPN_LDAP_BIND_DN`、`OPENVPN_LDAP_BASE_DN` 和 `OPENVPN_LDAP_PASSWORD_FILE`。LDAP 支持普通连接、StartTLS 和 LDAPS；`ldap://` 配合 `OPENVPN_LDAP_START_TLS=true` 启用 StartTLS（界面对应「启用 StartTLS」）。TLS 模式证书由系统信任库验证，升级失败不会降级。普通 LDAP 明文传输绑定及登录密码，仅用于可信网络。更改连接地址、StartTLS 或绑定账号需重新填写绑定密码。通过界面保存的服务绑定密码保存在管理数据库中，需限制数据库及备份的读取权限。默认读取 `inetOrgPerson`、`organizationalUnit` 和 `groupOfNames`，使用 `entryUUID` 关联稳定 ID。可用 `OPENVPN_LDAP_USER_FILTER`、`OPENVPN_LDAP_DEPARTMENT_FILTER` 和 `OPENVPN_LDAP_GROUP_FILTER` 覆盖筛选条件。

管理台按运行监控、访问管理、网络配置、系统配置组织导航；「网络配置」下是「VPN配置」，「系统配置」下是「身份集成」，个人入口「我的连接」固定在侧栏底部。桌面使用紧凑表格、详情抽屉与分组设置页，窄屏下收起侧栏并在表格内横向滚动。详见[界面改版验收与浏览器检查方式](docs/superpowers/specs/2026-11-13-console-redesign-acceptance.md)。

「操作审计」以中文展示操作者、操作内容、操作对象和记录状态，支持按名称、中文操作或内部标识搜索。原始事件代码放在详情中。新资源日志保留名称，授权日志记录授权对象和直接资源清单；旧记录未保存的信息会明确说明，不补造历史。普通变更显示“已记录”，不会误报网关已经生效。详见[审计可读性验收](docs/superpowers/specs/2026-11-13-readable-audit-acceptance.md)。

## 登录入口

- `/`：个人 VPN 门户。普通用户、普通管理员和超级管理员登录后都进入此页，下载个人配置、查看已授权资源，并获取 macOS / Windows 客户端的官方下载入口。
- `/admin`：管理端。管理员按模块权限访问运维页面，普通用户不能进入；`/admin/` 同样支持直接访问和刷新。
- 两个入口共用账号，使用独立登录会话。管理员登录个人端后，进入管理端仍需重新输入账号密码；两端可同时保持登录，退出其中一端不影响另一端。

个人门户不请求管理数据；所有管理 API 继续执行后端角色与模块权限校验。客户端下载入口指向 [OpenVPN macOS 官方页面](https://openvpn.net/connect-docs/connect-for-macos/)和 [Windows 官方页面](https://openvpn.net/connect-docs/connect-for-windows/)，安装包由官方网站提供。

API 通过 `X-Session-Realm: personal` 或 `admin` 选择对应 Cookie（`openvpn_personal` / `openvpn_admin`）。token 在服务端绑定登录端，不能通过改 Cookie 名称跨端使用；个人 token 不能调用管理接口。未带该请求头的旧 API 客户端继续使用管理会话。会话保存在内存中，管理服务重启后两端均需重新登录。

页面行为和检查命令参见[个人门户验收](docs/superpowers/specs/2026-11-13-personal-portal-acceptance.md)。

## 数据库

默认使用 SQLite，继续通过 `-db` 指定现有数据库文件。使用 PostgreSQL 时，创建专用数据库，给应用账号授予该库中创建和读写表的权限，启动管理服务时传入 `-db-driver postgres -db-dsn-file /etc/openvpn-management/postgres-dsn`。该文件包含 PostgreSQL 连接串，权限应限制为仅管理服务可读。远程数据库应使用 TLS 并校验服务器身份。切换配置后使用目标数据库中的数据，现有 SQLite 数据迁移需要单独执行。

仓储契约测试默认运行 SQLite。设置 `OPENVPN_TEST_POSTGRES_DSN` 指向专用空测试数据库时，同一套测试也会运行 PostgreSQL。

### LDAP 字段映射

在 `directory.env` 中通过下列环境变量覆盖属性名。部署已有 LDAP 数据时，保留稳定 ID 和 `OPENVPN_LDAP_SOURCE_ID`，以保留用户、设备与授权之间的关联。

| 环境变量（前缀 `OPENVPN_LDAP_FIELD_`） | 默认值与用途 |
| --- | --- |
| `USER_ID`、`USERNAME`、`USER_NAME` | `entryUUID`、`uid`、`cn` |
| `DEPARTMENT_ID`、`DEPARTMENT_NAME` | `entryUUID`、`ou` |
| `USER_DEPARTMENT`、`DEPARTMENT_PARENT` | 默认按条目 DN 推导。配置后分别读取部门 ID 列表及父部门 ID，根部门的父 ID 留空。 |
| `GROUP_ID`、`GROUP_NAME`、`GROUP_MEMBER` | `entryUUID`、`cn`、`member` |
| `GROUP_MEMBER_BY` | 默认 `dn`，可用 `id` 或 `username` 匹配配置后的用户 ID 或账号名。 |
| `DISABLED`、`DISABLED_VALUE` | 成对配置，默认 `pwdAccountLockedTime` 与 `000001010000Z`。仅精确匹配才触发停用。 |

例如 POSIX 组可配置 `OPENVPN_LDAP_GROUP_FILTER=(objectClass=posixGroup)`、`OPENVPN_LDAP_FIELD_GROUP_MEMBER=memberUid` 和 `OPENVPN_LDAP_FIELD_GROUP_MEMBER_BY=username`。

## 家庭或分支站点

通过公网 OpenVPN 和独立站点节点访问远端 IPv4 LAN。在“网络配置 → 站点接入”配置节点，在资源上选择所属站点并授权。Windows Server 2025 + VyOS 步骤见[站点部署与维护](docs/operations/site-windows-server.md)，实际验证范围见[站点验收记录](docs/superpowers/specs/2026-11-13-site-access-acceptance.md)。

WireGuard 与公司 VPN 并行使用：[设计](docs/superpowers/specs/2026-11-13-wireguard-design.md) · [部署与运维](docs/operations/wireguard.md) · [验收记录](docs/superpowers/specs/2026-11-13-wireguard-acceptance.md)。
