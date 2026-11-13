# 单网关 VPN 配置与管理台改版实施计划

> 按任务逐项实施。先写回归用例，再实现并验证，每项独立提交。

**目标**　交付单网关核心配置、真实在线会话、按名称展示资源，以及 Ant Design 管理台。

**设计**　[单网关 VPN 配置与管理台改版](../specs/2026-11-13-vpn-console-upgrade-design.md)

## 1. 资源名称与在线会话

**涉及文件**　`internal/policy/`、`internal/admin/identity.go`、`internal/admin/routes.go`、`internal/runtime/vpn/`、`cmd/openvpn-admin/main.go`。

- [x] 用测试覆盖重叠 CIDR、同名资源、同一资源多来源授权、父部门继承和撤销后的结果。将匹配授权主体的逻辑用于资源 ID 列表和网关地址并集，确保两者一致。`GET /api/me` 返回具备 ID、名称及地址的资源列表。
- [x] 解析 OpenVPN `status 3` 的表头和会话行。测试空会话、截断响应、额外字段和无法关联的证书。网关只开放固定的会话查询操作。`GET /api/sessions` 限管理员读取，返回账号、来源地址、隧道地址、连接时间、接收和发送字节数。
- [x] 运行 `go test ./internal/policy ./internal/admin ./internal/runtime/vpn`。用已连接的 OpenVPN 客户端对照后台记录，再断开并确认会话消失。

## 2. VPN 设置与配置发布

**涉及文件**　`internal/domain/state.go`、`internal/instance/`、`internal/runtime/vpn/`、`internal/credential/`、`internal/gateway/`、`internal/application/`、`internal/admin/`。

- [x] 为历史配置缺省值、完整候选配置、非法字段和客户端导出新增测试。扩展配置模型和服务端渲染，客户端凭证按生效地址、端口和协议生成。客户端导出测试覆盖 UDP 和 TCP。
- [x] 在策略快照内保存转发模式，缺省路由模式保持历史快照摘要兼容。增加只覆盖已授权目的地的 IPv4 源地址转换规则。在隔离 Linux 环境确认未授权流量在两种模式下均被拒绝，撤权后已有流量也被拦截。
- [x] 添加配置预览 API，返回规范化候选值、生效配置的标识及重启和重新下载提示。发布请求核对预览基线。先设置转发阻断，再应用实例和策略，最后验证就绪。失败时恢复上一个实例设置及最新授权，增加回滚失败保持阻断的测试。
- [x] 运行 `go test -race ./...`、`go vet ./...`，在隔离 Linux 验证 UDP、TCP、NAT、占用端口回滚及重启恢复。

## 3. Ant Design 页面与本地验收

**涉及文件**　`web/package.json`、`web/package-lock.json`、`web/src/`、`README.md`、`AGENTS.md`。

- [x] 用 Ant Design 实现管理布局、登录和角色对应导航。重写账号、资源与授权、身份源、审计和「我的 VPN」，覆盖创建账号、角色升降、LDAP 配置及个人凭证下载。
- [x] 实现在线会话表和账号状态，处理网关不可用与过期响应。将 VPN 配置按字段组拆分，用表单呈现校验错误及发布预览。
- [x] 运行 `npm --prefix web ci`、`npm --prefix web run build`、`go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`。在浏览器验证管理员与普通用户流程、在线状态、资源名称、配置发布及失败反馈。验收后更新本地演示环境并给出访问地址。

## 验收记录

- 隔离 Linux 网络命名空间使用 OpenVPN 和 nftables 验证路由与 NAT。已有 TCP 和 UDP 流量在撤权后被拦截，同一会话的其他授权仍可用。
- Ubuntu 22.04 虚拟机使用真实 systemd 和 OpenVPN 2.6.22 验证 UDP/TCP 连接、在线状态、监听端口冲突回滚及重启恢复。重启前后核对配置文件摘要和生效防火墙策略版本与摘要。
- Chrome 验证管理员与普通用户登录、角色升降、LDAP 映射入口、授权资源名称和凭证下载。另验证配置预览、发布成功与端口冲突反馈。
- 本地演示更新至本次构建，管理台为 HTTPS 18443，VPN 入口为 UDP 1194。macOS OpenVPN Connect 3.4.1 的 DNS 实测和短名称限制见 [DNS 验收记录](../specs/2026-11-13-macos-dns-acceptance.md)，其他客户端仍待验证。
