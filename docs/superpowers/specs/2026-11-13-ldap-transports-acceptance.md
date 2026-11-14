# LDAP 连接方式验收

> 历史设计与验证记录。部署操作以[当前运维手册](../../operations/deployment.md)为准；文中网络示例已通用化，不代表实际部署信息。

支持普通 LDAP、LDAP + StartTLS、LDAPS；连接测试、目录同步和账号认证复用同一连接实现。现有配置缺省 StartTLS=false，原 LDAPS 行为不变。页面支持 StartTLS 开关，普通连接显示密码明文传输提示，连接方式变化必须重新填写绑定密码。部署可配置 OPENVPN_LDAP_START_TLS=true。

已运行：
- go test ./...、go vet ./...、go build ./cmd/openvpn-admin ./cmd/openvpn-gateway。
- go test -race ./internal/directory。
- npm ci（使用 /tmp/openvpn-npm-cache 缓存）、npm run build。
- 协议测试验证普通 LDAP 绑定成功、StartTLS 请求在绑定前发送、升级拒绝后关闭连接不发送密码、LDAPS 拒绝不可信证书；配置校验拒绝错误协议、无效 DN 和 LDAPS + StartTLS 组合。
- API 测试验证连接设置持久化及密码脱敏、切换 StartTLS 时禁止复用已保存的密码。
- web/tests/ldap.cjs 使用 API fixture 验证提示、测试连接请求、保存 StartTLS、刷新后回显。
- Linux arm64 构建部署本地容器；重启前无在线会话，重启后策略 51 生效、VPN ready、HTTPS 可用。

限制：本项未执行真实目录的三种连接模式端到端验证，协议和接口测试不能代替目标目录的同步及登录验收。前端仍有原有的构建体积提示。

部署时按目录结构选择服务账号、Base DN、用户过滤器和登录名属性，优先使用经过证书验证的 LDAPS 或 StartTLS。通用配置示例与步骤见[身份集成部署](../../operations/deployment.md#6-ldap-接入)。
