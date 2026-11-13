# LDAP 连接方式验收

支持普通 LDAP、LDAP + StartTLS、LDAPS；连接测试、目录同步和账号认证复用同一连接实现。现有配置缺省 StartTLS=false，原 LDAPS 行为不变。页面支持 StartTLS 开关，普通连接显示密码明文传输提示，连接方式变化必须重新填写绑定密码。部署可配置 OPENVPN_LDAP_START_TLS=true。

已运行：
- go test ./...、go vet ./...、go build ./cmd/openvpn-admin ./cmd/openvpn-gateway。
- go test -race ./internal/directory。
- npm ci（使用 /tmp/openvpn-npm-cache 缓存）、npm run build。
- 协议测试验证普通 LDAP 绑定成功、StartTLS 请求在绑定前发送、升级拒绝后关闭连接不发送密码、LDAPS 拒绝不可信证书；配置校验拒绝错误协议、无效 DN 和 LDAPS + StartTLS 组合。
- API 测试验证连接设置持久化及密码脱敏、切换 StartTLS 时禁止复用已保存的密码。
- web/tests/ldap.cjs 使用 API fixture 验证提示、测试连接请求、保存 StartTLS、刷新后回显。
- Linux arm64 构建部署本地容器；重启前无在线会话，重启后策略 51 生效、VPN ready、HTTPS 可用。

限制：未使用用户的真实 LDAP 密码执行同步或登录；没有重签 LDAP 证书，没有更改用户保存的目录配置。隔离 Linux LDAP 验收环境当前未启动，未执行真实目录的三模式端到端验证。前端仍有原有的构建体积提示。

本次用户现有环境填写：ldap://192.168.10.16:389，StartTLS 关闭，绑定 DN 为 cn=admin,dc=dysodeng,dc=com，Base DN 为 cn=Members,ou=Users,dc=dysodeng,dc=com（仅该用户子树）或 dc=dysodeng,dc=com（包含组目录）。用户过滤器 (objectClass=inetOrgPerson)，登录名 cn。先测试，再保存、同步。
