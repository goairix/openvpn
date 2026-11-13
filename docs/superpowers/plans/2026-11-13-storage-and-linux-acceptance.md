# 仓储分层与首版收尾计划

1. 将管理状态、用户和审计模型移到 domain，将本地开户及策略生成放入 application。SQL 仓储实现事务存取。管理 API、凭证与目录同步通过应用接口读写，不持有 SQL 连接。保留现有 SQLite 文件格式。
2. 新增 PostgreSQL 仓储，以独立 DDL 和事务行锁实现同一契约。管理员启动参数选择后端，PostgreSQL 连接串从文件读取。对 SQLite 和真实 PostgreSQL 执行同一套持久化、失败回滚和并发版本测试。
3. LDAP 将字段映射和默认值集中到适配器。支持用户 ID、登录名、显示名、部门 ID 和名称、父部门与成员关联、目录组、明确停用字段和值。测试默认映射、自定义映射和不完整结果保护。
4. 在独立 Linux 虚机以 systemd 安装并启用三个服务，发布有效配置，制造可复现的配置启动失败，核对旧配置和访问策略仍有效。重启虚机并核对单元状态、OpenVPN 管理接口和已生效策略。记录虚机版本和检查结果。

## 验收记录

- 仓储契约位于 `internal/domain`。SQLite 与 PostgreSQL 16 在同一组测试中通过双连接并发开户、策略版本分配及失败回滚。现有 SQLite 表和序列化格式保留。
- OpenLDAP 2.6 测试目录通过 TLS 验证默认映射，以及使用 `employeeNumber` 和 `displayName` 的自定义映射。部门 ID、父部门、组成员及停用标记的自定义组合由单元测试覆盖。
- 在 QEMU ARM64 虚机运行 Ubuntu 22.04.5、Linux 5.15.0-203、systemd 249、OpenVPN 2.6.22 和 nftables 1.0.2。PID 1 为 systemd，使用仓库的三个部署单元。
- 配置回滚通过。占用候选 UDP 端口后提交新配置，API 返回 409。旧配置文件摘要、原 UDP 监听和 OpenVPN 管理接口恢复，nftables 策略版本及摘要与变更前一致。
- 开机恢复通过。执行 `systemctl reboot` 后 boot ID 改变，三个单元自动进入 active，OpenVPN 管理接口应答，配置文件摘要、策略版本、策略摘要及设备授权规则恢复。
