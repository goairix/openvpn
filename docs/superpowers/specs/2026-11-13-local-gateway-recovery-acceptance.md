# 本地网关重启故障修复验收

## 原因

本地演示容器重启后遗留 Unix socket，网关以 `bind: address already in use` 退出。旧启动命令没有检查后台网关退出，管理网页仍可访问；同时没有自动启动已保存的 OpenVPN 配置。此前只确认页面与未登录接口可达，遗漏了真实网关检查，不能作为服务恢复的验收依据。

## 修复

- 网关监听前持有独占文件锁，仅清理已确认失效的 socket；活动 socket、普通文件、符号链接及无法确认的连接错误均拒绝替换。锁文件保留，避免删除后并发启动锁住不同 inode。
- [本地启动脚本](../../../deploy/local/start.sh) 检查网关启动、恢复 OpenVPN 配置，并监督网关与管理进程退出。
- [健康检查](../../../deploy/local/healthcheck.py) 验证真实策略、OpenVPN 就绪及会话查询，不再只检查网页。网关数据改为持久挂载，迁移时保留原目录。

## 验收（2026-11-13）

- 回归测试先复现失效 socket 启动失败，再验证恢复成功；覆盖活动 socket、普通文件、符号链接保护及两个 `Serve` 竞争同一路径。此并发测试不覆盖整个网关命令在监听前初始化防火墙的阶段。
- `go test ./...`、`go vet ./...`、两个入口构建、`go test -race ./internal/gateway` 通过；Bash/sh 语法和 Python 编译检查通过。
- 本地 Docker Linux 测试环境恢复后，实际 `/policy`、`/ready`、`/sessions` 返回成功，策略版本 51 已生效且无隔离或暂停。在线会话为空时执行容器 `SIGKILL`，再启动同一容器；网关清理遗留 socket、恢复策略并自动启动 OpenVPN，完整健康检查与 Docker healthy 均通过。
- 重建容器与强制重启前后，数据库业务状态、PKI 文件、OpenVPN 配置的 SHA-256 和期望策略版本保持一致。没有重置账号密码、证书或授权。

本次未操作 macOS OpenVPN Connect 建立新连接，未重复生产 systemd 回滚专项；当前验证针对发生故障的本地演示容器。
