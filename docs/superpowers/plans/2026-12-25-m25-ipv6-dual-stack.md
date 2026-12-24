# M2.5：IPv6 全栈双栈实施计划

**对应设计**：[2026-12-25-m25-ipv6-dual-stack-design.md](../specs/2026-12-25-m25-ipv6-dual-stack-design.md)

## 全局约束
- 严守 4 层 DDD 边界（`internal/arch_test.go`），零新增 Go/npm 外部依赖；
- IPv4-only 配置下快照与规则行为 100% 兼容，不破坏既有单测；
- 小步提交，每任务跑受影响包 `go test -race`，最终执行全量回归与 Linux Docker 容器真实内核验证。

## 任务拆解

1. **Task 1：领域双栈模型、确定性 IPv6 派生、资源/FQDN/策略编译与模拟**
   - `internal/domain/shared/valueobject/ipv6.go`（`ValidateTunnelNetworkV6`, `DeriveTunnelIPv6` + 单测）
   - `internal/infrastructure/persistence/statedoc/{state,wireguard}.go` 与 `internal/domain/{network,access}/model/`（`TunnelNetworkV6`, `TunnelIPv6`, `EnableIPv6`）
   - `internal/domain/access/service/{compiler,simulator}.go`、`internal/domain/access/model/fqdn.go`、`internal/domain/network/service/topology_validator.go`
   - `internal/application/access/service/{fqdn,simulate}.go`、`internal/infrastructure/persistence/uow/snapshot_builder.go`（或对应编译适配）
   - 验证：`go test -race ./internal/domain/... ./internal/application/... ./internal/infrastructure/persistence/...`

2. **Task 2：Linux 数据面双栈（`nftables` + `tc` + NFLOG + OpenVPN + WireGuard）**
   - `internal/infrastructure/runtime/firewall/{policy,nftables,binding}.go` + 单测
   - `internal/infrastructure/runtime/qos/types.go` + 单测
   - `internal/infrastructure/runtime/flowlog/aggregator.go` + 单测
   - `internal/infrastructure/runtime/instance/config.go`、`internal/infrastructure/runtime/vpn/runtime.go`、`internal/infrastructure/runtime/wireguard/{runtime,profile}.go`
   - `internal/application/credential/service/` 透传 `TunnelIPv6` 给 OpenVPN CCD 与 WireGuard Profile
   - 验证：`go test -race ./internal/infrastructure/runtime/... ./internal/application/...`

3. **Task 3：HTTP 接口、前端双栈 UI 与在线文档**
   - 检查/扩展 HTTP DTO 与 Handler（OpenVPN/WireGuard `TunnelNetworkV6`、FQDN `EnableIPv6`、资源双栈地址、模拟双栈目标）
   - 更新 `web/src/pages/admin/{ResourcesPage,OpenVPNPage,WireGuardPage,SimulatorPage,AdminGuidePage}.tsx` 及 `web/src/types/`
   - 验证：`npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build`

4. **Task 4：Linux Docker 容器双栈内核实测、全量回归与收尾**
   - 扩展 `internal/infrastructure/runtime/firewall/linux_docker_verify_test.go` 增加 `nftables_dual_stack_ipv6` 与 `linux_tc_downlink_qos_ipv6`
   - 在本机 `openvpn-verify-linux:local` 特权容器运行全部 6 项实机内核/OpenVPN/mTLS/灾备验收
   - 运行 `gofmt`、`go test -race ./...`、`go vet ./...`、macOS + Linux 交叉构建，更新路线图与 M2.5 规格状态，清理临时 Docker 镜像与 scratch 产物
