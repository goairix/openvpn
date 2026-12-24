# M2：网络与数据面高级能力实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在已完成 M1 零信任访问治理的 4 层 DDD 架构上，按 4 个子阶段交付 M2 核心数据面增强能力：FQDN 域名型内网资源、OpenVPN `tls-crypt-v2` 与多接入点回退、Per-User/Device QoS 带宽限速、Linux NFLOG 连接级流量审计日志，以及异常行为检测与可选自动隔离处置闭环。

**Architecture:** 静态配置（`ResourceDomains`、`FQDNSettings`、`QoSPolicy`、`FlowAuditConfig`、`AnomalyPolicy`、`Config.TLSCryptV2`/`ExtraRemotes`）向后兼容存入 `statedoc.State`；高频运行态（`fqdn_resolutions`、`flow_logs`、`anomaly_events`）存入迁移 `005_flow_logs_and_anomalies.sql`（SQLite + PostgreSQL 双份，全表预留 `gateway_id DEFAULT 'default'`）。FQDN 解析复用 M1 的 `DynamicPolicyInputs` 与 `SyncDynamicPolicy` 实现无风暴增量下发；Linux 内核专有交互（`AF_NETLINK` NFLOG 与 `tc htb/u32`）使用 `//go:build linux` 与非 Linux stub 隔离，保证跨平台测试与零重依赖构建。

**Tech Stack:** Go 1.26 (`crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha256`, `net`, `net/netip`, `golang.org/x/sys/unix`, `google/wire`), Linux `nftables` / `tc`, SQLite, PostgreSQL, React + TypeScript + Ant Design 6.

**Spec:** [2026-12-24-m2-data-plane-design.md](../specs/2026-12-24-m2-data-plane-design.md)

## Global Constraints

- 默认在主仓库检出中工作，禁止创建或使用 Git worktree。
- 严格遵守 4 层 DDD 分层与 `internal/arch_test.go`，不引入新第三方 Go/npm 依赖。
- 严禁拼接 Shell 字符串执行 `nft`/`tc`/`openvpn`；所有外部命令通过参数切片调用。
- NFLOG 仅拷贝 IPv4+L4 头部前 64 字节，绝不捕获或落盘业务载荷。
- 新增路由默认拒绝并在 `middleware/rbac.go` 显式授权；修改 DI 后必须执行 `make wire` 并提交 `internal/di/wire_gen.go`。

## Review Focus

1. **DNS Rebinding 越权防护**：FQDN 解析结果必须硬过滤环回（`127.0.0.0/8`）、链路本地/云元数据（`169.254.0.0/16`）、未指定/组播/广播以及 OpenVPN/WireGuard 隧道池 IP；绑定节点的域名资源还须校验解析 IP 落入节点 `Prefixes`。
2. **FQDN 解析锁与风暴隔离**：后台 DNS 解析必须在**未持有 `MutationMu`** 的协程执行，仅通过 `SyncDynamicPolicy` 在快照内容摘要变化时才递增版本下发。
3. **QoS 与 `nftables` 兼容性**：上行限流内嵌 `nftables` `limit rate over ... drop` 不依赖 `ifb`；下行 `tc` 对无 `tc` 命令或非 Linux 平台优雅处理；专用接入节点（`SiteID != ""`）绝不受个人限速影响。
4. **NFLOG 高并发防打爆**：`nftables` 日志规则必须附带 `ct state new limit rate ...`；网关内存聚合按 60s 桶合并并设 10,000 条有界环缓冲，满载淘汰最旧而非 OOM。
5. **异常自动隔离安全边界**：自动隔离仅针对有效用户设备隧道 IP（绝不隔离接入节点），且同 `(rule_kind, user_id, device_id)` 15 分钟去重防告警风暴；管理员处置支持一键解除隔离并重新发布确认。

---

### Task 1 (M2-P1)：迁移 `005` + FQDN 域名型资源、防 Rebinding 过滤与动态解析联动

**Files:**
- Create: `internal/infrastructure/persistence/store/migrations/005_flow_logs_and_anomalies.sql`
- Create: `internal/infrastructure/persistence/store/migrations/postgres/005_flow_logs_and_anomalies.sql`
- Create: `internal/infrastructure/persistence/store/fqdn.go`
- Create: `internal/domain/access/model/fqdn.go`
- Create: `internal/domain/access/repository/fqdn.go`
- Create: `internal/infrastructure/persistence/repository/access/fqdn.go`
- Create: `internal/application/access/service/fqdn.go`
- Create: `internal/application/access/service/fqdn_test.go`
- Create: `internal/interfaces/http/handler/access/fqdn.go`
- Modify: `internal/infrastructure/persistence/store/store.go`, `postgres.go`
- Modify: `internal/domain/access/model/resource.go`, `grant.go`, `snapshot.go`
- Modify: `internal/domain/access/service/compiler.go`, `simulator.go`
- Modify: `internal/infrastructure/persistence/statedoc/state.go`, `policy/policy.go`, `facade/service.go`
- Modify: `internal/infrastructure/persistence/repository/access/resource.go`, `portal_view.go`, `grant.go`
- Modify: `internal/application/access/dto/command/access.go`, `service/resource.go`, `service/simulate.go`
- Modify: `internal/interfaces/http/handler/access/resource.go`, `middleware/rbac.go`, `router/router.go`
- Modify: `internal/domain/observability/service/audit_formatter.go`
- Modify: `internal/di/modules/{access,gateway}.go`, `internal/di/module.go`, `internal/di/app.go`

- [ ] **Step 1: Add migration `005` (SQLite + PostgreSQL) and `fqdn_resolutions` store**
- [ ] **Step 2: Implement FQDN domain validation, anti-rebinding filter, compiler/simulator merge, and `FQDNResolverService` (lock-free background refresh + grace window)**
- [ ] **Step 3: Wire FQDN API (`/api/fqdn/config`, `/api/fqdn/resolutions`, `/api/fqdn/refresh`), RBAC, audit, DI & tests (`go test -race`, `make wire`)**
- [ ] **Step 4: Commit**

---

### Task 2 (M2-P1)：纯 Go OpenVPN `tls-crypt-v2` 与多接入点 `<connection>` 回退

**Files:**
- Create: `internal/infrastructure/pkg/credential/tlscryptv2.go`
- Create: `internal/infrastructure/pkg/credential/tlscryptv2_test.go`
- Modify: `internal/infrastructure/persistence/statedoc/state.go` (`Config.TLSCryptV2`, `Config.ExtraRemotes`)
- Modify: `internal/domain/network/model/openvpn.go`
- Modify: `internal/infrastructure/runtime/instance/config.go` (`Normalize`, `Render`)
- Modify: `internal/infrastructure/pkg/credential/pki.go` (auto-generate `tls-crypt-v2.key`, render `<tls-crypt-v2>` & multi-`<connection>` client `.ovpn`)
- Modify: `internal/infrastructure/runtime/vpn/runtime.go` (pass `TLSCryptV2` & `ExtraRemotes` into profile export)
- Modify: `internal/infrastructure/adapter/network/` & `internal/application/network/service/openvpn.go` & `internal/interfaces/http/handler/network/network.go`

- [ ] **Step 1: Implement RFC/OpenVPN 2.6 pure-Go `tls-crypt-v2` server/client key generation, wrapping, and unwrap roundtrip verification test**
- [ ] **Step 2: Extend `instance.Config`, `Normalize`, `Render`, and `PKI.IssueProfile` for `tls-crypt-v2` and multi-`<connection>` remotes**
- [ ] **Step 3: Run tests (`go test -race ./internal/infrastructure/pkg/credential/... ./internal/infrastructure/runtime/instance/... ./internal/infrastructure/runtime/vpn/...`)**
- [ ] **Step 4: Commit**

---

### Task 3 (M2-P1)：前端 FQDN 域名资源与 OpenVPN 抗封锁配置 UI

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/pages/resources/ResourceForm.tsx`, `ResourcesPage.tsx`
- Modify: `web/src/pages/openvpn/OpenVPNSettings.tsx`

- [ ] **Step 1: Add FQDN domain inputs, resolved IP display, refresh & DNS settings modal on `/admin/resources`**
- [ ] **Step 2: Add `tls-crypt-v2` toggle (with re-download warning) and `ExtraRemotes` dynamic list on `/admin/openvpn`**
- [ ] **Step 3: Run `npm --prefix web run format && npm --prefix web run lint && npm --prefix web run build` and commit**

---

### Task 4 (M2-P2)：Per-User/Device QoS 带宽限速（`nftables` 上行 + Linux `tc` 下行）

**Files:**
- Create: `internal/infrastructure/runtime/qos/tc_linux.go`
- Create: `internal/infrastructure/runtime/qos/tc_other.go`
- Create: `internal/infrastructure/runtime/qos/tc_test.go`
- Create: `internal/domain/network/model/qos.go`
- Create: `internal/application/network/service/qos.go`
- Create: `internal/interfaces/http/handler/network/qos.go`
- Modify: `internal/infrastructure/persistence/statedoc/state.go`, `domain/access/model/{grant,snapshot}.go`, `domain/access/service/compiler.go`, `policy/policy.go`, `facade/service.go`
- Modify: `internal/infrastructure/runtime/firewall/nftables.go`, `policy.go`, `cmd/openvpn-gateway/server.go`
- Modify: `internal/interfaces/http/{middleware/rbac.go,router/router.go}`, `internal/di/...`, `web/src/pages/openvpn/OpenVPNPage.tsx`

- [ ] **Step 1: Add `QoSPolicy` & `DevicePolicy` Downlink/Uplink fields, compiler priority merge (User > Default, Sites exempt), and `nftables` uplink rate limit rules**
- [ ] **Step 2: Implement controlled Linux `tc htb + fq_codel + u32` command builder & applier with unit tests**
- [ ] **Step 3: Wire `/api/qos`, RBAC, Wire DI, and frontend QoS settings panel; verify Go & web builds and commit**

---

### Task 5 (M2-P3)：NFLOG 连接级流量审计日志端到端链路

**Files:**
- Create: `internal/infrastructure/runtime/flowlog/aggregator.go`
- Create: `internal/infrastructure/runtime/flowlog/aggregator_test.go`
- Create: `internal/infrastructure/runtime/flowlog/nflog_linux.go`
- Create: `internal/infrastructure/runtime/flowlog/nflog_other.go`
- Create: `internal/infrastructure/persistence/store/flow_logs.go`
- Create: `internal/domain/observability/model/flow.go`
- Create: `internal/domain/observability/repository/flow.go`
- Create: `internal/infrastructure/persistence/repository/observability/flow.go`
- Create: `internal/application/observability/service/flow.go`
- Create: `internal/application/observability/service/flow_test.go`
- Create: `internal/interfaces/http/handler/observability/flow.go`
- Modify: `internal/infrastructure/runtime/firewall/{nftables.go,socket.go}`, `cmd/openvpn-gateway/server.go`
- Modify: `internal/infrastructure/persistence/statedoc/state.go`, `policy/policy.go`, `facade/service.go`
- Modify: `internal/interfaces/http/{middleware/rbac.go,router/router.go}`, `internal/di/...`

- [ ] **Step 1: Add `FlowAuditMode` to snapshot & `nftables.go` (`log group 10` with rate limiting)**
- [ ] **Step 2: Implement IPv4+L4 packet header parser, 60s window aggregator with 10k bounded ring buffer, Linux Netlink NFLOG reader, and gateway `GET /flow-logs`**
- [ ] **Step 3: Implement SQL `flow_logs` store, 30s control-plane collector, `/api/flow-logs`, `/api/flow-logs/export`, `/api/flow-audit/config`, RBAC, DI & tests; commit**

---

### Task 6 (M2-P4)：异常行为检测引擎与自动熔断隔离

**Files:**
- Create: `internal/domain/observability/model/anomaly.go`
- Create: `internal/domain/observability/repository/anomaly.go`
- Create: `internal/domain/observability/service/anomaly_detector.go`
- Create: `internal/domain/observability/service/anomaly_detector_test.go`
- Create: `internal/infrastructure/persistence/store/anomalies.go`
- Create: `internal/infrastructure/persistence/repository/observability/anomaly.go`
- Create: `internal/application/observability/service/anomaly.go`
- Create: `internal/application/observability/service/anomaly_test.go`
- Create: `internal/interfaces/http/handler/observability/anomaly.go`
- Modify: `internal/application/gateway/service/publisher.go` (`IsolateDevices`)
- Modify: `internal/domain/observability/model/alert.go`, `statedoc/state.go`, `pkg/notify/webhook.go`, `application/observability/service/alert.go`
- Modify: `internal/interfaces/http/{middleware/rbac.go,router/router.go}`, `internal/di/...`

- [ ] **Step 1: Implement pure `AnomalyDetector` (`internal_scan`, `impossible_travel`, `offhours_exfil`) with unit tests**
- [ ] **Step 2: Implement SQL `anomaly_events` store, `AnomalyService` (15m dedup, Webhook `security.anomaly_detected`, optional `IsolateDevices`, resolve + optional unisolate), API, RBAC, DI & tests**
- [ ] **Step 3: Commit**

---

### Task 7 (M2-P3/P4)：前端流量审计、安全异常处置、策略配置与指南更新

**Files:**
- Modify: `web/src/api/types.ts`
- Create: `web/src/pages/sessions/FlowLogsPanel.tsx`
- Create: `web/src/pages/sessions/AnomaliesPanel.tsx`
- Create: `web/src/pages/security/FlowAnomalyTab.tsx`
- Modify: `web/src/pages/sessions/SessionsPage.tsx`, `web/src/pages/security/SecurityPage.tsx`, `web/src/pages/guide/AdminGuidePage.tsx`

- [ ] **Step 1: Build Flow Logs & Security Anomalies tabs in `/admin/sessions` and Flow Audit / Anomaly Policy tab in `/admin/security`**
- [ ] **Step 2: Update `AdminGuidePage.tsx` with M2 operational guide**
- [ ] **Step 3: Run `npm --prefix web run format && npm --prefix web run lint && npm --prefix web run build` and commit**

---

### Task 8：M2 全量回归验证与规格收口

- [ ] **Step 1: Run `gofmt`, `make wire`, `go test -race ./...`, `go vet ./...`, `go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`, and frontend CI checks**
- [ ] **Step 2: Mark M2 spec verified and commit**
