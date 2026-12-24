# M3：多网关高可用、控制/数据面 mTLS 解耦与加密灾备实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在已完成 M1 + M2 的 4 层 DDD 架构上，按 5 个子阶段交付 M3 核心高可用与灾备能力：纯 Go 管理平面 mTLS 解耦、多网关集群与并发扇出发布、专用接入节点主备 HA 组与防抖切换、Argon2id+AES-256-GCM 加密备份/纯 Go S3 SigV4 异地归档与 `openvpn-admin restore` 离线恢复，以及前端集群与灾备管理界面。

**Architecture:** 新增迁移 `006_multi_gateway_and_ha.sql`（SQLite + PostgreSQL 双份）持久化 `gateway_groups`、`gateways`、`gateway_publish_state`、`backup_records`；管理平面独立 CA、接入节点 HA 配置及备份配置向后兼容存入 `statedoc.State`（敏感密钥经现有 `SecretCipher` AES-256-GCM 静态加密）。远程网关复用同一套 `http.ServeMux` 并强制 TLS 1.3 mTLS；单机部署零改动兼容内置 `default` Unix Socket 网关。

**Tech Stack:** Go 1.26 (`crypto/tls`, `crypto/x509`, `crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha256`, `archive/tar`, `compress/gzip`, `golang.org/x/crypto/argon2`, `google/wire`), SQLite, PostgreSQL, React + TypeScript + Ant Design 6.

**Spec:** [2026-12-25-m3-multi-gateway-ha-design.md](../specs/2026-12-25-m3-multi-gateway-ha-design.md)

## Global Constraints

- 默认在主仓库检出中工作，禁止创建或使用 Git worktree。
- 严格遵守 4 层 DDD 分层与 `internal/arch_test.go`，零新增外部 Go/npm 依赖。
- 严禁将管理平面 CA 私钥、远程网关私钥、S3 Secret 或备份口令写入日志、审计或 Git。
- 仅在用户明确要求时推送；每个独立任务完成后执行相应测试、格式化并小步提交。

## Review Focus

1. **管理平面 CA 隔离**：远程网关 mTLS 使用独立管理 CA，严格验证 TLS 1.3 与客户端 `CN == "openvpn-admin"`，与 OpenVPN 用户 CA 完全隔离。
2. **多网关局部失败隔离**：多网关并发扇出发布时，单台失败必须仅隔离失步网关上的受影响设备，准确记录逐台 `gateway_publish_state`，不误判整集群为 `applied`。
3. **接入节点 HA 零路由重叠**：同 `HAGroupID` 成员前缀/协议/模式必须一致，且任一时刻仅 1 个 Active 节点进入内核 `nftables` 与路由表；支持失联防抖与粘滞防回切震荡。
4. **备份完整性与恢复安全**：`.ovpnbackup` 采用 header 作为 AAD 的 Argon2id + AES-256-GCM 封装与逐文件 SHA-256 清单；恢复前强校验并在替换目标 SQLite 前生成 `.pre-restore.bak`。

---

### Task 1 (M3-P1)：迁移 `006` + 纯 Go 管理平面 mTLS PKI 与网关 mTLS 服务端/客户端

**Files:**
- Create: `internal/infrastructure/persistence/store/migrations/006_multi_gateway_and_ha.sql`
- Create: `internal/infrastructure/persistence/store/migrations/postgres/006_multi_gateway_and_ha.sql`
- Create: `internal/infrastructure/persistence/store/gateways.go`
- Create: `internal/infrastructure/persistence/store/backups.go`
- Create: `internal/infrastructure/pkg/mtls/pki.go`
- Create: `internal/infrastructure/pkg/mtls/pki_test.go`
- Create: `internal/infrastructure/runtime/firewall/mtls.go`
- Create: `internal/infrastructure/runtime/firewall/mtls_test.go`
- Modify: `internal/infrastructure/persistence/store/{store.go,postgres.go}`
- Modify: `internal/infrastructure/persistence/statedoc/state.go`
- Modify: `internal/infrastructure/runtime/firewall/socket.go` (`NewMTLSClient`)
- Modify: `cmd/openvpn-gateway/{main.go,server.go}` (optional `--mtls-*` / `GW_MTLS_*` listener)

- [ ] **Step 1: Add migration `006` (SQLite + PostgreSQL) and `gateways`/`backups` SQL stores**
- [ ] **Step 2: Implement pure-Go management-plane mTLS PKI, gateway TLS 1.3 mTLS listener, and `NewMTLSClient` with loopback roundtrip & wrong-CA/wrong-CN rejection tests**
- [ ] **Step 3: Run `go test -race` and `go vet ./...`, then commit**

---

### Task 2 (M3-P2)：多网关集群注册表、并发扇出发布与跨网关观测

**Files:**
- Create: `internal/domain/gateway/model/cluster.go`
- Create: `internal/domain/gateway/repository/cluster.go`
- Create: `internal/infrastructure/persistence/repository/gateway/cluster.go`
- Create: `internal/application/gateway/service/cluster.go`
- Create: `internal/application/gateway/service/cluster_test.go`
- Create: `internal/interfaces/http/handler/gateway/cluster.go`
- Modify: `internal/application/gateway/service/{publisher.go,runtime.go}`
- Modify: `internal/domain/observability/model/alert.go`, `statedoc/state.go`, `pkg/notify/webhook.go`, `application/observability/service/{alert.go,flow.go}`
- Modify: `internal/domain/observability/service/audit_formatter.go`
- Modify: `internal/interfaces/http/{middleware/rbac.go,router/router.go}`
- Modify: `internal/di/{modules/gateway.go,modules/observability.go,module.go}`

- [ ] **Step 1: Implement `GatewayClusterService` (groups/gateways CRUD, mTLS bundle issuance, probe, transport pool)**
- [ ] **Step 2: Upgrade `PublishCoordinator` for multi-gateway concurrent fan-out, per-gateway publish state, partial-failure isolation, and single-node publish retry**
- [ ] **Step 3: Wire `/api/gateway-groups`, `/api/gateways/*`, `gateway.node_offline` alert, RBAC, DI & tests (`make wire`, `go test -race`); commit**

---

### Task 3 (M3-P3)：专用接入节点主备高可用组（Site HA Group）与防抖切换

**Files:**
- Create: `internal/domain/network/service/site_ha.go`
- Create: `internal/domain/network/service/site_ha_test.go`
- Create: `internal/application/network/service/site_ha.go`
- Create: `internal/interfaces/http/handler/network/site_ha.go`
- Modify: `internal/infrastructure/persistence/statedoc/state.go`, `domain/network/model/site.go`, `domain/network/service/topology.go`
- Modify: `internal/domain/access/model/{site.go,grant.go}`, `domain/access/service/compiler.go`, `persistence/policy/policy.go`, `persistence/facade/service.go`, `persistence/repository/network/network.go`
- Modify: `internal/domain/observability/service/audit_formatter.go`, `interfaces/http/{middleware/rbac.go,router/router.go}`, `internal/di/...`

- [ ] **Step 1: Add `HAGroupID`/`HAPriority`/`SiteHAConfig`, update topology validation to allow identical-prefix HA peers while blocking unrelated overlaps**
- [ ] **Step 2: Implement `SiteHAElector` (failover threshold + sticky/cooldown failback) and compiler active-site resolution**
- [ ] **Step 3: Wire `/api/sites/ha`, `/api/sites/ha/{groupId}/switch`, `/api/sites/ha/config`, `site.ha_failover` alert, DI & tests; commit**

---

### Task 4 (M3-P4)：一键加密备份、纯 Go S3 SigV4 与 `openvpn-admin restore`

**Files:**
- Create: `internal/infrastructure/pkg/backup/archive.go`
- Create: `internal/infrastructure/pkg/backup/s3.go`
- Create: `internal/infrastructure/pkg/backup/backup_test.go`
- Create: `internal/domain/observability/model/backup.go`
- Create: `internal/domain/observability/repository/backup.go`
- Create: `internal/infrastructure/persistence/repository/observability/backup.go`
- Create: `internal/application/observability/service/backup.go`
- Create: `internal/application/observability/service/backup_test.go`
- Create: `internal/interfaces/http/handler/observability/backup.go`
- Create: `cmd/openvpn-admin/restore.go`
- Modify: `cmd/openvpn-admin/main.go`, `internal/infrastructure/runtime/vpn/runtime.go` (`GET /backup/pki`)
- Modify: `internal/infrastructure/persistence/statedoc/state.go`, `domain/observability/service/audit_formatter.go`
- Modify: `internal/interfaces/http/{middleware/rbac.go,router/router.go}`, `internal/di/{modules/observability.go,module.go,app.go}`

- [ ] **Step 1: Implement Argon2id+AES-256-GCM `.ovpnbackup` pack/unpack/verify and pure-Go AWS SigV4 S3 uploader with unit tests**
- [ ] **Step 2: Implement `BackupService` (manual/scheduled local & S3 backups, retention pruning, download), `/api/backups/*` API, and `openvpn-admin restore` CLI**
- [ ] **Step 3: Run `make wire`, `go test -race`, `go vet ./...`, and commit**

---

### Task 5 (M3-P5a)：前端 `/admin/gateways` 网关集群与加密灾备管理页

**Files:**
- Modify: `web/src/api/types.ts`, `web/src/app/adminRoutes.ts`, `web/src/layout/Navigation.tsx`
- Create: `web/src/pages/gateways/GatewaysPage.tsx`
- Create: `web/src/pages/gateways/GatewayClusterTab.tsx`
- Create: `web/src/pages/gateways/BackupsTab.tsx`

- [ ] **Step 1: Add `/admin/gateways` SuperAdmin route with Gateway Cluster (groups, remote gateway registration, one-time mTLS cert bundle modal, probe & retry publish) and Backups & DR (config, trigger, history, download, restore command hint)**
- [ ] **Step 2: Run `npm --prefix web run format && npm --prefix web run lint && npm --prefix web run build` and commit**

---

### Task 6 (M3-P5b)：前端接入节点 HA、资源网关组、告警事件与指南更新

**Files:**
- Modify: `web/src/pages/accessNodes/{AccessNodeForm.tsx,AccessNodes.tsx,types.ts}`
- Modify: `web/src/pages/resources/{ResourceForm.tsx,ResourcesPage.tsx}`
- Modify: `web/src/pages/security/SecurityPage.tsx`
- Modify: `web/src/pages/guide/AdminGuidePage.tsx`

- [ ] **Step 1: Add HA Group / Priority inputs and live HA active switch panel on `/admin/access-nodes`**
- [ ] **Step 2: Add `GatewayGroupID` selector on `/admin/resources`, M3 webhook events on `/admin/security`, and M3 operational guide on `/admin/guide`**
- [ ] **Step 3: Run `npm --prefix web run format && npm --prefix web run lint && npm --prefix web run build` and commit**

---

### Task 7：M3 全量回归验证与规格收口

- [ ] **Step 1: Run `gofmt`, `make wire`, `go test -race ./...`, `go vet ./...`, macOS + Linux `amd64` `go build`, and frontend CI checks**
- [ ] **Step 2: Mark M3 spec verified and commit**
