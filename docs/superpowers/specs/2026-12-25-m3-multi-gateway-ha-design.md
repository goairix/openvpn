# M3：多网关高可用、控制/数据面解耦与加密灾备详细设计规格

**日期**：2026-12-25
**状态**：已实现并完成本地回归验证（Verified — Linux 多机实网与 PostgreSQL 合同测试待实机补测）
**所属路线图**：[2026-12-24-enterprise-evolution-roadmap.md](2026-12-24-enterprise-evolution-roadmap.md)（Milestone 3）
**前置基线**：已完成 M1 零信任访问治理（迁移 `004`）与 M2 网络数据面高级能力（迁移 `005`、FQDN、QoS、`tls-crypt-v2`、NFLOG、异常检测；各运行态表已预留 `gateway_id DEFAULT 'default'`，资源/资源组已预留 `GatewayGroupID`）。
**覆盖需求**：
- `M3-FR-001`：控制面与数据面纯 Go mTLS HTTPS/JSON 解耦（100% 兼容本机 Unix Socket）
- `M3-FR-002`：多网关集群注册表、网关组（Active-Standby / Multi-Region）与并发扇出发布协调
- `M3-FR-003`：专用接入节点主备高可用组（Site HA Group）与防抖自动故障切换
- `M3-FR-004`：一键加密备份、纯 Go S3 SigV4 异地归档与 `openvpn-admin restore` 灾难恢复

---

## 1. 架构目标与核心安全不变量

M3 将系统从“单机/同宿主机单网关”平滑演进为**跨节点、跨地域、可自动容灾、可一键恢复**的企业级多网关 VPN 集群，同时坚守零重依赖（纯 Go 1.26 标准库 + 现有 `golang.org/x/crypto`、`google/wire`）与 4 层 DDD 分层约束（`internal/arch_test.go`）：

1. **单机零改动兼容**：当未注册任何远程网关时，系统自动以内置 `'default'` 本地 Unix Socket 网关运行，现有启动参数、Docker Compose 与单机部署零破坏升级。
2. **管理平面 CA 严格隔离**：远程网关 mTLS 使用独立的**控制平面管理 CA**（ECDSA P-256，私钥经主密钥 AES-256-GCM 静态加密存库），严禁复用 OpenVPN 客户端 CA，防止普通 VPN 用户证书访问网关管理接口。
3. **默认拒绝与撤权隔离一致性**：
   - 多网关并发扇出发布策略时，仅当所有已启用且健康纳入组内的网关全部确认目标版本与摘要，集群总状态才报告 `applied`；
   - 任一网关撤权发布失败时，立即在该失步网关执行 `Isolate` 隔离受影响设备，并在集群状态中精确展示逐台网关的 `applied / isolated / failed / unavailable` 明细，支持单机重试与一键修复。
4. **接入节点 HA 零路由重叠**：同一 `HAGroupID` 下的主备接入节点必须声明完全一致的承载网段，但任一时刻最多仅选举 **1 个 Active 节点** 进入策略快照，确保 Linux 内核路由与 `nftables` 永远不存在重叠前缀冲突。
5. **备份加密独立性与零明文落盘**：加密备份使用用户独立恢复口令通过 **Argon2id + AES-256-GCM** 端到端认证加密（不绑定宿主机 `-encryption-key-file`），支持异机冷恢复；备份恢复前强制校验完整 SHA-256 清单与 GCM 认证标签。

---

## 2. 数据库迁移 `006_multi_gateway_and_ha.sql`（SQLite + PostgreSQL）

```sql
CREATE TABLE IF NOT EXISTS gateway_groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'active_standby', -- active_standby | active_active
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gateways (
    id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    transport TEXT NOT NULL,            -- unix_socket | mtls
    endpoint TEXT NOT NULL,             -- socket path or https://host:port
    public_host TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'primary', -- primary | standby
    priority INTEGER NOT NULL DEFAULT 100,
    enabled INTEGER NOT NULL DEFAULT 1,
    cert_fingerprint TEXT NOT NULL DEFAULT '',
    cert_expires_at TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'unknown', -- online | degraded | offline | unknown
    last_seen_at TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gateways_group ON gateways(group_id, priority);

CREATE TABLE IF NOT EXISTS gateway_publish_state (
    gateway_id TEXT PRIMARY KEY,
    desired_version INTEGER NOT NULL DEFAULT 0,
    applied_version INTEGER NOT NULL DEFAULT 0,
    applied_digest TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'pending', -- applied | pending | isolated | failed | unavailable
    isolated_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_records (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,                 -- manual | scheduled
    target TEXT NOT NULL,               -- local | s3
    location TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    policy_version INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,               -- completed | failed
    error TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_backup_records_created ON backup_records(created_at);
```

- 升级启动时若 `gateway_groups` 为空，自动幂等写入 `id='default', name='默认网关组'`；若配置了 `-gateway-socket` 且 `gateways` 中不存在 `'default'`，自动注册 `id='default', transport='unix_socket'`。
- PostgreSQL 迁移文件保持同构表名、列与索引（`INTEGER` / `BIGINT` 对应 `size_bytes`、`desired_version`、`applied_version`、`policy_version`）。

---

## 3. 分模块详细设计

### 3.1 `M3-FR-001`：控制面与数据面纯 Go mTLS 解耦

```mermaid
flowchart LR
  Admin["openvpn-admin 控制面<br/>(Management CA + Client Cert)"]
  LocalGW["本机网关 (default)<br/>Unix Socket (0660)"]
  RemoteGW1["远程网关 A (ap-east)<br/>HTTPS mTLS :9443 (TLS 1.3)"]
  RemoteGW2["远程网关 B (eu-west)<br/>HTTPS mTLS :9443 (TLS 1.3)"]

  Admin -- "unix://gateway.sock" --> LocalGW
  Admin -- "mTLS (Verify Client CN=openvpn-admin)" --> RemoteGW1
  Admin -- "mTLS (Verify Client CN=openvpn-admin)" --> RemoteGW2
```

1. **独立管理平面 PKI（`internal/infrastructure/pkg/mtls/`）**：
   - `EnsureManagementPKI`：首次启用远程网关时自动生成 ECDSA P-256 根 CA（有效期 10 年）与控制面客户端证书（`CN=openvpn-admin`，`ExtKeyUsageClientAuth`，有效期 3 年），私钥经 `SecretCipher`（AES-256-GCM）加密后持久化到 `statedoc.State.ManagementPKI`。
   - `IssueGatewayCert(gatewayID, hostOrIP)`：为远程网关签发服务端证书（`ExtKeyUsageServerAuth`，自动写入 DNS/IP SAN，有效期 2 年），记录 SHA-256 指纹与到期时间至 `gateways` 表；**服务端私钥仅在签发响应中一次性下发，绝不落库或记入审计日志**。
2. **网关端 mTLS 监听（`cmd/openvpn-gateway/server.go` & `internal/infrastructure/runtime/firewall/mtls.go`）**：
   - 保持现有位置参数 `openvpn-gateway serve IFACE SOCKET INSTANCE_DIR PUBLIC_HOST` 100% 不变；
   - 新增可选标志参数（可通过命令行 flag 或环境变量 `GW_MTLS_LISTEN`、`GW_MTLS_CA`、`GW_MTLS_CERT`、`GW_MTLS_KEY`、`GW_MTLS_CLIENT_CN` 配置）：
     - 启用后与 Unix Socket 复用同一个 `http.ServeMux`（自动覆盖 `/policy`、`/isolate`、`/config-barrier`、`/sessions`、`/config`、`/device/*`、`/wireguard/*`、`/flow-logs`、`/diagnostics` 及新增 `/backup/pki`）；
     - 强制 `tls.VersionTLS13`、`tls.RequireAndVerifyClientCert`，并自定义 `VerifyPeerCertificate` 严格校验客户端证书链与 `CN == "openvpn-admin"`。
3. **客户端传输抽象（`internal/infrastructure/runtime/firewall/socket.go`）**：
   - `NewMTLSClient(endpoint string, tlsCfg *tls.Config) (*Client, error)`：校验 `https://` URL，禁用自动重定向，配置合理连接/读写超时（8s），复用 `Client.ApplyPolicy / ReadPolicy / Isolate / ConfigBarrier / Do`，使 `vpn.Client`、`wireguard.Client`、`flowlog.Fetch` 与 `ReadDiagnostics` 天然支持远程 mTLS 网关。

---

### 3.2 `M3-FR-002`：多网关集群管理与并发扇出发布

1. **多网关路由与传输注册表（`internal/application/gateway/service/cluster.go`）**：
   - `GatewayClusterService`：管理网关组 CRUD（`/api/gateway-groups`）、网关节点注册/编辑/启停/删除/证书轮换/连通性测试（`/api/gateways`、`/api/gateways/{id}/bundle`、`/api/gateways/{id}/test`），并维护按 `gateway_id` 缓存的 `*firewall.Client` 连接池。
   - **网关删除保护**：禁止删除 `'default'` 本机网关；删除非默认网关前须确保其不承载唯一活跃配置或已停用；删除网关组前须确保无网关及资源/资源组引用该 `GatewayGroupID`。
2. **多网关并发扇出发布（扩展 `PublishCoordinator`）**：
   - `PublishLatest(ctx)`：
     - 读取当前已启用网关列表（默认仅 `'default'` 时走原单机零开销路径）；
     - 若存在多个已启用网关，使用有界并发（最多 8 并发）向每台网关调用 `ApplyPolicy`，并记录逐台结果至 `gateway_publish_state`：
       - **按网关组过滤（Multi-Region Scoping）**：若某资源/资源组设置了非空且非 `'default'` 的 `GatewayGroupID`，则仅编译进归属该 `GatewayGroupID` 的网关快照（空或 `'default'` 的资源下发至默认组；支持按组编译 `CompileSnapshotForGroup`）；
       - **撤权失败局部隔离**：若网关 A 成功而网关 B 失败且涉及权限收缩，立即对网关 B 调用 `Isolate` 隔离受影响隧道 IP，网关 A 保持最新策略，集群总状态标记为 `degraded` 并在 `PolicyOverview` 返回 `Gateways: []GatewayPublishStateView` 供前端逐台展示与单机重试（`POST /api/gateways/{id}/publish`）。
3. **跨网关观测聚合与告警**：
   - 新增 Webhook 告警事件：`gateway.node_offline`、`site.ha_failover`、`backup.failed`；
   - 周期 Reconcile 同步探活所有已启用网关的 `/policy` 与 `/diagnostics`，更新 `gateways.status` 与 `last_seen_at`，失联时触发 `gateway.node_offline`；
   - `FlowLogService` 支持按已启用网关列表逐台拉取 `/flow-logs`（按 `gateway_id` 独立维护 `lastSeq` 游标），落库时写入真实 `gateway_id`！
   - 个人门户 `.ovpn` 导出时，若用户所属网关组存在 `standby` 网关且配置了 `PublicHost`，自动附带备用 `<connection>` 实现客户端自动故障转移。

---

### 3.3 `M3-FR-003`：专用接入节点主备高可用组（Site HA Group）

1. **领域模型扩展（`statedoc.Site` & `domain/network/model/site.go`）**：
   - 新增可选字段：
     - `HAGroupID string`（`json:",omitempty"`，最长 64 字符 `[a-z0-9_-]`；为空表示独立单节点）
     - `HAPriority int`（`json:",omitempty"`，1–1000，数值越小优先级越高，默认 100）
   - 全局配置 `statedoc.SiteHAConfig`：
     - `FailoverSeconds int`（默认 30s，范围 10–300s）
     - `AutoFailback bool`（默认 `false` 粘滞模式，防抖动；开启时 `FailbackCooldownSeconds` 默认 300s，范围 60–3600s）
2. **拓扑校验规则（`internal/domain/network/service/topology.go`）**：
   - 独立节点（`HAGroupID == ""`）与任意其他节点之间仍**严禁网段重叠**；
   - 同属一个 `HAGroupID` 的多个节点必须拥有**完全一致的 `Protocol`、`AccessMode` 与 `Prefixes`**（最多 4 个成员），且在编译阶段由选举器保证同一时刻最多 1 个节点生效。
3. **纯领域选举器与防抖切换（`internal/domain/network/service/site_ha.go`）**：
   - `SiteHAElector`（纯状态机，易于单测）：
     - 输入：所有 HA 组成员配置、各节点健康状态（WireGuard `LastHandshake <= 180s` 或 OpenVPN 实时在线会话）、当前活跃节点 ID、连续异常/恢复计时及管理员手动置顶状态；
     - 规则：
       - 若当前 Active 节点健康且未被停用，继续保持（除非启用了 `AutoFailback` 且更高优先级节点已持续健康 `>= FailbackCooldownSeconds`）；
       - 若当前 Active 节点被停用或持续不健康 `>= FailoverSeconds`，立即切换至当前健康的最高优先级（最小 `HAPriority`）备节点；
       - 切换时将 `ActiveSiteIDs map[string]string`（`haGroupID -> activeSiteID`）通过 M1 的 `DynamicPolicyInputs` 注入 `compiler.go`：非 Active 的同组备节点跳过路由/防火墙发布，Active 节点接管所有引用该 HA 组内任一节点 ID 的资源流量！
   - **手动切换与审计**：提供 `GET /api/sites/ha` 与 `POST /api/sites/ha/{groupId}/switch`，支持管理员手动切主/切备（记录审计 `site.ha.switch`）并触发策略发布；自动故障切换记录审计 `site.ha.failover` 并推送 `site.ha_failover` Webhook。

---

### 3.4 `M3-FR-004`：一键加密备份与灾难恢复（Backup & S3 SigV4 DR）

1. **加密归档格式（`internal/infrastructure/pkg/backup/archive.go`）**：
   - 内部 `tar.gz` 内容：
     - `manifest.json`：版本、时间戳、数据库驱动、最新策略版本、文件列表及各自 SHA-256 摘要；
     - `state_snapshot.json`：完整逻辑导出（`state_doc`、用户、设备、资源、授权、站点、网关注册表、迁移版本号），支持 SQLite ↔ PostgreSQL 跨库一致性恢复；
     - `database.sqlite`（SQLite 驱动下通过在线 `VACUUM INTO` 生成的原子一致性文件快照，不阻塞业务读写）；
     - `gateway_pki.json`（可选，开启 `IncludeGatewayPKI` 时从本机/主网关 `/backup/pki` 拉取 `pki.json`、`tls-crypt-v2.key` 与 WireGuard 私钥元数据，全程仅在内存打包后立即加密）。
   - 外层加密封装（`.ovpnbackup`）：
     - `Magic (8B: "OVPNBK01") || Salt (16B) || Argon2Params (12B: time, memKiB, threads) || Nonce (12B) || AES-256-GCM(key=Argon2id(passphrase, salt), nonce, plaintext=tar.gz, aad=header)`；
     - 恢复口令最低 12 字符，由配置中的加密口令或手动触发时临时输入（绝不记入日志或审计）。
2. **纯 Go AWS SigV4 S3 兼容客户端（`internal/infrastructure/pkg/backup/s3.go`）**：
   - 零外部 SDK 依赖，纯 Go 标准库实现 `AWS4-HMAC-SHA256` 签名请求（`PutObject`、`HeadObject`、`DeleteObject`），支持路径风格（MinIO/自建）与虚拟主机风格（AWS S3 / R2 / OSS），复用 `auth.NetGuardOptions` 防 SSRF；
   - `AccessKeySecret` 与定时备份口令使用现有 `SecretCipher`（AES-256-GCM）静态加密存储。
3. **控制面 API、定时任务与 CLI 恢复**：
   - **SuperAdmin API**：
     - `GET /api/backups/config` / `PUT /api/backups/config`（配置本地目录、可选 S3 目标、定时周期 `off / daily / weekly`、保留份数 `1..90`、是否包含网关 PKI）；
     - `GET /api/backups`（列出历史备份记录与校验摘要）；
     - `POST /api/backups`（立即触发一次加密备份，支持传入临时恢复口令或使用已配置加密口令）；
     - `GET /api/backups/{id}/download`（下载本地加密归档 `.ovpnbackup`）；
     - `DELETE /api/backups/{id}`（删除记录及本地文件）。
   - **CLI 离线验证与灾难恢复（`cmd/openvpn-admin/restore.go`）**：
     - `openvpn-admin restore -archive <path> -passphrase-file <path> [-db <sqlite-path> | -pg-dsn <dsn>] [-pki-dir <dir>] [-verify-only]`
     - 先解密并逐文件校验 `manifest.json` SHA-256，`-verify-only` 模式仅输出清单与摘要不改任何文件；
     - 实际恢复前自动将原 SQLite 文件原子备份为 `<db>.pre-restore-<timestamp>.bak`，再写入恢复后的数据库（PostgreSQL 使用事务重建逻辑快照），确保恢复失败可秒级回退。

---

## 4. 新增路由与 RBAC 矩阵

| 路由 | 权限 | 说明 |
| --- | --- | --- |
| `GET/POST/PUT/DELETE /api/gateway-groups` | `SuperAdmin` | 网关组管理 |
| `GET/POST/PUT/DELETE /api/gateways`、`POST /api/gateways/{id}/bundle`、`POST /api/gateways/{id}/test`、`POST /api/gateways/{id}/publish` | `SuperAdmin` | 远程网关注册、一次性 mTLS 证书包签发、连通性探测、单机重试发布 |
| `GET /api/sites/ha`、`POST /api/sites/ha/{groupId}/switch`、`PUT /api/sites/ha/config` | `ModuleSites` | 接入节点 HA 组状态查看、手动切换主备与防抖配置 |
| `GET/PUT /api/backups/config`、`GET/POST /api/backups`、`GET /api/backups/{id}/download`、`DELETE /api/backups/{id}` | `SuperAdmin` | 加密备份配置、立即备份、历史记录、归档下载与清理 |

---

## 5. 前端 UI 规划

- **新增导航页面 `/admin/gateways`（SuperAdmin 专属，网关集群与灾备）**：
  - **网关集群** Tab：网关组卡片、各网关节点在线状态/传输模式/当前策略版本/延迟/证书到期时间、新增远程网关向导（生成一次性 mTLS 证书包与部署命令）、单机探活与单机重发按钮；
  - **备份与灾备** Tab：本地/S3 兼容存储配置、定时备份开关、一键立即加密备份弹窗、备份历史列表（带 SHA-256 校验值与 `.ovpnbackup` 下载）及离线恢复命令提示。
- **现有页面轻量增强**：
  - `/admin/access-nodes`：节点表单新增可选「HA 高可用组 ID」与「优先级」字段，顶部展示 HA 组当前 Active 节点与「手动切换」操作；
  - `/admin/resources`：资源与资源组表单开放「归属网关组（`GatewayGroupID`）」下拉选择（默认归属默认网关组）；
  - `/admin/security`：Webhook 订阅事件新增 `gateway.node_offline`、`site.ha_failover`、`backup.failed`；
  - `/admin/guide`：补充 M3 多网关 mTLS 部署、接入节点 HA 切换与加密备份恢复操作指南。

---

## 6. 建议分阶段实施顺序

1. **M3-P1**：迁移 `006` + 纯 Go 管理平面 mTLS PKI + 网关 `--mtls-listen` 服务端与 `firewall.NewMTLSClient` 客户端（含真实本地 loopback mTLS 双向握手集成测试）。
2. **M3-P2**：`GatewayClusterService`、网关组与多网关并发扇出发布协调器、单机失败隔离与重试、多网关流量日志/探活聚合。
3. **M3-P3**：接入节点 HA 组（`HAGroupID`/`HAPriority`）、拓扑校验放宽与 `SiteHAElector` 防抖自动切换/手动切换 API。
4. **M3-P4**：Argon2id + AES-256-GCM 加密备份归档、纯 Go S3 SigV4 上传器、定时备份服务与 `openvpn-admin restore` 离线校验/恢复命令。
5. **M3-P5**：前端 `/admin/gateways` 集群与灾备管理页、接入节点 HA 切换 UI、资源网关组选择与指南更新 + 全量回归验证。
