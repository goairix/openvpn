# OpenVPN / WireGuard 管理平台企业级演进总体架构路线图

**日期**：2026-12-24
**状态**：M1 / M2 / M2.5 / M3 / M4 / M5 已全部实现并完成全量回归与本机 Docker（PostgreSQL 17 + Linux 内核/OpenVPN 2.6）实测验收
**覆盖范围**：M1 零信任访问治理（方向一） → M2 数据面高级能力（方向三） → M2.5 IPv6 全栈双栈 → M3 多网关高可用与灾备（方向四） → M4 自动化与可观测生态（方向五） → M5 企业身份与目录生态（方向二）

---

## 1. 背景与当前基线

项目已完成 4 层 DDD 架构重构（`internal/{domain,application,infrastructure,interfaces,di}`，受 `internal/arch_test.go` 强制边界校验）与 `google/wire` 依赖装配，并交付了 Phase 1–3 平台能力（双协议 OpenVPN + WireGuard、接入节点与重叠网段 namespace 映射、L4 端口策略、多设备命名凭证、TOTP 2FA + OIDC、LDAP 定时同步自动撤权、Grant TTL、权限模拟器、Split DNS、会话历史 + Prometheus `/metrics`、Webhook 告警、SQLite/PostgreSQL 双库迁移 `001`–`003`）。

本路线图规划下一阶段向**企业级零信任网络接入平台（Enterprise ZTNA / Multi-Gateway VPN）**演进的总体架构、里程碑划分、跨阶段契约与前向兼容边界，确保每个里程碑独立可交付、可验证，且后一阶段不推翻前一阶段的数据模型与接口。

---

## 2. 贯穿全阶段的架构不变量

所有里程碑必须严格遵守 [AGENTS.md](../../../AGENTS.md) 与以下全局约束：

1. **DDD 分层零例外**：
   - 领域模型、纯策略计算与端口接口仅放在 `internal/domain/{bounded-context}`，禁止依赖 `net/http`、`database/sql` 或外层包；
   - 用例编排放在 `internal/application/{bounded-context}`；
   - 持久化、网关执行、协议/内核交互与外部适配放在 `internal/infrastructure/`；
   - 薄 HTTP 路由与默认拒绝 RBAC 放在 `internal/interfaces/http/`；
   - DI 装配统一经 `internal/di/` 管理并在改动后执行 `make wire`，`internal/arch_test.go` 必须始终通过。
2. **零信任默认拒绝与在线撤权边界不变**：
   - 无论引入条件访问、Step-Up 重认证、FQDN 资源还是多网关集群，数据面均由 Linux 内核 `nftables` 执行双向逐包默认拒绝检查，严禁开放 client-to-client 或 DCO 绕过；
   - 任何导致权限收缩的策略变更（含时间窗结束、Step-Up 过期、异常检测熔断）均走统一发布协调器与失败设备隔离机制。
3. **零重量级依赖原则**：
   - 后端基于 Go 1.26 标准库与现有 `golang.org/x/crypto`、`golang.org/x/sys` 优先；
   - 不引入 Redis、Kafka/RabbitMQ 或 gRPC/Protobuf 重量级运行时；控制面与远程网关统一使用**纯 Go mTLS HTTPS/JSON**（保留本机 Unix Socket 零改动兼容单机部署）；
   - SQLite 与 PostgreSQL 保持完整双库契约兼容。
4. **有序数据库迁移号段规划**：
   - `001_initial.sql` ~ `003_session_history.sql`：已上线基线；
   - `004_zero_trust_governance.sql`：**M1**（`access_requests`、`stepup_grants`、`review_campaigns`、`review_items`、`geo_ip_ranges`）；
   - `005_flow_logs_and_anomalies.sql`：**M2**（`flow_logs`、`anomaly_events`、`fqdn_resolutions`）；
   - `006_multi_gateway_and_ha.sql`：**M3**（`gateways`、`gateway_groups`、`gateway_publish_state`、`backup_records`）；
   - `007_automation_and_syslog.sql`：**M4**（`api_tokens`）；
   - `008_webauthn_passkeys.sql`：**M5**（`webauthn_credentials`）。
5. **`gateway_id` 前向兼容约定（避免 M1/M2 到 M3 返工）**：
   - M1/M2 新增的运行态与观测表（`access_requests`、`stepup_grants`、`flow_logs`、`anomaly_events`、`fqdn_resolutions`）从建表之初即携带 `gateway_id TEXT NOT NULL DEFAULT 'default'` 字段（M1/M2 固定写入 `'default'`，代表本机主网关）；
   - M1 扩展的资源/资源组元数据预留可选 `GatewayGroupID string`（`json:",omitempty"`，M1/M2 留空代表默认网关）；
   - 控制面继续通过 `domain/gateway/port.GatewayTransport` 与 `RuntimeQueryPort` 抽象访问数据面，M3 仅新增 `GatewayRegistry` 与多网关分发协调器，不破坏 M1/M2 业务服务签名。

---

## 3. 分阶段演进路线图

```mermaid
flowchart LR
  M1["M1 零信任访问治理<br/>资源组/模板 · 条件访问<br/>JIT审批 · Step-Up · 定期复核"]
  M2["M2 数据面高级能力<br/>NFLOG流量审计 · 异常自动隔离<br/>FQDN资源 · QoS限速 · 抗封锁"]
  M25["M2.5 IPv6全栈双栈<br/>inet双栈隧道/路由/策略"]
  M3["M3 多网关高可用与灾备<br/>mTLS远程网关 · HA/多地域<br/>接入节点HA组 · 加密备份恢复"]

  M1 --> M2
  M2 --> M3
  M2 -.独立子阶段.-> M25
```

### M1：零信任访问治理与自助审批（方向一）

> 详细设计见独立规格：[2026-12-24-m1-zero-trust-governance-design.md](2026-12-24-m1-zero-trust-governance-design.md)

| 子阶段 | 核心能力 | 主要触达层次 | 独立验收价值 |
| --- | --- | --- | --- |
| **M1-P1** | 资源元数据（标签/负责人/可申请/Step-Up 标记）、资源组（ResourceGroup）与访问模板（AccessTemplate） | `domain/access`、`statedoc`、`application/access`、`interfaces/http`、`web` | 规模化资源治理，授权支持按组自动联动 |
| **M1-P2** | 条件访问（时区时间窗 + 源公网 IP / 离线地域库）+ 动态策略摘要增量发布（`ReconcileDynamicPolicy`）+ 模拟器增强 | `domain/access`、`application/gateway`、`store(004)`、`web` | 动态零信任策略生效且无变更时零版本风暴 |
| **M1-P3** | JIT 权限自助申请与审批流（脱敏可申请目录、资源 Owner/管理员审批、防自批、Webhook 通知、审批即签发 TTL Grant） | `domain/access`、`store(004)`、`application/access`、`observability`、`web` | 完整“申请 → 审批 → 限时放行 → 到期撤权”闭环 |
| **M1-P4** | VPN 数据面会话重认证（Step-Up Re-Auth）+ 定期权限复核（Recertification Campaigns + 合规报告导出） | `domain/auth`、`domain/access`、`store(004)`、`application/gateway`、`web` | 即使私钥遗失也能按周期强制阻断；满足合规复核 |

### M2：网络与数据面高级能力（方向三 · 高 ROI 核心）

> 详细设计将在 M1 交付后编写独立规格 `2026-xx-xx-m2-data-plane-design.md`。核心技术路线提前锁定如下：

1. **连接级流量审计日志（L3/L4 Flow Logging）**：
   - 在 `nftables` `vpn_forward` 与 `site_forward` 规则中为可配置审计策略（仅拒绝 / 仅敏感资源放行 / 全量新连接）添加 `ct state new log group <n> prefix "<tag>"`；
   - 网关进程通过纯 Go Netlink（`golang.org/x/sys/unix` 绑定 `AF_NETLINK` + `NETLINK_NETFILTER` NFLOG 组）消费内核环形队列事件，按 `(device_id, dst_ip, dst_port, proto, action)` 在内存中做时间窗聚合（防高并发连接打爆数据库），通过只读查询/批量拉取接口同步到控制面 `flow_logs` 表（`005` 迁移，带自动保留期清理与 CSV/JSON 导出）。
2. **异常行为检测与自动处置（Anomaly Detection）**：
   - 控制面后台分析器消费 `flow_logs` 拒绝聚合与 `session_history` / 在线端点变化，内置 3 类可配置确定性规则：
     - **内网端口/主机扫描检测**：单设备短时间触发 `deny` 目标 IP/端口数超过阈值；
     - **异常异地接入（Geo / Impossible Travel）**：同账号极短时间内从不同国家/大洲公网 IP 建立会话；
     - **非工作时间大流量外传**：基于 `session_history` 增量字节速率超阈值；
   - 触发后写入 `anomaly_events`、经现有 Webhook 推送 `security.anomaly_detected` 告警，高危规则可选联动现有 `GatewayTransport.Isolate` 自动隔离设备并待管理员人工解除。
3. **域名型内网资源（FQDN Resources）**：
   - 资源除静态 IPv4/CIDR 外，支持配置私有域名列表（如 `rds.internal.corp`），绑定指定解析策略（使用系统或指定内网 DNS）；
   - 控制面定时解析器按 DNS TTL（下限 30s、上限 1h）刷新解析结果并持久化至 `fqdn_resolutions`（带旧 IP 优雅保留窗口如 5 分钟防长连接闪断）；解析集合变更时经 M1 建立的动态摘要比对机制自动触发 `nftables` 更新与路由提示。
4. **每用户 / 每设备 QoS 带宽限速**：
   - 策略快照 `DevicePolicy` 扩展可选 `BandwidthDownKbps` / `BandwidthUpKbps`（可按资源组、用户或全局默认配置）；
   - 网关侧以结构化参数调用受控 `tc`（`htb` + `fq_codel`/`cake` + `u32`/`fw` 按设备隧道 IP 分类），与 `nftables` 策略事务协同校核，严禁拼接 shell 字符串。
5. **OpenVPN 弱网抗封锁增强**：
   - 支持 OpenVPN `tls-crypt-v2`（每客户端设备独立控制通道加密密钥，抗探测且单设备吊销隔离控制通道）；
   - 支持可选辅助监听端口（如主 UDP 1194 + 备用 TCP 443），客户端配置支持多 `remote` 故障回退。

### M2.5（独立子阶段）：IPv6 全栈双栈

- 单独拆出以控制回归风险：扩展 `valueobject.ResourceAddresses` 支持 IPv6 前缀、扩展 `OpenVPNConfig`/`WireGuardConfig` 双栈隧道地址池（`TunnelNetworkV6`）、扩展 `table inet openvpn_management` 的 `ip6 saddr/daddr` 集合与规则（当前表族已是 `inet`，天然平滑升级），以及映射节点与 Linux 隔离双栈验收矩阵。

### M3：多网关高可用与灾备架构（方向四）

> 详细设计将在 M2 交付后编写独立规格 `2026-xx-xx-m3-multi-gateway-ha-design.md`。核心技术路线提前锁定如下：

1. **控制面与数据面解耦（纯 Go mTLS HTTPS/JSON + Unix Socket 兼容）**：
   - 网关端新增可选 `-listen-mtls-addr` 与受控 mTLS 服务端（校验控制面颁发的专属网关客户端证书 CN/SAN，禁止使用普通 VPN 客户端 CA，独立管理平面 CA 隔离）；保留 `-socket` 本机 Unix Socket 模式零改动兼容现有单机与 Docker 部署；
   - 控制面新增 `gateways` 与 `gateway_groups` 注册表：
     - **Active-Standby / Active-Active 同组同步**：同一网关组内多台网关共享期望策略版本，并发下发、逐台确认 `gateway_publish_state`（含部分失败精确展示与单机隔离重试）；
     - **多地域分组路由**：资源/接入节点通过 M1 预留的 `GatewayGroupID` 绑定至目标网关组，个人门户按用户获授权的网关组生成对应区域接入配置（或单组多 `remote` 故障转移）。
2. **接入节点（Access Node）主备高可用组**：
   - 允许为同一内网承载前缀配置主/备双接入节点（`SiteHAGroup` + 优先级），控制面根据 WireGuard 握手活性与健康探针自动在主节点离线时切换活跃转发目标，经动态策略发布原子更新 `nftables` 与路由，恢复后按防抖策略回切或保持当前主节点。
3. **一键加密备份与灾难恢复（Backup & DR）**：
   - 统一封装数据库一致性快照（SQLite `VACUUM INTO` / PostgreSQL 逻辑导出）+ 网关 PKI/WireGuard 密钥归档元数据，使用独立恢复口令（Argon2id 派生 + AES-256-GCM 认证加密）打包为带 SHA-256 清单的加密归档；
   - 支持定时导出至本地目录或 S3 兼容对象存储（纯 Go 标准库实现 AWS SigV4 上传/校验，零重 SDK 依赖），并提供 `openvpn-admin restore` 校验与向导式恢复流程。

---

## 4. 跨里程碑协同与收益

| 跨阶段组合 | 协同效果 |
| --- | --- |
| **M1 动态摘要发布 + M2 FQDN / 异常检测** | M1 在 `PublishCoordinator` 中建立的 `ReconcileDynamicPolicy` 无风暴机制，直接被 M2 的 FQDN IP 变更和异常自动隔离复用，无需重复造轮子 |
| **M1 `gateway_id` / `GatewayGroupID` 预留 + M3 多网关** | M1/M2 的 `stepup_grants`、`flow_logs`、`anomaly_events` 与资源模型在升级 M3 时零表结构破坏，直接按网关维度分片统计与下发 |
| **M1 Step-Up / JIT + M3 多网关** | 用户一次 Web 门户 Step-Up 或审批通过后，控制面将新快照统一扇出到所属全部网关，多地域数据面秒级同步放行/撤权 |

---

## 5. 统一验证门禁

每个里程碑的每个子阶段交付前，必须满足：
1. `gofmt` 检查、`make wire`（若修改 DI）、`go test -race ./...`、`go vet ./...`、`go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`；
2. `internal/arch_test.go` 架构分层测试全通过；
3. SQLite 与真实 PostgreSQL 容器下运行 `internal/infrastructure/persistence/store` 双库契约测试；
4. `npm --prefix web run format:check`、`npm --prefix web run lint`、`npm --prefix web run build`；
5. 涉及网关策略、`nftables`、Netlink 或 `tc` 改动时，在隔离 Linux 环境执行真实内核验收并记录结果；
6. 同步更新管理端在线文档（`AdminGuidePage.tsx`）与对应设计/验收文档。
