# M9–M10 演进架构规格：统一网络边缘入口（穿透 / 多路复用 / 托管代理）与轻量 SD-WAN（骨干互联 / 策略路由 / 智能切路）

**日期**：2026-12-26
**状态**：M9 已完成（2026-12-27） · M10 待进入实施
**分支**：`feat/m9-m10-edge-tunnel-and-sdwan`
**前置基线**：v1.2.2（M1–M8 全部完成，数据库迁移 `001`–`010`，纯 Go 1.26 / 4 层 DDD / React 19）

---

## 1. 演进定位与核心问题

经过 M1–M8 演进，平台已具备多协议 VPN（OpenVPN / WireGuard / IPsec）、无客户端 ZTNA Web 代理、网关内置私有 DNS、零信任治理、多网关 mTLS 集群与可观测/MCP 能力。然而在真实企业、跨地域分支与多云混合网络中，仍有两类**纯网络层核心痛点**尚未闭环：

1. **边缘接入与端口穿透难题（M9 — 方向 A）**：
   - 严苛企业/酒店/运营商网络往往仅放行 TCP `443`，宿主机 `443` 端口难以同时承载管理端、ZTNA、WSTunnel、OpenVPN TCP 及内网 TLS 透传；
   - 分支机房、私有云 VPC、边缘设备与 NAS 常无公网 IP 且防火墙禁入站端口，难以把内网 HTTP(S) 或 L4 TCP/UDP 服务安全发布出去；
   - CI/CD Runner、本地开发脚本与特定固定白名单出口场景不需要安装系统级 TUN 网卡，只需要受零信任鉴权的 HTTP / SOCKS5 代理入口。
2. **多地域互联与精细流量调度难题（M10 — 方向 B）**：
   - 多台远程 `openvpn-gateway` 目前各自独立转发，用户连入区域 A 网关后无法经由加密骨干网访问挂在区域 B 网关后的接入节点或出口；
   - 现有 `ExitNode` 仅支持单一网关全局出口，无法按**目标域名后缀 / GeoIP 国家 / CIDR** 把流量调度至不同出口节点（例如海外业务走新加坡出口、三方接口走静态白名单 IP、国内直连）；
   - 现有 Site HA 与多网关切换偏重“断线检测”，缺少基于**延迟 / 抖动 / 丢包率**的链路质量监测与防抖智能切路。

**总体目标**：在不偏离网络基础设施定位、不引入重型外部中间件的前提下，将平台升级为**「零信任统一网络边缘与轻量 SD-WAN 平台」**。

---

## 2. 全局架构与不可变安全约束

所有 M9–M10 改动必须严格遵守 [AGENTS.md](../../../AGENTS.md) 与以下不变量：

1. **4 层 DDD 与零重量级依赖**：
   - `internal/domain/` 保持零外部框架与 SQL/HTTP 依赖，`internal/arch_test.go` 全量通过；
   - 修改 `internal/di/` 后执行 `make wire` 并提交 `wire_gen.go`；
   - 全部核心网络组件（SNI Mux、反向多路复用隧道、HTTP/SOCKS5 代理、骨干网编排、DNS→nftables 联动、链路探针）基于 Go 1.26 标准库 + 现有 `golang.org/x/crypto`、`golang.org/x/sys` 纯 Go 实现，不引入 Redis、gRPC、FRR 或额外数据库。
2. **快照与数据向后兼容**：
   - `PolicySnapshot` 所有新增字段统一使用 `json:",omitempty"` / `json:",omitzero"`，新特性关闭时与历史 `TestLegacySnapshotDigest` 保持 100% 字节一致；
   - SQLite（WAL）与 PostgreSQL 保持完整双库契约兼容，迁移编号顺序延续：
     - `011_edge_mux_tunnel_proxy.sql`（M9）
     - `012_sdwan_backbone_and_pbr.sql`（M10）
3. **默认拒绝与零信任安全红线**：
   - **防 SSRF 与私网逃逸**：SNI 透传、反向穿透、托管代理与多出口路由严格校验目标地址，禁止指向环回、链路本地、云元数据（`169.254.169.254` 等）；Exit 策略路由显式排除 RFC 1918 / CGNAT / ULA，严禁通过出口规则绕过内网资源授权；
   - **连接器最小授权面**：反向穿透连接器（`openvpn-sync connector`）在本地强制校验控制面声明的目标白名单（仅允许连接已登记服务的 `TargetHost:TargetPort`），绝不允许外部或控制面请求把连接器当开放代理扫描其所在局域网；
   - **公开穿透受控化**：允许为 L7/L4 穿透服务启用 `public` 公开访问模式，但必须具备全局总开关、可选来源 IP 白名单（CIDR）、单 IP 速率限制与并发连接上限、可选自动过期时间与完整访问审计；
   - **凭证与私钥隔离**：连接器令牌（`gax_cn_*`）数据库仅存 SHA-256 哈希；网关 `wg-mesh` 骨干私钥仅存于网关受限目录（mode `0600`），绝不进入控制面数据库、日志或审计。
4. **M9 → M10 前向兼容预留**：
   - M9 新增的 `EdgeConnector`、`TunnelService`、`ManagedProxyPolicy` 均预留可选 `GatewayID`（默认 `'default'`）与 `ExitProfileID`（默认空），M10 落地时无需破坏表结构与 API 契约。

---

## 3. 分阶段演进总览

```mermaid
flowchart LR
  subgraph M9["M9：统一网络边缘入口（方向 A）"]
    M9P1["M9-P1<br/>443 TLS SNI 透明多路复用<br/>单机/边缘网关通用组件"]
    M9P2["M9-P2<br/>纯出站 443 反向穿透<br/>openvpn-sync connector<br/>L7/L4 + 零信任/受控公开"]
    M9P3["M9-P3<br/>托管 HTTP / SOCKS5 代理<br/>零信任鉴权 + 审计"]
    M9P1 --> M9P2 --> M9P3
  end

  subgraph M10["M10：轻量 SD-WAN 与智能选路（方向 B）"]
    M10P1["M10-P1<br/>多网关加密骨干网<br/>wg-mesh 全互联与跨网关路由"]
    M10P2["M10-P2<br/>多出口节点 + 域名/GeoIP<br/>DNS 联动 nftables 策略路由"]
    M10P3["M10-P3<br/>全链路质量探针 SLA<br/>延迟/丢包驱动自动切路"]
    M10P1 --> M10P2 --> M10P3
  end

  M9 --> M10
```

---

## 4. M9 详细架构设计：统一网络边缘入口

### 4.1 M9-P1：443 端口 TLS SNI 透明多路复用（Pure-Go SNI Mux）

#### 设计目标
在不解密非本地终结流量的前提下，让单个公网 TCP `443` 端口透明复用承载多类流量，并同时适配单机部署与多网关边缘分离部署。

#### 架构与核心机制
- **共享纯 Go 组件**：`internal/infrastructure/pkg/snimux`
  - 接收 TCP 连接后，在严格首包超时（默认 3s）与缓冲上限（16KB）内仅预读 TLS `ClientHello`（支持 TLS 1.2/1.3），提取 `ServerName`（SNI）与 `ALPN` 列表；
  - 使用 `peekedConn` 将已读字节零拷贝回放给下游处理器，保证 TLS 握手完整无损。
- **路由匹配优先级**：
  1. **精确 SNI 匹配 `TLSPassthroughRoute`**（例如 `mqtt.corp.example.com`、`k8s.corp.example.com`）：直接以 L4 TCP 透传至目标内网地址或指定 `EdgeConnector`（端到端 TLS 不解密，天然兼容双向 mTLS 与内网自签名证书）；
  2. **指定隧道协议 SNI / ALPN**：如匹配配置的 WSTunnel 域名或 OpenVPN-over-TLS 域名，透明转发至本机 WSTunnel / OpenVPN TCP 端口；
  3. **默认回退至平台主 HTTPS 监听**：承载管理端 `/admin`、个人门户 `/`、ZTNA 子域名/路径与连接器 WSS 注册入口（保持 100% 向后兼容）。
- **双部署形态统一适配**：
  - **单机 / Docker 模式**：`openvpn-admin` 启动统一 443 入口（通过 `-enable-sni-mux` 开关启用），单端口对外，部署拓扑零新增端口；
  - **多网关集群模式**：远程边缘 `openvpn-gateway` 支持可选 `-listen-edge-addr :443`，挂载同一 `snimux` 引擎，从 `PolicySnapshot.EdgeMux` 同步 SNI 路由表，在边缘节点就近完成 WSTunnel / OpenVPN TCP / L4 TLS 透传。

#### 领域模型与接口
- 新增 `internal/domain/network/model/edge_mux.go`：
  - `SNIMuxConfig`（开关、首包超时、默认回退目标）
  - `TLSPassthroughRoute`（`ID`、`Name`、`SNIHost`、`TargetKind`: `direct|connector|local_wstunnel|local_openvpn`、`TargetAddr`、`ConnectorID`、`AllowedCIDRs`、`MaxConnections`、`Enabled`）
- 管理 API（归属 `ModuleVPN` / 超级管理员控制开关）：
  - `GET/PUT /api/edge/sni-mux`
  - `GET/POST/PUT/DELETE /api/edge/sni-routes`

---

### 4.2 M9-P2：纯出站 443 反向穿透（`openvpn-sync connector`）

#### 设计目标
解决无公网 IP、防火墙仅允许出站 443 场景下的内网服务接入与发布，覆盖 `frp` / `cloudflared` 核心场景，同时完整继承本平台的零信任体系。

#### 通信协议与多路复用架构
- **控制与数据通道**：`internal/infrastructure/runtime/revtunnel`（纯 Go，零外部依赖）
  - 边缘主机执行：
    ```bash
    openvpn-sync connector --server https://vpn.example.com --token-file /etc/openvpn-sync/connector.token
    ```
  - 连接器通过标准 HTTPS `443` 发起出站 WebSocket 升级（`GET /api/edge/connector/connect`，携带 `Authorization: Bearer gax_cn_...`）；
  - 在单条 TLS 1.3 长连接上实现轻量二进制帧多路复用协议（`StreamOpen` / `StreamOpenAck` / `StreamData` / `StreamClose` / `Ping` / `Pong` / `ConfigSync`），支持：
    - 协议类型：TCP 流（支持全双工半关闭）与 UDP 数据报封装（带长度与单包上限 65507B）；
    - 心跳保活（15s 探测 / 45s 超时断线）与客户端指数退避自动重连（1s → 30s）；
    - 滑动窗口/背压流控与每连接器最大并发流上限（防单点耗尽内存）。
- **连接器本地安全白名单（关键防横向移动边界）**：
  - 建连后，控制面通过 `ConfigSync` 帧下发该连接器名下**已启用的 `TunnelService` 目标清单**；
  - 收到 `StreamOpen(service_id, target)` 时，连接器仅允许拨号匹配本地清单的 `target_host:target_port`，拒绝任何未登记地址，防止控制面被滥用为内网扫描器。

#### 领域模型与两种发布模式
- **连接器实体（`EdgeConnector`）**：`ID`、`Name`、`GatewayID`（默认 `'default'`，为 M10 多网关边缘接入预留）、`TokenHash`、`TokenPrefix`、`Enabled`、`Status`（online/offline）、`RemoteIP`、`Version`、`LastHeartbeatAt`。
- **穿透服务实体（`TunnelService`）**：
  - `ID`、`Name`、`ConnectorID`、`Protocol`（`http` / `https` / `tcp` / `udp`）
  - `LocalTarget`（连接器所在内网目标，如 `127.0.0.1:8080`、`192.168.10.20:5432`）
  - `AccessMode`：
    - **`zero_trust`（默认）**：必须绑定 `ResourceID`，继承完整的用户/部门/目录组授权、TTL、时间窗、GeoIP 与 Step-Up 策略；
    - **`public`（受控公开）**：仅当平台全局开关 `AllowPublicTunnels = true` 时允许开启；必须支持配置 `AllowedSourceCIDRs`（来源 IP 白名单）、`RateLimitRPS` / `RateLimitBurst`、`MaxConnections`、`ExpiresAt`（可选临时自动关闭时间）。
  - **入口绑定**：
    - **L7（`http` / `https`）**：无缝复用 `ZTNAApp` 入口体系（`/ztna/<id>/...` 或独立 `PublicHost` 子域名），`ZTNAHandler` 的自定义 `DialContext` 在 `UpstreamKind == "connector"` 时直接通过 `revtunnel.Hub.Dial(connectorID, serviceID)` 建流，天然支持 HTTP/1.1、HTTPS 与 WebSocket；
    - **L4（`tcp` / `udp`）**：
      - **零信任本地端口穿透（推荐，零公网暴露）**：授权用户执行 `openvpn-sync forward <service-id> --listen 127.0.0.1:15432`，CLI 经 HTTPS 443 WSS 隧道实时鉴权后直通连接器内网端口，支持任何本地客户端（数据库工具、IDE、RDP、自定义 TCP/UDP 协议）；
      - **受控网关监听端口（可选）**：在配置的端口白名单范围（如 `30000–39999`）内于网关/入口侧直接暴露受控 TCP/UDP 端口（附带 IP 白名单、连接数上限与限流）。

#### 数据库迁移 `011_edge_mux_tunnel_proxy.sql`（SQLite + PostgreSQL）
- `edge_connectors`（连接器元数据、哈希令牌、运行态心跳）
- `tunnel_services`（L7/L4 穿透服务、访问模式、白名单与限流参数）
- `tls_passthrough_routes`（443 SNI 透传规则）
- `managed_proxy_policies`（托管 HTTP/SOCKS5 代理全局配置与授权策略）
- `edge_access_logs`（L4 穿透与代理聚合审计表，带自动保留期清理）

---

### 4.3 M9-P3：托管身份感知 HTTP CONNECT / SOCKS5 代理

#### 设计目标
为 CI/CD、脚本、开发机与无需 TUN 虚拟网卡的场景提供标准代理协议入口，复用同一套身份、资源授权与固定出口能力。

#### 架构与核心机制
- **纯 Go 代理引擎**：`internal/infrastructure/runtime/egressproxy`
  - 同时支持 **HTTP `CONNECT` / 正向代理** 与 **SOCKS5（RFC 1928 + RFC 1929 用户名/密码鉴权）**；
  - 可监听于独立配置端口（如 `:1080` / `:8080`，默认绑定本机回环或仅在开启 TLS/鉴权后监听指定网卡），同时支持通过网关隧道口监听供已连 VPN 的设备按需分流。
- **鉴权方式**：
  - 用户名 + 个人同步令牌（`gax_me_*`）或 Service Account Token（`gax_sa_*`），支持单会话并发连接上限与空闲超时。
- **零信任裁决与出口联动**：
  - 收到目标 `host:port` 后，解析目标 IP（防止 DNS Rebinding / SSRF，先校验解析后真实 IP 再拨号）：
    - 若命中用户已授权的受管内网 `Resource`（或绑定至 `EdgeConnector` 的穿透目标）→ 放行并按资源路径拨号（支持直连内网或经连接器拨号）；
    - 若目标为公网地址且用户具备 `ExitNode`（M10 中升级为 `ExitProfile`）权限 → 严格校验非 RFC 1918/CGNAT/ULA 后放行；
    - 否则直接返回 `403 Forbidden` / SOCKS5 `0x02 Connection not allowed by ruleset`。
  - 每次连接汇总写入流审计日志并喂给现有异常行为检测引擎（端口扫描 / 异常外传）。

---

## 5. M10 详细架构设计：轻量 SD-WAN 与智能选路

### 5.1 M10-P1：多网关加密骨干网（Gateway-to-Gateway Mesh Backbone）

#### 设计目标
打破多台远程 `openvpn-gateway` 之间的孤岛，构建自动编排的加密骨干互联网络，让用户无论就近连入哪台边缘网关，都能安全、低延迟访问部署在任意网关后的接入节点与出口。

#### 架构与核心机制
- **独立骨干接口与网段**：
  - 启用骨干网后，每台网关创建独立 WireGuard 接口 `wg-mesh`（默认 UDP `51821`，MTU 可配，与客户端 `wg-vpn` 完全物理隔离）；
  - 控制面维护独立骨干地址池（默认 IPv4 `100.127.0.0/16`，可选 IPv6 `fd00:b0::/48`），为每个已注册 `GatewayNode` 分配固定唯一骨干隧道 IP；
  - 每台网关在本地安全目录（`mode 0600`）自动生成 `wg-mesh` 密钥对，仅将公钥通过 `/mesh/public-key` 接口汇报给控制面，私钥永不出网关。
- **跨网关路由编排**：
  - 控制面根据 `GatewayGroup`、接入节点 `Site.GatewayID` 与出口节点 `ExitProfile.GatewayID`，在编译每台网关的 `PolicySnapshot` 时自动生成 `MeshBackbonePolicy`：
    - `Peers`：全网其他在线网关的公钥、公网 Endpoint（`PublicHost:MeshPort`）、骨干 IP 及允许路由前缀（`AllowedIPs` = 远端网关承载的接入节点网段 + 远端出口标记网段）；
    - `CrossGatewayRoutes`：本网关需通过哪台远端骨干网关转发的 CIDR 映射表。
- **`nftables` 安全不变量**：
  - `wg-mesh` 纳入 `table inet openvpn_management` 的显式白名单链：仅放行来自已授权用户设备或已声明 `SiteRoute` 的跨骨干流量与合法回包；
  - 远端网关同样执行默认拒绝，杜绝“一台网关失陷即可无限制横向访问全网”的风险。

---

### 5.2 M10-P2：多出口节点与域名 / GeoIP 策略路由（Multi-Exit & PBR）

#### 设计目标
在**网关数据面统一执行**精细出站策略路由，让 OpenVPN / WireGuard / IPsec / 托管 HTTP+SOCKS5 代理客户端无需任何改造，自动按目标域名、GeoIP 国家地区或 CIDR 选择指定公网出口。

#### 领域模型
- **命名出口节点（`ExitProfile`）**：
  - `ID`、`Name`、`GatewayID`（出口所在网关，可为本机或经 `wg-mesh` 可达的远端网关）、`TargetType`（`gateway_nat` | `site_egress`）、`SiteID`（可选）、`RouteTableID`（自动唯一分配，范围 `100–249`）、`FWMark`（自动唯一分配，如 `0x101`–`0x1f9`）、`EnableIPv6`、`Enabled`；
  - 平滑兼容 M7 现有 `ExitNodeConfig`：升级迁移时自动将已启用的默认出口映射为 `default` `ExitProfile`。
- **出口分流策略集（`EgressRoutingPolicy` & `EgressRouteRule`）**：
  - 策略集绑定主体：支持按用户、部门（含下级）、目录组或全局默认生效；
  - 规则按 `Priority` 顺序匹配：
    - `MatchType`：`domain_suffix`（如 `.github.com`、`.openai.com`）| `geoip_country`（复用 M1 离线 GeoIP 库，如 `US`、`SG`、`CN`）| `cidr` | `default`
    - `Action`：`direct`（当前接入网关直出）| `exit_profile`（导向指定 `ExitProfileID`）| `block`（策略阻断）

#### Linux 内核态执行机制（纯 Go，零重依赖）
```text
客户端（OpenVPN / WG / IPsec）
  │
  ├─ 1. DNS 查询（如 api.openai.com）
  │     └─► 网关内置 dnsproxy 解析返回 A/AAAA
  │           └─ 命中 domain_suffix 规则 → 注入 nftables 动态超时集合
  │              `nft add element inet openvpn_management egress_v4_<id> { <ip> timeout <ttl>s }`
  │
  └─ 2. 数据包进入隧道口（tun-vpn / wg-vpn / xfrm-vpn）
        └─► nftables prerouting（mangle 优先级）
              ├─ 排除 RFC 1918 / CGNAT / Loopback / Link-Local / ULA（绝对不绕过内网授权）
              ├─ 查源设备所属策略集 + 目标命中 `egress_v4_<id>`（静态 CIDR + GeoIP + DNS 动态注入 IP）
              └─ 打标记 `meta mark set 0x10x`
                    │
                    ▼
        Linux Policy Routing（`ip rule add fwmark 0x10x lookup <table_id>`）
              ├─ 本机出口：走本机外网口 + `nftables` postrouting SNAT
              └─ 远端网关出口：下一跳指向 `wg-mesh` 对应远端网关骨干 IP → 远端网关出口 SNAT
```
- **托管代理（M9-P3）统一复用**：`egressproxy` 在发起公网拨号前调用同一套 `EgressRouter` 匹配逻辑，若命中远端 `ExitProfile`，则通过绑定的 `SO_MARK`（`fwmark`）让内核走同一条策略路由与 `wg-mesh` 出口，无需维护两套转发栈！
- **DNS 动态集合防膨胀与清理**：每个动态注入 IP 均带 `timeout`（取 `clamp(dns_ttl, 60s, 3600s)`）与集合最大元素数上限（默认 16,384），内核自动回收过期条目，零内存泄漏。

---

### 5.3 M10-P3：全链路质量探针与智能切路（Link Quality SLA & Smart Failover）

#### 设计目标
从“只看进程活不活”升级为“持续感知真实链路延迟、抖动与丢包”，在链路质量劣化时按防抖规则自动切路并可观测。

#### 架构与核心机制
- **网关轻量探针引擎**：`internal/infrastructure/runtime/linkprobe`
  - 以可配置周期（默认 `10s`，单次探测超时 `2s`，并发受限）探测三类目标：
    1. **骨干链路**：本网关到 `wg-mesh` 各对端网关骨干 IP（轻量 UDP/ICMP 探测包，计算 RTT、Jitter、滑动窗口丢包率）；
    2. **接入节点链路**：本网关到所挂载 `Site` 的隧道 IP；
    3. **出口连通性**：本网关各启用 `ExitProfile` 的可配置探测目标（默认 TCP 建连探活）。
  - 网关暴露只读 `/link-quality` 端点，控制面定时汇总写入 `link_quality_samples`（`012` 迁移，默认保留 7 天自动清理）并暴露 Prometheus 指标（`goairix_link_rtt_ms`、`goairix_link_loss_ratio`）。
- **防抖智能切路策略（Hysteresis & Cooldown）**：
  - 针对 **Site HA 组**、**多网关组（Active-Standby）** 与 **ExitProfile 备选池** 新增质量切换规则：
    - 触发切换条件：连续 `K` 次（默认 3 次）采样满足 `loss_ratio >= 5%` 或 `rtt_ms >= 300ms` 或不可达；
    - 切路冷却期（Cooldown，默认 `120s`）：切换后冷却期内不回切，防止跨国抖动导致路由乒乓；
    - 回切条件：主链路持续健康 `M` 个周期且优于当前链路一定裕量（如延迟低 20% 以上），按策略自动回切或保持当前主用。
  - 所有自动切路走既有 `ReconcileDynamicPolicy` 原子发布链路，记录结构化审计事件并推送 Webhook 告警（含切换前后 RTT/丢包对比）。

---

## 6. 控制面、前端控制台与 AI MCP 集成设计

### 6.1 模块权限与 API 映射（遵循默认拒绝 RBAC）
- `ModuleVPN`：443 SNI Mux 配置与透传路由、托管代理配置、多出口 `ExitProfile` 与分流规则、骨干网配置；
- `ModuleSites`：反向穿透连接器（`EdgeConnector`）、穿透服务（`TunnelService`）与链路质量视图；
- `ModuleSessions` / `ModuleAudit`：穿透与代理访问审计日志、链路质量历史与切路事件；
- **个人门户（`/api/me/*`）**：
  - 展示个人有权限的 L7/L4 穿透服务卡片（L4 提供一键复制 `openvpn-sync forward` 命令）；
  - 展示托管代理连接信息与个人当前命中的出口分流策略摘要（脱敏，不暴露其他用户或内部拓扑细节）。

### 6.2 Web 管理端页面规划
- **边缘入口（新增或整合于现有导航）**：
  - `443 SNI 多路复用`（状态概览、透传规则管理）
  - `反向穿透连接器`（连接器在线状态/版本/RTT、一键签发安装命令、L7/L4 穿透服务列表及访问模式标签）
  - `托管代理`（HTTP/SOCKS5 开关、端口、活跃连接与访问日志）
- **网络与网关增强**：
  - `多网关集群`新增 **骨干互联（Mesh Backbone）拓扑与链路质量（RTT / 丢包）** 面板；
  - `出口与策略路由`（由现有 `ExitNodeTab` 平滑升级）：命名出口节点管理 + 域名/GeoIP/CIDR 分流规则表 + 策略路由模拟验证。

### 6.3 `openvpn-sync` CLI 与 MCP 运维工具扩展
- **CLI 新子命令**：
  - `openvpn-sync connector`：纯出站 443 反向穿透守护进程（支持 systemd / Docker 模板）；
  - `openvpn-sync forward <service-id> --listen 127.0.0.1:<port>`：零信任 L4 本地端口穿透；
- **MCP 只读诊断工具扩展**（供 `vpn-ops` 巡检使用）：
  - `vpn_list_edge_connectors`：查看连接器在线状态与穿透服务；
  - `vpn_link_quality_report`：查看网关骨干与接入节点延迟/丢包 SLA 及近期自动切路记录；
  - `vpn_simulate_egress_route`：模拟指定用户访问某域名/IP 会命中哪个出口节点与分流规则。

---

## 7. 验证与交付门禁

每个子阶段（`M9-P1` → `M9-P2` → `M9-P3` → `M10-P1` → `M10-P2` → `M10-P3`）必须独立可编译、可测试、可小步提交，交付前逐项核验：

1. **后端质量门禁**：`gofmt`、`make wire`（若改 DI）、`go vet ./...`、`go test -race ./...`、`internal/arch_test.go`、`TestLegacySnapshotDigest` 全部通过；
2. **双库契约门禁**：迁移 `011`、`012` 同时在 SQLite（WAL）与真实 PostgreSQL 容器下跑通幂等迁移与仓储契约测试；
3. **前端门禁**：`npm --prefix web run format:check`、`npm --prefix web run lint`、`npm --prefix web run build` 全绿；
4. **Linux 隔离实机/容器验收（关键网络数据面）**：
   - **M9**：验证单 443 端口同时承载 HTTPS 管理端 + ZTNA + L4 TLS 透传；验证无公网 IP 容器经出站 443 连接器暴露 L7/L4 服务，验证连接器本地白名单拦截越权目标；验证 HTTP/SOCKS5 代理拒绝未授权目标与私网逃逸；
   - **M10**：验证双网关 Docker 隔离环境下 `wg-mesh` 自动建链与跨网关访问；验证 `dnsproxy` 解析域名动态写入 `nftables` set 并触发 `fwmark` 走指定出口路由表且不绕过内网默认拒绝；验证注入丢包/延迟（`tc netem`）后触发防抖自动切路与告警。

---

## 8. 建议交付顺序与里程碑拆解

| 阶段 | 交付内容 | 核心产出 |
| --- | --- | --- |
| **M9-P1** | 443 TLS SNI 透明多路复用 | `pkg/snimux`、管理 API 与前端页、单机与边缘网关双模式接入 |
| **M9-P2** | 纯出站 443 反向穿透（L7 + L4） | `runtime/revtunnel`、`openvpn-sync connector` / `forward`、ZTNA 联动与受控公开模式、迁移 `011` |
| **M9-P3** | 托管 HTTP/SOCKS5 零信任代理 | `runtime/egressproxy`、授权与审计集成、个人门户与管理端界面 |
| **M10-P1** | 多网关加密骨干网（`wg-mesh`） | 网关骨干接口编排、跨网关路由编译与 `nftables` 隔离策略、迁移 `012` |
| **M10-P2** | 多出口节点 + 域名/GeoIP 策略路由 | `ExitProfile` + `EgressRouteRule`、`dnsproxy`→`nftables` set 联动、`ip rule` 策略路由与代理复用 |
| **M10-P3** | 主动链路质量探针与智能切路 | `runtime/linkprobe`、SLA 时序采集与图表、防抖切路引擎、MCP 诊断工具扩展 |
