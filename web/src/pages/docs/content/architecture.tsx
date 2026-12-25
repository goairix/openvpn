import {
  WikiCallout,
  WikiCode,
  WikiCodeBlock,
  WikiSection,
  WikiTable,
} from '@/pages/docs/components'
import { NftablesPacketFlowSvg, OverlapNetnsSvg, SystemArchSvg } from '@/pages/docs/diagrams'
import type { WikiArticle } from '@/pages/docs/types'

export const archControlPlaneArticle: WikiArticle = {
  slug: 'arch-control-plane',
  category: '技术原理',
  navTitle: '系统与控制面架构',
  title: '系统与控制面架构原理（DDD / UoW / SQLite 并发 / 会话）',
  summary:
    '深度解析 GoAirix OpenVPN 的 4 层 DDD 分层约束、Wire 静态装配、原子策略快照工作单元（UoW）、SQLite WAL 与防僵尸读锁连接器，以及双 Realm 持久化会话机制。',
  audience: '架构师 / 后端工程师 / 高级运维',
  readMinutes: 9,
  keywords: [
    'DDD',
    'google/wire',
    'arch_test',
    'UoW',
    'desired_policies',
    'SQLite',
    'WAL',
    'safeSQLiteConnector',
    'Session',
    'RBAC',
    'Unix Socket',
  ],
  headings: [
    { id: 'ddd-boundary', title: '1. 四层 DDD 分层与编译期架构守护', level: 2 },
    { id: 'uow-policy', title: '2. 原子策略快照工作单元（UoW）与单调版本演进', level: 2 },
    { id: 'gw-contract', title: '3. 控制面 ↔ 网关结构化通信契约', level: 2 },
    { id: 'sqlite-wal', title: '4. SQLite WAL 与防僵尸读锁连接器原理', level: 2 },
    { id: 'session-rbac', title: '5. 双 Realm 持久化会话、RBAC 与防爆破限流', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="ddd-boundary" title="1. 四层 DDD 分层与编译期架构守护">
        <p>
          后端控制面严格采用四层 DDD 架构，并通过自动化单元测试{' '}
          <WikiCode>internal/arch_test.go</WikiCode>（<WikiCode>TestDDDLayerBoundaries</WikiCode>
          ）对全部 Go 包依赖关系做静态 AST 校验：
        </p>
        <SystemArchSvg />
        <WikiTable
          columns={['层级', '目录路径', '核心职责与允许依赖']}
          rows={[
            [
              <strong>领域层（Domain）</strong>,
              <WikiCode key="d">
                internal/domain/
                {'{shared,identity,auth,network,access,credential,gateway,observability}'}
              </WikiCode>,
              '纯实体、值对象、领域错误、领域服务与仓储/端口契约；严禁依赖 HTTP、SQL、外部 SDK 或任何外层包。',
            ],
            [
              <strong>应用层（Application）</strong>,
              <WikiCode key="a">internal/application/*</WikiCode>,
              '用例编排、DTO 转换与事务工作单元协调；仅依赖 Domain 契约。',
            ],
            [
              <strong>接口层（Interfaces）</strong>,
              <WikiCode key="i">internal/interfaces/http/*</WikiCode>,
              '薄路由分发、Realm/CSRF/RBAC/Bearer 中间件与 OpenAPI/SCIM 响应映射。',
            ],
            [
              <strong>基础设施层（Infrastructure）</strong>,
              <WikiCode key="inf">internal/infrastructure/*</WikiCode>,
              'SQLite/PostgreSQL 仓储与 UoW、外部适配器、TLS 热重载服务、Linux 数据面运行时（nftables / OpenVPN / WG / IPsec / DNS / QoS / NFLOG）。',
            ],
            [
              <strong>依赖装配（DI）</strong>,
              <WikiCode key="di">internal/di/*</WikiCode>,
              'google/wire 静态编译装配与启动失败回滚、优雅关闭生命周期管理。',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="uow-policy" title="2. 原子策略快照工作单元（UoW）与单调版本演进">
        <p>
          安全系统中最危险的故障是「数据库显示权限已撤、但审计没记下来或网关策略版本号未递增」。为此，平台在持久化层实现了统一的{' '}
          <strong>Policy Snapshot Unit of Work</strong>：
        </p>
        <ol>
          <li>
            <strong>单事务三合一提交</strong>
            ：任何用户停用、设备吊销、资源修改、授权变更或节点切换，都在同一数据库事务中同时提交：①
            业务表变更；② 重新编译全量有效授权集合并计算内容 <WikiCode>SHA-256 Digest</WikiCode>
            ，写入单调递增版本的 <WikiCode>desired_policies</WikiCode>；③ 写入操作审计记录。
          </li>
          <li>
            <strong>摘要去重防风暴</strong>：周期性后台任务（如 60s FQDN
            域名刷新、条件访问时间窗切换检查）先在内存比对新旧策略摘要，仅当有效
            IP/端口/隔离集合真正变化时才递增版本并触发网关发布。
          </li>
          <li>
            <strong>异步对账兜底</strong>：即使某次同步下发遭遇网络抖动，后台对账协程也会持续将最新{' '}
            <WikiCode>DesiredVersion</WikiCode>{' '}
            幂等重放至各网关，直至所有网关确认生效；旧版本号永远不能覆盖已生效的新版本。
          </li>
        </ol>
      </WikiSection>

      <WikiSection id="gw-contract" title="3. 控制面 ↔ 网关结构化通信契约">
        <p>
          <WikiCode>openvpn-admin</WikiCode> 以非特权系统账号运行，通过权限为{' '}
          <WikiCode>0660</WikiCode>（属组 <WikiCode>openvpn-admin</WikiCode>）的本机 Unix Socket（
          <WikiCode>/run/openvpn-management/gateway.sock</WikiCode>）或远程 TLS 1.3 mTLS 通道，向{' '}
          <WikiCode>openvpn-gateway</WikiCode> 发送强校验的结构化 JSON 请求：
        </p>
        <WikiTable
          columns={['端点', '方法', '用途与安全约束']}
          rows={[
            [<WikiCode key="1">/ready</WikiCode>, 'GET', '核验 OpenVPN 实例与网关初始化就绪状态'],
            [
              <WikiCode key="2">/policy</WikiCode>,
              'GET / POST',
              '读取当前生效策略版本/摘要/隔离项，或原子应用新版本策略快照',
            ],
            [
              <WikiCode key="3">/config</WikiCode>,
              'GET / POST',
              'OpenVPN 服务端配置发布（含 ConfigPaused 暂停屏障与失败自动回滚）',
            ],
            [
              <WikiCode key="4">/sessions</WikiCode>,
              'GET',
              '读取 OpenVPN 实时连接会话与 WireGuard Peer 握手观测',
            ],
            [
              <WikiCode key="5">/net-metrics</WikiCode>,
              'GET',
              '只读采集网关所在命名空间的网卡与 /proc/net/dev 速率/峰值（容器模式概览使用）',
            ],
            [
              <WikiCode key="6">/diagnostics</WikiCode>,
              'GET',
              '网关运行态自检（内核 TUN/转发、WG 模块、证书剩余天数、nft 放行设备数）',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="sqlite-wal" title="4. SQLite WAL 与防僵尸读锁连接器原理">
        <p>
          纯 Go SQLite 驱动 <WikiCode>modernc.org/sqlite</WikiCode> 在高频 HTTP
          轮询与浏览器页面切换取消请求（<WikiCode>context.Canceled</WikiCode>
          ）时，存在一个底层缺陷：当 <WikiCode>QueryContext</WikiCode> 被中断，驱动的{' '}
          <WikiCode>interruptOnDone</WikiCode> 会丢弃尚未关闭的 <WikiCode>driver.Rows</WikiCode>{' '}
          及其底层 <WikiCode>sqlite3_stmt</WikiCode>，导致后续 <WikiCode>sqlite3_close_v2</WikiCode>{' '}
          无法释放文件描述符并遗留永久 POSIX <WikiCode>SHARED</WikiCode>{' '}
          读锁，最终令所有写事务全部卡死在 5 秒 <WikiCode>busy_timeout</WikiCode> 上。
        </p>
        <ul>
          <li>
            <strong>WAL 模式</strong>：建库初始化自动启用{' '}
            <WikiCode>PRAGMA journal_mode=WAL</WikiCode> 与{' '}
            <WikiCode>PRAGMA synchronous=NORMAL</WikiCode>，实现读写完全并发无互斥阻塞。
          </li>
          <li>
            <strong>
              <WikiCode>safeSQLiteConnector</WikiCode> 防护层
            </strong>
            ：在连接器层剥离驱动层面的 <WikiCode>sqlite3_interrupt</WikiCode>{' '}
            回调，仅依赖数据库语句完成与显式 <WikiCode>Rows.Close()</WikiCode>
            ，彻底杜绝浏览器刷新或超时取消导致的僵尸读锁泄漏，确保 API 响应稳定维持在 5–15ms 级别。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="session-rbac" title="5. 双 Realm 持久化会话、RBAC 与防爆破限流">
        <ul>
          <li>
            <strong>双 Realm 隔离</strong>：个人门户（<WikiCode>X-Session-Realm: personal</WikiCode>
            ）与管理控制台（<WikiCode>X-Session-Realm: admin</WikiCode>）颁发独立 Cookie 与 CSRF
            Token，防止个人侧被盗连带危及管理面。
          </li>
          <li>
            <strong>无明文落库持久化</strong>：数据库 <WikiCode>sessions</WikiCode> 表仅存储 Token
            的 SHA-256
            哈希；服务重启后有效会话自动延续不掉线；账号改密、停用或删除时立即按用户批量清除。
          </li>
          <li>
            <strong>实时后端 RBAC 鉴权</strong>：每次管理 API
            请求都会重新读取用户当前启用状态与模块集合；未显式映射到权限表的接口默认拒绝，且状态查询响应按授权模块动态裁剪，绝不依赖「仅隐藏前端菜单」。
          </li>
          <li>
            <strong>双维度防爆破限流</strong>：登录接口同时维护「客户端 IP + 账号」与「单
            IP」两个滑动窗口，并将并发在途登录请求计入配额，阻断并发竞态爆破。
          </li>
        </ul>
      </WikiSection>
    </>
  ),
}

export const dataplaneFirewallArticle: WikiArticle = {
  slug: 'dataplane-firewall',
  category: '技术原理',
  navTitle: '防火墙与在线撤权',
  title: '数据面防火墙、双向逐包校验与在线撤权原理',
  summary:
    '深入拆解 Linux table inet openvpn_management 规则表、正向与回包双查授权集如何实现毫秒级存量连接掐断、撤权失败隔离熔断机、NAT/Route 逐跳变化及 tc HTB QoS 整形。',
  audience: '网络安全工程师 / Linux 运维',
  readMinutes: 10,
  keywords: [
    'nftables',
    'table inet',
    '双向校验',
    '在线撤权',
    'conntrack',
    'isolated',
    'ConfigPaused',
    'NAT',
    'MASQUERADE',
    'QoS',
    'tc',
    'HTB',
  ],
  headings: [
    { id: 'nft-structure', title: '1. table inet openvpn_management 内核表结构', level: 2 },
    { id: 'why-bidirectional', title: '2. 正向与回包双向逐包校验（毫秒级掐断存量连接）', level: 2 },
    { id: 'barrier-isolate', title: '3. 撤权失败自动隔离与 ConfigPaused 发布屏障', level: 2 },
    { id: 'nat-route-detail', title: '4. NAT vs 路由转发数据包源/目地址逐跳对照', level: 2 },
    { id: 'qos-internals', title: '5. Per-User 双向 QoS 限速原理（nftables + tc HTB）', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="nft-structure" title="1. table inet openvpn_management 内核表结构">
        <p>
          网关在启动阶段即执行 <WikiCode>bootstrap</WikiCode>，在内核创建独立的协议族无关表{' '}
          <WikiCode>table inet openvpn_management</WikiCode>（同时接管 IPv4 与 IPv6
          流量），在任何有效策略加载前即建立「默认拒绝」基线：
        </p>
        <ul>
          <li>
            <strong>受管隧道接口集合</strong>：涵盖 <WikiCode>tun-vpn</WikiCode>（OpenVPN）、
            <WikiCode>wg-vpn</WikiCode>（WireGuard 主实例）、<WikiCode>xfrm-vpn</WikiCode>（原生
            IPsec）及映射节点的 <WikiCode>veth-*</WikiCode> 接口。
          </li>
          <li>
            <strong>强身份↔地址绑定</strong>：OpenVPN 客户端证书 CN 与 WireGuard
            设备公钥各自绑定唯一固定隧道 IP，客户端无法自行篡改源地址欺骗防火墙。
          </li>
          <li>
            <strong>禁止任何内核旁路</strong>：强制关闭 OpenVPN{' '}
            <WikiCode>client-to-client</WikiCode> 与 DCO，禁止在隧道接口配置绕过{' '}
            <WikiCode>forward</WikiCode> 钩子的 <WikiCode>flowtable</WikiCode> 硬件/软件卸载。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="why-bidirectional" title="2. 正向与回包双向逐包校验（毫秒级掐断存量连接）">
        <p>
          传统防火墙规则在链首写 <WikiCode>ct state established,related accept</WikiCode>
          ，导致管理员撤销权限后，用户已建立的 SSH 会话、数据库连接或长时 TCP
          传输会一直保持存活。GoAirix OpenVPN 采用<strong>双向逐包授权核验</strong>
          彻底消除这一隐患：
        </p>
        <NftablesPacketFlowSvg />
        <WikiCodeBlock
          title="table inet openvpn_management 核心规则逻辑示意（伪代码级对照）"
          lang="nftables"
          code={`table inet openvpn_management {
  set isolated_v4 { type ipv4_addr; }

  chain forward {
    type filter hook forward priority filter; policy accept;

    # 1. 配置发布暂停屏障（OpenVPN 重载期间阻断所有 VPN 转发）
    # iifname { "tun-vpn", "wg-vpn", "xfrm-vpn" } drop   # ConfigPaused=true 时启用

    # 2. 熔断隔离集合：被标记异常或撤权失步的设备立即丢弃
    iifname @vpn_ifaces ip saddr @isolated_v4 counter drop
    oifname @vpn_ifaces ip daddr @isolated_v4 counter drop

    # 3. 正向授权检查：仅匹配当前实时生效的 (设备隧道IP, 目标CIDR, 协议/端口)
    iifname @vpn_ifaces ip saddr 10.8.0.11 ip daddr 10.10.20.15 tcp dport 5432 counter accept

    # 4. 回包双向复核：即使 ct state established，也必须再次命中当前授权规则！
    oifname @vpn_ifaces ct state established,related ip saddr 10.10.20.15 tcp sport 5432 ip daddr 10.8.0.11 counter accept

    # 5. 默认拒绝一切未命中授权的 VPN 进出流量（可选同步 NFLOG 审计）
    iifname @vpn_ifaces counter log group 10 snaplen 64 drop
    oifname @vpn_ifaces counter drop
  }
}`}
        />
        <WikiCallout tone="tip" title="精准撤权、零误伤">
          <p>
            网关以单次原子事务 <WikiCode>nft -f</WikiCode> 替换整张规则表。管理员撤销用户 A 对数据库{' '}
            <WikiCode>10.10.20.15:5432</WikiCode> 的访问权后，下一个 TCP ACK/PSH 或 UDP
            报文立即触发第 5 步默认丢弃；与此同时，用户 A 在同一 VPN
            会话中访问其他仍获授权的监控系统完全不受任何中断。
          </p>
        </WikiCallout>
      </WikiSection>

      <WikiSection id="barrier-isolate" title="3. 撤权失败自动隔离与 ConfigPaused 发布屏障">
        <WikiTable
          columns={['保护机制', '触发条件', '内核行为', '恢复方式']}
          rows={[
            [
              <strong>撤权失步自动隔离</strong>,
              '撤权或停用账号导致策略缩减，但网关应用新策略失败或超时未确认',
              '优先尝试将失去权限的受影响设备隧道 IP 写入 isolated 集合立刻阻断全部转发',
              '排除网关故障后在管理端点击「重试发布」，新版本确认生效后自动解除隔离',
            ],
            [
              <strong>异常行为自动熔断</strong>,
              'NFLOG 检测到内网扫描或离线 GeoIP 触发不可能旅行并开启自动隔离',
              '仅隔离触发规则的用户个人设备隧道 IP（严禁隔离专用接入节点）',
              '安全员在「在线会话 → 安全异常」核查处置并一键解除隔离',
            ],
            [
              <strong>ConfigPaused 屏障</strong>,
              '发布 OpenVPN 服务端配置变更（重启进程/切换端口协议）期间',
              '转发链进入全局暂停态，防止过渡窗口出现规则不一致',
              '新配置就绪或失败自动回滚完成后，网关自动解除屏障',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="nat-route-detail" title="4. NAT vs 路由转发数据包源/目地址逐跳对照">
        <WikiTable
          columns={[
            '网络节点',
            'NAT 模式（推荐 Docker / 云 VPC）',
            '路由转发模式（适合原生宿主机审计源 IP）',
          ]}
          rows={[
            [
              '客户端发出包',
              'Src = 10.8.0.11 → Dst = 172.16.20.10:22',
              'Src = 10.8.0.11 → Dst = 172.16.20.10:22',
            ],
            [
              '网关 postrouting 后',
              'Src 改写为网关网卡 IP 172.16.10.20 → Dst = 172.16.20.10:22',
              '保持原始 Src = 10.8.0.11 → Dst = 172.16.20.10:22',
            ],
            [
              '目标机回包路由',
              '直接回给同网段 172.16.10.20（无需改任何路由器）',
              '目标机/VPC 路由表必须显式配置 10.8.0.0/24 → 172.16.10.20',
            ],
            [
              '目标机日志来源 IP',
              '看到 172.16.10.20（需结合平台 NFLOG 日志反查设备）',
              '直接看到 10.8.0.11（与设备台账一一对应）',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="qos-internals" title="5. Per-User 双向 QoS 限速原理（nftables + tc HTB）">
        <ul>
          <li>
            <strong>上行限速（客户端 → 网关 → 内网）</strong>：在 <WikiCode>nftables</WikiCode>{' '}
            中为设备隧道 IP 附加 <WikiCode>limit rate over X kbytes/second drop</WikiCode>{' '}
            令牌桶规则。
          </li>
          <li>
            <strong>下行整形（内网 → 网关 → 客户端）</strong>：在 <WikiCode>tun-vpn</WikiCode> 与{' '}
            <WikiCode>wg-vpn</WikiCode> 出口挂载 Linux{' '}
            <WikiCode>tc qdisc add ... root handle 1: htb</WikiCode>，为每个限速设备建立独立 HTB
            class（配合 <WikiCode>fq_codel</WikiCode> 叶子队列降低 Bufferbloat 延迟抖动）与{' '}
            <WikiCode>u32</WikiCode> / <WikiCode>flower</WikiCode> IP 过滤器。
          </li>
          <li>
            <strong>接入节点天然豁免</strong>：所有专用接入节点的隧道 IP 绝不施加用户级 QoS
            限速，防止成为远端分支汇总流量的瓶颈。
          </li>
        </ul>
      </WikiSection>
    </>
  ),
}

export const protocolInternalsArticle: WikiArticle = {
  slug: 'protocol-internals',
  category: '技术原理',
  navTitle: '多协议数据面原理',
  title: '多协议数据面、私有 DNS 与容器遥测实现原理',
  summary:
    '拆解 OpenVPN tls-crypt-v2 与 CRL、WireGuard 确定性 IPv6/PQ-PSK/WSS 443 封装、strongSwan XFRM IPsec、纯 Go RFC 1035 私有 DNS 引擎及容器模式跨 namespace 遥测机制。',
  audience: '网络工程师 / Go 研发 / 高级运维',
  readMinutes: 10,
  keywords: [
    'tls-crypt-v2',
    'CRL',
    'CCD',
    'Noise_IKpsk2',
    'IPv6 派生',
    'PQ-PSK',
    'WG-over-TLS',
    'WSTunnel',
    'XFRM',
    'RFC 1035',
    'net-metrics',
  ],
  headings: [
    {
      id: 'ovpn-internals',
      title: '1. OpenVPN 2.6：CCD 强绑定、CRL 吊销与 tls-crypt-v2',
      level: 2,
    },
    { id: 'wg-internals', title: '2. WireGuard：确定性 IPv6、PQ-PSK 与 WSS 443 封装', level: 2 },
    {
      id: 'ipsec-internals',
      title: '3. 原生 IPsec / IKEv2：strongSwan swanctl 与 XFRM 接口',
      level: 2,
    },
    { id: 'dns-internals', title: '4. 纯 Go RFC 1035 私有 DNS 权限感知过滤原理', level: 2 },
    {
      id: 'telemetry-internals',
      title: '5. 容器部署跨 namespace 网关侧 /net-metrics 遥测',
      level: 2,
    },
  ],
  render: () => (
    <>
      <WikiSection id="ovpn-internals" title="1. OpenVPN 2.6：CCD 强绑定、CRL 吊销与 tls-crypt-v2">
        <ul>
          <li>
            <strong>静态 CCD 隧道地址绑定</strong>：OpenVPN 服务端启用{' '}
            <WikiCode>server ... nopool</WikiCode>，网关为每台设备在 CCD 目录生成专属配置（
            <WikiCode>ifconfig-push</WikiCode> 与可选 <WikiCode>ifconfig-ipv6-push</WikiCode>
            ），确保同一设备每次重连都获得完全一致的隧道 IP，与防火墙策略精确对齐。
          </li>
          <li>
            <strong>全历史序列号 CRL 吊销</strong>：客户端证书有效期 365 天（剩余 &lt;30
            天提示自动续签）；一旦吊销设备，网关会将该设备当前及所有尚未过期的历史证书序列号一并写入{' '}
            <WikiCode>crl.pem</WikiCode> 并即时刷新，杜绝用户拿旧 <WikiCode>.ovpn</WikiCode>{' '}
            文件重新拨入。
          </li>
          <li>
            <strong>
              纯 Go 签发 <WikiCode>tls-crypt-v2</WikiCode>
            </strong>
            ：服务端持有 2048-bit Server Key，为每台客户端设备生成独立封装的 Client Key
            与元数据；任何未携带合法密钥的公网扫描包在 TLS 握手之前即被 OpenVPN 静默丢弃。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="wg-internals" title="2. WireGuard：确定性 IPv6、PQ-PSK 与 WSS 443 封装">
        <ul>
          <li>
            <strong>无连接握手语义</strong>：WireGuard 基于 UDP 与 Noise_IKpsk2
            协议，本质上是无状态连接——管理端展示的「最近握手时间（LastHandshake）」与收发字节属于活跃观测窗口，不等同于
            OpenVPN 的 TCP/状态长连接。
          </li>
          <li>
            <strong>确定性 IPv6 地址派生</strong>：配置可选 IPv6 隧道池（<WikiCode>/48</WikiCode>–
            <WikiCode>/96</WikiCode>）后，系统直接复用设备已分配的 IPv4 主机偏移量{' '}
            <WikiCode>offset</WikiCode> 计算 <WikiCode>TunnelIPv6 = baseV6 + offset</WikiCode>
            ，天然无冲突且无需额外地址表迁移。
          </li>
          <li>
            <strong>Per-Peer 抗量子 PQ-PSK</strong>：每个 Peer 独立生成 256-bit 随机数作为{' '}
            <WikiCode>PresharedKey</WikiCode>，仅保存在网关 <WikiCode>0600</WikiCode>{' '}
            受限文件中（不落业务数据库）；一键轮换时原子递增 <WikiCode>PSKGeneration</WikiCode>{' '}
            并刷新内核 Peer 密钥。
          </li>
          <li>
            <strong>WG-over-TLS（WSS 443 抗封锁）</strong>：客户端运行{' '}
            <WikiCode>openvpn-sync tunnel</WikiCode> 在本机监听 UDP{' '}
            <WikiCode>127.0.0.1:51820</WikiCode>，将 WireGuard UDP 报文封装为标准 TLS WebSocket
            二进制帧发往网关 <WikiCode>https://vpn.example.com/wg-tunnel</WikiCode>
            ，网关解包后转交本机内核 <WikiCode>wg-vpn</WikiCode>，完美穿越封锁 UDP
            的企业/酒店防火墙。
          </li>
        </ul>
      </WikiSection>

      <WikiSection
        id="ipsec-internals"
        title="3. 原生 IPsec / IKEv2：strongSwan swanctl 与 XFRM 接口"
      >
        <ul>
          <li>
            <strong>XFRM 虚拟接口抽象</strong>：网关通过{' '}
            <WikiCode>ip link add xfrm-vpn type xfrm if_id 42</WikiCode> 创建专用路由型三层接口，使
            IPsec 流量像普通网卡一样进入 Linux 路由表与{' '}
            <WikiCode>table inet openvpn_management</WikiCode> 防火墙链。
          </li>
          <li>
            <strong>
              <WikiCode>install_routes = no</WikiCode> 防路由接管
            </strong>
            ：在 <WikiCode>/etc/strongswan.d/z-openvpn-management.conf</WikiCode> 中显式关闭
            strongSwan 自动写路由，由网关统一编排路由与分流，确保与 OpenVPN/WireGuard
            零冲突并共享同一撤权引擎。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="dns-internals" title="4. 纯 Go RFC 1035 私有 DNS 权限感知过滤原理">
        <p>
          网关内置轻量 RFC 1035 DNS 服务端监听在隧道接口的 <WikiCode>53/udp</WikiCode> 与{' '}
          <WikiCode>53/tcp</WikiCode>：
        </p>
        <ol>
          <li>
            收到 DNS Query 后，提取源隧道 IP（如 <WikiCode>10.68.0.21</WikiCode>）与查询域名{' '}
            <WikiCode>QName</WikiCode>。
          </li>
          <li>
            判断 <WikiCode>QName</WikiCode> 是否命中配置的受控私有域名后缀（如{' '}
            <WikiCode>corp.internal</WikiCode>）。
          </li>
          <li>
            若命中私有后缀且开启「权限感知过滤」，立即查询当前策略快照中该源 IP 获授的 FQDN 集合：
            <strong>
              未授权直接返回 <WikiCode>NXDOMAIN</WikiCode>
            </strong>
            （完全隐藏内网真实 IP 与拓扑），已授权则转发至上游内网 DNS 解析并按时间桶聚合写入{' '}
            <WikiCode>dns_query_logs</WikiCode>。
          </li>
        </ol>
      </WikiSection>

      <WikiSection
        id="telemetry-internals"
        title="5. 容器部署跨 namespace 网关侧 /net-metrics 遥测"
      >
        <p>
          在 Docker Compose / Kubernetes 分离容器部署中，<WikiCode>openvpn-admin</WikiCode>{' '}
          运行在独立的 bridge 网络命名空间中，直接读本机只能看到单个 <WikiCode>eth0</WikiCode>：
        </p>
        <ul>
          <li>
            <WikiCode>openvpn-gateway</WikiCode> 启动独立轻量循环（5
            秒间隔）仅采样网关所在网络命名空间的接口列表及 <WikiCode>/proc/net/dev</WikiCode>{' '}
            速率/峰值，经 <WikiCode>gateway.sock</WikiCode> 暴露只读{' '}
            <WikiCode>GET /net-metrics</WikiCode>。
          </li>
          <li>
            <WikiCode>openvpn-admin</WikiCode> 通过环境变量与内核文件自动探测运行模式（Kubernetes /
            Docker / Podman / systemd / 二进制）；仅在容器模式且调用者拥有诊断或发布权限时，以 2
            秒超时读取网关侧网络数据叠加至概览页（前端显示蓝色 <WikiCode>网关侧</WikiCode>{' '}
            标签），原生宿主机部署零额外 Socket RPC 开销。
          </li>
        </ul>
      </WikiSection>
    </>
  ),
}

export const mappingCryptoArticle: WikiArticle = {
  slug: 'mapping-crypto',
  category: '技术原理',
  navTitle: '地址映射与安全加密',
  title: '重叠网段地址映射与全链路密码学架构',
  summary:
    '逐跳追踪 WireGuard 重叠网段独立 ip netns 地址映射的数据包变换过程，并完整梳理平台的 AES-256-GCM 静态加密、Argon2id 灾备加密与三套彻底隔离的 PKI 信任体系。',
  audience: '安全架构师 / 网络工程师',
  readMinutes: 8,
  keywords: [
    '地址映射',
    'netns',
    'NETMAP',
    'veth',
    '端口预约',
    'AES-256-GCM',
    'Argon2id',
    'PKI',
    'mTLS',
    'Passkeys',
    'WebAuthn',
  ],
  headings: [
    { id: 'overlap-flow', title: '1. 重叠网段地址映射内核架构与逐跳地址变化', level: 2 },
    { id: 'port-reservation', title: '2. 映射端口事务预约与安全回收机制', level: 2 },
    { id: 'crypto-matrix', title: '3. 全系统密码学原语与密钥隔离矩阵', level: 2 },
    { id: 'three-pki', title: '4. 三套彻底隔离的 PKI 信任根', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="overlap-flow" title="1. 重叠网段地址映射内核架构与逐跳地址变化">
        <p>
          当多个远端机房都使用相同私网（如 <WikiCode>192.168.1.0/24</WikiCode>
          ）时，主网关为每个映射节点创建独立的 Linux Network Namespace（
          <WikiCode>ip netns</WikiCode>）、一对 <WikiCode>veth</WikiCode> 虚拟网卡与独立的 WireGuard
          监听端口，在不改动任何远端客户内网的前提下实现无冲突并发访问：
        </p>
        <OverlapNetnsSvg />
        <WikiTable
          columns={['数据包位置', '源 IP（Src）', '目的 IP（Dst）', '发生的内核操作']}
          rows={[
            [
              '1. 运维终端发出',
              <WikiCode key="s1">10.68.0.21</WikiCode>,
              <WikiCode key="d1">172.22.101.50:502</WikiCode>,
              '按客户端 AllowedIPs 送入主 wg-vpn 隧道',
            ],
            [
              '2. 主网关 root netns',
              <WikiCode key="s2">10.68.0.21</WikiCode>,
              <WikiCode key="d2">172.22.101.50:502</WikiCode>,
              'table inet openvpn_management 授权放行，按路由送入 veth-site-a',
            ],
            [
              '3. 进入 netns-site-a',
              <WikiCode key="s3">10.68.0.21 → 映射源</WikiCode>,
              <WikiCode key="d3">172.22.101.50 → 192.168.1.50</WikiCode>,
              '执行 1:1 前缀映射（DNAT/NETMAP）并加密发往客户 A（UDP :52001）',
            ],
            [
              '4. 客户 A 节点解包',
              '映射/SNAT 源',
              <WikiCode key="d4">192.168.1.50:502</WikiCode>,
              '直接送达客户机房真实工控机；回包沿原路自动逆向映射回 172.22.101.50',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="port-reservation" title="2. 映射端口事务预约与安全回收机制">
        <ul>
          <li>
            <strong>数据库事务唯一预约</strong>
            ：创建映射节点时，控制面在仓储事务中从管理员配置的端口范围（默认{' '}
            <WikiCode>52000–52199</WikiCode>）原子分配并锁定唯一 UDP
            端口，且节点地址与端口预约独立于 WireGuard 密钥轮换。
          </li>
          <li>
            <strong>清理确认前绝不释放</strong>：删除或关闭映射节点时，必须等待网关实际销毁对应的{' '}
            <WikiCode>netns</WikiCode>、释放监听 socket
            并返回清理确认后，控制面才会将端口放回可用池，杜绝新旧节点端口抢占或残留串流。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="crypto-matrix" title="3. 全系统密码学原语与密钥隔离矩阵">
        <WikiTable
          columns={['保护对象', '密码学原语 / 实现', '密钥来源与存储边界']}
          rows={[
            ['本地用户密码', 'bcrypt（标准自适应工作因子）', '仅存加盐哈希，登录校验常数时间比对'],
            [
              'Web 登录会话 & API/SCIM/CLI 令牌',
              '高熵随机令牌 + SHA-256 摘要落库',
              '明文仅在签发时返回一次，数据库永不存明文令牌',
            ],
            [
              '2FA / OIDC / 目录密钥 / S3 Secret / mTLS CA 私钥',
              'AES-256-GCM 认证加密（SecretBox）',
              '外部主密钥文件（secrets/encryption-key，>=16B），不入库、不入 Git',
            ],
            [
              '加密灾备归档（.ovpnbackup）',
              'Argon2id 密钥派生 + AES-256-GCM + SHA-256 清单',
              '管理员独立恢复口令（与运行主密钥分离），支持离线独立校验恢复',
            ],
            [
              'WebAuthn Passkeys（FIDO2）',
              '纯 Go 校验 ES256 / RS256 / EdDSA 公钥凭证',
              '挑战随机数防重放 + SignCount 克隆检测',
            ],
            [
              'OIDC 单点登录',
              'Authorization Code + PKCE (S256) + JWKS RS256/ES256',
              '严格校验 iss / aud / exp / nonce / email_verified',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="three-pki" title="4. 三套彻底隔离的 PKI 信任根">
        <WikiCallout tone="danger" title="严禁混用三套证书体系">
          <ul>
            <li>
              <strong>① 门户与管理端 HTTPS 证书</strong>：对外面向浏览器与{' '}
              <WikiCode>openvpn-sync</WikiCode> 的公共/企业 CA 证书（<WikiCode>tls.crt</WikiCode> /{' '}
              <WikiCode>tls.key</WikiCode>），到期续签不影响任何 VPN 客户端。
            </li>
            <li>
              <strong>② OpenVPN 数据面 CA 与设备证书</strong>：由网关在{' '}
              <WikiCode>/var/lib/openvpn-management</WikiCode> 自动初始化和维护（含 CRL），仅用于
              VPN 客户端隧道身份认证。
            </li>
            <li>
              <strong>③ 多网关集群管理平面 mTLS CA</strong>：专用于控制面与远程边缘网关（
              <WikiCode>:9443</WikiCode>）双向 TLS 1.3 认证，私钥经 AES-256-GCM 加密存库，绝不与
              OpenVPN 用户 CA 混用，彻底阻断用户凭证冒充管理节点的可能性。
            </li>
          </ul>
        </WikiCallout>
      </WikiSection>
    </>
  ),
}
