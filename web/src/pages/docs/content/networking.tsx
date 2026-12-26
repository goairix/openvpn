import {
  WikiCallout,
  WikiCode,
  WikiCodeBlock,
  WikiFigure,
  WikiSection,
  WikiTable,
} from '@/pages/docs/components'
import { ZtnaFlowSvg } from '@/pages/docs/diagrams'
import type { WikiArticle } from '@/pages/docs/types'

export const protocolsArticle: WikiArticle = {
  slug: 'protocols',
  category: '运维与操作',
  navTitle: '协议与网络配置',
  title: '三协议配置操作指南（OpenVPN / WireGuard / 原生 IPsec）',
  summary:
    '从管理端配置到终端实际接入全链路讲透：OpenVPN 2.6、WireGuard（PQ-PSK、WG-over-TLS 443 客户端实操、Split DNS）与原生 IPsec / IKEv2（macOS / iOS / Windows 导入与证书信任）。',
  audience: '平台管理员 / 网络运维 / 终端支持',
  readMinutes: 11,
  keywords: [
    'OpenVPN',
    'WireGuard',
    'IPsec',
    'IKEv2',
    'tls-crypt-v2',
    'PQ-PSK',
    'WSTunnel',
    'Endpoint',
    'Split DNS',
    'mobileconfig',
    'PowerShell',
  ],
  headings: [
    { id: 'compare', title: '1. 三协议能力与场景选型对比', level: 2 },
    { id: 'openvpn-ops', title: '2. OpenVPN、QoS 与多接入点配置', level: 2 },
    {
      id: 'wireguard-ops',
      title: '3. WireGuard 双栈、PQ-PSK 与 WG-over-TLS 443 端到端实操',
      level: 2,
    },
    { id: 'ipsec-client-ops', title: '4. 原生 IPsec / IKEv2 管理端配置与各端导入步骤', level: 2 },
    { id: 'split-dns-matrix', title: '5. 受控内网 Split DNS 各端行为对照', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="compare" title="1. 三协议能力与场景选型对比">
        <p>
          三种协议共用同一套账号、部门/目录组、资源授权、TTL、条件访问与 Step-Up
          规则，可根据员工终端与网络环境并行启用：
        </p>
        <WikiTable
          columns={['维度', 'OpenVPN 2.6', 'WireGuard', '原生 IPsec / IKEv2']}
          rows={[
            [
              '数据面接口',
              <WikiCode key="tun">tun-vpn</WikiCode>,
              <WikiCode key="wg">wg-vpn / netns</WikiCode>,
              <WikiCode key="xfrm">xfrm-vpn</WikiCode>,
            ],
            [
              '默认端口',
              'UDP 1194（支持多 remote 回退 TCP 443）',
              'UDP 51820（支持 WSS 443 封装）',
              'UDP 500 + UDP 4500',
            ],
            [
              '客户端形态',
              'OpenVPN Connect / GUI',
              'WireGuard 官方客户端（支持扫码）',
              'macOS / iOS / Windows 系统原生内置，免装第三方软件',
            ],
            [
              '典型优势',
              '兼容性最广，支持 TCP 443 回退与 tls-crypt-v2',
              '最高吞吐、零握手漫游、抗量子 PQ-PSK、支持重叠网段映射',
              '政企严控终端零装机，导入 .mobileconfig 或执行 .ps1 即连',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="openvpn-ops" title="2. OpenVPN、QoS 与多接入点配置">
        <p>
          进入管理端 <strong>「网络配置 → VPN配置」</strong>，通过三个标签页分别管理 OpenVPN
          协议设置、全局/按用户带宽限速（QoS）以及原生 IPsec / IKEv2 网关：
        </p>
        <WikiFigure
          src="/docs-images/vpn-settings.jpg"
          alt="VPN配置界面"
          caption="图 1：「VPN配置」界面——支持 OpenVPN 连接与多备用接入点回退、带宽限速 (QoS) 与原生 IPsec / IKEv2 三标签页管理"
        />
        <ol>
          <li>
            <strong>连接设置</strong>：填写纯公网域名或 IPv4（例如{' '}
            <WikiCode>vpn.example.com</WikiCode>，切勿套 HTTP CDN），监听协议与端口须与 Docker{' '}
            <WikiCode>.env</WikiCode> 及云安全组保持三处一致；建议添加至少 1 条{' '}
            <WikiCode>TCP :443</WikiCode> 备用接入点应对封锁 UDP 的网络。
          </li>
          <li>
            <strong>地址路由与转发模式</strong>：推送需要经 VPN 访问的内网
            CIDR（个人配置不接管默认路由）；Docker 部署或未配自定义回程路由的云 VPC 务必选择{' '}
            <strong>NAT（MASQUERADE）</strong>。
          </li>
          <li>
            <strong>安全会话与预览发布</strong>：推荐开启 <WikiCode>tls-crypt-v2</WikiCode>{' '}
            抗扫描保护；每次变更先点「预览变更」核对差异与客户端重下影响，再确认发布（若启动失败网关会自动回滚至上一可用版本）。
          </li>
        </ol>
      </WikiSection>

      <WikiSection
        id="wireguard-ops"
        title="3. WireGuard 双栈、PQ-PSK 与 WG-over-TLS 443 端到端实操"
      >
        <p>
          进入 <strong>「网络配置 → WireGuard配置」</strong>，启用后即可与 OpenVPN 并行服务：
        </p>
        <WikiFigure
          src="/docs-images/wireguard-settings.jpg"
          alt="WireGuard配置界面"
          caption="图 2：「WireGuard配置」界面——支持 IPv4/IPv6 双栈隧道池、映射端口范围、Per-Peer 抗量子 PQ-PSK 轮换与 WG-over-TLS 443 封装"
        />
        <ul>
          <li>
            <strong>隧道地址池</strong>：IPv4（如 <WikiCode>10.68.0.0/24</WikiCode>）与可选 IPv6（如{' '}
            <WikiCode>fd00:68::/64</WikiCode>）须与 OpenVPN、宿主机及业务内网完全错开。
          </li>
          <li>
            <strong>抗量子预共享密钥（PQ-PSK）</strong>：开启后自动为每台设备生成独立 256-bit
            PresharedKey，可随时点击「一键轮换全量 PSK」刷新代次；轮换后客户端需重新下载配置或执行{' '}
            <WikiCode>openvpn-sync sync</WikiCode>。
          </li>
        </ul>

        <WikiCallout
          tone="info"
          title="WG-over-TLS（WSS 443）客户端完整 3 步实操（不是直接连 WireGuard！）"
        >
          <p>
            管理端开启 WG-over-TLS 443 后，原生 WireGuard 客户端本身不懂 WebSocket——在封锁 UDP 51820
            的网络中，客户端必须配合 <WikiCode>openvpn-sync tunnel</WikiCode> 做本地中继：
          </p>
        </WikiCallout>
        <WikiCodeBlock
          title="终端通过 WG-over-TLS 443 穿透 UDP 封锁的 3 步操作"
          lang="bash"
          code={`# 步骤 1：在终端启动本地 UDP -> WSS 443 抗封锁中继（自动发现或显式指定 -remote）
openvpn-sync tunnel \\
  -remote wss://vpn.example.com:443/wg-tunnel \\
  -listen 127.0.0.1:51820
# 成功后会提示：Point your WireGuard client Endpoint to 127.0.0.1:51820

# 步骤 2：编辑从个人门户下载的 WireGuard .conf，仅将 [Peer] 中的 Endpoint 改为本机中继地址：
#   原配置：Endpoint = vpn.example.com:51820
#   修改为：Endpoint = 127.0.0.1:51820

# 步骤 3：在 WireGuard 官方客户端激活该隧道，所有流量即经标准 HTTPS 443 加密穿透！`}
        />
      </WikiSection>

      <WikiSection id="ipsec-client-ops" title="4. 原生 IPsec / IKEv2 管理端配置与各端导入步骤">
        <p>
          <strong>管理端步骤</strong>：在「VPN配置 → 原生 IPsec /
          IKEv2」开启开关，填写公网主机名、独立隧道池（如 <WikiCode>10.72.0.0/24</WikiCode>）、XFRM
          接口名（默认 <WikiCode>xfrm-vpn</WikiCode>）并保存发布；确认宿主机/安全组已放行{' '}
          <WikiCode>UDP 500</WikiCode> 与 <WikiCode>UDP 4500</WikiCode> 且内核已加载{' '}
          <WikiCode>xfrm_interface</WikiCode>。
        </p>
        <p>
          <strong>对端（用户电脑 / 手机）导入与信任步骤</strong>：用户登录个人门户（
          <WikiCode>/</WikiCode>）在最下方「系统原生 IPsec / IKEv2」卡片导出对应脚本或描述文件：
        </p>
        <WikiTable
          columns={['终端系统', '导出文件', '对端安装与证书信任完整步骤']}
          rows={[
            [
              <strong>macOS</strong>,
              <WikiCode key="mac">.mobileconfig</WikiCode>,
              '1) 双击下载的 .mobileconfig；2) 打开「系统设置 → 通用 → 描述文件」点击安装（会自动安装内嵌 Enterprise VPN IKEv2 Root CA 与分流 VPN 配置）；3) 到「系统设置 → VPN」打开开关连接。',
            ],
            [
              <strong>iOS / iPadOS</strong>,
              <WikiCode key="ios">.mobileconfig</WikiCode>,
              '1) 用 Safari 下载描述文件并允许；2) 进入「设置 → 已下载描述文件」完成安装；3) 关键步骤：进入「设置 → 通用 → 关于本机 → 证书信任设置」，打开 Enterprise VPN IKEv2 Root CA 的完全信任开关；4) 在「设置 → VPN」连接。',
            ],
            [
              <strong>Windows 10 / 11</strong>,
              <WikiCode key="win">.ps1</WikiCode>,
              '1) 右键「以管理员身份运行」PowerShell；2) 执行脚本（自动导入根 CA 至 LocalMachine\\Root、创建名为 Enterprise-IKEv2-VPN 的分流连接并写入 GCMAES256+ECP384 参数及全部授权路由）；3) 在系统右下角网络 → VPN 中点击连接。',
            ],
          ]}
        />
        <WikiCodeBlock
          title="Windows 10/11 管理员 PowerShell 导入命令"
          lang="powershell"
          code={`# 在管理员权限 PowerShell 中运行个人门户导出的脚本：
Set-ExecutionPolicy Bypass -Scope Process -Force
.\\vpn-ikev2-li.ran.ps1

# 如需核对已创建的 IKEv2 连接与分流路由：
Get-VpnConnection -Name "Enterprise-IKEv2-VPN"`}
        />
      </WikiSection>

      <WikiSection id="split-dns-matrix" title="5. 受控内网 Split DNS 各端行为对照">
        <p>
          WireGuard 支持成对配置 1–3 个内网 DNS IPv4 与 1–16 个私有域名后缀，仅对已获得对应 DNS
          服务器访问授权（全端口或 <WikiCode>udp:53</WikiCode>）且用户在个人门户主动勾选时才写入{' '}
          <WikiCode>DNS = ...</WikiCode> 行（默认关闭）：
        </p>
        <WikiTable
          columns={['客户端平台', 'WireGuard Split DNS 行为', '使用建议']}
          rows={[
            [
              'macOS / iOS 官方客户端',
              '非全局 AllowedIPs 下原生将域名后缀映射为系统 matchDomains，仅私有后缀走内网 DNS，公网解析不受影响',
              '推荐勾选开启，体验最佳',
            ],
            [
              'Windows / Android / Linux resolvconf',
              '客户端通常将 DNS 服务器作为全局 DNS 并在接口应用搜索域，开启后可能接管公网解析',
              '默认保持关闭，仅确认内网 DNS 支持公网递归时再按需勾选',
            ],
          ]}
        />
      </WikiSection>
    </>
  ),
}

export const nodesRoutingArticle: WikiArticle = {
  slug: 'nodes-routing',
  category: '运维与操作',
  navTitle: '接入节点与路由',
  title: '接入节点、对端机器配网、Exit Node 与站点互联操作指南',
  summary:
    '不仅讲平台怎么配，更手把手讲透远端接入节点机器（Linux / Windows / 路由器）下载配置后如何启动、配转发与回程路由，以及 Exit Node 在客户端怎么生效。',
  audience: '网络管理员 / 现场实施工程师',
  readMinutes: 10,
  keywords: [
    '接入节点',
    '对端配置',
    'wg-quick',
    'SNAT',
    '回程路由',
    'Windows 节点',
    'OpenWrt',
    'Site HA',
    'Exit Node',
    'Site-to-Site',
  ],
  headings: [
    { id: 'node-overview', title: '1. 接入节点管理与 Site HA 高可用组', level: 2 },
    { id: 'three-modes', title: '2. 三种接入模式对比', level: 2 },
    {
      id: 'peer-linux',
      title: '3. 对端部署：Linux 接入节点（WireGuard / OpenVPN + 回程）',
      level: 2,
    },
    {
      id: 'peer-win-router',
      title: '4. 对端部署：Windows Server 与软路由（OpenWrt / iKuai）',
      level: 2,
    },
    { id: 'exit-s2s', title: '5. 受控 Exit Node（客户端启用）与 Site-to-Site 站点互联', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="node-overview" title="1. 接入节点管理与 Site HA 高可用组">
        <WikiCallout tone="danger" title="严禁把当前公网网关直连网段建为接入节点">
          <p>
            只有当目标内网位于
            <strong>与当前公网 VPN 网关隔离的远端机房、办公室或另一隔离 VPC</strong>
            时，才需要创建「接入节点」。若目标机与本 VPN 服务器在同一 VPC /
            局域网内，请在创建资源时保持默认「公网网关（直接可达）」。
          </p>
        </WikiCallout>
        <WikiCallout tone="info" title="区分「接入节点」与「网关集群」">
          <p>
            <strong>接入节点</strong>用于把<strong>无公网 IP 的内网</strong>（如家庭 PVE
            LXC、办公机房路由器）作为客户端主动连上云端网关；而「集群与灾备 →{' '}
            <strong>网关集群</strong>」用于由 1 个主控后台统一管多台
            <strong>有公网 IP 的 VPN 网关服务器</strong>（多地域接入/高可用），详细区别见
            「集群监控与灾备」。
          </p>
        </WikiCallout>
        <WikiFigure
          src="/docs-images/access-nodes.jpg"
          alt="接入节点与 Site HA 界面"
          caption="图 3：「接入节点」界面——统一管理 Site HA 高可用组、WireGuard/OpenVPN 节点、重叠网段映射端口与站点互联标签页"
        />
        <p>
          同一远端机房部署多台同协议节点并填写相同 <WikiCode>HAGroupID</WikiCode>{' '}
          与不同优先级（数值越小越优先）时，系统自动组建 <strong>Site HA 高可用组</strong>：正常仅
          Active 节点路由生效，主节点失联超过阈值（默认 15 秒）自动切换至健康备节点。
        </p>
      </WikiSection>

      <WikiSection id="three-modes" title="2. 三种接入模式对比">
        <WikiTable
          columns={['模式', '支持协议', '远端节点侧必须完成的动作', '适用场景']}
          rows={[
            [
              <strong>内网资源访问（LAN）</strong>,
              'OpenVPN / WireGuard',
              '导入节点配置并启动隧道 → 开启内核 IPv4 转发 → 配置远端内网回程路由或出接口 SNAT',
              '穿透远端分支机构/机房整个私网段（非重叠）',
            ],
            [
              <strong>隧道地址访问（/32）</strong>,
              '仅 WireGuard',
              '导入节点配置并启动隧道即可，无需开启转发、无需改路由器',
              '仅访问节点本机（单台数据库、跳板机、监控探针）',
            ],
            [
              <strong>地址映射（Mapping）</strong>,
              '仅 WireGuard',
              '与 LAN 模式一致；管理端指定全局唯一映射网段并放行 UDP 52000–52199',
              '多个客户/分支机构均使用相同内网段（如 192.168.1.0/24）',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection
        id="peer-linux"
        title="3. 对端部署：Linux 接入节点（WireGuard / OpenVPN + 回程）"
      >
        <p>
          在管理端添加节点并点击「下载配置」后，登录<strong>远端内网的 Linux 接入机</strong>
          按协议二选一执行：
        </p>
        <WikiCodeBlock
          title="对端 Linux 安装并常驻 WireGuard 接入节点"
          lang="bash"
          code={`# 1. 安装 wireguard-tools 并放置下载的节点配置（权限必须 0600）
apt-get update && apt-get install -y wireguard-tools iproute2 nftables
install -m 0600 ./site-hq.conf /etc/wireguard/wg-node.conf

# 2. 启动并设置开机自启
systemctl enable --now wg-quick@wg-node
wg show wg-node   # 确认出现 latest handshake 且 transfer 有收发字节`}
        />
        <WikiCodeBlock
          title="对端 Linux 安装并常驻 OpenVPN 接入节点"
          lang="bash"
          code={`apt-get update && apt-get install -y openvpn nftables
install -m 0600 ./site-branch.ovpn /etc/openvpn/client/site-branch.conf
systemctl enable --now openvpn-client@site-branch
systemctl status openvpn-client@site-branch --no-pager`}
        />
        <p>
          如果是 <strong>LAN 内网资源访问模式</strong>
          （需要经由这台节点访问同机房其他服务器），还必须在对端开启 IP
          转发并二选一解决「回程路由」：
        </p>
        <WikiCodeBlock
          title="对端开启转发 + 两种回程方案二选一（推荐方案 A，免改机房核心路由器）"
          lang="bash"
          code={`# 必做：开启对端 Linux 内核转发
cat > /etc/sysctl.d/99-vpn-node.conf <<'EOF'
net.ipv4.ip_forward=1
EOF
sysctl -p /etc/sysctl.d/99-vpn-node.conf

# 【方案 A：节点出接口做 SNAT / MASQUERADE（最简单，无需改机房路由器）】
# 将 eth0 替换为节点连接本地内网的实际网卡名（用 ip route get 192.168.1.1 查看）
nft add table ip vpn_node_nat
nft add chain ip vpn_node_nat postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'
nft add rule ip vpn_node_nat postrouting oifname "eth0" ip saddr { 10.8.0.0/24, 10.68.0.0/24 } masquerade

# 【方案 B：不配 SNAT，改机房核心路由器静态路由（保留真实 VPN 客户端隧道 IP）】
# 在机房核心路由器添加静态路由：
#   目的网段 10.8.0.0/24  下一跳 -> 本接入节点内网 IP（如 10.10.0.5）
#   目的网段 10.68.0.0/24 下一跳 -> 本接入节点内网 IP（如 10.10.0.5）`}
        />
      </WikiSection>

      <WikiSection
        id="peer-win-router"
        title="4. 对端部署：Windows Server 与软路由（OpenWrt / iKuai）"
      >
        <ul>
          <li>
            <strong>Windows Server 接入节点</strong>：在「接入节点」点击该节点的「更多 → Windows
            安装引导」，下载专用引导包，以管理员 PowerShell 运行安装脚本（自动配置 OpenVPN
            系统服务及可选的 RRAS / NAT 转发），并在 Windows 防火墙放行来自 VPN 隧道网段的入站访问。
          </li>
          <li>
            <strong>OpenWrt / 爱快（iKuai）等软路由</strong>：无需额外再放一台 Linux
            主机——直接用下载的 WireGuard <WikiCode>.conf</WikiCode> 中的{' '}
            <WikiCode>PrivateKey</WikiCode>、<WikiCode>Address</WikiCode>、
            <WikiCode>PublicKey</WikiCode>、<WikiCode>PresharedKey</WikiCode>、
            <WikiCode>Endpoint</WikiCode>、<WikiCode>AllowedIPs</WikiCode> 与{' '}
            <WikiCode>PersistentKeepalive = 25</WikiCode> 在路由器界面新建 WireGuard
            客户端接口，并在路由器防火墙允许 <WikiCode>wg 接口 → lan 区域</WikiCode>{' '}
            转发（勾选伪装/Masquerade 即可免改局域网内其他终端路由）。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="exit-s2s" title="5. 受控 Exit Node（客户端启用）与 Site-to-Site 站点互联">
        <ul>
          <li>
            <strong>受控 Exit Node 端到端用法</strong>：
            <ol>
              <li>
                管理员在「安全与告警 → 出口节点 (Exit
                Node)」开启并把对应用户/部门/目录组加入白名单。
              </li>
              <li>
                <strong>对端（用户客户端）启用全局出口</strong>
                ：默认个人配置出于最小路由原则不接管默认路由；获授权用户如需走网关固定公网出口，在客户端将
                WireGuard 的 <WikiCode>AllowedIPs</WikiCode> 改为 <WikiCode>0.0.0.0/0</WikiCode>
                （开启 IPv6 出口时改为 <WikiCode>0.0.0.0/0, ::/0</WikiCode>），或在 OpenVPN
                配置中追加 <WikiCode>redirect-gateway def1</WikiCode>。
              </li>
              <li>
                <strong>验收</strong>：执行 <WikiCode>curl https://ifconfig.me</WikiCode> 应返回 VPN
                网关公网 IP；同时测试访问一个未授权的内网私网地址（如 <WikiCode>10.x.x.x</WikiCode>
                ），应依然被网关 <WikiCode>nftables</WikiCode> 严格丢弃。
              </li>
            </ol>
          </li>
          <li>
            <strong>受控站点互联（Site-to-Site）</strong>：在「接入节点 → 站点互联策略
            (Site-to-Site)」显式添加源节点、目的节点与允许的 L4 端口（如{' '}
            <WikiCode>tcp:5432</WikiCode>）。<strong>对端（源节点所在机房的客户端主机）</strong>
            只需把目标节点网段（如 <WikiCode>10.10.20.0/24</WikiCode>
            ）路由指向本机房接入节点即可跨隧道互通；若源节点启用了方案 A 的
            SNAT，目标机房无需额外配置任何路由。
          </li>
        </ul>
      </WikiSection>
    </>
  ),
}

export const dnsZtnaArticle: WikiArticle = {
  slug: 'dns-ztna',
  category: '运维与操作',
  navTitle: '私有 DNS 与 ZTNA',
  title: '网关私有 DNS 代理与无客户端 ZTNA（含对端应用完整配置）',
  summary:
    '彻底讲清楚 ZTNA 应用的独立子域名与子路径两种模式选型、对端应用配置、免费 Let’s Encrypt 泛域名 TLS 证书（acme.sh + DNS-01）部署与自动续签，以及网关私有 DNS 代理配置。',
  audience: '管理员 / 应用运维 / 安全工程师',
  readMinutes: 13,
  keywords: [
    'ZTNA 对端配置',
    'StripPrefix',
    'X-ZTNA-User',
    'X-ZTNA-User-ID',
    'PublicHost',
    '独立子域名',
    '子路径重写',
    'Let’s Encrypt',
    'acme.sh',
    '泛域名证书',
    'Grafana',
    'GitLab',
    'Proxmox',
    'Next.js',
    'WebSocket',
    '私有 DNS',
    'dig',
  ],
  headings: [
    { id: 'ztna-flow', title: '1. ZTNA 工作原理与网络可达前提', level: 2 },
    { id: 'ztna-admin-add', title: '2. 管理端添加 ZTNA 应用（关键字段详解）', level: 2 },
    {
      id: 'ztna-downstream',
      title: '3. 核心：对端应用与访问模式选型（独立子域名 vs 子路径）',
      level: 2,
    },
    {
      id: 'ztna-examples',
      title: '4. 常见内网应用对端配置实战（Grafana / GitLab / Proxmox / Next.js / 自研）',
      level: 2,
    },
    {
      id: 'ztna-wildcard-tls',
      title: '5. 免费 Let’s Encrypt 泛域名 TLS 证书部署与自动续签（acme.sh）',
      level: 2,
    },
    { id: 'dns-proxy-e2e', title: '6. 网关私有 DNS 代理：管理端 + 客户端完整配置与验收', level: 2 },
    { id: 'fqdn-ops', title: '7. 动态 FQDN 域名资源与优雅保留期', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="ztna-flow" title="1. ZTNA 工作原理与网络可达前提">
        <p>
          无客户端 ZTNA 代理运行在{' '}
          <strong>
            <WikiCode>openvpn-admin</WikiCode> 进程内
          </strong>
          ，对外暴露同源路径 <WikiCode>https://你的域名/ztna/&lt;app-id&gt;/</WikiCode>，并在后端由{' '}
          <WikiCode>openvpn-admin</WikiCode> 直接发起 TCP/HTTP/WebSocket 请求连接内网目标。
        </p>
        <ZtnaFlowSvg />
        <WikiCallout tone="warning" title="上线前先确认一条硬性网络前提">
          <p>
            ZTNA 反向代理是由{' '}
            <strong>
              <WikiCode>openvpn-admin</WikiCode> 所在宿主机/容器
            </strong>{' '}
            主动连接 <WikiCode>UpstreamURL</WikiCode> 的：
          </p>
          <ul>
            <li>
              <strong>
                先保证 <WikiCode>openvpn-admin</WikiCode> 网络可达该后端
              </strong>
              （可在 admin 宿主机或容器里测试 TCP 连通性）；
            </li>
            <li>
              出于反 SSRF 安全限制，后端目标
              <strong>
                禁止解析到环回地址（<WikiCode>127.0.0.1 / ::1</WikiCode>）或云元数据地址（
                <WikiCode>169.254.169.254</WikiCode>）
              </strong>
              ——即便服务装在同机，也请绑定并填写宿主机内网 IP（如{' '}
              <WikiCode>172.16.10.20:3000</WikiCode>）；
            </li>
            <li>
              在 Docker 分离容器部署下，如果目标位于远端「接入节点」后方且只有{' '}
              <WikiCode>gateway</WikiCode> 容器持有隧道路由，<WikiCode>admin</WikiCode>{' '}
              容器无法直达远端隧道内网；请将 ZTNA 用于 <WikiCode>admin</WikiCode> 直达的同 VPC /
              同局域网应用。
            </li>
          </ul>
        </WikiCallout>
      </WikiSection>

      <WikiSection id="ztna-admin-add" title="2. 管理端添加 ZTNA 应用（关键字段详解）">
        <WikiFigure
          src="/docs-images/ztna-apps.jpg"
          alt="无客户端 ZTNA 应用管理界面"
          caption="图 4：「资源授权 → 无客户端 ZTNA 应用」——绑定受管内网资源即可免客户端发布 Grafana、K8s Dashboard 与 GitLab"
        />
        <WikiTable
          columns={['配置字段', '填写规则与后台真实行为', '怎么选']}
          rows={[
            [
              '应用 ID（ID）',
              '决定浏览器访问路径 /ztna/<ID>/（仅小写字母、数字、连字符）',
              '例如 grafana-prod、pve-manager',
            ],
            [
              '绑定受管资源',
              'ZTNA 实时复用该资源的授权、TTL、条件访问与 Step-Up，且作为权限依据',
              '必须先在「资源管理」建好对应资源并授予用户',
            ],
            [
              '内部后端地址',
              '如 http://10.10.30.15:3000 或 https://10.10.20.10:8006',
              '必须是 openvpn-admin 可直达的 IP/域名，不能填 127.0.0.1；单机同宿主机部署时网关会自动在 nftables vpn_output/vpn_input 下发最小权限放行规则（精确到目标 /32 与 TCP 端口）',
            ],
            [
              '独立子域名（PublicHost，可选）',
              '纯域名（如 pve.vpn.example.com），开启后从门户点击将通过 60 秒一次性 SSO 票据自动跳转并从根路径 / 原生透传',
              '强烈推荐用于 Proxmox VE、Next.js（如 VyManager）、群晖 DSM、ESXi 等复杂前端应用；配合第 5 节免费 Let’s Encrypt 泛域名证书即可零告警使用',
            ],
            [
              '剥离路径前缀（StripPrefix）',
              '开启：把 /ztna/<id>/foo 改写为 /foo 发给后端；关闭：把完整路径 /ztna/<id>/foo 原样发给后端（仅子路径模式生效）',
              '核心开关！见下一节详细判断规则',
            ],
            [
              '子路径资源自动重写',
              '未配独立子域名且开启 StripPrefix 时，自动重写 HTML/CSS/Link 预加载头/Cookie 路径，并注入 fetch/XHR/WebSocket/History 运行时 shim',
              '默认开启；无泛域名证书时即可直接打开 Proxmox VE 等写死根路径的应用',
            ],
            [
              '允许 WebSocket',
              '控制是否放行 Upgrade: websocket 握手',
              'Grafana、K8s WebShell、Proxmox noVNC、堡垒机必须开启',
            ],
            [
              '跳过后端 TLS 校验',
              '控制代理连 HTTPS 后端时是否跳过证书校验（InsecureSkipVerify）',
              '后端是自签证书（如 Proxmox :8006、ESXi、K8s）时必须开启，否则 502',
            ],
            [
              '注入身份头',
              '自动清除客户端伪造的 X-ZTNA-* 头后，注入 X-ZTNA-User / X-ZTNA-User-ID / X-ZTNA-App',
              '希望下游应用直接识别当前用户免二次登录时开启',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection
        id="ztna-downstream"
        title="3. 核心：对端应用与访问模式选型（独立子域名 vs 子路径）"
      >
        <p>
          平台同时支持
          <strong>
            独立子域名（<WikiCode>PublicHost</WikiCode>）
          </strong>
          与
          <strong>
            单域名子路径（<WikiCode>/ztna/&lt;id&gt;/</WikiCode>）
          </strong>
          两种发布方式。按对端应用特点分三种情况选型：
        </p>
        <WikiTable
          columns={['对端应用类型', '推荐模式与参数', '对端应用需要做什么配置', '原因解析']}
          rows={[
            [
              <>
                <strong>类型 A：任意复杂现代前端 / 强依赖根路径的应用</strong>
                （Proxmox VE + noVNC、Next.js / VyManager、群晖 DSM、ESXi、OpenWrt、Portainer 等）
              </>,
              <strong>独立子域名（填 PublicHost，如 pve.vpn.example.com）</strong>,
              '对端零改动！只需配 *.vpn.example.com 泛解析 + 第 5 节免费 Let’s Encrypt 泛域名证书',
              '请求直接从根路径 / 原生透传（含 WebSocket 与 SPA 路由），经一次性 SSO 票据建立子域隔离会话，100% 兼容且零前端改写风险',
            ],
            [
              <>
                <strong>类型 B：原生支持自定义子路径（Base URL）的应用</strong>
                （Grafana、GitLab、Jenkins、Gitea、Prometheus、自研 Vite 应用）
              </>,
              <strong>单域名子路径 + StripPrefix = 关闭</strong>,
              '在对端配置 Base URL / Prefix 为 /ztna/<app-id>（见下节具体示例）',
              '后端自己生成的 HTML、CSS、JS、API 请求路径全部自动带上 /ztna/<app-id>/...，无需泛域名证书也零 404',
            ],
            [
              <>
                <strong>类型 C：暂不配泛域名证书，但需临时发布根路径应用</strong>
                （PVE、普通管理后台、内部 API 文档等）
              </>,
              <strong>单域名子路径 + StripPrefix = 开启 + 子路径资源自动重写 = 开启</strong>,
              '对端零改动；直接访问 /ztna/<id>/',
              '网关自动重写 HTML/CSS/Link 预加载头/Cookie 并注入 fetch/XHR/WebSocket shim；注意未编译 basePath 的 Next.js App Router 登录后路由仍建议优先切至类型 A 独立子域名',
            ],
          ]}
        />
        <WikiCallout tone="danger" title="使用 X-ZTNA-User 实现免二次登录时的安全边界">
          <p>
            网关开启「注入身份头」后会向后端发送三个固定请求头：<WikiCode>X-ZTNA-User</WikiCode>
            （用户名）、<WikiCode>X-ZTNA-User-ID</WikiCode>（用户 ID）与{' '}
            <WikiCode>X-ZTNA-App</WikiCode>（应用 ID），并已自动剥离平台会话 Cookie
            及客户端伪造的任何 <WikiCode>X-ZTNA-*</WikiCode> 头。
            <strong>
              对端应用若开启信任 <WikiCode>X-ZTNA-User</WikiCode> 免密登录，务必通过防火墙或 Nginx
              限制该端口仅接受来自 <WikiCode>openvpn-admin</WikiCode> IP 的连接
            </strong>
            ，严禁内网其他主机直接伪造该请求头绕过登录！
          </p>
        </WikiCallout>
      </WikiSection>

      <WikiSection
        id="ztna-examples"
        title="4. 常见内网应用对端配置实战（Grafana / GitLab / Proxmox / Next.js / 自研）"
      >
        <WikiCodeBlock
          title="示例 1：Grafana（子路径 /ztna/grafana-prod + 信任 X-ZTNA-User 自动单点登录）"
          lang="ini"
          code={`# 管理端设置：ID = grafana-prod，StripPrefix = 关闭，AllowWebSocket = 开启，InjectIdentityHeaders = 开启
# 对端修改 /etc/grafana/grafana.ini 并重启 grafana-server：

[server]
domain = vpn.example.com
root_url = https://vpn.example.com/ztna/grafana-prod/
serve_from_sub_path = true

# 可选：直接信任 ZTNA 注入的 X-ZTNA-User 实现免二次登录（务必限制 Grafana 3000 端口仅允许 openvpn-admin 访问！）
[auth.proxy]
enabled = true
header_name = X-ZTNA-User
header_property = username
auto_sign_up = true`}
        />
        <WikiCodeBlock
          title="示例 2：GitLab / Gitea / Prometheus / Jenkins 子路径对端配置"
          lang="bash"
          code={`# 1) GitLab (/etc/gitlab/gitlab.rb) —— 管理端 StripPrefix = 关闭：
external_url 'https://vpn.example.com/ztna/gitlab-rd'
# 修改后执行：gitlab-ctl reconfigure

# 2) Prometheus 启动参数 —— 管理端 StripPrefix = 关闭：
prometheus --web.external-url=https://vpn.example.com/ztna/prom/ --web.route-prefix=/ztna/prom/

# 3) Jenkins 启动参数 —— 管理端 StripPrefix = 关闭：
java -jar jenkins.war --prefix=/ztna/jenkins

# 4) 自研 Vue / React (Vite) 内部后台 —— 管理端 StripPrefix = 关闭：
# 在 vite.config.ts 中设置 base: '/ztna/my-app/' 即可完美运行在子路径下`}
        />
        <WikiCodeBlock
          title="示例 3：自研后端（Go / Nginx）读取 X-ZTNA-User 并限制仅信任控制面来源"
          lang="nginx"
          code={`# 对端 Nginx：仅允许 openvpn-admin (172.16.10.20) 访问，拒绝内网其他机器伪造 X-ZTNA-User
server {
    listen 8080;
    allow 172.16.10.20;
    deny all;

    location / {
        proxy_pass http://127.0.0.1:9000;
        proxy_set_header X-ZTNA-User $http_x_ztna_user;
        proxy_set_header X-ZTNA-User-ID $http_x_ztna_user_id;
    }
}`}
        />
        <WikiCallout tone="tip" title="Proxmox VE（:8006）与 Next.js（如 VyManager）最佳实践">
          <p>
            Proxmox VE、Next.js App Router（VyManager）、ESXi、群晖 DSM 等复杂前端应用，强烈建议按
            <strong>下一节</strong>申请一张免费的 Let’s Encrypt 泛域名证书（包含{' '}
            <WikiCode>vpn.example.com</WikiCode> + <WikiCode>*.vpn.example.com</WikiCode>），再在
            ZTNA 应用中填写独立子域名（如 <WikiCode>pve.vpn.example.com</WikiCode>、
            <WikiCode>vyos.vpn.example.com</WikiCode>），即可原生完整支持全部页面、API 与 noVNC
            控制台，彻底告别子路径改写限制。
          </p>
        </WikiCallout>
      </WikiSection>

      <WikiSection
        id="ztna-wildcard-tls"
        title="5. 免费 Let’s Encrypt 泛域名 TLS 证书部署与自动续签（acme.sh）"
      >
        <p>
          商业泛域名证书价格昂贵，但 <strong>Let’s Encrypt</strong>{' '}
          是全球主流浏览器与操作系统（Chrome / Safari / Edge / Firefox / macOS / Windows / iOS /
          Android）<strong>原生内置信任</strong>的正规公共 CA，完全免费（0 元）、
          <strong>浏览器零告警</strong>。配合 <WikiCode>acme.sh</WikiCode> 与 DNS API
          验证，可一次性签发同时覆盖主域名和所有 ZTNA 独立子域名的 SAN 证书，并每 60 天全自动续签。
        </p>
        <WikiCallout tone="warning" title="必看：通配符证书默认不包含裸域本身！">
          <p>
            按 TLS 规范，<WikiCode>*.vpn.example.com</WikiCode> 只匹配单层子域名（如{' '}
            <WikiCode>pve.vpn.example.com</WikiCode>、<WikiCode>vyos.vpn.example.com</WikiCode>），
            <strong>不匹配</strong> <WikiCode>vpn.example.com</WikiCode> 本身，也不匹配多层子域（如{' '}
            <WikiCode>a.b.vpn.example.com</WikiCode>）。因此签发时务必同时传入{' '}
            <WikiCode>-d vpn.example.com -d &apos;*.vpn.example.com&apos;</WikiCode>，让一张证书的
            SAN 同时覆盖门户主域名和全部 ZTNA 子域名。
          </p>
        </WikiCallout>

        <ol>
          <li>
            <strong>在 DNS 控制台添加泛解析并准备最小权限 API 密钥</strong>：
            <ul>
              <li>
                添加 <WikiCode>A</WikiCode> 记录：主机记录 <WikiCode>*.vpn</WikiCode> → 云端网关公网
                IP（确保 <WikiCode>vpn.example.com</WikiCode> 也指向同一 IP）。
              </li>
              <li>
                <strong>阿里云 DNS</strong>：在「访问控制 RAM」新建子账号（勾选 OpenAPI 调用），
                <strong>仅授予</strong> <WikiCode>AliyunDNSFullAccess</WikiCode> 策略，获取{' '}
                <WikiCode>AccessKey ID</WikiCode> 与 <WikiCode>AccessKey Secret</WikiCode>
                （切勿直接使用主账号密钥）。
              </li>
              <li>
                <strong>腾讯云 DNSPod / Cloudflare</strong>：同理创建仅具 DNS 编辑权限的 Token
                （DNSPod <WikiCode>DP_Id</WikiCode> / <WikiCode>DP_Key</WikiCode> 或 Cloudflare{' '}
                <WikiCode>CF_Token</WikiCode>）。
              </li>
            </ul>
          </li>
          <li>
            <strong>在云端网关主机安装 acme.sh 并切换默认 CA 为 Let’s Encrypt</strong>
            （国内服务器推荐使用 Gitee 镜像，避免拉取超时）：
          </li>
        </ol>
        <WikiCodeBlock
          title="安装 acme.sh 并设置 Let's Encrypt 为默认 CA"
          lang="bash"
          code={`git clone --depth 1 https://gitee.com/neilpang/acme.sh.git /tmp/acme.sh
cd /tmp/acme.sh
./acme.sh --install -m your-email@example.com
rm -rf /tmp/acme.sh

# acme.sh v3 默认 CA 为 ZeroSSL，显式切换为 Let's Encrypt 更稳定
~/.acme.sh/acme.sh --set-default-ca --server letsencrypt`}
        />

        <ol start={3}>
          <li>
            <strong>通过 DNS-01 自动签发主域名 + 泛域名证书</strong>
            （无需占用 80 端口，签发完成后 <WikiCode>acme.sh</WikiCode> 会自动将 DNS 密钥保存至{' '}
            <WikiCode>/root/.acme.sh/account.conf</WikiCode> 供后续自动续签）：
          </li>
        </ol>
        <WikiCodeBlock
          title="签发同时包含 vpn.example.com 与 *.vpn.example.com 的免费证书"
          lang="bash"
          code={`# 先备份原证书
cp -a /etc/openvpn-management/admin.crt /etc/openvpn-management/admin.crt.bak 2>/dev/null || true
cp -a /etc/openvpn-management/admin.key /etc/openvpn-management/admin.key.bak 2>/dev/null || true

# ── 方式 A：阿里云 DNS（dns_ali）──
export Ali_Key="你的RAM子账号AccessKeyID"
export Ali_Secret="你的RAM子账号AccessKeySecret"
~/.acme.sh/acme.sh --issue --dns dns_ali -d vpn.example.com -d '*.vpn.example.com'

# ── 方式 B：腾讯云 DNSPod（dns_dp）──
# export DP_Id="你的DNSPod_ID"
# export DP_Key="你的DNSPod_Token"
# ~/.acme.sh/acme.sh --issue --dns dns_dp -d vpn.example.com -d '*.vpn.example.com'

# ── 方式 C：Cloudflare（dns_cf）──
# export CF_Token="你的Cloudflare_Zone_DNS_Edit_Token"
# ~/.acme.sh/acme.sh --issue --dns dns_cf -d vpn.example.com -d '*.vpn.example.com'`}
        />

        <ol start={4}>
          <li>
            <strong>安装证书并配置自动续签后的权限修复与重载</strong>： 由于{' '}
            <WikiCode>openvpn-admin</WikiCode> 以非特权用户 <WikiCode>openvpn-admin</WikiCode>{' '}
            运行，务必在 <WikiCode>--reloadcmd</WikiCode> 中修正文件属主与权限（
            <WikiCode>0644</WikiCode> / <WikiCode>0640</WikiCode>
            ），且仅重启 <WikiCode>openvpn-admin</WikiCode> 不会中断正在连接的 WireGuard / OpenVPN
            隧道：
          </li>
        </ol>
        <WikiCodeBlock
          title="Linux systemd 部署：安装 ECC 证书并绑定自动续签"
          lang="bash"
          code={`~/.acme.sh/acme.sh --install-cert -d vpn.example.com --ecc \\
  --key-file       /etc/openvpn-management/admin.key \\
  --fullchain-file /etc/openvpn-management/admin.crt \\
  --reloadcmd      "chown root:openvpn-admin /etc/openvpn-management/admin.crt /etc/openvpn-management/admin.key && chmod 644 /etc/openvpn-management/admin.crt && chmod 640 /etc/openvpn-management/admin.key && systemctl restart openvpn-admin"

# Docker 部署则将目标路径指向宿主机挂载的 ./certs/admin.crt 与 ./certs/admin.key，
# 权限设为 10001:10001（0644/0640），openvpn-admin 会自动热重载证书文件。`}
        />

        <ol start={5}>
          <li>
            <strong>验收证书链与自动续签任务</strong>：
          </li>
        </ol>
        <WikiCodeBlock
          title="核验 SAN、颁发者、文件权限与 crontab 自动续签"
          lang="bash"
          code={`# 1. 确认 SAN 同时包含主域名与泛域名，颁发者为 Let's Encrypt
openssl x509 -in /etc/openvpn-management/admin.crt -noout -issuer -dates -ext subjectAltName
# 期望输出包含：DNS:*.vpn.example.com, DNS:vpn.example.com

# 2. 确认文件属主与服务状态
ls -la /etc/openvpn-management/admin.crt /etc/openvpn-management/admin.key
systemctl is-active openvpn-admin

# 3. 确认定时续签任务已写入 crontab（每 60 天自动续签）
crontab -l | grep acme.sh`}
        />

        <WikiCallout tone="info" title="换完证书后 Chrome 仍显示红色「不安全」？">
          <p>
            如果在换泛域名证书前，你曾在该子域名上点击过 Chrome 的「高级 → 继续前往（不安全）」，
            Chrome 会把该域名的“已跳过不安全警告”状态缓存在当前浏览器会话中。
            <strong>完全退出 Chrome 并重新打开</strong>
            （或先用无痕窗口验证），即可立即恢复正常受信任的 HTTPS 状态。
          </p>
        </WikiCallout>
      </WikiSection>

      <WikiSection id="dns-proxy-e2e" title="6. 网关私有 DNS 代理：管理端 + 客户端完整配置与验收">
        <p>
          开启「私有 DNS 代理」后，网关只是在隧道接口的 <WikiCode>:53</WikiCode> 端口启动了 DNS
          服务——<strong>必须同步把客户端 DNS 指向网关隧道 IP，客户端查询才会命中代理</strong>：
        </p>
        <ol>
          <li>
            <strong>步骤 1（开启代理）</strong>：在「安全与告警 → 私有 DNS
            代理」启用服务，填上游内网 DNS（如 <WikiCode>10.10.0.53:53</WikiCode>
            ）、私有域名后缀（如 <WikiCode>corp.internal</WikiCode>）并开启「权限感知过滤」。
          </li>
          <li>
            <strong>步骤 2（给资源填 FQDN）</strong>：在「资源管理」为受管资源填入对应私有域名（如{' '}
            <WikiCode>grafana.corp.internal</WikiCode>）。
          </li>
          <li>
            <strong>步骤 3（让客户端使用网关 DNS）</strong>：
            <ul>
              <li>
                <strong>OpenVPN</strong>：在「VPN配置 → 域名解析」填入 OpenVPN 网关隧道 IP（如{' '}
                <WikiCode>10.8.0.1</WikiCode>）和搜索域 <WikiCode>corp.internal</WikiCode>，并发布；
              </li>
              <li>
                <strong>WireGuard</strong>：在「WireGuard配置 → Split DNS」填入 WireGuard 网关隧道
                IP（如 <WikiCode>10.68.0.1</WikiCode>）和后缀 <WikiCode>corp.internal</WikiCode>
                ，建一条 <WikiCode>10.68.0.1/32 · udp:53</WikiCode>{' '}
                资源授予用户，用户在个人门户勾选「包含内网 Split DNS」后重下配置。
              </li>
            </ul>
          </li>
          <li>
            <strong>步骤 4（客户端实测验收）</strong>：
          </li>
        </ol>
        <WikiCodeBlock
          title="客户端验证权限感知 Split-Horizon DNS"
          lang="bash"
          code={`# 已获 grafana.corp.internal 授权的用户：返回真实内网 IP
dig +short @10.68.0.1 grafana.corp.internal
# 输出：10.10.30.15

# 未获 prod-db.corp.internal 授权的用户：直接返回 NXDOMAIN（不泄露内网 IP）
dig @10.68.0.1 prod-db.corp.internal | grep status:
# 输出：;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: ...`}
        />
      </WikiSection>

      <WikiSection id="fqdn-ops" title="7. 动态 FQDN 域名资源与优雅保留期">
        <p>
          在「资源授权 → 资源管理」编辑资源时可直接填写完整内网域名（最多 16
          个/资源），点击顶部「域名解析设置」可调整刷新间隔（默认 60 秒）、优雅保留期（默认 300
          秒，防止上游 IP 切换打断长连接）与 IPv6 AAAA 开关，并内置反 DNS Rebinding
          防护（自动拒绝环回、<WikiCode>169.254.169.254</WikiCode> 与隧道池自身 IP）。
        </p>
      </WikiSection>
    </>
  ),
}
