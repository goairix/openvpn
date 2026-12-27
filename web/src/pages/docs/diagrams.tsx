import { WikiSvgFrame } from '@/pages/docs/components'

const font = '-apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif'
const mono = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'

function Defs({ prefix }: { prefix: string }) {
  return (
    <defs>
      <marker
        id={`${prefix}-arr-blue`}
        viewBox="0 0 10 10"
        refX="8"
        refY="5"
        markerWidth="6"
        markerHeight="6"
        orient="auto-start-reverse"
      >
        <path d="M0 1 L10 5 L0 9 z" fill="#3268e7" />
      </marker>
      <marker
        id={`${prefix}-arr-green`}
        viewBox="0 0 10 10"
        refX="8"
        refY="5"
        markerWidth="6"
        markerHeight="6"
        orient="auto-start-reverse"
      >
        <path d="M0 1 L10 5 L0 9 z" fill="#16a34a" />
      </marker>
      <marker
        id={`${prefix}-arr-amber`}
        viewBox="0 0 10 10"
        refX="8"
        refY="5"
        markerWidth="6"
        markerHeight="6"
        orient="auto-start-reverse"
      >
        <path d="M0 1 L10 5 L0 9 z" fill="#d97706" />
      </marker>
      <marker
        id={`${prefix}-arr-red`}
        viewBox="0 0 10 10"
        refX="8"
        refY="5"
        markerWidth="6"
        markerHeight="6"
        orient="auto-start-reverse"
      >
        <path d="M0 1 L10 5 L0 9 z" fill="#dc2626" />
      </marker>
      <marker
        id={`${prefix}-arr-slate`}
        viewBox="0 0 10 10"
        refX="8"
        refY="5"
        markerWidth="6"
        markerHeight="6"
        orient="auto-start-reverse"
      >
        <path d="M0 1 L10 5 L0 9 z" fill="#64748b" />
      </marker>
      <marker
        id={`${prefix}-arr-purple`}
        viewBox="0 0 10 10"
        refX="8"
        refY="5"
        markerWidth="6"
        markerHeight="6"
        orient="auto-start-reverse"
      >
        <path d="M0 1 L10 5 L0 9 z" fill="#9333ea" />
      </marker>
    </defs>
  )
}

export function SystemArchSvg() {
  return (
    <WikiSvgFrame
      title="GoAirix OpenVPN 总体架构与控制面 / 数据面信任边界"
      caption="管理后台以非特权 UID 10001 运行，仅通过结构化 Unix Socket / TLS 1.3 mTLS 向网关下发策略，禁止 Shell 拼接。"
    >
      <svg viewBox="0 0 820 400" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="arch" />
        {/* Top Layer: Clients */}
        <rect x="20" y="16" width="230" height="62" rx="10" fill="#eef4ff" stroke="#93b4f7" />
        <text x="135" y="40" textAnchor="middle" fontSize="13" fontWeight="700" fill="#1e3a8a">
          Web 浏览器访问入口
        </text>
        <text x="135" y="60" textAnchor="middle" fontSize="11" fill="#475569" fontFamily={mono}>
          / · /admin · /docs · /ztna/
        </text>

        <rect x="295" y="16" width="230" height="62" rx="10" fill="#f0fdf4" stroke="#86efac" />
        <text x="410" y="40" textAnchor="middle" fontSize="13" fontWeight="700" fill="#166534">
          openvpn-sync 跨平台 CLI
        </text>
        <text x="410" y="60" textAnchor="middle" fontSize="11" fill="#475569" fontFamily={mono}>
          sync · probe · tunnel · check
        </text>

        <rect x="570" y="16" width="230" height="62" rx="10" fill="#faf5ff" stroke="#d8b4fe" />
        <text x="685" y="40" textAnchor="middle" fontSize="13" fontWeight="700" fill="#6b21a8">
          外部身份与安全中间件
        </text>
        <text x="685" y="60" textAnchor="middle" fontSize="11" fill="#475569">
          LDAP · 飞书/企微 · SCIM · OIDC · SIEM
        </text>

        {/* Control Plane Box */}
        <rect
          x="20"
          y="112"
          width="520"
          height="112"
          rx="12"
          fill="#ffffff"
          stroke="#3268e7"
          strokeWidth="1.8"
        />
        <rect x="20" y="112" width="520" height="28" rx="10" fill="#3268e7" />
        <text x="36" y="131" fontSize="12.5" fontWeight="700" fill="#ffffff">
          控制面：openvpn-admin（非特权账号 · 4 层 DDD + google/wire）
        </text>
        <rect x="36" y="150" width="114" height="58" rx="8" fill="#f8fafc" stroke="#cbd5e1" />
        <text x="93" y="173" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="#0f172a">
          Interfaces
        </text>
        <text x="93" y="191" textAnchor="middle" fontSize="10.5" fill="#64748b">
          RBAC / CSRF / ZTNA
        </text>
        <rect x="162" y="150" width="114" height="58" rx="8" fill="#f8fafc" stroke="#cbd5e1" />
        <text x="219" y="173" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="#0f172a">
          Application
        </text>
        <text x="219" y="191" textAnchor="middle" fontSize="10.5" fill="#64748b">
          用例编排 / 策略快照
        </text>
        <rect x="288" y="150" width="114" height="58" rx="8" fill="#f8fafc" stroke="#cbd5e1" />
        <text x="345" y="173" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="#0f172a">
          Domain
        </text>
        <text x="345" y="191" textAnchor="middle" fontSize="10.5" fill="#64748b">
          8 限界上下文 / 纯规则
        </text>
        <rect x="414" y="150" width="112" height="58" rx="8" fill="#f8fafc" stroke="#cbd5e1" />
        <text x="470" y="173" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="#0f172a">
          Infrastructure
        </text>
        <text x="470" y="191" textAnchor="middle" fontSize="10.5" fill="#64748b">
          UoW / AES-GCM / TLS
        </text>

        {/* Storage & Observability */}
        <rect x="570" y="112" width="230" height="52" rx="10" fill="#fffbeb" stroke="#fcd34d" />
        <text x="685" y="134" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#92400e">
          SQLite (WAL) / PostgreSQL
        </text>
        <text x="685" y="152" textAnchor="middle" fontSize="10.5" fill="#78350f">
          迁移 001–009 · 持久化会话 · 策略快照
        </text>

        <rect x="570" y="174" width="230" height="50" rx="10" fill="#f8fafc" stroke="#cbd5e1" />
        <text x="685" y="196" textAnchor="middle" fontSize="12" fontWeight="700" fill="#334155">
          S3 加密灾备 / Prometheus / Syslog
        </text>
        <text x="685" y="213" textAnchor="middle" fontSize="10.5" fill="#64748b">
          Argon2id + AES-256-GCM · RFC 5424
        </text>

        {/* Data Plane Box */}
        <rect
          x="20"
          y="264"
          width="520"
          height="118"
          rx="12"
          fill="#ffffff"
          stroke="#16a34a"
          strokeWidth="1.8"
        />
        <rect x="20" y="264" width="520" height="28" rx="10" fill="#16a34a" />
        <text x="36" y="283" fontSize="12.5" fontWeight="700" fill="#ffffff">
          数据面：openvpn-gateway（NET_ADMIN · 原子策略应用 · /net-metrics）
        </text>
        <rect x="36" y="304" width="114" height="64" rx="8" fill="#f0fdf4" stroke="#bbf7d0" />
        <text x="93" y="325" textAnchor="middle" fontSize="12" fontWeight="700" fill="#166534">
          OpenVPN 2.6
        </text>
        <text x="93" y="343" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          tun-vpn
        </text>
        <text x="93" y="358" textAnchor="middle" fontSize="10" fill="#64748b">
          tls-crypt-v2 / CRL
        </text>

        <rect x="162" y="304" width="114" height="64" rx="8" fill="#f0fdf4" stroke="#bbf7d0" />
        <text x="219" y="325" textAnchor="middle" fontSize="12" fontWeight="700" fill="#166534">
          WireGuard
        </text>
        <text x="219" y="343" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          wg-vpn / netns
        </text>
        <text x="219" y="358" textAnchor="middle" fontSize="10" fill="#64748b">
          PQ-PSK / WSS 443
        </text>

        <rect x="288" y="304" width="114" height="64" rx="8" fill="#f0fdf4" stroke="#bbf7d0" />
        <text x="345" y="325" textAnchor="middle" fontSize="12" fontWeight="700" fill="#166534">
          原生 IPsec
        </text>
        <text x="345" y="343" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          xfrm-vpn
        </text>
        <text x="345" y="358" textAnchor="middle" fontSize="10" fill="#64748b">
          strongSwan IKEv2
        </text>

        <rect x="414" y="304" width="112" height="64" rx="8" fill="#fef2f2" stroke="#fecaca" />
        <text x="470" y="325" textAnchor="middle" fontSize="12" fontWeight="700" fill="#991b1b">
          nftables (inet)
        </text>
        <text x="470" y="343" textAnchor="middle" fontSize="10.5" fill="#475569">
          双向默认拒绝
        </text>
        <text x="470" y="358" textAnchor="middle" fontSize="10" fill="#64748b">
          tc QoS · NFLOG · DNS
        </text>

        {/* Remote mTLS Gateways */}
        <rect
          x="570"
          y="264"
          width="230"
          height="118"
          rx="12"
          fill="#f8fafc"
          stroke="#64748b"
          strokeDasharray="6 4"
        />
        <text x="685" y="294" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#1e293b">
          远程边缘网关集群（可选）
        </text>
        <text x="685" y="316" textAnchor="middle" fontSize="11" fill="#475569">
          TLS 1.3 mTLS (:9443)
        </text>
        <text x="685" y="336" textAnchor="middle" fontSize="11" fill="#475569">
          独立管理平面 CA 双向认证
        </text>
        <text x="685" y="356" textAnchor="middle" fontSize="11" fill="#475569">
          并发策略扇出 · 逐台生效确认
        </text>

        {/* Arrows */}
        <line
          x1="135"
          y1="78"
          x2="135"
          y2="110"
          stroke="#3268e7"
          strokeWidth="1.8"
          markerEnd="url(#arch-arr-blue)"
        />
        <line
          x1="410"
          y1="78"
          x2="410"
          y2="110"
          stroke="#16a34a"
          strokeWidth="1.8"
          markerEnd="url(#arch-arr-green)"
        />
        <line
          x1="685"
          y1="78"
          x2="542"
          y2="124"
          stroke="#64748b"
          strokeWidth="1.5"
          markerEnd="url(#arch-arr-slate)"
        />
        <line
          x1="540"
          y1="140"
          x2="568"
          y2="140"
          stroke="#d97706"
          strokeWidth="1.8"
          markerEnd="url(#arch-arr-amber)"
        />
        <line
          x1="540"
          y1="196"
          x2="568"
          y2="196"
          stroke="#64748b"
          strokeWidth="1.5"
          markerEnd="url(#arch-arr-slate)"
        />
        <line
          x1="250"
          y1="224"
          x2="250"
          y2="262"
          stroke="#16a34a"
          strokeWidth="2"
          markerEnd="url(#arch-arr-green)"
        />
        <text x="260" y="248" fontSize="11" fontWeight="600" fill="#166534" fontFamily={mono}>
          Unix Socket (/run/openvpn-management/gateway.sock)
        </text>
        <line
          x1="480"
          y1="224"
          x2="640"
          y2="262"
          stroke="#3268e7"
          strokeWidth="1.6"
          strokeDasharray="4 3"
          markerEnd="url(#arch-arr-blue)"
        />
      </svg>
    </WikiSvgFrame>
  )
}

export function NftablesPacketFlowSvg() {
  return (
    <WikiSvgFrame
      title="table inet openvpn_management 双向逐包授权校验与秒级在线撤权"
      caption="正向流量与回包均必须命中实时授权集合（不因 ct state established 跳过检查），撤权确认后立即阻断存量 TCP/UDP 连接。"
    >
      <svg viewBox="0 0 880 320" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="nft" />
        {/* Left: User Device */}
        <rect x="14" y="42" width="144" height="86" rx="10" fill="#eef4ff" stroke="#93b4f7" />
        <text x="86" y="68" textAnchor="middle" fontSize="13" fontWeight="700" fill="#1e3a8a">
          用户 VPN 设备
        </text>
        <text x="86" y="88" textAnchor="middle" fontSize="11" fill="#334155" fontFamily={mono}>
          10.8.0.11
        </text>
        <text x="86" y="108" textAnchor="middle" fontSize="10.5" fill="#64748b">
          证书 CN / WG 公钥绑定
        </text>

        {/* Center: nftables Pipeline */}
        <rect
          x="196"
          y="18"
          width="484"
          height="282"
          rx="12"
          fill="#ffffff"
          stroke="#3268e7"
          strokeWidth="1.6"
        />
        <rect x="196" y="18" width="484" height="28" rx="10" fill="#17202f" />
        <text
          x="438"
          y="37"
          textAnchor="middle"
          fontSize="11.5"
          fontWeight="700"
          fill="#ffffff"
          fontFamily={mono}
        >
          table inet openvpn_management (chain forward)
        </text>

        {/* Step 1: Isolated Check */}
        <rect x="214" y="60" width="448" height="44" rx="8" fill="#fef2f2" stroke="#fca5a5" />
        <text x="228" y="79" fontSize="12" fontWeight="700" fill="#991b1b">
          ① 熔断隔离检查（isolated_v4 / isolated_v6 集合）
        </text>
        <text x="228" y="96" fontSize="10.5" fill="#7f1d1d">
          若 src/dst 隧道 IP 被标记异常隔离或撤权失步 → 立即 DROP + NFLOG
        </text>

        {/* Step 2: Forward Match */}
        <rect x="214" y="118" width="448" height="52" rx="8" fill="#f0fdf4" stroke="#86efac" />
        <text x="228" y="137" fontSize="12" fontWeight="700" fill="#166534">
          ② 正向流量逐包授权（不因 established 豁免）
        </text>
        <text x="228" y="156" fontSize="10.5" fill="#14532d" fontFamily={mono}>
          (10.8.0.11 → 10.10.20.15 tcp:5432) ∈ 授权集 → ACCEPT
        </text>

        {/* Step 3: Reply Match */}
        <rect x="214" y="184" width="448" height="52" rx="8" fill="#eff6ff" stroke="#93c5fd" />
        <text x="228" y="203" fontSize="12" fontWeight="700" fill="#1e40af">
          ③ 回包双向授权核验（ct state established + 授权集复核）
        </text>
        <text x="228" y="222" fontSize="10.5" fill="#1e3a8a" fontFamily={mono}>
          (10.10.20.15:5432 → 10.8.0.11) ∈ 授权集 ∧ established → ACCEPT
        </text>

        {/* Step 4: Default Drop */}
        <rect x="214" y="250" width="448" height="34" rx="8" fill="#1e293b" />
        <text x="438" y="272" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#f8fafc">
          ④ 链尾兜底：默认 DROP（未授权或撤权后的后续报文立即拦截）
        </text>

        {/* Right: Target */}
        <rect x="718" y="42" width="148" height="86" rx="10" fill="#f0fdf4" stroke="#86efac" />
        <text x="792" y="68" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#166534">
          已授权内网目标
        </text>
        <text x="792" y="88" textAnchor="middle" fontSize="11" fill="#334155" fontFamily={mono}>
          10.10.20.15:5432
        </text>
        <text x="792" y="108" textAnchor="middle" fontSize="10.5" fill="#64748b">
          NAT / 路由转发可达
        </text>

        {/* Right bottom: Revoked Target */}
        <rect x="718" y="184" width="148" height="86" rx="10" fill="#fef2f2" stroke="#fca5a5" />
        <text x="792" y="210" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#991b1b">
          已撤权 / 未授权目标
        </text>
        <text x="792" y="230" textAnchor="middle" fontSize="11" fill="#7f1d1d" fontFamily={mono}>
          10.10.99.8:22
        </text>
        <text x="792" y="250" textAnchor="middle" fontSize="10.5" fill="#b91c1c">
          存量连接秒级 DROP
        </text>

        {/* Arrows */}
        <line
          x1="158"
          y1="82"
          x2="194"
          y2="82"
          stroke="#3268e7"
          strokeWidth="2"
          markerEnd="url(#nft-arr-blue)"
        />
        <line
          x1="680"
          y1="82"
          x2="716"
          y2="82"
          stroke="#16a34a"
          strokeWidth="2"
          markerEnd="url(#nft-arr-green)"
        />
        <line
          x1="718"
          y1="114"
          x2="682"
          y2="205"
          stroke="#3268e7"
          strokeWidth="1.6"
          strokeDasharray="5 3"
          markerEnd="url(#nft-arr-blue)"
        />
        <line
          x1="196"
          y1="205"
          x2="104"
          y2="130"
          stroke="#3268e7"
          strokeWidth="1.6"
          strokeDasharray="5 3"
          markerEnd="url(#nft-arr-blue)"
        />
        <line
          x1="680"
          y1="266"
          x2="716"
          y2="232"
          stroke="#dc2626"
          strokeWidth="2"
          strokeDasharray="4 3"
          markerEnd="url(#nft-arr-red)"
        />
      </svg>
    </WikiSvgFrame>
  )
}

export function OverlapNetnsSvg() {
  return (
    <WikiSvgFrame
      title="WireGuard 重叠网段地址映射（独立 ip netns + 唯一 UDP 端口 + 1:1 双向 NAT）"
      caption="两个分支机构均使用 192.168.1.0/24 时，网关通过独立网络命名空间与映射网段彻底消除路由冲突。"
    >
      <svg viewBox="0 0 820 300" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="map" />
        {/* User */}
        <rect x="16" y="106" width="150" height="88" rx="10" fill="#eef4ff" stroke="#93b4f7" />
        <text x="91" y="132" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#1e3a8a">
          运维工程师终端
        </text>
        <text x="91" y="154" textAnchor="middle" fontSize="10.5" fill="#334155" fontFamily={mono}>
          A: 172.22.101.50
        </text>
        <text x="91" y="174" textAnchor="middle" fontSize="10.5" fill="#334155" fontFamily={mono}>
          B: 172.22.102.50
        </text>

        {/* Root netns */}
        <rect
          x="200"
          y="92"
          width="152"
          height="116"
          rx="10"
          fill="#ffffff"
          stroke="#3268e7"
          strokeWidth="1.8"
        />
        <text x="276" y="118" textAnchor="middle" fontSize="12" fontWeight="700" fill="#1e3a8a">
          主网关 root netns
        </text>
        <text x="276" y="140" textAnchor="middle" fontSize="10.5" fill="#475569">
          nftables 授权校验
        </text>
        <text x="276" y="160" textAnchor="middle" fontSize="10.5" fill="#475569">
          按映射前缀路由至
        </text>
        <text x="276" y="178" textAnchor="middle" fontSize="10.5" fill="#2254d2" fontFamily={mono}>
          veth-a / veth-b
        </text>

        {/* netns A */}
        <rect
          x="394"
          y="20"
          width="206"
          height="118"
          rx="10"
          fill="#f0fdf4"
          stroke="#4ade80"
          strokeWidth="1.6"
        />
        <text x="497" y="42" textAnchor="middle" fontSize="12" fontWeight="700" fill="#166534">
          netns-site-a（预约 UDP :52001）
        </text>
        <text x="497" y="64" textAnchor="middle" fontSize="10.5" fill="#334155" fontFamily={mono}>
          172.22.101.0/24
        </text>
        <text x="497" y="82" textAnchor="middle" fontSize="10.5" fontWeight="700" fill="#15803d">
          ▲▼ 1:1 双向地址映射
        </text>
        <text x="497" y="100" textAnchor="middle" fontSize="10.5" fill="#334155" fontFamily={mono}>
          192.168.1.0/24
        </text>
        <text x="497" y="122" textAnchor="middle" fontSize="10" fill="#64748b">
          独立 WireGuard 实例 wg-map-a
        </text>

        {/* netns B */}
        <rect
          x="394"
          y="162"
          width="206"
          height="118"
          rx="10"
          fill="#fffbeb"
          stroke="#fbbf24"
          strokeWidth="1.6"
        />
        <text x="497" y="184" textAnchor="middle" fontSize="12" fontWeight="700" fill="#92400e">
          netns-site-b（预约 UDP :52002）
        </text>
        <text x="497" y="206" textAnchor="middle" fontSize="10.5" fill="#334155" fontFamily={mono}>
          172.22.102.0/24
        </text>
        <text x="497" y="224" textAnchor="middle" fontSize="10.5" fontWeight="700" fill="#b45309">
          ▲▼ 1:1 双向地址映射
        </text>
        <text x="497" y="242" textAnchor="middle" fontSize="10.5" fill="#334155" fontFamily={mono}>
          192.168.1.0/24
        </text>
        <text x="497" y="264" textAnchor="middle" fontSize="10" fill="#64748b">
          独立 WireGuard 实例 wg-map-b
        </text>

        {/* Customer A */}
        <rect x="642" y="36" width="162" height="86" rx="10" fill="#ffffff" stroke="#86efac" />
        <text x="723" y="62" textAnchor="middle" fontSize="12" fontWeight="700" fill="#166534">
          客户 A 现场机房
        </text>
        <text x="723" y="83" textAnchor="middle" fontSize="11" fill="#334155" fontFamily={mono}>
          192.168.1.50
        </text>
        <text x="723" y="103" textAnchor="middle" fontSize="10" fill="#64748b">
          主动拨入 :52001
        </text>

        {/* Customer B */}
        <rect x="642" y="178" width="162" height="86" rx="10" fill="#ffffff" stroke="#fcd34d" />
        <text x="723" y="204" textAnchor="middle" fontSize="12" fontWeight="700" fill="#92400e">
          客户 B 现场机房
        </text>
        <text x="723" y="225" textAnchor="middle" fontSize="11" fill="#334155" fontFamily={mono}>
          192.168.1.50
        </text>
        <text x="723" y="245" textAnchor="middle" fontSize="10" fill="#64748b">
          主动拨入 :52002
        </text>

        {/* Connectors */}
        <line
          x1="166"
          y1="150"
          x2="198"
          y2="150"
          stroke="#3268e7"
          strokeWidth="2"
          markerEnd="url(#map-arr-blue)"
        />
        <line
          x1="352"
          y1="130"
          x2="392"
          y2="85"
          stroke="#16a34a"
          strokeWidth="2"
          markerEnd="url(#map-arr-green)"
        />
        <line
          x1="352"
          y1="170"
          x2="392"
          y2="215"
          stroke="#d97706"
          strokeWidth="2"
          markerEnd="url(#map-arr-amber)"
        />
        <line
          x1="600"
          y1="79"
          x2="640"
          y2="79"
          stroke="#16a34a"
          strokeWidth="2"
          markerEnd="url(#map-arr-green)"
        />
        <line
          x1="600"
          y1="221"
          x2="640"
          y2="221"
          stroke="#d97706"
          strokeWidth="2"
          markerEnd="url(#map-arr-amber)"
        />
      </svg>
    </WikiSvgFrame>
  )
}

export function ZtnaFlowSvg() {
  return (
    <WikiSvgFrame
      title="无客户端 ZTNA 浏览器应用网关（实时授权 + Cookie 剥离 + 反 SSRF）"
      caption="每次 HTTP 请求与 WebSocket 握手均复用既有零信任资源授权，撤权后即刻返回 403。"
    >
      <svg viewBox="0 0 820 215" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="ztna" />
        <rect x="16" y="48" width="160" height="114" rx="10" fill="#eef4ff" stroke="#93b4f7" />
        <text x="96" y="76" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#1e3a8a">
          用户浏览器
        </text>
        <text x="96" y="98" textAnchor="middle" fontSize="10.5" fill="#475569">
          无需安装 VPN 客户端
        </text>
        <text x="96" y="118" textAnchor="middle" fontSize="10.5" fill="#2254d2" fontFamily={mono}>
          /ztna/grafana/
        </text>
        <text x="96" y="138" textAnchor="middle" fontSize="10" fill="#64748b">
          HTTPS + WebSocket
        </text>

        <rect
          x="220"
          y="20"
          width="364"
          height="174"
          rx="12"
          fill="#ffffff"
          stroke="#7c3aed"
          strokeWidth="1.8"
        />
        <rect x="220" y="20" width="364" height="28" rx="10" fill="#7c3aed" />
        <text x="236" y="39" fontSize="12" fontWeight="700" fill="#ffffff">
          openvpn-admin ZTNA 零信任反向代理引擎
        </text>
        <text x="238" y="72" fontSize="11.5" fill="#1e293b">
          1. 校验个人门户持久化会话与账号启用状态
        </text>
        <text x="238" y="96" fontSize="11.5" fill="#1e293b">
          2. 实时评估绑定资源授权、TTL、条件访问与 Step-Up
        </text>
        <text x="238" y="120" fontSize="11.5" fill="#1e293b">
          3. 自动剥离平台会话 Cookie，防凭据泄漏给上游
        </text>
        <text x="238" y="144" fontSize="11.5" fill="#1e293b">
          4. 清除伪造头后注入 X-ZTNA-User / User-ID / App
        </text>
        <text x="238" y="168" fontSize="11.5" fill="#991b1b" fontWeight="600">
          5. 反 SSRF 校验：解析目标 IP 必须落入绑定资源范围
        </text>

        <rect x="628" y="48" width="176" height="114" rx="10" fill="#f0fdf4" stroke="#86efac" />
        <text x="716" y="76" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#166534">
          受管内网 Web 应用
        </text>
        <text x="716" y="98" textAnchor="middle" fontSize="10.5" fill="#334155" fontFamily={mono}>
          10.10.30.15:3000
        </text>
        <text x="716" y="120" textAnchor="middle" fontSize="10.5" fill="#475569">
          Grafana / GitLab
        </text>
        <text x="716" y="140" textAnchor="middle" fontSize="10.5" fill="#475569">
          K8s Dashboard / WebSSH
        </text>

        <line
          x1="176"
          y1="105"
          x2="218"
          y2="105"
          stroke="#3268e7"
          strokeWidth="2"
          markerEnd="url(#ztna-arr-blue)"
        />
        <line
          x1="584"
          y1="105"
          x2="626"
          y2="105"
          stroke="#16a34a"
          strokeWidth="2"
          markerEnd="url(#ztna-arr-green)"
        />
      </svg>
    </WikiSvgFrame>
  )
}

export function Case1VpcSvg() {
  return (
    <WikiSvgFrame title="案例一拓扑：单云 VPC 生产运维（NAT 直连 + L4 端口 + Step-Up + ZTNA）">
      <svg viewBox="0 0 820 290" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="c1" />
        <rect x="46" y="14" width="220" height="56" rx="9" fill="#eef4ff" stroke="#93b4f7" />
        <text x="156" y="37" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#1e3a8a">
          SRE / 研发终端
        </text>
        <text x="156" y="56" textAnchor="middle" fontSize="10.5" fill="#475569">
          WireGuard (:51820) / OpenVPN (:1194)
        </text>

        <rect x="554" y="14" width="220" height="56" rx="9" fill="#faf5ff" stroke="#d8b4fe" />
        <text x="664" y="37" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#6b21a8">
          运营 / 测试浏览器（免装客户端）
        </text>
        <text x="664" y="56" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          HTTPS :443 /ztna/grafana/
        </text>

        <rect
          x="20"
          y="98"
          width="780"
          height="176"
          rx="12"
          fill="#f8fafc"
          stroke="#94a3b8"
          strokeDasharray="6 4"
        />
        <text x="36" y="118" fontSize="11.5" fontWeight="700" fill="#334155">
          云上 VPC：172.16.0.0/16（业务机关闭公网）
        </text>

        <rect x="190" y="132" width="440" height="52" rx="10" fill="#3268e7" />
        <text x="410" y="154" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#ffffff">
          GoAirix OpenVPN 网关（172.16.10.20 · NAT 模式 · 无需建接入节点）
        </text>
        <text x="410" y="172" textAnchor="middle" fontSize="10.5" fill="#dbeafe" fontFamily={mono}>
          OVPN 10.8.0.0/24 · WG 10.68.0.0/24 · table inet 默认拒绝
        </text>

        <rect x="44" y="206" width="220" height="54" rx="9" fill="#fef2f2" stroke="#fca5a5" />
        <text x="154" y="228" textAnchor="middle" fontSize="12" fontWeight="700" fill="#991b1b">
          生产 K8s & 跳板机
        </text>
        <text x="154" y="247" textAnchor="middle" fontSize="10.5" fill="#7f1d1d" fontFamily={mono}>
          172.16.20.0/24 · tcp:22,6443 (Step-Up)
        </text>

        <rect x="300" y="206" width="220" height="54" rx="9" fill="#faf5ff" stroke="#d8b4fe" />
        <text x="410" y="228" textAnchor="middle" fontSize="12" fontWeight="700" fill="#6b21a8">
          Grafana 监控大盘（ZTNA）
        </text>
        <text x="410" y="247" textAnchor="middle" fontSize="10.5" fill="#581c87" fontFamily={mono}>
          172.16.30.15/32 · tcp:3000
        </text>

        <rect x="556" y="206" width="220" height="54" rx="9" fill="#f0fdf4" stroke="#86efac" />
        <text x="666" y="228" textAnchor="middle" fontSize="12" fontWeight="700" fill="#166534">
          研发测试环境
        </text>
        <text x="666" y="247" textAnchor="middle" fontSize="10.5" fill="#14532d" fontFamily={mono}>
          172.16.40.0/24 · tcp:80,443,5432
        </text>

        <line
          x1="230"
          y1="70"
          x2="350"
          y2="130"
          stroke="#3268e7"
          strokeWidth="2"
          markerEnd="url(#c1-arr-blue)"
        />
        <line
          x1="590"
          y1="70"
          x2="470"
          y2="130"
          stroke="#7c3aed"
          strokeWidth="2"
          markerEnd="url(#c1-arr-blue)"
        />
        <line
          x1="300"
          y1="184"
          x2="174"
          y2="204"
          stroke="#dc2626"
          strokeWidth="1.8"
          markerEnd="url(#c1-arr-red)"
        />
        <line
          x1="410"
          y1="184"
          x2="410"
          y2="204"
          stroke="#7c3aed"
          strokeWidth="1.8"
          markerEnd="url(#c1-arr-blue)"
        />
        <line
          x1="520"
          y1="184"
          x2="646"
          y2="204"
          stroke="#16a34a"
          strokeWidth="1.8"
          markerEnd="url(#c1-arr-green)"
        />
      </svg>
    </WikiSvgFrame>
  )
}

export function Case2HybridSvg() {
  return (
    <WikiSvgFrame title="案例二拓扑：云上公网中心网关 + 总部双机 Site HA + 分支受控 Site-to-Site">
      <svg viewBox="0 0 820 320" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="c2" />
        <rect x="240" y="14" width="340" height="56" rx="10" fill="#3268e7" />
        <text x="410" y="38" textAnchor="middle" fontSize="13" fontWeight="700" fill="#ffffff">
          云上公网中心网关（vpn.example.com）
        </text>
        <text x="410" y="57" textAnchor="middle" fontSize="10.5" fill="#dbeafe" fontFamily={mono}>
          Site HA: hq-core-ha (Failover 15s) · Site-to-Site 控制面
        </text>

        {/* HQ HA Group */}
        <rect
          x="24"
          y="106"
          width="440"
          height="196"
          rx="12"
          fill="#f0fdf4"
          stroke="#4ade80"
          strokeDasharray="5 3"
        />
        <text x="40" y="128" fontSize="12" fontWeight="700" fill="#166534">
          总部机房内网（无公网 IP · 10.10.0.0/16）
        </text>
        <rect
          x="44"
          y="142"
          width="186"
          height="56"
          rx="8"
          fill="#ffffff"
          stroke="#16a34a"
          strokeWidth="1.8"
        />
        <text x="137" y="165" textAnchor="middle" fontSize="12" fontWeight="700" fill="#166534">
          总部节点 A（Active · P10）
        </text>
        <text x="137" y="184" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          WG 10.68.0.11/32
        </text>

        <rect x="256" y="142" width="186" height="56" rx="8" fill="#ffffff" stroke="#86efac" />
        <text x="349" y="165" textAnchor="middle" fontSize="12" fontWeight="700" fill="#15803d">
          总部节点 B（Standby · P20）
        </text>
        <text x="349" y="184" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          WG 10.68.0.12/32
        </text>

        <rect x="104" y="226" width="280" height="58" rx="9" fill="#ffffff" stroke="#cbd5e1" />
        <text x="244" y="249" textAnchor="middle" fontSize="12" fontWeight="700" fill="#0f172a">
          总部核心业务与数据库集群
        </text>
        <text x="244" y="269" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          PostgreSQL: 10.10.20.15:5432
        </text>

        {/* Branch */}
        <rect
          x="506"
          y="106"
          width="290"
          height="196"
          rx="12"
          fill="#fffbeb"
          stroke="#fbbf24"
          strokeDasharray="5 3"
        />
        <text x="522" y="128" fontSize="12" fontWeight="700" fill="#92400e">
          华南工厂内网（动态宽带 · 10.30.0.0/16）
        </text>
        <rect
          x="546"
          y="142"
          width="210"
          height="56"
          rx="8"
          fill="#ffffff"
          stroke="#d97706"
          strokeWidth="1.6"
        />
        <text x="651" y="165" textAnchor="middle" fontSize="12" fontWeight="700" fill="#92400e">
          华南工厂接入节点
        </text>
        <text x="651" y="184" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          OVPN 10.8.0.201/32
        </text>

        <rect x="546" y="226" width="210" height="58" rx="9" fill="#ffffff" stroke="#cbd5e1" />
        <text x="651" y="249" textAnchor="middle" fontSize="12" fontWeight="700" fill="#0f172a">
          MES 数据采集服务器
        </text>
        <text x="651" y="269" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          10.30.5.20/32
        </text>

        <line
          x1="137"
          y1="142"
          x2="340"
          y2="72"
          stroke="#16a34a"
          strokeWidth="2"
          markerEnd="url(#c2-arr-green)"
        />
        <line
          x1="349"
          y1="142"
          x2="395"
          y2="72"
          stroke="#86efac"
          strokeWidth="1.6"
          strokeDasharray="4 3"
          markerEnd="url(#c2-arr-green)"
        />
        <line
          x1="651"
          y1="142"
          x2="480"
          y2="72"
          stroke="#d97706"
          strokeWidth="2"
          markerEnd="url(#c2-arr-amber)"
        />
        <line
          x1="137"
          y1="198"
          x2="210"
          y2="224"
          stroke="#16a34a"
          strokeWidth="1.6"
          markerEnd="url(#c2-arr-green)"
        />
        <line
          x1="651"
          y1="198"
          x2="651"
          y2="224"
          stroke="#d97706"
          strokeWidth="1.6"
          markerEnd="url(#c2-arr-amber)"
        />
        <line
          x1="544"
          y1="256"
          x2="388"
          y2="256"
          stroke="#3268e7"
          strokeWidth="2"
          strokeDasharray="6 3"
          markerEnd="url(#c2-arr-blue)"
        />
        <text x="466" y="248" textAnchor="middle" fontSize="10.5" fontWeight="700" fill="#2254d2">
          单向 tcp:5432
        </text>
      </svg>
    </WikiSvgFrame>
  )
}

export function Case4GlobalSvg() {
  return (
    <WikiSvgFrame title="案例四拓扑：多地域 TLS 1.3 mTLS 网关集群 + WG-over-TLS 443 抗封锁 + 受控 Exit Node">
      <svg viewBox="0 0 820 290" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="c4" />
        <rect x="240" y="14" width="340" height="56" rx="10" fill="#17202f" />
        <text x="410" y="38" textAnchor="middle" fontSize="13" fontWeight="700" fill="#ffffff">
          控制面：openvpn-admin（上海主控 · 统一策略中心）
        </text>
        <text x="410" y="56" textAnchor="middle" fontSize="10.5" fill="#94a3b8">
          并发策略扇出 · 逐台确认 · 独立管理平面 mTLS CA
        </text>

        <rect
          x="40"
          y="110"
          width="320"
          height="72"
          rx="10"
          fill="#eef4ff"
          stroke="#3268e7"
          strokeWidth="1.6"
        />
        <text x="200" y="135" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#1e3a8a">
          华东主网关（cn-east · Unix Socket）
        </text>
        <text x="200" y="156" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          UDP :51820 + WSS :443 (/wg-tunnel)
        </text>
        <text x="200" y="172" textAnchor="middle" fontSize="10" fill="#64748b">
          低延迟接入国内研发与生产 VPC
        </text>

        <rect
          x="460"
          y="110"
          width="320"
          height="72"
          rx="10"
          fill="#f0fdf4"
          stroke="#16a34a"
          strokeWidth="1.6"
        />
        <text x="620" y="135" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#166534">
          新加坡边缘网关（ap-sg · TLS 1.3 mTLS :9443）
        </text>
        <text x="620" y="156" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          UDP :51820 + WSS :443 + 受控 Exit Node
        </text>
        <text x="620" y="172" textAnchor="middle" fontSize="10" fill="#15803d">
          固定海外白名单出口（严格屏蔽私网绕过）
        </text>

        <rect x="40" y="216" width="320" height="58" rx="9" fill="#ffffff" stroke="#cbd5e1" />
        <text x="200" y="239" textAnchor="middle" fontSize="12" fontWeight="700" fill="#0f172a">
          国内办公员工（openvpn-sync probe）
        </text>
        <text x="200" y="259" textAnchor="middle" fontSize="10.5" fill="#475569">
          自动 RTT / MTU 测速选择最低延迟网关
        </text>

        <rect x="460" y="216" width="320" height="58" rx="9" fill="#ffffff" stroke="#cbd5e1" />
        <text x="620" y="239" textAnchor="middle" fontSize="12" fontWeight="700" fill="#0f172a">
          海外 / 酒店受限 Wi-Fi（仅放行 TCP 443）
        </text>
        <text x="620" y="259" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          openvpn-sync tunnel → HTTPS/WSS 443 穿透
        </text>

        <line
          x1="330"
          y1="70"
          x2="220"
          y2="108"
          stroke="#3268e7"
          strokeWidth="2"
          markerEnd="url(#c4-arr-blue)"
        />
        <line
          x1="490"
          y1="70"
          x2="600"
          y2="108"
          stroke="#16a34a"
          strokeWidth="2"
          markerEnd="url(#c4-arr-green)"
        />
        <line
          x1="200"
          y1="216"
          x2="200"
          y2="184"
          stroke="#3268e7"
          strokeWidth="1.8"
          markerEnd="url(#c4-arr-blue)"
        />
        <line
          x1="620"
          y1="216"
          x2="620"
          y2="184"
          stroke="#16a34a"
          strokeWidth="1.8"
          markerEnd="url(#c4-arr-green)"
        />
      </svg>
    </WikiSvgFrame>
  )
}

export function Case5ZeroTrustSvg() {
  return (
    <WikiSvgFrame title="案例五闭环：SCIM 2.0 供号 → OIDC/Passkeys → 权限感知 DNS → JIT 审批 → 离职秒级撤权">
      <svg viewBox="0 0 820 220" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="c5" />
        {[
          {
            x: 14,
            bg: '#eef4ff',
            stroke: '#3268e7',
            title: '1. 身份入职',
            l1: 'Okta / 飞书 SCIM',
            l2: '自动建号与部门继承',
            l3: 'OIDC + Passkeys',
          },
          {
            x: 176,
            bg: '#f0fdf4',
            stroke: '#16a34a',
            title: '2. 权限感知 DNS',
            l1: '网关 :53 私有 DNS',
            l2: '已授权 → 真实 IP',
            l3: '未授权 → NXDOMAIN',
          },
          {
            x: 338,
            bg: '#fffbeb',
            stroke: '#d97706',
            title: '3. JIT 临时提权',
            l1: '门户自助申请生产',
            l2: 'Owner 审批防自批',
            l3: '4h TTL 自动回收',
          },
          {
            x: 500,
            bg: '#faf5ff',
            stroke: '#7c3aed',
            title: '4. 持续监测',
            l1: 'NFLOG 64B 审计',
            l2: '扫描/旅行异常检测',
            l3: 'Syslog 实时推 SIEM',
          },
          {
            x: 662,
            bg: '#fef2f2',
            stroke: '#dc2626',
            title: '5. 离职秒撤权',
            l1: 'SCIM active=false',
            l2: '清会话 + 吊销 CRL',
            l3: '阻断存量 TCP/UDP',
          },
        ].map((step, i) => (
          <g key={step.title}>
            <rect
              x={step.x}
              y="36"
              width="144"
              height="148"
              rx="10"
              fill={step.bg}
              stroke={step.stroke}
              strokeWidth="1.6"
            />
            <text
              x={step.x + 72}
              y="64"
              textAnchor="middle"
              fontSize="12.5"
              fontWeight="700"
              fill="#0f172a"
            >
              {step.title}
            </text>
            <text x={step.x + 72} y="96" textAnchor="middle" fontSize="11" fill="#334155">
              {step.l1}
            </text>
            <text x={step.x + 72} y="122" textAnchor="middle" fontSize="11" fill="#334155">
              {step.l2}
            </text>
            <text
              x={step.x + 72}
              y="148"
              textAnchor="middle"
              fontSize="11"
              fontWeight="600"
              fill="#1e293b"
            >
              {step.l3}
            </text>
            {i < 4 && (
              <line
                x1={step.x + 144}
                y1="110"
                x2={step.x + 160}
                y2="110"
                stroke="#64748b"
                strokeWidth="2"
                markerEnd="url(#c5-arr-slate)"
              />
            )}
          </g>
        ))}
      </svg>
    </WikiSvgFrame>
  )
}

export function Case6HomePveSvg() {
  return (
    <WikiSvgFrame
      title="案例六拓扑：无公网 IP 家庭 PVE（Debian LXC WireGuard 节点）+ 云端网关 + 全内网 / ZTNA 双模式访问"
      caption="Debian LXC 共享 PVE 宿主机内核原生 WireGuard，7×24 稳定回连云端；外出既可直连整个 192.168.10.0/24 内网，也可免客户端通过 ZTNA 浏览器访问 PVE。"
    >
      <svg viewBox="0 0 820 310" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="c6" />

        {/* Left: External Clients */}
        <rect
          x="16"
          y="22"
          width="210"
          height="108"
          rx="10"
          fill="#eef4ff"
          stroke="#3268e7"
          strokeWidth="1.6"
        />
        <text x="121" y="48" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#1e3a8a">
          外出个人电脑 / 手机
        </text>
        <text x="121" y="70" textAnchor="middle" fontSize="11" fill="#334155" fontFamily={mono}>
          WireGuard · 10.68.0.3/32
        </text>
        <text x="121" y="92" textAnchor="middle" fontSize="10.5" fill="#475569">
          直连整个家庭 192.168.10.0/24
        </text>
        <text x="121" y="112" textAnchor="middle" fontSize="10" fill="#1d4ed8">
          PVE / NAS / Windows / SSH / RDP
        </text>

        <rect
          x="16"
          y="164"
          width="210"
          height="116"
          rx="10"
          fill="#faf5ff"
          stroke="#7c3aed"
          strokeWidth="1.6"
        />
        <text x="121" y="190" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#5b21b6">
          任意终端浏览器（免客户端）
        </text>
        <text x="121" y="212" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          /ztna/pve/（自动子路径重写）
        </text>
        <text x="121" y="232" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          或 https://pve.vpn.example.com
        </text>
        <text x="121" y="256" textAnchor="middle" fontSize="10" fill="#6b21a8">
          独立子域名 SSO · noVNC 原生透传
        </text>

        {/* Middle: Cloud Gateway */}
        <rect
          x="278"
          y="46"
          width="214"
          height="216"
          rx="12"
          fill="#ffffff"
          stroke="#16a34a"
          strokeWidth="1.8"
        />
        <rect x="278" y="46" width="214" height="30" rx="10" fill="#16a34a" />
        <text x="385" y="66" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#ffffff">
          云端单台网关（有公网 IP）
        </text>

        <rect x="294" y="90" width="182" height="68" rx="8" fill="#f0fdf4" stroke="#86efac" />
        <text x="385" y="112" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#166534">
          wg-vpn（10.68.0.1/24）
        </text>
        <text x="385" y="131" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          site_forward 零信任转发
        </text>
        <text x="385" y="148" textAnchor="middle" fontSize="10" fill="#15803d">
          默认拒绝 + 实时在线撤权
        </text>

        <rect x="294" y="174" width="182" height="72" rx="8" fill="#faf5ff" stroke="#d8b4fe" />
        <text x="385" y="196" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#6b21a8">
          openvpn-admin ZTNA 代理
        </text>
        <text x="385" y="215" textAnchor="middle" fontSize="10" fill="#475569" fontFamily={mono}>
          vpn_output/input 最小权限
        </text>
        <text x="385" y="232" textAnchor="middle" fontSize="10" fill="#6b21a8" fontFamily={mono}>
          仅放行 192.168.10.3:8006
        </text>

        {/* Right: Home LAN */}
        <rect
          x="544"
          y="16"
          width="260"
          height="278"
          rx="12"
          fill="#fffbeb"
          stroke="#d97706"
          strokeWidth="1.6"
          strokeDasharray="6 4"
        />
        <text x="674" y="40" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#92400e">
          家庭内网 192.168.10.0/24（无公网 IP）
        </text>

        {/* PVE Host Box */}
        <rect
          x="560"
          y="54"
          width="228"
          height="148"
          rx="10"
          fill="#ffffff"
          stroke="#f59e0b"
          strokeWidth="1.5"
        />
        <text x="674" y="75" textAnchor="middle" fontSize="12" fontWeight="700" fill="#78350f">
          Proxmox VE 宿主机
        </text>
        <text x="674" y="93" textAnchor="middle" fontSize="10.5" fill="#92400e" fontFamily={mono}>
          https://192.168.10.3:8006
        </text>

        {/* LXC inside PVE */}
        <rect
          x="574"
          y="106"
          width="200"
          height="84"
          rx="8"
          fill="#f0fdf4"
          stroke="#16a34a"
          strokeWidth="1.4"
        />
        <text x="674" y="126" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#166534">
          Debian 12 LXC（wg-node）
        </text>
        <text x="674" y="144" textAnchor="middle" fontSize="10" fill="#334155" fontFamily={mono}>
          1C / 256MB · LAN .250 · WG 10.68.0.2
        </text>
        <text x="674" y="162" textAnchor="middle" fontSize="10" fill="#15803d">
          主动连云端 + ip_forward + MASQUERADE
        </text>
        <text x="674" y="179" textAnchor="middle" fontSize="9.5" fill="#475569">
          共享宿主机内核 · 开机自启 7×24 稳定
        </text>

        {/* Other Home LAN Devices */}
        <rect x="560" y="216" width="228" height="62" rx="9" fill="#ffffff" stroke="#cbd5e1" />
        <text x="674" y="239" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#0f172a">
          其他家庭局域网设备
        </text>
        <text x="674" y="259" textAnchor="middle" fontSize="10.5" fill="#475569" fontFamily={mono}>
          Windows (.10) · NAS · 路由器 · VM
        </text>

        {/* Arrows */}
        <line
          x1="226"
          y1="76"
          x2="276"
          y2="112"
          stroke="#3268e7"
          strokeWidth="2"
          markerEnd="url(#c6-arr-blue)"
        />
        <line
          x1="226"
          y1="216"
          x2="276"
          y2="210"
          stroke="#7c3aed"
          strokeWidth="2"
          markerEnd="url(#c6-arr-blue)"
        />
        <line
          x1="492"
          y1="146"
          x2="572"
          y2="146"
          stroke="#16a34a"
          strokeWidth="2.2"
          markerStart="url(#c6-arr-green)"
          markerEnd="url(#c6-arr-green)"
        />
        <text x="532" y="136" textAnchor="middle" fontSize="9.5" fontWeight="600" fill="#166534">
          UDP 51820
        </text>
        <line
          x1="674"
          y1="190"
          x2="674"
          y2="214"
          stroke="#d97706"
          strokeWidth="1.8"
          markerEnd="url(#c6-arr-amber)"
        />
      </svg>
    </WikiSvgFrame>
  )
}

export function Case6HomeVariantsSvg() {
  return (
    <WikiSvgFrame
      title="无 PVE 场景拓扑对比：独立 Linux 全内网转发（免改路由器） vs Windows 接入节点（双模式）"
      caption="左/上：无 PVE 时用任意常开 Linux 主机做 MASQUERADE 转发，免改路由器访问全内网；右/下：Windows 节点支持「隧道地址仅连本机」与「内网模式三层转发（需路由器回程）」两种模式。"
    >
      <svg viewBox="0 0 820 400" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="c6v" />

        {/* === Top Lane: Scheme B - Standalone Linux Host === */}
        <rect
          x="12"
          y="10"
          width="796"
          height="176"
          rx="12"
          fill="#f0fdf4"
          stroke="#4ade80"
          strokeWidth="1.4"
        />
        <text x="28" y="33" fontSize="12.5" fontWeight="700" fill="#166534">
          方案 B（无 PVE 首选）：独立 Linux 主机 / 树莓派 / 软路由做全内网转发（SNAT 免改主路由）
        </text>

        <rect x="28" y="50" width="166" height="118" rx="9" fill="#eef4ff" stroke="#3268e7" />
        <text x="111" y="76" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#1e3a8a">
          云端网关 + 外出终端
        </text>
        <text x="111" y="98" textAnchor="middle" fontSize="10" fill="#334155" fontFamily={mono}>
          WG 10.68.0.0/24
        </text>
        <text x="111" y="118" textAnchor="middle" fontSize="10" fill="#475569">
          个人 WireGuard / ZTNA
        </text>
        <text x="111" y="138" textAnchor="middle" fontSize="10" fill="#1d4ed8">
          nftables 默认拒绝鉴权
        </text>

        <rect
          x="246"
          y="50"
          width="256"
          height="118"
          rx="9"
          fill="#ffffff"
          stroke="#16a34a"
          strokeWidth="1.8"
        />
        <text x="374" y="75" textAnchor="middle" fontSize="12" fontWeight="700" fill="#166534">
          独立 Linux 接入主机（Debian / Ubuntu）
        </text>
        <text x="374" y="96" textAnchor="middle" fontSize="10" fill="#334155" fontFamily={mono}>
          LAN 192.168.10.250 · WG 10.68.0.2
        </text>
        <text x="374" y="117" textAnchor="middle" fontSize="10" fill="#15803d">
          wg-quick@wg-node 开机自启
        </text>
        <text x="374" y="136" textAnchor="middle" fontSize="10" fill="#15803d">
          ip_forward=1 + nft/iptables MASQUERADE
        </text>
        <text x="374" y="154" textAnchor="middle" fontSize="9.5" fill="#475569">
          出局域网源 IP 自动伪装为 .250 → 无需改主路由
        </text>

        <rect x="554" y="50" width="236" height="118" rx="9" fill="#ffffff" stroke="#cbd5e1" />
        <text x="672" y="75" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#0f172a">
          家庭全内网 192.168.10.0/24
        </text>
        <text x="672" y="98" textAnchor="middle" fontSize="10" fill="#475569" fontFamily={mono}>
          Windows 台式机 (.10) · RDP/SMB
        </text>
        <text x="672" y="118" textAnchor="middle" fontSize="10" fill="#475569" fontFamily={mono}>
          NAS (.20) · 路由器 (.1) · 监控/IoT
        </text>
        <text x="672" y="142" textAnchor="middle" fontSize="10" fill="#166534">
          零侵入 · 全内网主机直接回包给 .250
        </text>

        <line
          x1="194"
          y1="109"
          x2="244"
          y2="109"
          stroke="#16a34a"
          strokeWidth="2"
          markerStart="url(#c6v-arr-green)"
          markerEnd="url(#c6v-arr-green)"
        />
        <line
          x1="502"
          y1="109"
          x2="552"
          y2="109"
          stroke="#16a34a"
          strokeWidth="2"
          markerEnd="url(#c6v-arr-green)"
        />

        {/* === Bottom Lane: Scheme C - Windows Access Node (2 Modes) === */}
        <rect
          x="12"
          y="202"
          width="796"
          height="186"
          rx="12"
          fill="#fffbeb"
          stroke="#f59e0b"
          strokeWidth="1.4"
        />
        <text x="28" y="225" fontSize="12.5" fontWeight="700" fill="#92400e">
          方案 C：Windows 作为 WireGuard 接入节点 —— 支持「仅连本机」与「三层路由转发」两种模式
        </text>

        {/* Mode C1: Tunnel Mode */}
        <rect
          x="28"
          y="242"
          width="368"
          height="130"
          rx="9"
          fill="#ffffff"
          stroke="#3268e7"
          strokeWidth="1.5"
        />
        <rect x="28" y="242" width="368" height="26" rx="8" fill="#3268e7" />
        <text x="212" y="259" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#ffffff">
          模式 C1：隧道地址访问（tunnel）— 仅连这台 Windows
        </text>
        <text x="44" y="288" fontSize="10.5" fill="#1e293b">
          • 仅访问节点固定隧道 IP（如{' '}
          <tspan fontFamily={mono} fill="#1d4ed8">
            10.68.0.2:3389
          </tspan>
          ）
        </text>
        <text x="44" y="310" fontSize="10.5" fill="#1e293b">
          • 无需开网卡转发 / 弱主机，不改动家庭路由器
        </text>
        <text x="44" y="332" fontSize="10.5" fill="#1e293b">
          • 仅本机可达，无法经此 Windows 访问局域网其他设备
        </text>
        <text x="44" y="354" fontSize="10" fill="#475569">
          适合：只想远程桌面/文件连回家里这台 Windows 电脑
        </text>

        {/* Mode C2: LAN Routed Mode */}
        <rect
          x="416"
          y="242"
          width="376"
          height="130"
          rx="9"
          fill="#ffffff"
          stroke="#d97706"
          strokeWidth="1.5"
        />
        <rect x="416" y="242" width="376" height="26" rx="8" fill="#d97706" />
        <text x="604" y="259" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#ffffff">
          模式 C2：内网资源访问（lan）— Windows 做三层路由转发
        </text>
        <text x="432" y="288" fontSize="10.5" fill="#1e293b">
          • 运行 Windows 部署包{' '}
          <tspan fontFamily={mono} fill="#92400e">
            install.ps1
          </tspan>
          （自动设转发 + 每分钟修复）
        </text>
        <text x="432" y="310" fontSize="10.5" fill="#1e293b">
          • 访问本机 LAN IP（.10）直通；访问其他设备须做路由回程：
        </text>
        <text x="432" y="332" fontSize="10.5" fill="#b45309" fontWeight="600" fontFamily={mono}>
          主路由静态路由: 10.68.0.0/24 → 下一跳 192.168.10.10
        </text>
        <text x="432" y="354" fontSize="10" fill="#475569">
          限制：Windows 不做 SNAT，且关机/休眠会导致全内网断连
        </text>
      </svg>
    </WikiSvgFrame>
  )
}

export function Case7EdgeTunnelSvg() {
  return (
    <WikiSvgFrame title="案例七拓扑：统一 443 SNI 复用 + 无公网 IP 出向反向连接器 + 托管零信任代理">
      <svg viewBox="0 0 820 350" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="c7" />

        {/* Left: External callers */}
        <rect x="20" y="24" width="210" height="72" rx="10" fill="#eff6ff" stroke="#60a5fa" />
        <text x="125" y="48" textAnchor="middle" fontSize="12" fontWeight="700" fill="#1e3a8a">
          浏览器 / Webhook / MQTT
        </text>
        <text x="125" y="66" textAnchor="middle" fontSize="10" fill="#475569" fontFamily={mono}>
          仅访问单一公网 TCP 443
        </text>
        <text x="125" y="82" textAnchor="middle" fontSize="9.5" fill="#2563eb">
          免装任何 VPN 虚拟网卡
        </text>

        <rect x="20" y="132" width="210" height="82" rx="10" fill="#f0fdf4" stroke="#4ade80" />
        <text x="125" y="156" textAnchor="middle" fontSize="12" fontWeight="700" fill="#166534">
          研发终端 / CI 构建机
        </text>
        <text x="125" y="175" textAnchor="middle" fontSize="10" fill="#475569" fontFamily={mono}>
          openvpn-sync forward (443)
        </text>
        <text x="125" y="193" textAnchor="middle" fontSize="10" fill="#475569" fontFamily={mono}>
          HTTP :13128 / SOCKS5 :11080
        </text>
        <text x="125" y="208" textAnchor="middle" fontSize="9.5" fill="#15803d">
          个人令牌 gax_me_* 鉴权
        </text>

        {/* Center: Cloud Unified Edge */}
        <rect x="278" y="20" width="264" height="224" rx="12" fill="#1e293b" />
        <text x="410" y="44" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#ffffff">
          云端统一边缘控制面（TCP 443）
        </text>
        <rect x="294" y="58" width="232" height="44" rx="8" fill="#334155" stroke="#60a5fa" />
        <text x="410" y="77" textAnchor="middle" fontSize="11" fontWeight="700" fill="#93c5fd">
          443 TLS SNI 透明复用器
        </text>
        <text x="410" y="93" textAnchor="middle" fontSize="9.5" fill="#cbd5e1" fontFamily={mono}>
          mqtt.edge → 零解密四层透传 · 其余 → HTTPS
        </text>

        <rect x="294" y="114" width="232" height="50" rx="8" fill="#334155" stroke="#a78bfa" />
        <text x="410" y="134" textAnchor="middle" fontSize="11" fontWeight="700" fill="#ddd6fe">
          反向隧道 Hub + 护栏引擎
        </text>
        <text x="410" y="152" textAnchor="middle" fontSize="9.5" fill="#cbd5e1">
          零信任 L7/L4 · 公开限流/过期/一键熔断
        </text>

        <rect x="294" y="176" width="232" height="52" rx="8" fill="#334155" stroke="#34d399" />
        <text x="410" y="196" textAnchor="middle" fontSize="11" fontWeight="700" fill="#6ee7b7">
          托管零信任代理（HTTP / SOCKS5）
        </text>
        <text x="410" y="214" textAnchor="middle" fontSize="9.5" fill="#cbd5e1">
          先鉴权后解析 · 严防 RFC 1918 私网逃逸
        </text>

        {/* Right: Isolated On-Premise LAN */}
        <rect
          x="586"
          y="24"
          width="214"
          height="296"
          rx="12"
          fill="#fffbeb"
          stroke="#f59e0b"
          strokeDasharray="5 3"
        />
        <text x="693" y="46" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#92400e">
          隔离机房（无公网 IP · 禁入站/UDP）
        </text>
        <rect
          x="602"
          y="62"
          width="182"
          height="58"
          rx="8"
          fill="#ffffff"
          stroke="#d97706"
          strokeWidth="1.8"
        />
        <text x="693" y="84" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#92400e">
          openvpn-sync connector
        </text>
        <text x="693" y="101" textAnchor="middle" fontSize="9.5" fill="#475569" fontFamily={mono}>
          仅出向 WSS 443 · 本地白名单
        </text>

        <rect x="602" y="142" width="182" height="44" rx="8" fill="#ffffff" stroke="#cbd5e1" />
        <text x="693" y="161" textAnchor="middle" fontSize="11" fontWeight="700" fill="#0f172a">
          内部 ERP / Webhook (L7)
        </text>
        <text x="693" y="177" textAnchor="middle" fontSize="9.5" fill="#475569" fontFamily={mono}>
          10.60.1.20:8080
        </text>

        <rect x="602" y="198" width="182" height="44" rx="8" fill="#ffffff" stroke="#cbd5e1" />
        <text x="693" y="217" textAnchor="middle" fontSize="11" fontWeight="700" fill="#0f172a">
          隔离 PostgreSQL (L4 TCP)
        </text>
        <text x="693" y="233" textAnchor="middle" fontSize="9.5" fill="#475569" fontFamily={mono}>
          10.60.1.30:5432
        </text>

        <rect x="602" y="254" width="182" height="48" rx="8" fill="#ffffff" stroke="#cbd5e1" />
        <text x="693" y="274" textAnchor="middle" fontSize="11" fontWeight="700" fill="#0f172a">
          MQTT / 内部 TLS (SNI 透传)
        </text>
        <text x="693" y="291" textAnchor="middle" fontSize="9.5" fill="#475569" fontFamily={mono}>
          10.60.1.40:8883 (端到端 TLS)
        </text>

        {/* Bottom audit bar */}
        <rect x="20" y="264" width="522" height="56" rx="10" fill="#f8fafc" stroke="#cbd5e1" />
        <text x="281" y="287" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="#0f172a">
          统一边缘访问审计（edge_access_logs）+ 一键熔断
        </text>
        <text x="281" y="306" textAnchor="middle" fontSize="10" fill="#475569">
          全量记录 L7 / L4 / HTTP / SOCKS5 身份、来源 IP、目标与放行/拒绝原因
        </text>

        {/* Arrows */}
        <line
          x1="230"
          y1="60"
          x2="276"
          y2="78"
          stroke="#2563eb"
          strokeWidth="1.8"
          markerEnd="url(#c7-arr-blue)"
        />
        <line
          x1="230"
          y1="172"
          x2="276"
          y2="172"
          stroke="#16a34a"
          strokeWidth="1.8"
          markerEnd="url(#c7-arr-green)"
        />
        <line
          x1="602"
          y1="92"
          x2="544"
          y2="132"
          stroke="#d97706"
          strokeWidth="2"
          markerEnd="url(#c7-arr-amber)"
        />
        <text x="564" y="102" textAnchor="middle" fontSize="9" fontWeight="700" fill="#b45309">
          出向 WSS
        </text>
      </svg>
    </WikiSvgFrame>
  )
}

export function Case8SDWANSvg() {
  return (
    <WikiSvgFrame title="案例八拓扑：多网关 wg-mesh 加密骨干网 + 多出口智能分流 (PBR) + SLA 自动容灾">
      <svg viewBox="0 0 820 350" xmlns="http://www.w3.org/2000/svg" fontFamily={font}>
        <Defs prefix="c8" />

        {/* Left: VPN Users */}
        <rect x="20" y="96" width="166" height="144" rx="10" fill="#eff6ff" stroke="#60a5fa" />
        <text x="103" y="122" textAnchor="middle" fontSize="12" fontWeight="700" fill="#1e3a8a">
          研发终端（不改配置）
        </text>
        <text x="103" y="146" textAnchor="middle" fontSize="10" fill="#475569">
          OpenVPN / WireGuard
        </text>
        <text x="103" y="168" textAnchor="middle" fontSize="10" fill="#2563eb" fontFamily={mono}>
          就近连入华东主网关
        </text>
        <text x="103" y="194" textAnchor="middle" fontSize="9.5" fill="#475569">
          访问内网 / AI SaaS /
        </text>
        <text x="103" y="212" textAnchor="middle" fontSize="9.5" fill="#475569">
          海外白名单 API 一次连入
        </text>

        {/* Center: East China Primary Gateway with PBR */}
        <rect x="220" y="28" width="248" height="292" rx="12" fill="#1e293b" />
        <text x="344" y="54" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#ffffff">
          华东主网关（100.127.0.1）
        </text>
        <text x="344" y="72" textAnchor="middle" fontSize="9.5" fill="#93c5fd" fontFamily={mono}>
          wg-mesh UDP 51821 · nftables PBR
        </text>

        <rect x="236" y="88" width="216" height="50" rx="8" fill="#334155" stroke="#f87171" />
        <text x="344" y="108" textAnchor="middle" fontSize="10.5" fontWeight="700" fill="#fca5a5">
          1. 私网保护红线（最先执行）
        </text>
        <text x="344" y="126" textAnchor="middle" fontSize="9.5" fill="#e2e8f0" fontFamily={mono}>
          @exit_private_v4 return → 内网授权链
        </text>

        <rect x="236" y="150" width="216" height="68" rx="8" fill="#334155" stroke="#60a5fa" />
        <text x="344" y="170" textAnchor="middle" fontSize="10.5" fontWeight="700" fill="#93c5fd">
          2. DNS → nftables 动态分流
        </text>
        <text x="344" y="188" textAnchor="middle" fontSize="9.5" fill="#e2e8f0" fontFamily={mono}>
          openai.com / github.com → 0x101
        </text>
        <text x="344" y="205" textAnchor="middle" fontSize="9.5" fill="#e2e8f0" fontFamily={mono}>
          美西白名单 CIDR → 0x102 · CN → direct
        </text>

        <rect x="236" y="230" width="216" height="72" rx="8" fill="#334155" stroke="#34d399" />
        <text x="344" y="250" textAnchor="middle" fontSize="10.5" fontWeight="700" fill="#6ee7b7">
          3. linkprobe + SLA 迟滞容灾
        </text>
        <text x="344" y="268" textAnchor="middle" fontSize="9.5" fill="#e2e8f0">
          RTT &gt; 250ms 或丢包 ≥ 5% 连续 3 次
        </text>
        <text x="344" y="286" textAnchor="middle" fontSize="9.5" fill="#a7f3d0">
          自动切至备用出口 · 冷却 120s 防抖
        </text>

        {/* Right Top: Singapore Primary Exit */}
        <rect
          x="526"
          y="28"
          width="272"
          height="88"
          rx="10"
          fill="#f0fdf4"
          stroke="#16a34a"
          strokeWidth="1.8"
        />
        <text x="662" y="52" textAnchor="middle" fontSize="12" fontWeight="700" fill="#166534">
          新加坡主出口网关（exit-sg）
        </text>
        <text x="662" y="72" textAnchor="middle" fontSize="10" fill="#475569" fontFamily={mono}>
          wg-mesh: 100.127.x.x · Table 101 / 0x101
        </text>
        <text x="662" y="92" textAnchor="middle" fontSize="10" fill="#15803d">
          主载 AI SaaS / GitHub · Fallback → exit-us
        </text>

        {/* Right Middle: US West Standby / Specific Exit */}
        <rect
          x="526"
          y="132"
          width="272"
          height="88"
          rx="10"
          fill="#faf5ff"
          stroke="#9333ea"
          strokeWidth="1.6"
        />
        <text x="662" y="156" textAnchor="middle" fontSize="12" fontWeight="700" fill="#6b21a8">
          美西网关（exit-us · 固定出口 + 容灾备路）
        </text>
        <text x="662" y="176" textAnchor="middle" fontSize="10" fill="#475569" fontFamily={mono}>
          wg-mesh: 100.127.y.y · Table 102 / 0x102
        </text>
        <text x="662" y="196" textAnchor="middle" fontSize="10" fill="#7e22ce">
          承载北美白名单 API + 承接新加坡 SLA 切换
        </text>

        {/* Right Bottom: Direct / Intranet */}
        <rect x="526" y="236" width="272" height="84" rx="10" fill="#f8fafc" stroke="#94a3b8" />
        <text x="662" y="260" textAnchor="middle" fontSize="12" fontWeight="700" fill="#0f172a">
          企业内网资源 & 国内公网直出
        </text>
        <text x="662" y="280" textAnchor="middle" fontSize="10" fill="#475569" fontFamily={mono}>
          10.0.0.0/8 · 172.16.0.0/12 · CN Direct
        </text>
        <text x="662" y="300" textAnchor="middle" fontSize="10" fill="#334155">
          零绕行海外 · 内网仍受零信任逐包鉴权
        </text>

        {/* Arrows */}
        <line
          x1="186"
          y1="168"
          x2="218"
          y2="168"
          stroke="#2563eb"
          strokeWidth="2"
          markerEnd="url(#c8-arr-blue)"
        />
        <line
          x1="468"
          y1="114"
          x2="524"
          y2="72"
          stroke="#16a34a"
          strokeWidth="2"
          markerEnd="url(#c8-arr-green)"
        />
        <line
          x1="468"
          y1="184"
          x2="524"
          y2="176"
          stroke="#9333ea"
          strokeWidth="1.8"
          strokeDasharray="4 3"
          markerEnd="url(#c8-arr-purple)"
        />
        <line
          x1="468"
          y1="262"
          x2="524"
          y2="276"
          stroke="#64748b"
          strokeWidth="1.8"
          markerEnd="url(#c8-arr-slate)"
        />
      </svg>
    </WikiSvgFrame>
  )
}
