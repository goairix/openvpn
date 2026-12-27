import {
  WikiBadges,
  WikiCallout,
  WikiCode,
  WikiCodeBlock,
  WikiSection,
  WikiTable,
} from '@/pages/docs/components'
import {
  Case1VpcSvg,
  Case2HybridSvg,
  Case4GlobalSvg,
  Case5ZeroTrustSvg,
  Case6HomePveSvg,
  Case6HomeVariantsSvg,
  Case7EdgeTunnelSvg,
  Case8SDWANSvg,
  OverlapNetnsSvg,
} from '@/pages/docs/diagrams'
import type { WikiArticle } from '@/pages/docs/types'

export const case1VpcArticle: WikiArticle = {
  slug: 'case-1-vpc',
  category: '实战组网',
  navTitle: '案例一：单云 VPC 运维',
  title: '组网案例一：单云 VPC 生产运维与无客户端 ZTNA 接入',
  summary:
    '最经典的云上最小权限落地形态：关闭全部业务 ECS 公网端口，单网关 NAT 直连云 VPC，结合 L4 端口规则、Step-Up 二次重认证与无客户端 ZTNA 发布监控大盘。',
  audience: '云运维工程师 / 安全负责人',
  readMinutes: 5,
  keywords: ['案例一', '单云 VPC', 'NAT', 'Step-Up', 'ZTNA', 'Grafana', 'L4 端口'],
  headings: [
    { id: 'c1-bg', title: '1. 业务需求与拓扑图', level: 2 },
    { id: 'c1-plan', title: '2. 网段与资源授权规划', level: 2 },
    { id: 'c1-steps', title: '3. 实施步骤与验收标准', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="c1-bg" title="1. 业务需求与拓扑图">
        <WikiBadges
          items={[
            { label: '单网关直连 VPC', color: 'blue' },
            { label: 'NAT 免改路由表', color: 'green' },
            { label: 'L4 端口最小权限', color: 'geekblue' },
            { label: 'Step-Up + ZTNA', color: 'purple' },
          ]}
        />
        <p>
          企业全部生产与测试业务运行在单个云 VPC（<WikiCode>172.16.0.0/16</WikiCode>）内。目标：①
          彻底关闭所有业务服务器公网 SSH / 数据库端口；② 研发仅可访问测试环境，SRE 须通过 Step-Up
          二次重认证方可访问生产 K8s；③ 运营与产品免装 VPN 客户端，直接通过浏览器安全访问内网
          Grafana 看板。
        </p>
        <Case1VpcSvg />
      </WikiSection>

      <WikiSection id="c1-plan" title="2. 网段与资源授权规划">
        <WikiTable
          columns={['配置对象', '规划参数', '说明']}
          rows={[
            [
              '公网网关实例',
              '172.16.10.20（安全组仅放行 TCP 443、UDP 1194、UDP 51820）',
              '转发模式选「源地址转换（NAT）」，无需改云 VPC 路由表',
            ],
            [
              'VPN 隧道池',
              'OpenVPN: 10.8.0.0/24 · WireGuard: 10.68.0.0/24',
              '与 172.16.0.0/16 完全不重叠',
            ],
            [
              '资源：生产集群',
              '172.16.20.0/24 · tcp:22,6443 · RequireStepUp=true',
              '关联「公网网关（直接可达）」，仅授予「核心 SRE 组」',
            ],
            [
              '资源：Grafana',
              '172.16.30.15/32 · tcp:3000',
              '额外在「无客户端 ZTNA 应用」发布为 /ztna/grafana/（开启 WebSocket）',
            ],
            [
              '资源：测试环境',
              '172.16.40.0/24 · tcp:80,443,5432 · AllowICMP=true',
              '授予「研发中心」部门（自动递归覆盖全部子部门）',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="c1-steps" title="3. 实施步骤与验收标准">
        <ol>
          <li>
            在云 VPC 内以 Docker Compose 或 Linux systemd 部署单台网关，确认{' '}
            <strong>不要创建任何接入节点</strong>。
          </li>
          <li>
            在「VPN配置」推送业务路由{' '}
            <WikiCode>172.16.20.0/24, 172.16.30.0/24, 172.16.40.0/24</WikiCode>，选择{' '}
            <strong>NAT</strong> 并发布；按需启用「WireGuard配置」。
          </li>
          <li>
            按上表创建 3 个资源、1 个 ZTNA 应用并完成分组授权，确认右上角策略状态为「已生效」。
          </li>
          <li>
            <strong>验收标准</strong>：SRE 未激活 Step-Up 时{' '}
            <WikiCode>curl -k https://172.16.20.10:6443</WikiCode>{' '}
            被拒绝，在门户完成二次验证后立即连通；撤销研发对测试库授权后，存量数据库连接在策略生效瞬间中断；运营人员不装客户端直接经{' '}
            <WikiCode>/ztna/grafana/</WikiCode> 查看实时监控曲线。
          </li>
        </ol>
      </WikiSection>
    </>
  ),
}

export const case2HybridArticle: WikiArticle = {
  slug: 'case-2-hybrid',
  category: '实战组网',
  navTitle: '案例二：多分支 Site HA',
  title: '组网案例二：总部 + 多分支混合云互联（接入节点 + Site HA + Site-to-Site）',
  summary:
    '云上中心网关统一纳管无公网 IP 的总部机房（双机 WireGuard Site HA 主备高可用）与华南工厂，并通过受控 Site-to-Site 仅放行单向数据库端口。',
  audience: '网络架构师 / 企业 IT 运维',
  readMinutes: 6,
  keywords: ['案例二', '混合云', '多分支', 'Site HA', '主备切换', 'Site-to-Site', 'SNAT'],
  headings: [
    { id: 'c2-bg', title: '1. 业务需求与混合云拓扑', level: 2 },
    { id: 'c2-config', title: '2. 节点、HA 组与站点互联配置', level: 2 },
    { id: 'c2-snat', title: '3. 远端节点转发/SNAT 配置与故障切换验收', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="c2-bg" title="1. 业务需求与混合云拓扑">
        <WikiBadges
          items={[
            { label: '云上中心网关', color: 'blue' },
            { label: '总部 WireGuard Site HA', color: 'green' },
            { label: '分支 OpenVPN 节点', color: 'orange' },
            { label: '单向 Site-to-Site', color: 'purple' },
          ]}
        />
        <p>
          总部机房（<WikiCode>10.10.0.0/16</WikiCode>）与华南工厂（<WikiCode>10.30.0.0/16</WikiCode>
          ）均位于运营商 NAT 宽带之后无固定公网 IP。要求：① 总部接入具备双机主备自动切换能力；②
          外出员工可按授权访问对应机房资源；③ 允许华南工厂 MES 服务器（
          <WikiCode>10.30.5.20</WikiCode>）仅经 <WikiCode>tcp:5432</WikiCode>{' '}
          单向写数据至总部数据库（<WikiCode>10.10.20.15</WikiCode>），禁止访问总部其他任何主机。
        </p>
        <Case2HybridSvg />
      </WikiSection>

      <WikiSection id="c2-config" title="2. 节点、HA 组与站点互联配置">
        <ol>
          <li>
            在「接入节点」创建 2 个 WireGuard 内网模式节点（<WikiCode>总部节点 A</WikiCode> 优先级{' '}
            <WikiCode>10</WikiCode>、<WikiCode>总部节点 B</WikiCode> 优先级 <WikiCode>20</WikiCode>
            ），均承载 <WikiCode>10.10.0.0/16</WikiCode>，并填入相同{' '}
            <WikiCode>HAGroupID = hq-core-ha</WikiCode>。
          </li>
          <li>
            新建 OpenVPN 或 WireGuard 节点 <WikiCode>华南工厂</WikiCode>，承载{' '}
            <WikiCode>10.30.0.0/16</WikiCode>。
          </li>
          <li>
            在「接入节点 → 站点互联策略 (Site-to-Site)」新增单向策略：源节点 ={' '}
            <WikiCode>华南工厂</WikiCode>，目的节点 = <WikiCode>总部节点 A</WikiCode>，端口 ={' '}
            <WikiCode>tcp:5432</WikiCode>，关闭双向互通。
          </li>
        </ol>
      </WikiSection>

      <WikiSection id="c2-snat" title="3. 远端节点转发/SNAT 配置与故障切换验收">
        <p>
          在总部节点 A/B 及华南工厂 Linux
          接入机导入下载的节点配置后，若不希望修改机房核心路由器回程路由，直接在节点出向网卡配置
          SNAT 即可开箱互通：
        </p>
        <WikiCodeBlock
          title="远端 Linux 接入节点开启转发与 MASQUERADE"
          lang="bash"
          code={`sysctl -w net.ipv4.ip_forward=1
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-vpn-node.conf

nft add table ip vpn_node_nat
nft add chain ip vpn_node_nat postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'
nft add rule ip vpn_node_nat postrouting oifname "eth0" ip saddr { 10.8.0.0/24, 10.68.0.0/24, 10.30.0.0/16 } masquerade`}
        />
        <WikiCallout tone="tip" title="Site HA 主备切换演练步骤">
          <p>
            停止总部节点 A 的 WireGuard 隧道，观察「接入节点 → 接入节点高可用组」在 15
            秒故障阈值后自动将 Active 切换至「总部节点
            B（P20）」，员工无需重新下载任何配置即可恢复访问总部 <WikiCode>10.10.0.0/16</WikiCode>。
          </p>
        </WikiCallout>
      </WikiSection>
    </>
  ),
}

export const case3OverlapArticle: WikiArticle = {
  slug: 'case-3-overlap',
  category: '实战组网',
  navTitle: '案例三：重叠网段映射',
  title: '组网案例三：多客户/多机房相同 192.168.1.0/24 网段冲突治理',
  summary:
    'MSP 与工业物联网运维商如何在不改造客户内网 IP 的前提下，通过 WireGuard 独立 netns 1:1 地址映射同时并发维护数十套 192.168.1.0/24 现场机房。',
  audience: 'MSP 运维 / 工业物联网工程师 / 网络工程师',
  readMinutes: 5,
  keywords: ['案例三', '重叠网段', '192.168.1.0/24', '地址映射', 'netns', '52000-52199', '工控'],
  headings: [
    { id: 'c3-bg', title: '1. 业务痛点与 netns 1:1 映射拓扑', level: 2 },
    { id: 'c3-table', title: '2. 全局唯一映射网段与端口规划表', level: 2 },
    { id: 'c3-steps', title: '3. 实施要点与并发访问验收', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="c3-bg" title="1. 业务痛点与 netns 1:1 映射拓扑">
        <WikiBadges
          items={[
            { label: 'WireGuard 地址映射', color: 'blue' },
            { label: '独立 ip netns 隔离', color: 'geekblue' },
            { label: 'UDP 52000–52199', color: 'cyan' },
          ]}
        />
        <p>
          运维团队需要同时接入 20 家客户机房，而客户现场默认全部采用{' '}
          <WikiCode>192.168.1.0/24</WikiCode>（PLC、工控机均为 <WikiCode>192.168.1.50</WikiCode>
          ）。平台通过为每个客户节点创建独立 <WikiCode>ip netns</WikiCode>、唯一预约 UDP 端口和 1:1
          双向地址转换彻底解决冲突：
        </p>
        <OverlapNetnsSvg />
      </WikiSection>

      <WikiSection id="c3-table" title="2. 全局唯一映射网段与端口规划表">
        <WikiTable
          columns={[
            '客户节点',
            '客户真实内网（重叠）',
            '平台映射访问网段（全局唯一）',
            '自动预约端口',
            '运维终端访问地址',
          ]}
          rows={[
            [
              '客户 A 机房',
              <WikiCode key="ra">192.168.1.0/24</WikiCode>,
              <WikiCode key="aa">172.22.101.0/24</WikiCode>,
              'UDP 52001',
              <WikiCode key="ua">172.22.101.50:502</WikiCode>,
            ],
            [
              '客户 B 机房',
              <WikiCode key="rb">192.168.1.0/24</WikiCode>,
              <WikiCode key="ab">172.22.102.0/24</WikiCode>,
              'UDP 52002',
              <WikiCode key="ub">172.22.102.50:502</WikiCode>,
            ],
            [
              '客户 C 机房',
              <WikiCode key="rc">192.168.1.0/24</WikiCode>,
              <WikiCode key="ac">172.22.103.0/24</WikiCode>,
              'UDP 52003',
              <WikiCode key="uc">172.22.103.50:502</WikiCode>,
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="c3-steps" title="3. 实施要点与并发访问验收">
        <ol>
          <li>
            确认云安全组、宿主机防火墙及 Docker <WikiCode>MAPPING_PORT_RANGE</WikiCode> 均放行{' '}
            <WikiCode>UDP 52000–52199</WikiCode>。
          </li>
          <li>
            在「接入节点」新建 WireGuard 内网模式节点并开启「地址映射」，填入真实网段{' '}
            <WikiCode>192.168.1.0/24</WikiCode> 与唯一映射网段 <WikiCode>172.22.101.0/24</WikiCode>
            ；保存后系统在事务中自动预约独立 UDP 端口并生成包含对应端口的节点配置。
          </li>
          <li>
            在「资源管理」创建客户资源时，填写<strong>映射后的访问地址</strong>（如{' '}
            <WikiCode>172.22.101.50/32</WikiCode>）并关联对应客户节点，再按客户项目组精细授权。
          </li>
          <li>
            <strong>验收标准</strong>：运维人员在同一台电脑同时连接客户 A（
            <WikiCode>172.22.101.50:502</WikiCode>）与客户 B（<WikiCode>172.22.102.50:502</WikiCode>
            ），双方完全隔离、零路由冲突；仅获客户 A 授权的外包人员无法触达客户 B 的任何地址。
          </li>
        </ol>
      </WikiSection>
    </>
  ),
}

export const case4GlobalArticle: WikiArticle = {
  slug: 'case-4-global',
  category: '实战组网',
  navTitle: '案例四：跨国抗封锁集群',
  title: '组网案例四：跨国弱网抗封锁与多地域 mTLS 网关就近接入',
  summary:
    '构建上海主控 + 新加坡边缘 TLS 1.3 mTLS 多地域网关集群，利用 WG-over-TLS 443 穿透封锁 UDP 的酒店/企业防火墙，并配合受控 Exit Node 提供合规固定出口。',
  audience: '全球化企业 SRE / 网络架构师',
  readMinutes: 6,
  keywords: [
    '案例四',
    '多网关',
    'mTLS',
    '跨国',
    'WG-over-TLS',
    '443',
    'openvpn-sync',
    'probe',
    'tunnel',
    'Exit Node',
  ],
  headings: [
    { id: 'c4-bg', title: '1. 业务场景与多地域集群拓扑', level: 2 },
    { id: 'c4-deploy', title: '2. 边缘网关接入与抗封锁配置', level: 2 },
    { id: 'c4-client', title: '3. 终端一键测速与 443 穿透操作', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="c4-bg" title="1. 业务场景与多地域集群拓扑">
        <WikiBadges
          items={[
            { label: '多网关 TLS 1.3 mTLS', color: 'blue' },
            { label: 'WG-over-TLS 443', color: 'purple' },
            { label: 'openvpn-sync probe/tunnel', color: 'green' },
            { label: '受控 Exit Node', color: 'orange' },
          ]}
        />
        <p>
          跨国研发与差旅团队分布在国内与海外：① 酒店、机场和部分客户现场完全封锁 UDP 51820 /
          1194，仅放行 TCP 443；② 海外团队需要低延迟就近接入并经由新加坡固定公网出口访问受 IP
          白名单限制的第三方支付/云服务；③ 所有地域必须共用统一账号、审计与秒级撤权控制面。
        </p>
        <Case4GlobalSvg />
      </WikiSection>

      <WikiSection id="c4-deploy" title="2. 边缘网关接入与抗封锁配置">
        <ol>
          <li>
            在主控端「集群与灾备」新建 <WikiCode>华东区</WikiCode>、<WikiCode>新加坡区</WikiCode>{' '}
            网关组，注册新加坡边缘节点并导出一次性 mTLS 凭证包，在新加坡主机启动{' '}
            <WikiCode>openvpn-gateway serve -mtls-listen 0.0.0.0:9443 ...</WikiCode>。
          </li>
          <li>
            在「WireGuard配置」启用 <strong>WG-over-TLS（WSS 443）</strong>
            ，同时在「OpenVPN配置」追加备用接入点 <WikiCode>TCP :443</WikiCode>。
          </li>
          <li>
            在「安全与告警 → 出口节点 (Exit Node)」仅将海外商务与 SRE
            目录组加入白名单，开放受控固定公网出口（未授权的 RFC 1918 私网仍被严格拦截）。
          </li>
        </ol>
      </WikiSection>

      <WikiSection id="c4-client" title="3. 终端一键测速与 443 穿透操作">
        <WikiCodeBlock
          title="差旅员工在仅放行 TCP 443 的酒店网络中接入"
          lang="bash"
          code={`# 1. 自动探测所有可用地域网关的 RTT 延迟与路径 MTU，选出最优节点
openvpn-sync probe

# 2. 在 UDP 被封锁的环境中启动本地 WSS 443 抗封锁中继
openvpn-sync tunnel -listen 127.0.0.1:51820

# 3. 端到端验证内网目标可达性
openvpn-sync check -host 10.10.20.15 -port 443 -protocol tcp`}
        />
      </WikiSection>
    </>
  ),
}

export const case5ZeroTrustArticle: WikiArticle = {
  slug: 'case-5-zerotrust',
  category: '实战组网',
  navTitle: '案例五：研发零信任闭环',
  title: '组网案例五：大型研发团队零信任身份与 JIT 权限闭环',
  summary:
    '满足等保与 ISO 27001 合规要求的完整零信任落地蓝图：SCIM 2.0 入离职自动化、OIDC + Passkeys 无密码登录、权限感知私有 DNS、4 小时 JIT 生产提权与 SIEM 实时联动。',
  audience: 'CSO / 安全架构师 / 合规负责人',
  readMinutes: 6,
  keywords: [
    '案例五',
    '零信任',
    'SCIM',
    'OIDC',
    'Passkeys',
    '私有 DNS',
    'JIT',
    'SIEM',
    '等保',
    'ISO 27001',
  ],
  headings: [
    { id: 'c5-bg', title: '1. 合规目标与全生命周期闭环', level: 2 },
    { id: 'c5-blueprint', title: '2. 5 阶段配置蓝图', level: 2 },
    { id: 'c5-audit', title: '3. 合规验收与季度审计清单', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="c5-bg" title="1. 合规目标与全生命周期闭环">
        <WikiBadges
          items={[
            { label: 'SCIM 2.0 + OIDC', color: 'blue' },
            { label: 'Passkeys 无密码', color: 'cyan' },
            { label: '权限感知私有 DNS', color: 'green' },
            { label: 'JIT 4h 自动回收', color: 'orange' },
            { label: 'NFLOG + Syslog SIEM', color: 'purple' },
          ]}
        />
        <p>
          300
          人规模研发团队需要落地「零常驻生产权限、入离职全自动联动、内网资产隐身、操作与连接全量进
          SIEM」的零信任规范：
        </p>
        <Case5ZeroTrustSvg />
      </WikiSection>

      <WikiSection id="c5-blueprint" title="2. 5 阶段配置蓝图">
        <WikiTable
          columns={['阶段', '启用能力', '落地效果']}
          rows={[
            [
              '1. 身份入职',
              'Okta / Entra ID / 飞书 SCIM 2.0 + OIDC + WebAuthn Passkeys',
              '员工入职自动同步账号与部门归属，按部门继承基础研发测试资源；支持硬件安全密钥无密码登录',
            ],
            [
              '2. 资产隐身',
              '网关私有 DNS 代理（:53）+ FQDN 资源 + 关闭非必要 ICMP',
              '普通研发查询 prod-db.corp.internal 直接返回 NXDOMAIN，彻底阻断内网资产探测',
            ],
            [
              '3. 生产提权',
              '生产资源设为「可自助申请 + 最大 4h + 需 Step-Up + 指定 Owner」',
              '日常零常驻生产权限；值班发版通过门户申请 JIT 临时权限，Owner 审批后 4h 自动过期并秒级掐断在线连接',
            ],
            [
              '4. 运行监测',
              'NFLOG（deny/all）+ 离线 GeoIP + 内网扫描/不可能旅行检测 + Syslog TLS',
              '扫描内网或异地瞬移自动熔断隔离个人设备；全部审计与流量日志实时推送企业 SIEM',
            ],
            [
              '5. 离职与灾备',
              'SCIM active=false 秒级撤权 + 季度定期权限复核 + 每日 S3 加密备份',
              'HR 办理离职瞬间清会话、吊销全部设备 CRL 并撤权；每季度一键复核长期权限并导出 CSV/JSON 合规底稿',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="c5-audit" title="3. 合规验收与季度审计清单">
        <ol>
          <li>
            在「访问治理 → 权限复核」每季度发起一次覆盖全量永久授权的复核活动，督促资源 Owner
            裁决并导出防公式注入的 CSV 留档。
          </li>
          <li>
            在隔离演练机使用 <WikiCode>openvpn-admin restore -verify-only</WikiCode> 定期抽检 S3
            加密归档可解密性与 SHA-256 清单。
          </li>
          <li>通过「资源授权 → 权限模拟」随机抽查离职员工与跨部门员工账号，留存策略拒绝证据链。</li>
        </ol>
      </WikiSection>
    </>
  ),
}

export const case6HomePveArticle: WikiArticle = {
  slug: 'case-6-home-pve',
  category: '实战组网',
  navTitle: '案例六：家庭与小型内网',
  title: '组网案例六：家庭 / 小型内网远程访问全方案（PVE LXC · 独立 Linux · Windows 节点）',
  summary:
    '无公网 IP 家庭宽带与小型办公室全场景指南：系统对比 PVE Debian LXC、无 PVE 独立 Linux 主机全内网转发，以及仅用 Windows 作为 WireGuard 接入节点（仅连本机 vs 三层路由转发）三种落地方案，并结合免客户端 ZTNA 代理。',
  audience: 'Homelab / PVE 玩家 / 个人开发者 / 远程办公运维',
  readMinutes: 9,
  keywords: [
    '案例六',
    'PVE',
    'Proxmox',
    '家庭内网',
    '无PVE',
    'Linux 转发',
    '树莓派',
    'LXC',
    'Debian',
    'Windows 接入节点',
    'Windows 部署包',
    '隧道地址访问',
    '回程路由',
    'WireGuard',
    'MASQUERADE',
    'ZTNA',
    '独立子域名',
    '子路径重写',
  ],
  headings: [
    { id: 'c6-bg', title: '1. 三种家庭/小型内网落地场景与选型对比', level: 2 },
    { id: 'c6-plan', title: '2. 云端控制面统一规划（节点、资源与 ZTNA）', level: 2 },
    { id: 'c6-lxc', title: '3. 方案 A（有 PVE）：Debian 12 非特权 LXC 节点', level: 2 },
    { id: 'c6-linux', title: '4. 方案 B（无 PVE）：独立 Linux 主机做全内网转发', level: 2 },
    {
      id: 'c6-windows',
      title: '5. 方案 C（Windows 节点）：仅连本机 vs 三层路由转发全内网',
      level: 2,
    },
    { id: 'c6-ztna', title: '6. 免客户端 ZTNA 访问内网 Web 服务（PVE / NAS 等）', level: 2 },
    { id: 'c6-verify', title: '7. 端到端验收清单与常见避坑要点', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="c6-bg" title="1. 三种家庭/小型内网落地场景与选型对比">
        <WikiBadges
          items={[
            { label: '无公网 IP 宽带', color: 'blue' },
            { label: 'PVE LXC / 独立 Linux 转发', color: 'green' },
            { label: 'Windows 节点双模式', color: 'orange' },
            { label: 'ZTNA 免客户端访问', color: 'purple' },
          ]}
        />
        <p>
          家庭网络或小型办公室（例如 <WikiCode>192.168.10.0/24</WikiCode>）通常位于运营商 NAT
          之后没有固定公网 IP。借助 GoAirix OpenVPN 的「专用接入节点」机制，只需在内网选一台常开设备
          作为 WireGuard 节点主动回连云端网关，即可把内网安全接入平台。按手头现有设备不同，分为{' '}
          <strong>3 种典型落地形态</strong>：
        </p>
        <WikiTable
          columns={[
            '方案',
            '接入节点载体',
            '能否访问全内网其他设备',
            '是否需要改主路由器',
            '适用场景与稳定性',
          ]}
          rows={[
            [
              <strong>方案 A（有 PVE 首选）</strong>,
              'PVE 内 1C/256MB Debian 12 非特权 LXC',
              '可以（全 192.168.10.0/24）',
              '不需要（LXC 配 MASQUERADE）',
              '极稳：随 PVE 开机自启 7×24 运行，资源占用极低',
            ],
            [
              <strong>方案 B（无 PVE 首选）</strong>,
              '任意独立 Linux 主机（废旧主机 / 树莓派 / 迷你主机 / Linux 软路由 / 群晖）',
              '可以（全 192.168.10.0/24）',
              '不需要（配 MASQUERADE）；若需保留真实隧道 IP 审计则改走纯路由+主路由回程',
              '极稳：无虚拟化依赖，一台常开 Linux 即可代理整个局域网（含内网 Windows/NAS）',
            ],
            [
              <strong>方案 C1（Windows 仅连本机）</strong>,
              'Windows 主机（WireGuard「隧道地址访问」模式）',
              '不能，仅访问这台 Windows 本机（通过其固定隧道 IP）',
              '不需要',
              '最省事：零转发配置，仅需远程桌面（RDP）或文件连回这一台 Windows',
            ],
            [
              <strong>方案 C2（Windows 全内网转发）</strong>,
              'Windows 主机（WireGuard「内网资源访问」模式 + Windows 部署包）',
              '可以！访问本机 LAN IP 直通；访问其他设备须配路由器回程',
              '访问其他设备时必须：主路由加静态路由 隧道池 → Windows LAN IP',
              '中等：Windows 无原生 SNAT，且关机/休眠会导致全内网中断；需关闭休眠',
            ],
          ]}
        />
        <Case6HomePveSvg />
        <Case6HomeVariantsSvg />
      </WikiSection>

      <WikiSection id="c6-plan" title="2. 云端控制面统一规划（节点、资源与 ZTNA）">
        <p>
          无论家里采用方案 A、方案 B 还是方案 C2，云端控制面的配置逻辑完全一致（仅方案 C1
          选择「隧道地址访问」模式）：
        </p>
        <WikiTable
          columns={['配置模块', '推荐参数示例', '说明']}
          rows={[
            [
              '云端 WireGuard 主实例',
              '隧道池 10.68.0.0/24 · UDP 51820 · 公网域名 vpn.example.com',
              '网关本机持有 wg-vpn 10.68.0.1，负责转发与 nftables 默认拒绝鉴权',
            ],
            [
              '接入节点（方案 A / B / C2）',
              'WireGuard · 内网资源访问 · 承载网段 192.168.10.0/24',
              '系统自动分配固定隧道 IP（如 10.68.0.2/32）；多个家庭/分支同用 192.168.10.0/24 时开启「地址映射」',
            ],
            [
              '接入节点（方案 C1 仅连 Windows）',
              'WireGuard · 隧道地址访问（无需填承载网段）',
              '仅暴露节点固定隧道 IP（如 10.68.0.2/32），资源自动绑定该 /32',
            ],
            [
              '受管资源：家庭内网 / 单主机',
              '192.168.10.0/24（或单机 /32）· 按需开启 AllowICMP · 关联上述节点',
              '授权给本人账号；也可按需拆分为 PVE、NAS、Windows RDP（tcp:3389）等细粒度 L4 端口资源',
            ],
            [
              'ZTNA 应用（可选）',
              '如 PVE https://192.168.10.3:8006 或 NAS http://192.168.10.20:5000',
              '只要接入节点处于内网转发模式且可达目标，云端即可免客户端代理任何内网 Web 服务',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="c6-lxc" title="3. 方案 A（有 PVE）：Debian 12 非特权 LXC 节点">
        <ol>
          <li>
            <strong>在 PVE 创建极轻量非特权容器</strong>：下载官方{' '}
            <WikiCode>debian-12-standard</WikiCode> LXC 模板（不推荐使用老旧的{' '}
            <WikiCode>turnkey-wireguard</WikiCode>，后者自带服务端脚本反而与接入节点冲突），分配{' '}
            <strong>1 核 CPU、256 MB 内存、4 GB 磁盘</strong>，网络配置同网段静态 IP（例如{' '}
            <WikiCode>192.168.10.250/24</WikiCode>、网关 <WikiCode>192.168.10.1</WikiCode>），勾选
            「<strong>开机自启动</strong>」与「<strong>嵌套（Nesting）</strong>」。
          </li>
          <li>
            <strong>更换软件源并安装 WireGuard 工具</strong>（PVE 6.x 宿主机内核已内置 WireGuard
            模块，LXC 容器内直接可用，无需执行 <WikiCode>modprobe wireguard</WikiCode> 也无需安装{' '}
            <WikiCode>wireguard-dkms</WikiCode>）：
          </li>
        </ol>
        <WikiCodeBlock
          title="在 Debian 12 LXC 内换源并安装 wireguard-tools 与 iptables"
          lang="bash"
          code={`cat > /etc/apt/sources.list <<'EOF'
deb https://mirrors.tuna.tsinghua.edu.cn/debian/ bookworm main contrib non-free non-free-firmware
deb https://mirrors.tuna.tsinghua.edu.cn/debian/ bookworm-updates main contrib non-free non-free-firmware
deb https://mirrors.tuna.tsinghua.edu.cn/debian-security bookworm-security main contrib non-free non-free-firmware
EOF

apt update && apt install -y wireguard-tools iptables iproute2`}
        />
        <ol start={3}>
          <li>
            <strong>开启内核 IPv4 转发并上传配置</strong>：在管理后台「接入节点」下载该节点的{' '}
            <WikiCode>.conf</WikiCode> 文件，<strong>强烈建议用 scp 上传</strong>（避免在 PVE Web
            控制台长文本粘贴时丢失字符导致密钥长度错误），然后在 <WikiCode>[Interface]</WikiCode>{' '}
            下追加 <WikiCode>PostUp</WikiCode> / <WikiCode>PostDown</WikiCode> 规则（将{' '}
            <WikiCode>eth0</WikiCode> 和 <WikiCode>10.68.0.0/24</WikiCode> 替换为实际网卡名与
            WireGuard 隧道池）：
          </li>
        </ol>
        <WikiCodeBlock
          title="开启转发、上传并启用 /etc/wireguard/wg-node.conf"
          lang="bash"
          code={`# 1. 在 LXC 内持久化开启 IPv4 转发
echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-wg-forward.conf
sysctl --system

# 2. 在个人电脑执行：用 scp 传输节点配置文件
scp home-pve-node.conf root@192.168.10.250:/etc/wireguard/wg-node.conf

# 3. 在 LXC 内编辑 /etc/wireguard/wg-node.conf，在 [Interface] 段追加：
# PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT; iptables -t nat -A POSTROUTING -s 10.68.0.0/24 -o eth0 -j MASQUERADE
# PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT; iptables -t nat -D POSTROUTING -s 10.68.0.0/24 -o eth0 -j MASQUERADE

# 4. 校验密钥长度（PrivateKey 与 PublicKey 必须均为 len=44）
awk '/^(Private|Public)Key/{k=$1; sub(/^[^=]*=[ \\t]*/, ""); gsub(/[ \\t\\r]+$/, ""); print k, "len=" length($0)}' /etc/wireguard/wg-node.conf

chmod 600 /etc/wireguard/wg-node.conf
systemctl enable --now wg-quick@wg-node
wg show`}
        />
      </WikiSection>

      <WikiSection id="c6-linux" title="4. 方案 B（无 PVE）：独立 Linux 主机做全内网转发">
        <p>
          如果家里或办公室<strong>没有部署 PVE</strong>，只需任意一台 7×24 开机的 Linux 设备（如
          Ubuntu / Debian 迷你主机、树莓派、Armbian 电视盒子、旧笔记本装 Linux、Linux 软路由），
          即可承担全内网转发节点。外出设备连上云端 WireGuard / OpenVPN 后，可以透明访问局域网内的{' '}
          <strong>Windows 台式机、NAS、打印机、路由器管理页及所有其他服务器</strong>。
        </p>
        <ol>
          <li>
            <strong>固定局域网 IP 并确认出向网卡名</strong>：在主路由器 DHCP 静态分配中为这台 Linux
            固定内网 IP（如 <WikiCode>192.168.10.250</WikiCode>），并用{' '}
            <WikiCode>ip route show default</WikiCode> 查出实际局域网网卡名（物理机常见为{' '}
            <WikiCode>enp2s0</WikiCode>、<WikiCode>ens18</WikiCode> 或 <WikiCode>eth0</WikiCode>，
            <strong>不要直接照抄 eth0</strong>）。
          </li>
          <li>
            <strong>安装 WireGuard 与防火墙工具，开启内核转发</strong>：
          </li>
        </ol>
        <WikiCodeBlock
          title="在独立 Ubuntu / Debian Linux 主机上初始化环境"
          lang="bash"
          code={`# 查看默认出向网卡名（示例输出 dev enp2s0，记录该网卡名）
LAN_IF=$(ip route show default | awk '/default/ {print $5; exit}')
echo "检测到局域网出向网卡: $LAN_IF"

# 安装 wireguard-tools（Ubuntu 22.04+ / Debian 11+ 内核已内置 wireguard 模块）
apt update && apt install -y wireguard-tools iproute2 nftables

# 持久化开启内核 IPv4 转发（若启用双栈 IPv6，同步开启 forwarding）
cat > /etc/sysctl.d/99-wg-node.conf <<'EOF'
net.ipv4.ip_forward = 1
EOF
sysctl --system`}
        />
        <ol start={3}>
          <li>
            <strong>写入节点配置并按转发模式配置 NAT（推荐免改路由器）</strong>：
            如果你同时启用了云端的 OpenVPN（<WikiCode>10.8.0.0/24</WikiCode>）与 WireGuard（
            <WikiCode>10.68.0.0/24</WikiCode>），在 <WikiCode>PostUp</WikiCode> 中将两个隧道网段
            一并加入 <WikiCode>MASQUERADE</WikiCode>，这样无论外出用哪种协议、还是走云端 ZTNA
            代理，全内网均开箱互通：
          </li>
        </ol>
        <WikiCodeBlock
          title="使用 nftables（或 iptables）配置全内网 MASQUERADE 转发（/etc/wireguard/wg-node.conf）"
          lang="ini"
          code={`[Interface]
# 以下 Address / PrivateKey 保留管理后台下载的原始值
Address = 10.68.0.2/32
PrivateKey = <平台生成的节点私钥>

# 将 enp2s0 替换为步骤 1 查到的实际网卡名；网段覆盖本平台 WireGuard 与 OpenVPN 地址池
PostUp = nft add table ip wg_node_nat; nft add chain ip wg_node_nat postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'; nft add rule ip wg_node_nat postrouting oifname "enp2s0" ip saddr { 10.68.0.0/24, 10.8.0.0/24 } masquerade; nft add chain ip wg_node_nat forward '{ type filter hook forward priority filter; policy accept; }'; nft add rule ip wg_node_nat forward iifname "%i" oifname "enp2s0" accept; nft add rule ip wg_node_nat forward iifname "enp2s0" oifname "%i" ct state established,related accept
PostDown = nft delete table ip wg_node_nat 2>/dev/null || true

[Peer]
# 以下 PublicKey / Endpoint / AllowedIPs / PersistentKeepalive 保留平台下载的原始值
PublicKey = <云端网关公钥>
Endpoint = vpn.example.com:51820
AllowedIPs = 10.68.0.0/24, 10.8.0.0/24
PersistentKeepalive = 25`}
        />
        <WikiCodeBlock
          title="启用开机自启服务并验证"
          lang="bash"
          code={`chmod 600 /etc/wireguard/wg-node.conf
systemctl enable --now wg-quick@wg-node
wg show
nft list table ip wg_node_nat`}
        />
        <WikiCallout tone="tip" title="MASQUERADE（免改路由器） vs 纯三层路由（保留真实源 IP）">
          <ul>
            <li>
              <strong>MASQUERADE 模式（绝大多数家庭/小办公室推荐）</strong>：内网目标主机（例如
              Windows 台式机 <WikiCode>192.168.10.10</WikiCode>）看到请求来自同网段的 Linux 节点{' '}
              <WikiCode>192.168.10.250</WikiCode>，不仅<strong>无需在主路由器配静态路由</strong>，
              还能天然绕开 Windows 防火墙默认拒绝跨子网 RDP/SMB 的问题。
            </li>
            <li>
              <strong>纯三层路由模式（企业审计可选）</strong>：若希望目标主机日志中直接看到用户的
              原始 VPN 隧道 IP（如 <WikiCode>10.68.0.3</WikiCode>），可删去{' '}
              <WikiCode>masquerade</WikiCode> 规则，改为在主路由器添加静态路由：目的网段{' '}
              <WikiCode>10.68.0.0/24</WikiCode>（及 <WikiCode>10.8.0.0/24</WikiCode>），下一跳指向
              Linux 节点 <WikiCode>192.168.10.250</WikiCode>。
            </li>
            <li>
              <strong>宿主机若有 UFW / firewalld</strong>：确保允许从 <WikiCode>wg-node</WikiCode>{' '}
              到局域网网卡的转发（例如{' '}
              <WikiCode>ufw route allow in on wg-node out on enp2s0</WikiCode>
              ）。
            </li>
          </ul>
        </WikiCallout>
      </WikiSection>

      <WikiSection
        id="c6-windows"
        title="5. 方案 C（Windows 节点）：仅连本机 vs 三层路由转发全内网"
      >
        <p>
          当内网里<strong>只有一台常开 Windows 电脑</strong>（没有 PVE 也没有其他 Linux
          主机）时，这台 Windows 同样可以作为 WireGuard 专用接入节点。很多用户会问：
          <em>
            「用 Windows 当 WireGuard 接入节点，是不是只能连这台 Windows 自己？还能不能转发到
            家里其他设备？」
          </em>
        </p>
        <p>
          <strong>答案是：两种场景平台都支持！</strong>
          关键取决于你在「接入节点」创建节点时选择的<strong>访问方式</strong>：
        </p>

        <h4>子模式 C1：隧道地址访问（tunnel 模式）—— 仅连接这台 Windows 本机</h4>
        <ul>
          <li>
            <strong>能力边界</strong>：外出设备只能通过该 Windows 节点的固定 WireGuard 隧道 IP（如{' '}
            <WikiCode>10.68.0.2</WikiCode>）访问<strong>这台 Windows 本机的服务</strong>（例如远程
            桌面 <WikiCode>10.68.0.2:3389</WikiCode>、SMB 共享、本机 Web/SSH），
            <strong>不能</strong>转发访问局域网内其他设备。
          </li>
          <li>
            <strong>优点</strong>：零网络侵入——不需要配置网卡转发、不需要开弱主机属性、不需要改家庭
            主路由器，也不受路由器是否支持静态路由限制。
          </li>
          <li>
            <strong>部署步骤</strong>：
            <ol>
              <li>
                在管理后台「接入节点」新建 WireGuard 节点，访问方式选「
                <strong>隧道地址访问</strong>」，记下系统分配的固定隧道 IP（如{' '}
                <WikiCode>10.68.0.2</WikiCode>）。
              </li>
              <li>
                在「资源管理」新建资源并关联该节点（自动绑定 <WikiCode>10.68.0.2/32</WikiCode>
                ），授权给个人账号。
              </li>
              <li>
                在 Windows 安装{' '}
                <a
                  href="https://www.wireguard.com/install/"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  官方 WireGuard for Windows
                </a>
                ，直接导入下载的 <WikiCode>.conf</WikiCode>（或使用「更多 → Windows 部署包」注册
                开机自启系统服务，实现无人登录自动上线）。
              </li>
              <li>在 Windows 防火墙放行目标端口（如 RDP 3389）对云端 VPN 地址池的入站访问即可。</li>
            </ol>
          </li>
        </ul>

        <h4>子模式 C2：内网资源访问（lan 模式）—— 让这台 Windows 做三层路由转发访问全内网</h4>
        <ul>
          <li>
            <strong>能力边界</strong>：这台 Windows <strong>完全可以做三层 IPv4 路由转发</strong>！
            平台内置的「<strong>Windows 部署包</strong>」（ZIP 内含 <WikiCode>install.ps1</WikiCode>{' '}
            与 <WikiCode>forwarding.ps1</WikiCode>）会自动完成 网卡转发与自愈配置：
            <ul>
              <li>
                安装开机自启系统服务 <WikiCode>WireGuardTunnel$&lt;部署标识&gt;</WikiCode>；
              </li>
              <li>
                在指定的 Windows 局域网网卡和 WireGuard 隧道网卡上同时开启{' '}
                <WikiCode>Forwarding=Enabled</WikiCode> 与{' '}
                <WikiCode>WeakHostSend / WeakHostReceive</WikiCode>；
              </li>
              <li>
                注册 <WikiCode>SYSTEM</WikiCode> 权限的开机及<strong>每分钟自动检查修复</strong>
                计划任务，防止系统重启或 WireGuard 重建虚拟网卡后转发属性被重置。
              </li>
            </ul>
          </li>
          <li>
            <strong>与 Linux 节点的本质差异（必读）</strong>：Windows 部署包执行的是
            <strong>纯三层路由转发，不做 SNAT / MASQUERADE</strong>（Windows 原生没有类似 Linux
            iptables 的无侵入 SNAT，ICS/WinNAT 极易破坏宿主机网络或与 WSL/Docker 冲突）。因此：
            <ul>
              <li>
                <strong>访问这台 Windows 自己的局域网 IP（如 192.168.10.10）</strong>：装完部署包
                即可直接连通（<WikiCode>WeakHostSend/Receive</WikiCode> 已解决本机回包）。
              </li>
              <li>
                <strong>经这台 Windows 访问同局域网其他设备（如 NAS 192.168.10.20）</strong>：
                必须在<strong>家庭主路由器上添加回程静态路由</strong>：目的网段填云端 VPN
                隧道地址池（如 <WikiCode>10.68.0.0/24</WikiCode>、如用 OpenVPN 亦需加{' '}
                <WikiCode>10.8.0.0/24</WikiCode>），下一跳指向这台 Windows 的固定内网 IP（
                <WikiCode>192.168.10.10</WikiCode>）。若家用光猫/路由器不支持自定义静态路由，则
                Windows 节点无法稳定代理其他设备，请改用方案 B（任意一台轻量 Linux）。
              </li>
            </ul>
          </li>
        </ul>

        <WikiCodeBlock
          title="Windows 节点安装部署包、自检与放行本机 RDP 防火墙（管理员 PowerShell）"
          lang="powershell"
          code={`# 1. 在后台「接入节点 → 更多 → Windows 部署包」填入本机固定内网 IP（如 192.168.10.10）并下载解压
# 2. 管理员 PowerShell 进入解压目录执行安装（自动安装隧道服务、开启转发/弱主机并注册每分钟修复任务）
.\\install.ps1 -Action Install

# 3. 验证服务、转发属性与每分钟计划任务状态
$node = Get-Content -Raw .\\node.json | ConvertFrom-Json
$installed = Join-Path $env:ProgramData ('OpenVPNManagement/Nodes/' + $node.DeploymentID)
& (Join-Path $installed 'install.ps1') -Action Check

# 4. 平台脚本不会自动开放本机业务端口；如需远程桌面，显式放行来自 VPN 隧道池的 TCP 3389
New-NetFirewallRule -DisplayName "GoAirix VPN RDP" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 10.68.0.0/24,10.8.0.0/24 -Action Allow

# 5. 如需更换模式或卸载，务必用已安装目录的脚本恢复网卡原属性
# & (Join-Path $installed 'install.ps1') -Action Uninstall`}
        />

        <WikiCallout tone="warning" title="Windows 节点生产使用注意事项">
          <ul>
            <li>
              <strong>关闭休眠与自动睡眠</strong>：在「电源选项」中将「使计算机进入睡眠状态」设为
              「从不」，否则 Windows 休眠后隧道断开，远程与全内网转发会同时不可用。
            </li>
            <li>
              <strong>不能拿个人 WireGuard 配置当接入节点</strong>：普通用户/管理员个人电脑只能作为
              访问端，必须在「接入节点」创建独立节点并下载专用节点配置。
            </li>
            <li>
              <strong>删除含私钥的下载副本</strong>：<WikiCode>install.ps1</WikiCode> 会把配置复制到
              仅 <WikiCode>SYSTEM/Administrators</WikiCode> 可读的{' '}
              <WikiCode>%ProgramData%\OpenVPNManagement\Nodes\</WikiCode>，安装验收通过后请删除桌面
              或下载目录中的 ZIP 与解压文件。
            </li>
          </ul>
        </WikiCallout>
      </WikiSection>

      <WikiSection id="c6-ztna" title="6. 免客户端 ZTNA 访问内网 Web 服务（PVE / NAS 等）">
        <p>
          对于临时借用他人电脑、公司限制安装 VPN 客户端或仅需快速查看 PVE / NAS / 路由器界面的
          场景，只要已通过方案 A、B 或 C2（含回程路由）打通内网，就可以在平台「无客户端 ZTNA
          应用」中直接发布内网 Web 服务（例如 <WikiCode>https://192.168.10.3:8006</WikiCode> 或{' '}
          <WikiCode>http://192.168.10.20:5000</WikiCode>）。网关会自动在{' '}
          <WikiCode>nftables</WikiCode> 的 <WikiCode>vpn_output</WikiCode> /{' '}
          <WikiCode>vpn_input</WikiCode> 链为已启用的 ZTNA 后端下发最小权限规则（仅放行目标{' '}
          <WikiCode>/32</WikiCode> 与精确端口及回包，禁止内网主机主动访问网关本机）。
        </p>
        <WikiTable
          columns={['模式', '配置方式', '适用场景与特点']}
          rows={[
            [
              <strong>单域名子路径模式（即开即用）</strong>,
              '独立子域名留空，保持「剥离前缀」与「子路径资源自动重写」开启，访问 /ztna/<id>/',
              '零 DNS、零证书改动；代理自动重写 PVE 等应用的静态资源与 fetch/XHR/WebSocket 路径，开箱即用',
            ],
            [
              <strong>独立子域名模式（最稳推荐）</strong>,
              '将 pve.vpn.example.com（或 *.vpn.example.com）解析至网关并配置对应/泛域名 TLS 证书，填入「独立子域名」',
              '通过 60 秒一次性 SSO 票据自动建立子域隔离会话，从根路径 / 原生透传全部界面、API 与 noVNC 控制台，零前端改写兼容风险',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="c6-verify" title="7. 端到端验收清单与常见避坑要点">
        <ol>
          <li>
            <strong>节点隧道握手确认</strong>：在 Linux/LXC 执行 <WikiCode>wg show</WikiCode>（或 在
            Windows 执行 <WikiCode>install.ps1 -Action Check</WikiCode>），确认出现{' '}
            <WikiCode>latest handshake</WikiCode> 与双向流量计数；管理后台「接入节点」显示在线。
          </li>
          <li>
            <strong>外出 WireGuard 连通性验收</strong>：手机切蜂窝网络或电脑连外部热点启用个人
            WireGuard 后，按方案测试目标可达性：方案 A/B 可直接访问全内网（PVE、Windows RDP 3389、
            NAS）；方案 C1 访问 Windows 隧道 IP（如 <WikiCode>10.68.0.2:3389</WikiCode>）；方案 C2
            访问本机 LAN IP 及配置了主路由回程后的其他局域网主机。
          </li>
          <li>
            <strong>无客户端 ZTNA 验收</strong>：断开个人 WireGuard，在浏览器登录个人门户点击已
            发布的内网 Web 应用卡片，页面与 WebSocket 功能正常；登出平台或撤销资源授权后刷新立即
            返回 401/403。
          </li>
          <li>
            <strong>重启自恢复验收</strong>：重启接入节点主机（PVE / 独立 Linux / Windows）后，
            验证隧道自动重连且无需手动登录桌面即可恢复访问。
          </li>
        </ol>
        <WikiCallout tone="warning" title="常见避坑提示">
          <ul>
            <li>
              <strong>控制台粘贴密钥报错</strong>：若 <WikiCode>wg-quick up</WikiCode> 报{' '}
              <WikiCode>Key is not the correct length or format</WikiCode>，通常是 Web
              控制台粘贴长文本丢字导致；用上方 <WikiCode>awk</WikiCode> 命令核对长度应为{' '}
              <WikiCode>44</WikiCode>，优先使用 <WikiCode>scp</WikiCode> 传输配置文件。
            </li>
            <li>
              <strong>Linux 独立机网卡名填错</strong>：物理机网卡名往往不是{' '}
              <WikiCode>eth0</WikiCode>
              （而是 <WikiCode>enp2s0</WikiCode>/<WikiCode>ens18</WikiCode>），务必用{' '}
              <WikiCode>ip route show default</WikiCode> 确认后再写入 <WikiCode>PostUp</WikiCode>。
            </li>
            <li>
              <strong>Windows 防火墙拦截跨网段访问</strong>：Windows 默认防火墙规则常仅放行「本地
              子网」，方案 C1/C2 远程桌面或 SMB 连接前需在 Windows 防火墙显式放行来源为 VPN 隧道池
              的端口；而方案 A/B 因使用 <WikiCode>MASQUERADE</WikiCode> 伪装为同网段源 IP，通常
              无需额外放行跨网段防火墙规则。
            </li>
            <li>
              <strong>PVE 自签证书 & LXC modprobe</strong>：PVE 8006 为自签证书，ZTNA 务必开启
              「跳过后端自签 TLS 校验」；非特权 LXC 内不要执行{' '}
              <WikiCode>modprobe wireguard</WikiCode>
              ，宿主机内核已直接提供 WireGuard 能力。
            </li>
          </ul>
        </WikiCallout>
      </WikiSection>
    </>
  ),
}

export const case7EdgeTunnelArticle: WikiArticle = {
  slug: 'case-7-edge-tunnel',
  category: '实战组网',
  navTitle: '案例七：443 反向穿透与代理',
  title: '组网案例七：严苛防火墙无公网 IP 机房 443 反向穿透与托管零信任代理',
  summary:
    '面对封禁全部入站端口与 UDP 协议的客户/合作方隔离机房，利用单一 TCP 443 端口串联 SNI 透明复用、出向反向连接器（零信任 L7/L4 + 临时受控公开 Webhook）与托管 HTTP/SOCKS5 代理实现免装 VPN 客户端全场景接入。',
  audience: '实施工程师 / 政企运维 / 平台管理员',
  readMinutes: 7,
  keywords: [
    '案例七',
    '443 复用',
    'SNI 透传',
    '反向隧道',
    'EdgeConnector',
    'openvpn-sync connector',
    'openvpn-sync forward',
    '受控公开',
    'Webhook',
    'HTTP 代理',
    'SOCKS5',
  ],
  headings: [
    { id: 'c7-bg', title: '1. 业务场景与统一 443 边缘拓扑', level: 2 },
    { id: 'c7-plan', title: '2. 端口复用、连接器与服务护栏规划表', level: 2 },
    { id: 'c7-steps', title: '3. 端到端实施步骤与验收命令', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="c7-bg" title="1. 业务场景与统一 443 边缘拓扑">
        <WikiBadges
          items={[
            { label: '仅放行单一 TCP 443', color: 'blue' },
            { label: '出向 WSS 反向连接器', color: 'orange' },
            { label: '零信任 L7 / L4 + 公开熔断', color: 'purple' },
            { label: '托管 HTTP / SOCKS5 代理', color: 'green' },
          ]}
        />
        <p>
          某客户驻场机房位于金融/政企严控网络中：①{' '}
          <strong>无公网 IP、禁止开任何入站端口、出口仅放行 TCP 443</strong>
          （UDP 51820/1194 全被拦截）；② 研发不能在客户终端安装系统级 VPN 虚拟网卡，需免客户端访问
          机房内部 ERP（HTTP）、隔离 PostgreSQL（TCP 5432）与 MQTT 物联网网关（自签 TLS 8883）；③
          联调期间需临时向外部合作伙伴开放 48 小时的 Webhook 回调地址，且要求随时可一键熔断；④ CI
          构建机需通过标准 HTTP/SOCKS5 代理拉取授权内网接口并严防私网横向逃逸。
        </p>
        <Case7EdgeTunnelSvg />
      </WikiSection>

      <WikiSection id="c7-plan" title="2. 端口复用、连接器与服务护栏规划表">
        <WikiTable
          columns={['组件 / 服务', '配置要点', '安全控制']}
          rows={[
            [
              '云端 443 SNI 复用',
              'openvpn-admin -enable-sni-mux；添加 SNI 路由 mqtt.vpn.example.com → connector',
              '零解密透传端到端 TLS，3s 握手超时防慢连接，支持源 CIDR 白名单',
            ],
            [
              '隔离机房连接器',
              'ID: conn-dc-sz · 运行 openvpn-sync connector（仅出向 WSS 443）',
              '本地强校验控制面同步的白名单，拒绝任意目标拨号与云元数据 SSRF',
            ],
            [
              '内部 ERP（零信任 L7）',
              'PublicHost: erp.vpn.example.com · LocalTarget: 10.60.1.20:8080',
              '绑定受管资源 + Step-Up；未登录返回 401，自动剥离平台 Cookie',
            ],
            [
              '隔离 DB（零信任 L4）',
              'Protocol: tcp · LocalTarget: 10.60.1.30:5432 · 绑定受管资源',
              '开发者通过 openvpn-sync forward 映射至本机 127.0.0.1:15432',
            ],
            [
              '联调 Webhook（受控公开 L7）',
              'PublicHost: hook.vpn.example.com · 来源白名单 198.51.100.0/24 · 20 RPS · 48h 过期',
              '超级管理员随时可关闭 AllowPublicTunnels 一键熔断（立刻 403）',
            ],
            [
              '托管代理（HTTP / SOCKS5）',
              'HTTP :13128 / SOCKS5 :11080 · 个人令牌 gax_me_* 鉴权',
              '先鉴权后解析，命中连接器服务自动转接，未授权 RFC 1918 私网一律 403',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="c7-steps" title="3. 端到端实施步骤与验收命令">
        <ol>
          <li>
            云端启动 <WikiCode>openvpn-admin -enable-sni-mux</WikiCode>（配合泛域名证书{' '}
            <WikiCode>*.vpn.example.com</WikiCode>），在「边缘入口 → 443 SNI 复用」开启总开关。
          </li>
          <li>
            在「边缘入口 → 出向反向连接器」创建连接器 <WikiCode>conn-dc-sz</WikiCode>，将一次性{' '}
            <WikiCode>gax_cn_*</WikiCode> 令牌写入机房主机并常驻启动{' '}
            <WikiCode>openvpn-sync connector</WikiCode>，确认控制台显示在线。
          </li>
          <li>
            按上表创建 1 条 SNI 路由与 3 条穿透服务，在「托管零信任代理」启用 HTTP / SOCKS5 监听。
          </li>
          <li>
            <strong>端到端验收命令</strong>：
          </li>
        </ol>
        <WikiCodeBlock
          title="免装 VPN 客户端的四类入口验收"
          lang="bash"
          code={`# 1. 验证 443 SNI 零解密透传至机房 MQTT TLS 证书（不经控制面解密）
openssl s_client -connect vpn.example.com:443 -servername mqtt.vpn.example.com </dev/null 2>/dev/null | openssl x509 -noout -subject

# 2. 验证零信任 L4 数据库 443 转发（先在个人门户签发 gax_me_* 令牌）
export OPENVPN_SYNC_TOKEN="gax_me_你的个人令牌"
openvpn-sync forward -server https://vpn.example.com -listen 127.0.0.1:15432 svc-db-id

# 3. 验证托管 SOCKS5 代理经连接器访问授权目标，且拦截未授权私网逃逸
curl --socks5-hostname "alice:$OPENVPN_SYNC_TOKEN@vpn.example.com:11080" http://10.60.1.20:8080/healthz
curl -x "http://alice:$OPENVPN_SYNC_TOKEN@vpn.example.com:13128" http://10.99.99.1:80  # 必须返回 403

# 4. 验证公开 Webhook 熔断：关闭 AllowPublicTunnels 后应立即返回 403，且不影响 erp.vpn.example.com
curl -i https://hook.vpn.example.com/callback`}
        />
      </WikiSection>
    </>
  ),
}

export const case8SDWANArticle: WikiArticle = {
  slug: 'case-8-sdwan',
  category: '实战组网',
  navTitle: '案例八：SD-WAN 多出口容灾',
  title: '组网案例八：跨境研发多地域 SD-WAN 骨干互联与多出口智能分流（PBR + SLA 容灾）',
  summary:
    '构建华东主网关 + 新加坡/美西边缘网关 wg-mesh 加密骨干网，实现研发一次接入即可按域名/GeoIP/CIDR 网关级智能分流至最优出口，同时保障企业内网零逃逸与主链路劣化自动切换至备用出口。',
  audience: '跨国企业 SRE / 网络架构师',
  readMinutes: 7,
  keywords: [
    '案例八',
    'SD-WAN',
    'wg-mesh',
    '多出口',
    'PBR',
    '智能分流',
    'AI SaaS',
    'GitHub',
    'SLA 自动容灾',
    '迟滞防抖',
    'nftables',
  ],
  headings: [
    { id: 'c8-bg', title: '1. 跨境业务需求与 SD-WAN 骨干拓扑', level: 2 },
    { id: 'c8-plan', title: '2. 骨干网、命名出口与 PBR 优先级规划表', level: 2 },
    { id: 'c8-steps', title: '3. 实施、内核验证与容灾切换演练', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="c8-bg" title="1. 跨境业务需求与 SD-WAN 骨干拓扑">
        <WikiBadges
          items={[
            { label: 'wg-mesh 加密骨干', color: 'blue' },
            { label: 'DNS → nftables 动态 PBR', color: 'geekblue' },
            { label: 'RFC 1918 私网绝对豁免', color: 'red' },
            { label: 'SLA 迟滞自动容灾', color: 'green' },
          ]}
        />
        <p>
          国内研发团队需要同时满足四类网络诉求：① 稳定低延迟访问国内企业内网（
          <WikiCode>10.10.0.0/16</WikiCode>）且严守零信任逐包授权；② 研发调用海外 AI API（
          <WikiCode>openai.com</WikiCode>、<WikiCode>anthropic.com</WikiCode>）与{' '}
          <WikiCode>github.com</WikiCode> 自动经低延迟<strong>新加坡网关</strong>出公网；③
          对接北美支付/云白名单 API 固定经<strong>美西网关</strong>固定公网 IP 出口；④
          国内公网流量直接从华东网关本地直出不绕路，且当新加坡出口延迟超过 250ms 或丢包 ≥ 5%
          时，自动平滑切至美西备用出口并在恢复稳定后自动回切，全程
          <strong>研发终端零感知、不换配置</strong>。
        </p>
        <Case8SDWANSvg />
      </WikiSection>

      <WikiSection id="c8-plan" title="2. 骨干网、命名出口与 PBR 优先级规划表">
        <WikiTable
          columns={['配置项', '参数规划', '内核与策略行为']}
          rows={[
            [
              'wg-mesh 骨干网',
              'CIDRV4: 100.127.0.0/16 · UDP 51821 · MTU 1420',
              '华东 / 新加坡 / 美西三台网关全互联，私钥 0600 本地隔离',
            ],
            [
              '命名出口 exit-sg（主）',
              'GatewayID: sg-edge-01 · ProbeTarget: 1.1.1.1:443 · FallbackID: exit-us',
              '自动分配 RouteTableID 101 / FWMark 0x101；经 wg-mesh 指向新加坡骨干 IP',
            ],
            [
              '命名出口 exit-us（备/专用）',
              'GatewayID: us-west-01 · ProbeTarget: 8.8.8.8:443',
              '自动分配 RouteTableID 102 / FWMark 0x102；承载北美固定白名单出口与容灾承接',
            ],
            [
              'PBR #10（高优直出）',
              'MatchType: cidr · 223.5.5.0/24 · Action: direct',
              '命中后立即 return 跳过后续出口规则，本地直出',
            ],
            [
              'PBR #20（海外 AI / 代码）',
              'MatchType: domain_suffix · openai.com, anthropic.com, github.com → exit-sg',
              'dnsproxy 提取真实 RR TTL 异步注入 pbr_v4_* 超时集合并打标 0x101',
            ],
            [
              'PBR #30（北美白名单 API）',
              'MatchType: cidr · 198.51.100.0/24 → exit-us（可限定特定研发部门）',
              '按源隧道 IP 集合精确打标 0x102 走美西固定公网 IP',
            ],
            [
              'PBR #40（国内兜底直出）',
              'MatchType: geoip_country · CN → direct',
              '国内公网与内网私网零绕行海外；所有 RFC 1918 地址由链首 @exit_private_v4 强制豁免',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="c8-steps" title="3. 实施、内核验证与容灾切换演练">
        <ol>
          <li>
            在「集群与灾备」纳管华东主网关、新加坡与美西远程 mTLS 网关，并放行网关间{' '}
            <WikiCode>UDP 51821</WikiCode>。
          </li>
          <li>
            进入「SD-WAN 组网 → 骨干网拓扑」启用 <WikiCode>wg-mesh</WikiCode>；随后在「多出口与分流
            (PBR)」创建 <WikiCode>exit-us</WikiCode> 与 <WikiCode>exit-sg</WikiCode>（将{' '}
            <WikiCode>FallbackID</WikiCode> 设为 <WikiCode>exit-us</WikiCode>）并录入上述 PBR 规则。
          </li>
          <li>
            在「多出口与分流 (PBR)」顶部使用模拟工具依次验证：<WikiCode>10.10.20.15</WikiCode> 必须
            显示「私网地址强制跳过出口分流」，<WikiCode>api.openai.com</WikiCode> 命中{' '}
            <WikiCode>exit-sg</WikiCode>。
          </li>
          <li>
            进入「链路 SLA 与容灾」开启主动探测（RTT 250ms / 丢包 5% / 连续 3 次 / 冷却 120s / 开启
            自动回切），完成保存后即可执行内核核验与演练：
          </li>
        </ol>
        <WikiCodeBlock
          title="在华东主网关验收内核策略路由与模拟容灾切换"
          lang="bash"
          code={`# 1. 确认 wg-mesh 骨干与对端握手正常
wg show wg-mesh

# 2. 确认 vpn_pbr_prerouting 私网保护红线位于首条且打标后带 return
nft list chain inet openvpn_management vpn_pbr_prerouting

# 3. 确认 Linux 策略路由表与默认出口路由已生效
ip rule show | grep -E "0x101|0x102"
ip route show table 101

# 4. 可选演练：在测试环境注入延迟验证 SLA 自动切换，或在控制台点击「手动切路」
# 切路后在「链路 SLA 与容灾」下方「路由切换审计事件」核对切换原因与时间戳`}
        />
      </WikiSection>
    </>
  ),
}
