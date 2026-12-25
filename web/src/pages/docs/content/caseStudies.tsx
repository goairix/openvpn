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
