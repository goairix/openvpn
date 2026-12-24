import { useState } from 'react'
import { Alert, Card, Collapse, Grid, Space, Steps, Table, Tabs, Tag, Typography } from 'antd'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { Icon } from '@/components/ui'

const { Paragraph, Text, Title } = Typography

const conceptRows = [
  {
    key: 'gateway-direct',
    concept: '公网网关（直接可达）',
    role: '目标业务机与当前 VPN 服务器在同一内网 / VPC，网关本身可直接路由访问。',
    when: '最常见场景：访问同云 VPC、同机房局域网服务器。直接建资源并选此项，不需要建「接入节点」。',
  },
  {
    key: 'access-node',
    concept: '接入节点（Access Node）',
    role: '部署在远端隔离内网中的专用机器，主动拨号连回本公网网关以承载该远端网段或本机访问。',
    when: '仅当目标位于办公室、分支机构、另一套隔离 VPC 时使用；切勿把当前网关直连网段建为接入节点。',
  },
  {
    key: 'resource',
    concept: '资源（Resource）',
    role: '由一个或多个 IPv4 地址 / CIDR 以及可选 L4（TCP/UDP 端口）规则组成的受控访问目标。',
    when: '可按业务划分（如「生产数据库」「运维跳板机」），未授权任何资源的账号默认无法访问任何目标。',
  },
  {
    key: 'grant',
    concept: '授权关系（Grant）',
    role: '把资源分配给用户、部门（自动包含所有下级子部门）或 LDAP 目录组。',
    when: '最终有效权限取并集；同目标上若有不限端口的 L3 授权，会覆盖更窄的 L4 端口限制。',
  },
  {
    key: 'policy',
    concept: '期望策略与在线撤权',
    role: '所有账号/资源/授权变更原子持久化并下发至网关 nftables，正向流量与回包均按当前授权核验。',
    when: '撤销授权后，已建立的 TCP/UDP 会话后续报文立即被拦截，同账号其他有效资源不受影响。',
  },
  {
    key: 'roles',
    concept: '超级管理员 / 普通管理员 / 普通用户',
    role: '超级管理员拥有全模块并独占普通管理员升降级与模块分配；普通管理员仅操作获授模块；普通用户仅访问个人门户。',
    when: '管理权限与个人 VPN 访问权限相互独立——管理员下载个人 VPN 配置仍需获得对应资源授权。',
  },
]

const forwardingRows = [
  {
    key: 'nat',
    mode: '源地址转换（NAT）',
    behavior: '网关对转发流量做 IPv4 MASQUERADE，目标主机看到的来源 IP 为网关出口地址。',
    advice: 'Docker 容器部署、云 VPC 未配置自定义回程路由时强烈推荐，开箱即用。',
  },
  {
    key: 'route',
    mode: '路由转发（Route）',
    behavior:
      '保留 VPN 客户端原始隧道 IP，目标内网路由器/主机必须配置指向 VPN 网关的回程静态路由。',
    advice: '适合宿主机原生部署且需要业务侧审计真实客户端隧道 IP 的网络环境。',
  },
]

const portalRows = [
  {
    key: 'personal',
    portal: '个人门户（/）',
    audience: '所有启用账号（普通用户与管理员）',
    purpose:
      '查看自己获授的资源与端口、查看证书有效期、下载个人 OpenVPN .ovpn 或 WireGuard .conf。',
  },
  {
    key: 'admin',
    portal: '管理端（/admin）',
    audience: '仅具备管理员角色的账号',
    purpose:
      '配置网关、管理账号与 LDAP、维护资源与授权、查看在线会话、诊断与审计；与个人门户会话独立。',
  },
]

const policyStateRows = [
  {
    key: 'applied',
    state: '已生效',
    color: 'success',
    meaning: '网关内核 nftables 与协议运行时已确认与最新数据库策略版本一致。',
  },
  {
    key: 'pending',
    state: '发布中',
    color: 'warning',
    meaning: '策略已落库，正在同步或等待后台定时对账确认。',
  },
  {
    key: 'isolated',
    state: '已隔离',
    color: 'error',
    meaning:
      '撤权发布未确认，网关已主动隔离失去权限的设备隧道 IP 防止越权，请排查后点「重试发布」。',
  },
  {
    key: 'failed',
    state: '发布失败 / 撤权未生效',
    color: 'error',
    meaning: '网关应用策略失败，请检查网关容器/进程日志与「网关运行态自检」后重试。',
  },
  {
    key: 'paused',
    state: '转发已暂停',
    color: 'warning',
    meaning: '正在执行 OpenVPN 配置变更屏障，配置发布完成后会自动解除。',
  },
]

export function AdminGuidePage({ page }: { page: PageInfo }) {
  const screens = Grid.useBreakpoint()
  const [tab, setTab] = useState('quickstart')

  return (
    <AdminPage page={page}>
      <Alert
        type="info"
        showIcon
        title="管理员内部文档"
        description="本页面仅在管理端（/admin）对具备管理员角色的账号可见，不会向个人门户（/）的普通用户暴露。所有配置变更均由后端实时校验权限并写入操作审计。"
      />
      <Card className="settings-card guide-card">
        <Tabs
          className="settings-tabs"
          tabPlacement={screens.md ? 'start' : 'top'}
          activeKey={tab}
          onChange={setTab}
          items={[
            {
              key: 'quickstart',
              label: '快速上手',
              icon: <Icon name="shield" />,
              children: (
                <div className="guide-section">
                  <Title level={4}>从零开始完成首次联通（4 步）</Title>
                  <Paragraph type="secondary">
                    按下面顺序操作，通常 5 分钟内即可让第一个 VPN 客户端连上并访问内网业务。
                  </Paragraph>
                  <Steps
                    orientation="vertical"
                    size="small"
                    current={4}
                    items={[
                      {
                        title: '1. 配置并发布 VPN 协议',
                        description:
                          '进入「VPN配置」（OpenVPN）填写公网连接域名、协议与端口（与宿主机/Docker 端口及云安全组一致）、隧道地址池及需要推送给客户端的业务路由。Docker 部署或云 VPC 环境转发模式选「源地址转换（NAT）」，预览确认后发布。如需 WireGuard，到「WireGuard配置」单独启用。',
                      },
                      {
                        title: '2. 创建网络资源',
                        description:
                          '进入「资源授权 → 资源管理」点击「添加资源」，填写业务名称与目标 IPv4/CIDR（如 10.0.0.13 或 10.0.0.0/24）。如果目标与本 VPN 网关直接互通（如同 VPC 内网），关联节点保持默认「公网网关（直接可达）」。按需填写可选 TCP/UDP 端口限制。',
                      },
                      {
                        title: '3. 创建账号并分配资源权限',
                        description:
                          '在「用户管理」创建本地账号（或在「身份集成」同步企业 LDAP），随后在用户详情或「资源授权 → 授权关系」中将资源授予该账号、部门或目录组。确认页面右上角策略标签变为「已生效」。',
                      },
                      {
                        title: '4. 用户下载配置并连接测试',
                        description:
                          '用户访问个人门户（/）登录后下载 .ovpn 或 WireGuard .conf，导入官方客户端连接。测试请直接访问已授权的目标业务 IP/端口（网关自身隧道 IP 默认禁止 ping）。',
                      },
                    ]}
                  />

                  <Title level={4} style={{ marginTop: 24 }}>
                    两个访问入口说明
                  </Title>
                  <Table
                    size="small"
                    pagination={false}
                    rowKey="key"
                    dataSource={portalRows}
                    columns={[
                      { title: '入口', dataIndex: 'portal', width: 170 },
                      { title: '面向人群', dataIndex: 'audience', width: 220 },
                      { title: '用途与会话边界', dataIndex: 'purpose' },
                    ]}
                  />

                  <Alert
                    style={{ marginTop: 16 }}
                    type="warning"
                    showIcon
                    title="首次配置最容易踩的 3 个坑"
                    description={
                      <ul className="guide-list">
                        <li>
                          访问本 VPN 服务器同 VPC / 同局域网资源时，<strong>不要</strong>
                          在「接入节点」中重复添加该网段，否则会产生网段冲突且因无远端节点在线导致流量全丢。
                        </li>
                        <li>
                          Docker 容器部署时，「VPN配置 → 地址路由 → 转发模式」请选{' '}
                          <strong>NAT</strong>；选「路由转发」需要上游路由器手动回指容器路由。
                        </li>
                        <li>
                          客户端电脑如开启了 Clash / Surge 等代理软件的 <strong>TUN Fake-IP</strong>
                          ，需把 VPN 域名加入 <Text code>fake-ip-filter</Text> 并将 VPN 服务器公网
                          IP 与目标内网网段加入 TUN 排除，否则 UDP 握手包不会发到服务器。
                        </li>
                      </ul>
                    }
                  />
                </div>
              ),
            },
            {
              key: 'concepts',
              label: '核心概念',
              icon: <Icon name="resources" />,
              children: (
                <div className="guide-section">
                  <Title level={4}>平台核心对象与访问控制模型</Title>
                  <Paragraph type="secondary">
                    本平台采用「默认拒绝（Default Deny）」的零信任转发模型：客户端连上 VPN
                    只代表身份验证通过，实际能访问哪些目标完全由网关内核 <Text code>nftables</Text>{' '}
                    按当前授权策略实时判定。
                  </Paragraph>
                  <Table
                    size="small"
                    pagination={false}
                    rowKey="key"
                    dataSource={conceptRows}
                    columns={[
                      {
                        title: '概念',
                        dataIndex: 'concept',
                        width: 200,
                        render: (value: string) => <strong>{value}</strong>,
                      },
                      { title: '含义', dataIndex: 'role', width: 320 },
                      { title: '使用建议与边界', dataIndex: 'when' },
                    ]}
                  />

                  <Title level={4} style={{ marginTop: 24 }}>
                    策略状态标签含义（右上角）
                  </Title>
                  <Table
                    size="small"
                    pagination={false}
                    rowKey="key"
                    dataSource={policyStateRows}
                    columns={[
                      {
                        title: '状态',
                        dataIndex: 'state',
                        width: 170,
                        render: (value: string, row) => <Tag color={row.color}>{value}</Tag>,
                      },
                      { title: '说明与处理方式', dataIndex: 'meaning' },
                    ]}
                  />
                </div>
              ),
            },
            {
              key: 'vpn',
              label: '双协议配置',
              icon: <Icon name="globe" />,
              children: (
                <div className="guide-section">
                  <Title level={4}>OpenVPN 配置要点</Title>
                  <ul className="guide-list">
                    <li>
                      <strong>客户端连接地址</strong>：填写纯公网域名或 IPv4（例如{' '}
                      <Text code>vpn.example.com</Text>），不要带 <Text code>https://</Text>
                      、端口或路径；DNS 必须直连 VPN 服务器公网 IP，不要套仅支持 HTTP 的 CDN。
                    </li>
                    <li>
                      <strong>三处端口协议一致</strong>：管理页配置的协议/端口、Docker{' '}
                      <Text code>.env</Text> 映射端口以及云安全组/防火墙规则三处必须一致（OpenVPN
                      默认 <Text code>UDP 1194</Text>）。
                    </li>
                    <li>
                      <strong>业务路由（Routes）</strong>
                      ：控制下发给 OpenVPN 客户端的路由表。只推送需要走 VPN
                      的内网网段（不接管客户端默认上网路由）；修改路由后客户端需断开重连生效。
                    </li>
                    <li>
                      <strong>预览与回滚</strong>
                      ：保存前系统会展示变更差异以及是否需要用户重下配置；若候选配置启动失败（如端口冲突），网关会自动回滚至上一份可用配置。
                    </li>
                  </ul>

                  <Title level={4} style={{ marginTop: 20 }}>
                    转发模式对比（NAT vs 路由转发）
                  </Title>
                  <Table
                    size="small"
                    pagination={false}
                    rowKey="key"
                    dataSource={forwardingRows}
                    columns={[
                      {
                        title: '模式',
                        dataIndex: 'mode',
                        width: 170,
                        render: (v: string) => <strong>{v}</strong>,
                      },
                      { title: '数据面行为', dataIndex: 'behavior' },
                      { title: '适用场景', dataIndex: 'advice' },
                    ]}
                  />

                  <Title level={4} style={{ marginTop: 20 }}>
                    WireGuard 配置要点
                  </Title>
                  <ul className="guide-list">
                    <li>
                      <strong>独立地址池</strong>：WireGuard 隧道网段（如{' '}
                      <Text code>10.68.0.0/24</Text>）不能与 OpenVPN
                      隧道网段、业务内网或宿主机网段重叠。
                    </li>
                    <li>
                      <strong>宿主机内核</strong>：需加载 <Text code>wireguard</Text>{' '}
                      内核模块（宿主机执行 <Text code>sudo modprobe wireguard</Text>
                      ），可在「在线会话 → 网关运行态自检」确认模块状态。
                    </li>
                    <li>
                      <strong>映射端口范围</strong>：默认 <Text code>UDP 52000–52199</Text>
                      ，仅启用 WireGuard 地址映射节点时占用；安全组与 Docker{' '}
                      <Text code>MAPPING_PORT_RANGE</Text> 需与之对应。
                    </li>
                    <li>
                      <strong>客户端路由、多设备与扫码导入</strong>：个人 WireGuard{' '}
                      <Text code>.conf</Text> 的 <Text code>AllowedIPs</Text>{' '}
                      按已授权资源自动生成，不接管默认路由；增删授权资源后个人页会提示用户重新下载配置。手机端可点击「扫码」在浏览器本地生成二维码直接扫码接入，关闭弹窗后私钥自动从内存清除。
                    </li>
                    <li>
                      <strong>双协议受控内网 Split DNS</strong>
                      ：OpenVPN 在「VPN配置」中填写内网 DNS 服务器时须同时配置私有域名后缀（下发{' '}
                      <Text code>dhcp-option DNS</Text>、<Text code>DOMAIN</Text>、
                      <Text code>DOMAIN-SEARCH</Text> 与 <Text code>ADAPTER_DOMAIN_SUFFIX</Text>
                      ）；WireGuard 支持在「WireGuard配置」中成对配置 1–3 个内网 DNS IPv4 与 1–16
                      个私有域名后缀，仅对已获得对应 DNS 服务器访问授权（全端口或{' '}
                      <Text code>udp:53</Text>）且在个人页手动勾选开启的用户在配置中输出{' '}
                      <Text code>DNS = 10.0.0.53, corp.internal</Text>（默认关闭）。
                    </li>
                  </ul>

                  <Title level={4} style={{ marginTop: 20 }}>
                    WireGuard Split DNS 各端行为说明
                  </Title>
                  <Table
                    size="small"
                    pagination={false}
                    rowKey="key"
                    dataSource={[
                      {
                        key: 'apple',
                        os: 'macOS / iOS 官方客户端',
                        behavior:
                          '当 AllowedIPs 未包含默认路由时，原生将 DNS 行中的域名后缀映射为按域分流（matchDomains），仅匹配私有域名走内网 DNS，公网解析不受影响。',
                      },
                      {
                        key: 'win-android-linux',
                        os: 'Windows / Android / Linux resolvconf',
                        behavior:
                          '官方客户端通常将 DNS 服务器作为全局 DNS 并在接口上应用搜索域，开启后可能接管全局 DNS，因此平台默认关闭，仅建议按需勾选。',
                      },
                    ]}
                    columns={[
                      { title: '客户端平台', dataIndex: 'os', width: 220 },
                      { title: 'Split DNS 行为', dataIndex: 'behavior' },
                    ]}
                  />
                </div>
              ),
            },
            {
              key: 'resources',
              label: '资源与 L4 端口',
              icon: <Icon name="settings" />,
              children: (
                <div className="guide-section">
                  <Title level={4}>IPv4 / IPv6 双栈资源与 L4 端口/协议规则</Title>
                  <Paragraph>
                    平台支持精确到{' '}
                    <strong>IPv4 / IPv6 地址及 CIDR + 可选 TCP/UDP 端口及端口段</strong>{' '}
                    的访问控制；当 OpenVPN 或 WireGuard 配置了可选 IPv6 隧道地址池（如{' '}
                    <Text code>fd00:8::/64</Text>、<Text code>fd00:9::/64</Text>
                    ）后，系统自动为每个设备按确定性偏移派生 <Text code>TunnelIPv6</Text>，并在{' '}
                    <Text code>table inet openvpn_management</Text>、<Text code>tc</Text> 下行限速与
                    NFLOG 审计中同步执行双栈策略。
                  </Paragraph>
                  <ul className="guide-list">
                    <li>
                      <strong>留空端口规则（L3 全端口）</strong>
                      ：允许访问目标 IP/网段上的全部协议与端口（兼容旧版资源）。
                    </li>
                    <li>
                      <strong>填写端口规则（L4 精细授权）</strong>：仅放行指定的{' '}
                      <Text code>tcp</Text> 或 <Text code>udp</Text> 端口/端口段，其余端口（例如 SSH
                      22）由网关 <Text code>nftables</Text>{' '}
                      默认丢弃。支持格式（每行一条或用分号分隔）：
                      <div style={{ marginTop: 8 }}>
                        <Space size={6} wrap>
                          <Tag color="blue">tcp:5432</Tag>
                          <Tag color="blue">tcp:80,443</Tag>
                          <Tag color="blue">tcp:8000-8080</Tag>
                          <Tag color="blue">udp:53</Tag>
                          <Tag color="blue">5432/tcp</Tag>
                        </Space>
                      </div>
                    </li>
                    <li>
                      <strong>并集与撤权语义</strong>
                      ：如果同一用户同时通过不同授权获得了某 IP 的 L3 全端口权限与 L4 端口权限，L3
                      权限生效；若后续收窄端口范围（例如全端口改为仅 <Text code>tcp:5432</Text>
                      ，或 <Text code>8000-8080</Text> 改为 <Text code>8000-8010</Text>
                      ），网关策略生效后立即拦截被收回端口的既有流量。
                    </li>
                    <li>
                      <strong>限时授权（Grant TTL）</strong>
                      ：授予用户、部门或目录组访问权限时可选择预设有效期（2 小时 / 8 小时 / 24 小时
                      / 7 天）或自定义到期时间（最长 365 天）。到期后后台每 5
                      秒自动清理并下发网关规则阻断在线流量，同时记录审计日志；在用户详情调整其他直授资源时，原有未到期限时授权的有效期会自动保留。
                    </li>
                    <li>
                      <strong>权限模拟诊断器</strong>
                      ：在「资源授权 → 权限模拟」输入用户、目标
                      IPv4、可选协议/端口以及可选模拟时间与来源公网
                      IP，可即时查看放行/拒绝结论、部门继承链、资源组来源、条件访问判定、Step-Up
                      重认证状态与 WireGuard 导出路由覆盖情况。
                    </li>
                    <li>
                      <strong>
                        零信任访问治理（资源组 / 访问模板 / 条件访问 / JIT 审批 / Step-Up /
                        定期复核）
                      </strong>
                      ：资源支持标签、负责人（Owner）、开放自助申请与高敏 Step-Up
                      标记；可按「资源组」统一授权联动，或通过「访问治理 →
                      访问模板」一键批量赋权（不降级已有更长/永久授权）。授权可附加时区时间窗（支持跨午夜）、来源公网
                      CIDR 与离线 GeoIP
                      地域限制，网关仅在策略内容摘要变化时无风暴更新。普通用户可在门户脱敏目录提交
                      JIT
                      临时权限申请（防自批，批准即签发限时授权）；高敏资源可强制要求用户在门户完成
                      Step-Up
                      重认证后秒级放行，到期自动拦截；通过「定期权限复核」可对长期授权发起合规复核并导出防公式注入的
                      CSV / JSON 审计报告。
                    </li>
                  </ul>
                </div>
              ),
            },
            {
              key: 'nodes',
              label: '接入节点与映射',
              icon: <Icon name="route" />,
              children: (
                <div className="guide-section">
                  <Title level={4}>什么时候使用「接入节点」？</Title>
                  <Paragraph>
                    只有当目标服务器位于<strong>与当前公网 VPN 网关隔离的远端内网</strong>
                    （如办公室机房、工厂、分支机构、另一个无对等连接的云
                    VPC）时，才需要创建接入节点。节点机器主动连回本网关，充当远端内网入口或被访问的目标主机。
                  </Paragraph>
                  <ul className="guide-list">
                    <li>
                      <strong>内网资源访问（OpenVPN / WireGuard）</strong>
                      ：节点承载一个或多个远端内网
                      CIDR。保存节点后必须点击「下载配置」部署到远端机器，在节点开启 IPv4
                      转发，并在远端内网配置指向节点的回程路由（或在节点配置
                      SNAT）。节点未签发凭证并上线前，关联到该节点的资源不会生效。
                    </li>
                    <li>
                      <strong>隧道地址访问（仅 WireGuard）</strong>
                      ：仅访问节点本机的固定 WireGuard <Text code>/32</Text>{' '}
                      隧道地址，无需配置远端内网转发或路由器回程路由，适合单机运维或数据库跳板机。
                    </li>
                    <li>
                      <strong>地址映射（解决多节点网段重叠）</strong>
                      ：多个分支机构都使用相同内网（如 <Text code>192.168.1.0/24</Text>）时，在
                      WireGuard 内网模式下开启「地址映射」，为每个节点分配全局唯一的 VPN
                      访问网段（如 <Text code>172.22.101.0/24</Text>、
                      <Text code>172.22.102.0/24</Text>）和独立 UDP
                      端口。网关使用独立网络命名空间完成双向 NAT，用户使用映射后的访问地址连接。
                    </li>
                    <li>
                      <strong>节点删除顺序</strong>
                      ：停用或吊销节点凭证会立即阻断其关联资源；删除节点前，须先在「资源授权」删除或迁移引用该节点的资源。
                    </li>
                  </ul>
                </div>
              ),
            },
            {
              key: 'security',
              label: '账号、安全与证书',
              icon: <Icon name="directory" />,
              children: (
                <div className="guide-section">
                  <Title level={4}>身份认证、会话与限流</Title>
                  <ul className="guide-list">
                    <li>
                      <strong>本地账号与 LDAP 定时同步</strong>
                      ：系统始终保留至少一个可用的本地超级管理员，企业目录未配置或故障时本地账号完整流程仍可正常运行。LDAP
                      支持明文 <Text code>ldap://</Text>、StartTLS 与 <Text code>ldaps://</Text>
                      ，可配置 15 分钟至 24 小时的定时自动同步；发现上游禁用或移出目录组时自动清除
                      Web 会话、发布网关撤权策略并吊销旧凭证。
                    </li>
                    <li>
                      <strong>两步验证（TOTP 2FA）与 OIDC 单点登录</strong>
                      ：所有账号均可在「我的连接」或个人门户绑定标准 TOTP 验证器（含 8
                      组一次性恢复码，步长防重放且不触发策略版本变更）。超级管理员可在「安全与告警」开启「强制管理员
                      2FA」、配置标准 OIDC 单点登录（PKCE + JWKS 验签，严格唯一匹配已有账号）以及
                      Webhook 告警通知（飞书 / 钉钉 / 企业微信 / Slack / 通用 JSON）。
                    </li>
                    <li>
                      <strong>审计筛选与合规导出</strong>
                      ：「操作审计」支持按操作类型前缀、起止时间范围（页面按浏览器本地时间选择并自动转换为
                      UTC 检索）与关键词多维筛选，并可导出 CSV（内置电子表格公式注入防护）或 JSON
                      文件。
                    </li>
                    <li>
                      <strong>静态加密主密钥（2FA / OIDC / Webhook / LDAP 凭据必需）</strong>
                      ：部署时提供 <Text code>secrets/encryption-key</Text>（Docker）或{' '}
                      <Text code>-encryption-key-file</Text>（至少 16 字节随机密钥），系统使用
                      AES-256-GCM 静态加密 TOTP 2FA 密钥、OIDC ClientSecret、Webhook HMAC 签名密钥与
                      LDAP 绑定密码。未配置主密钥时无法启用 2FA、强制管理员 2FA、OIDC 或保存 Webhook
                      签名密钥。
                    </li>
                    <li>
                      <strong>多设备命名凭证（OpenVPN &amp; WireGuard）</strong>
                      ：单账号可在 OpenVPN 与 WireGuard 下分别签发多台命名设备（如 MacBook
                      Pro、iPhone），每台设备拥有独立证书/密钥与固定隧道
                      IP，支持按设备单独吊销而不影响其他终端。默认每协议最多 3
                      台，超级管理员可在「安全与告警 → 安全策略与 2FA」调整为 1–10
                      台，历史单设备用户自动平滑兼容为「默认设备」。
                    </li>
                    <li>
                      <strong>本地账号自助改密与首次强制改密</strong>
                      ：创建本地账号或重置密码时可勾选「下次登录强制要求修改密码」，该账号登录后仅允许先完成密码修改。本地账号平时也可在个人门户或「我的连接」自主修改密码，改密后当前浏览器自动轮换会话保持在线，其他设备上的旧会话立即失效。
                    </li>
                    <li>
                      <strong>Session 持久化</strong>
                      ：登录会话以 SHA-256 摘要持久化在数据库 <Text code>sessions</Text>{' '}
                      表中（不存明文 Cookie Token），重启 <Text code>admin</Text>{' '}
                      不会导致用户掉线；改密、停用或删除账号时立即失效。
                    </li>
                    <li>
                      <strong>登录防爆破限流</strong>
                      ：按「客户端 IP + 账号」与「单
                      IP」双维度滑动窗口限流（且统计并发在途请求），避免单点爆破影响全站。使用前置
                      Nginx 反代时请配置 <Text code>TRUSTED_PROXIES</Text>（如{' '}
                      <Text code>127.0.0.1/32,172.16.0.0/12</Text>），使限流准确识别真实客户端 IP。
                    </li>
                  </ul>

                  <Title level={4} style={{ marginTop: 20 }}>
                    证书生命周期与自动续期
                  </Title>
                  <ul className="guide-list">
                    <li>
                      <strong>OpenVPN 服务端证书（825 天）</strong>
                      ：网关后台每日检查，剩余有效期低于 90 天时自动使用现有 CA 重新签发并平滑重载
                      OpenVPN，可在「网关运行态自检」查看剩余天数。
                    </li>
                    <li>
                      <strong>OpenVPN 个人客户端证书（365 天）</strong>
                      ：剩余不足 30 天时在个人门户与「我的连接」显示到期提醒，用户重新下载{' '}
                      <Text code>.ovpn</Text>{' '}
                      时自动续签新证书；吊销设备时会将当前及未过期的历史证书序列号一并写入 CRL。
                    </li>
                    <li>
                      <strong>网页 HTTPS 证书</strong>
                      ：原生部署支持证书文件变更热加载（无需重启）；Docker 部署替换{' '}
                      <Text code>secrets/tls.crt</Text> 与 <Text code>secrets/tls.key</Text> 后执行{' '}
                      <Text code>docker compose restart admin</Text>，因会话已持久化，重启不掉线。
                    </li>
                  </ul>
                </div>
              ),
            },
            {
              key: 'troubleshooting',
              label: '监控与排障',
              icon: <Icon name="activity" />,
              children: (
                <div className="guide-section">
                  <Title level={4}>运行监控工具说明</Title>
                  <ul className="guide-list">
                    <li>
                      <strong>OpenVPN 当前连接与 WireGuard 观测</strong>
                      ：实时展示已连接会话、设备名称、来源 IP、隧道 IP 与收发流量；OpenVPN
                      支持单条强制断开（仅踢下线，不删授权）。WireGuard
                      展示最近握手时间与累计流量，属于观测记录，不等同于 TCP 长连接在线状态。
                    </li>
                    <li>
                      <strong>VPN 连接历史与自动留存清理</strong>
                      ：后台每 30 秒采样 OpenVPN 在线会话与 WireGuard
                      活跃窗口（增量统计收发流量），持久化落库并在「在线会话 →
                      连接历史」支持按协议与时间范围检索。默认保留 90 天，可通过启动参数{' '}
                      <Text code>-history-retention-days</Text> 调整。
                    </li>
                    <li>
                      <strong>FQDN 域名资源、防 DNS Rebinding 与优雅保留期</strong>
                      ：在「资源授权」中可直接填写内网完整域名（最多 16 个/资源），后台异步解析 A
                      记录并通过摘要比对实现无风暴策略下发；自动拦截环回、云元数据（
                      <Text code>169.254.169.254</Text>
                      ）与隧道地址池，DNS 轮换时按配置的优雅保留期保留旧 IP 保护长连接。
                    </li>
                    <li>
                      <strong>OpenVPN tls-crypt-v2、多接入点回退与 Per-User QoS</strong>
                      ：在「VPN配置」可开启纯 Go 签发的每设备独立 <Text code>
                        tls-crypt-v2
                      </Text>{' '}
                      隐藏握手特征并抵御探测，可配置最多 5 个备用{' '}
                      <Text code>&lt;connection&gt;</Text> 接入点（如 UDP/1194 回退
                      TCP/443），以及全局/按用户带宽限速（上行由 <Text code>nftables</Text>{' '}
                      限流，下行由 Linux <Text code>tc</Text> HTB+fq_codel
                      整形，专用接入节点始终豁免）。
                    </li>
                    <li>
                      <strong>NFLOG 连接级流量审计与安全异常自动隔离</strong>
                      ：超级管理员在「安全与告警 → 流量审计与异常检测」可开启仅拒绝或全量新建连接的
                      NFLOG（仅拷贝前 64 字节 IPv4+L4 头，不抓业务载荷），并启用内网扫描、基于离线
                      GeoIP
                      的不可能旅行及非工作时段大流量规则。自动隔离仅作用于用户个人设备（绝不隔离接入节点），在「在线会话
                      → 安全异常」可核查并一键解除隔离。
                    </li>
                    <li>
                      <strong>多网关 mTLS 集群、接入节点 HA 与加密灾备（M3）</strong>
                      ：超级管理员可在「集群与灾备」管理多网关组与远程 TLS 1.3 mTLS
                      网关节点（独立管理平面 CA 签发一次性证书包，与 OpenVPN 用户 CA
                      彻底隔离）；策略变更并发扇出到各网关并记录逐台确认状态，单台撤权失败仅隔离失步节点并支持单机重试。接入节点支持配置相同{' '}
                      <Text code>HAGroupID</Text> 构成主备高可用组，任一时刻仅 1 个 Active
                      节点进入内核路由防重叠。加密备份使用独立恢复口令经 Argon2id + AES-256-GCM
                      端到端加密，支持本地保留或纯 Go AWS SigV4 上传至 S3 / MinIO / R2 /
                      OSS，并可通过 <Text code>openvpn-admin restore -verify-only</Text>{' '}
                      离线校验恢复。
                    </li>
                    <li>
                      <strong>Prometheus 指标监控（/metrics）</strong>
                      ：配置 <Text code>-metrics-addr</Text>（如 <Text code>127.0.0.1:9090</Text>
                      ；非回环地址强制要求提供 <Text code>-metrics-token-file</Text>，至少 16
                      字节随机令牌启用 Bearer Token 鉴权，并自动复用服务端 HTTPS
                      证书保护传输）即可启用独立监听的 Prometheus
                      指标端点。端点直接读取后台采样缓存（单次抓取零网关 RPC
                      开销），暴露活跃会话、用户/设备计数、策略版本与发布耗时、网关健康、证书剩余天数及
                      LDAP 同步状态等核心指标。
                    </li>
                    <li>
                      <strong>网关运行态自检</strong>
                      ：实时检查 OpenVPN 监听与就绪状态、NAT 开关、<Text code>nftables</Text>{' '}
                      策略版本与放行设备数量、内核 TUN/IPv4 转发、WireGuard
                      模块以及服务端证书剩余天数。
                    </li>
                    <li>
                      <strong>操作审计</strong>
                      ：记录账号、资源、授权、配置变更、设备签发/吊销与踢线操作，支持按操作类型前缀、时间范围与关键词筛选，以及
                      CSV / JSON 导出。
                    </li>
                  </ul>

                  <Title level={4} style={{ marginTop: 20 }}>
                    常见故障快速排查
                  </Title>
                  <Collapse
                    items={[
                      {
                        key: 't1',
                        label: '1. 客户端一直连接超时（OpenVPN 握手无响应）',
                        children: (
                          <ul className="guide-list">
                            <li>
                              确认云安全组与宿主机防火墙已放行对应的 <strong>UDP</strong> 端口（默认
                              UDP 1194 / UDP 51820）。
                            </li>
                            <li>
                              在客户端本机执行 <Text code>dig +short 你的VPN域名 A</Text>
                              ，确认解析结果是 VPN 服务器真实公网 IP，而非 CDN IP 或代理软件分配的
                              Fake-IP（如 <Text code>198.18.x.x</Text>）。
                            </li>
                            <li>
                              若客户端运行 Clash Verge / Mihomo / Surge 的 TUN Fake-IP 模式，将 VPN
                              域名加入 <Text code>fake-ip-filter</Text> 并确保「DNS
                              覆写」或扩展脚本已生效，同时排除 VPN 服务器 IP 与内网网段。
                            </li>
                          </ul>
                        ),
                      },
                      {
                        key: 't2',
                        label: '2. 客户端显示已连接，但访问不到目标内网 IP',
                        children: (
                          <ul className="guide-list">
                            <li>
                              先看「在线会话 → 网关运行态自检」：若「放行设备」为
                              0，检查资源是否已授权给该用户，以及网关直连资源是否误绑了未上线的接入节点。
                            </li>
                            <li>
                              不要用 <Text code>ping 网关隧道IP</Text>（如
                              10.9.0.1）判断连通性——网关默认拒绝入站隧道流量，请直接测已授权的业务目标
                              IP/端口。
                            </li>
                            <li>
                              Docker 部署或云 VPC 环境确认「VPN配置 → 转发模式」已改为{' '}
                              <strong>NAT</strong> 且已发布；同时确认目标 IP
                              在推送的「业务路由」范围内（改完路由需重连 OpenVPN）。
                            </li>
                          </ul>
                        ),
                      },
                      {
                        key: 't3',
                        label: '3. 编辑资源提示「资源与节点 XXX 网段重叠」',
                        children: (
                          <Paragraph style={{ marginBottom: 0 }}>
                            说明此前在「接入节点」里为相同网段建了节点。若该网段本身由当前 VPN
                            网关直连（并非远端隔离内网），请按顺序操作：先在「资源管理」删除旧资源 →
                            到「接入节点」删除该节点 →
                            重新添加资源并将关联节点保持为「公网网关（直接可达）」→ 重新授权给用户。
                          </Paragraph>
                        ),
                      },
                      {
                        key: 't4',
                        label: '4. 前置 Nginx 反向代理后，管理端登录或保存报错 403',
                        children: (
                          <Paragraph style={{ marginBottom: 0 }}>
                            后端会校验请求头 <Text code>Origin</Text> 与 <Text code>Host</Text>{' '}
                            一致以防跨站请求伪造。请在 Nginx <Text code>location /</Text> 中务必配置{' '}
                            <Text code>proxy_set_header Host $host;</Text> 和{' '}
                            <Text code>proxy_set_header X-Forwarded-Proto https;</Text>
                            ，并将 <Text code>proxy_read_timeout</Text> 设为至少{' '}
                            <Text code>60s</Text>。
                          </Paragraph>
                        ),
                      },
                      {
                        key: 't5',
                        label: '5. LDAP 提示无法解密绑定密码',
                        children: (
                          <Paragraph style={{ marginBottom: 0 }}>
                            说明数据库中的 LDAP 绑定密码曾用主密钥加密，当前启动未提供对应的{' '}
                            <Text code>secrets/encryption-key</Text>
                            （或密钥已更换）。恢复原密钥文件重启 <Text code>admin</Text>
                            ，或直接在「身份集成」页面重新填写绑定密码并保存以覆盖旧密文即可恢复。
                          </Paragraph>
                        ),
                      },
                    ]}
                  />
                </div>
              ),
            },
            {
              key: 'automation',
              label: '自动化与 SIEM',
              icon: <Icon name="settings" />,
              children: (
                <div className="guide-section">
                  <Title level={4}>Service Account API 令牌与 OpenAPI 3.1</Title>
                  <ul className="guide-list">
                    <li>
                      在「安全设置 → API 令牌与 OpenAPI」签发 <Text code>gax_sa_*</Text> 机器令牌，
                      按最小权限勾选所需模块（永不授予超级管理员角色），通过{' '}
                      <Text code>Authorization: Bearer gax_sa_...</Text> 免 Cookie/CSRF 调用。
                    </li>
                    <li>
                      可通过 <Text code>GET /api/openapi.json</Text> 或在页面一键下载标准 OpenAPI
                      3.1.0 规范对接工单系统、CI/CD 与 IaC。
                    </li>
                  </ul>
                  <Title level={4} style={{ marginTop: 20 }}>
                    Syslog（RFC 5424 over TLS / TCP / UDP）实时对接 SIEM
                  </Title>
                  <ul className="guide-list">
                    <li>
                      在「安全设置 → Syslog SIEM 外发」配置目标地址、协议（推荐 TLS 6514 / RFC
                      5425）与外发类别（审计、流量日志、安全异常、平台告警），采用 2048
                      有界异步队列避免影响业务。
                    </li>
                  </ul>
                  <Title level={4} style={{ marginTop: 20 }}>
                    跨平台轻量同步 CLI（openvpn-sync）
                  </Title>
                  <ul className="guide-list">
                    <li>
                      用户在个人门户点击「CLI 同步令牌」生成最小权限 <Text code>gax_me_*</Text>{' '}
                      令牌，执行{' '}
                      <Text code>
                        openvpn-sync sync -server https://vpn.example.com -token-file token.txt
                        -out-dir ~/.vpn
                      </Text>{' '}
                      即可自动同步 WireGuard 新路由与 OpenVPN 临期续签证书（0600 原子落盘），使用{' '}
                      <Text code>openvpn-sync check -target 10.20.0.5 -proto tcp -port 443</Text>{' '}
                      可一键核验授权与连通性。
                    </li>
                  </ul>
                  <Title level={4} style={{ marginTop: 20 }}>
                    企业身份目录生态与 Passkeys（飞书 / 企微 / 钉钉 · SCIM 2.0 · WebAuthn）
                  </Title>
                  <ul className="guide-list">
                    <li>
                      <strong>云目录同步</strong>：在「身份集成 → 飞书 / 企微 /
                      钉钉目录」配置应用凭据（AES-256-GCM
                      加密落库）后即可按周期同步部门树与员工，离职/停用自动撤权并保护本地账号。
                    </li>
                    <li>
                      <strong>SCIM 2.0 自动供号</strong>：超管在「身份集成 → SCIM 2.0 自动供号」生成
                      Bearer 密钥并将 <Text code>/scim/v2</Text> 配置到 Okta / Entra ID /
                      Keycloak，用户停用或移出组后实时发布策略撤权。
                    </li>
                    <li>
                      <strong>Passkeys / FIDO2 硬件密钥</strong>：用户在个人门户点击「通行密钥
                      (Passkey)」绑定 Touch ID、Windows Hello 或
                      YubiKey，即可在登录页一键无密码防钓鱼登录。
                    </li>
                  </ul>
                </div>
              ),
            },
          ]}
        />
      </Card>
    </AdminPage>
  )
}
