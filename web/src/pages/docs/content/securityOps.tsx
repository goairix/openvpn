import {
  WikiCallout,
  WikiCode,
  WikiCodeBlock,
  WikiFigure,
  WikiSection,
  WikiTable,
} from '@/pages/docs/components'
import type { WikiArticle } from '@/pages/docs/types'

export const zeroTrustArticle: WikiArticle = {
  slug: 'zero-trust',
  category: '运维与操作',
  navTitle: '零信任访问治理',
  title: '资源授权、条件访问与零信任闭环治理',
  summary:
    '图文详解资源与 L4 端口/ICMP 配置、用户/部门/目录组/资源组授权、TTL 限时授权、条件访问（时间窗/CIDR/离线 GeoIP）、JIT 临时审批、Step-Up 重认证与定期权限复核。',
  audience: '安全管理员 / 合规负责人',
  readMinutes: 8,
  keywords: [
    '资源授权',
    'L4 端口',
    'ICMP',
    'TTL',
    '条件访问',
    'GeoIP',
    'JIT',
    'Step-Up',
    '权限复核',
    '策略模拟',
  ],
  headings: [
    { id: 'resources-ui', title: '1. 业务资源定义与 L4 / ICMP 精细控制', level: 2 },
    { id: 'grants-ui', title: '2. 授权关系、资源组、模板与限时 TTL', level: 2 },
    { id: 'cond-jit-stepup', title: '3. 条件访问、JIT 自助审批、Step-Up 与定期复核', level: 2 },
    { id: 'sim-ops', title: '4. 使用只读策略模拟器秒级定界权限问题', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="resources-ui" title="1. 业务资源定义与 L4 / ICMP 精细控制">
        <WikiFigure
          src="/docs-images/resources.jpg"
          alt="资源管理界面"
          caption="图 5：「资源授权 → 资源管理」——支持 IPv4/IPv6 CIDR、FQDN 动态解析、L4 端口规则、允许 ICMP 与高敏 Step-Up 标签"
        />
        <ul>
          <li>
            <strong>L4 端口段语法</strong>：留空代表允许目标地址全部协议与端口；填写规则支持{' '}
            <WikiCode>tcp:443</WikiCode>、<WikiCode>tcp:80,443</WikiCode>、
            <WikiCode>tcp:8000-8080</WikiCode>、<WikiCode>udp:53</WikiCode>、
            <WikiCode>5432/tcp</WikiCode>。
          </li>
          <li>
            <strong>资源级 ICMP 开关</strong>：勾选「允许 ICMP」仅放行 Ping 探测（
            <WikiCode>echo-request / echo-reply</WikiCode>），未勾选则默认静默丢弃 Ping 包。
          </li>
          <li>
            <strong>高敏标记与自助申请</strong>：标记「需
            Step-Up」强制门户二次重认证；标记「可申请」并指定负责人（Owner）与最大时长后，员工可在门户自助提交
            JIT 临时权限申请。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="grants-ui" title="2. 授权关系、资源组、模板与限时 TTL">
        <WikiFigure
          src="/docs-images/resource-grants.jpg"
          alt="授权关系界面"
          caption="图 6：「资源授权 → 授权关系」——清晰展示目录组、部门、用户与资源组的有效授权及剩余有效期倒计时"
        />
        <ul>
          <li>
            <strong>并集与部门递归继承</strong>
            ：按部门授权自动覆盖该部门及其全部下级子部门；多条授权取并集（L3 全端口覆盖同一目标上的
            L4 限制）。
          </li>
          <li>
            <strong>资源组与访问模板</strong>：将关联资源归入「资源组」统一授权联动；在「访问治理 →
            访问模板」预置岗位/值班权限包，一键批量赋权且不降级已有更长/永久授权。
          </li>
          <li>
            <strong>限时授权（Grant TTL）</strong>：支持 2h / 8h / 24h / 7d 或自定义到期时间（最长
            365 天），到期后后台 5 秒内自动回收策略并掐断对应在线流量。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="cond-jit-stepup" title="3. 条件访问、JIT 自助审批、Step-Up 与定期复核">
        <WikiTable
          columns={['治理能力', '入口位置', '运行效果']}
          rows={[
            [
              '条件访问',
              '授予访问弹窗 → 条件限制',
              '叠加 IANA 时区时间窗（支持跨午夜）、来源公网 CIDR 白/黑名单与离线 GeoIP 国家码，不满足条件时不进入网关放行表',
            ],
            [
              'JIT 临时审批',
              '门户发起 → 访问治理 → 审批队列',
              '普通用户从脱敏目录申请临时访问；Owner 或管理员批准（防自批）后自动签发限时授权',
            ],
            [
              'Step-Up 二次重认证',
              '资源勾选 RequireStepUp 或安全策略全局周期',
              '重认证通行证失效时网关自动阻断对应高敏资源流量，用户在门户完成二次验证后秒级恢复放行',
            ],
            [
              '定期权限复核',
              '访问治理 → 权限复核',
              '针对全部永久授权或特定范围发起合规复核，逐项裁决保留/撤销/改限时，支持导出防公式注入 CSV/JSON 底稿',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="sim-ops" title="4. 使用只读策略模拟器秒级定界权限问题">
        <p>
          打开 <strong>「资源授权 → 权限模拟」</strong>，输入用户、目标 IPv4/IPv6、协议（含{' '}
          <WikiCode>tcp / udp / icmp / icmpv6</WikiCode>）、端口及可选模拟时间与来源公网
          IP，即可只读输出：放行/拒绝结论、命中授权与部门继承链、条件访问与 Step-Up
          判定、路由经由网关直连或哪个接入节点、节点是否在线以及用户 WireGuard 路由覆盖检查。
        </p>
      </WikiSection>
    </>
  ),
}

export const identitySecurityArticle: WikiArticle = {
  slug: 'identity-security',
  category: '运维与操作',
  navTitle: '身份与证书管理',
  title: '账号管理、企业身份集成、个人门户与证书维护',
  summary:
    '图文详解多源账号管理、LDAP/云目录/SCIM 2.0 配置、个人门户多协议自助使用，以及服务端/客户端/HTTPS 三类证书的巡检与续期操作。',
  audience: '身份管理员 / 平台管理员',
  readMinutes: 7,
  keywords: [
    '用户管理',
    '账号',
    '身份集成',
    'LDAP',
    '飞书',
    'SCIM',
    '个人门户',
    'Passkeys',
    '2FA',
    '证书续期',
  ],
  headings: [
    { id: 'accounts-ops', title: '1. 多源账号与管理员模块授权', level: 2 },
    { id: 'directory-ops', title: '2. 身份集成（LDAP / 云目录 / SCIM 2.0）', level: 2 },
    { id: 'portal-ops', title: '3. 个人门户与用户自助体验', level: 2 },
    { id: 'cert-ops', title: '4. 证书有效期巡检与续期操作', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="accounts-ops" title="1. 多源账号与管理员模块授权">
        <WikiFigure
          src="/docs-images/user-management.jpg"
          alt="用户管理界面"
          caption="图 7：「访问管理 → 用户管理」——统一管理 local / ldap / feishu / scim 多源账号、角色与在线状态"
        />
        <ul>
          <li>
            <strong>角色边界</strong>
            ：超级管理员独占普通管理员升降级与模块分配，以及「安全与告警」「集群与灾备」全权；普通管理员仅可查看和操作获授模块，且不能通过重置密码、停用或删除绕过管理员保护。
          </li>
          <li>
            <strong>强制首次改密</strong>
            ：创建本地账号或重置密码时可勾选「下次登录强制修改密码」，改密后其他设备旧会话自动立即失效。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="directory-ops" title="2. 身份集成（LDAP / 云目录 / SCIM 2.0）">
        <WikiFigure
          src="/docs-images/identity-integration.jpg"
          alt="身份集成界面"
          caption="图 8：「系统配置 → 身份集成」——三标签页分别管理 LDAP / Active Directory、飞书/企微/钉钉云目录与 SCIM 2.0 自动供号"
        />
        <p>
          配置 LDAP 或云目录时请遵循标准顺序：
          <strong>
            测试连接 → 保存配置 → 立即同步 → 核对人数/停用/部门与目录组 → 配置资源授权
          </strong>
          。详细字段映射与私有 CA 信任步骤参见「外部中间件对接」章节。
        </p>
      </WikiSection>

      <WikiSection id="portal-ops" title="3. 个人门户与用户自助体验">
        <WikiFigure
          src="/docs-images/personal-portal.jpg"
          alt="个人门户界面"
          caption="图 9：个人门户（/）——集成 Step-Up 状态横幅、通行密钥/CLI 同步/两步验证、OpenVPN & WireGuard 多设备、无客户端 ZTNA 与原生 IPsec 导出"
        />
        <p>
          员工访问 <WikiCode>https://你的域名/</WikiCode> 后可一站式完成：绑定 WebAuthn Passkeys 与
          TOTP 2FA、签发 <WikiCode>openvpn-sync</WikiCode>{' '}
          个人同步令牌、管理多台命名设备（支持单设备独立吊销与手机扫码）、直接打开已授权的无客户端
          ZTNA Web 应用、导出系统原生 IPsec 配置以及自助提交 JIT 临时权限申请。
        </p>
      </WikiSection>

      <WikiSection id="cert-ops" title="4. 证书有效期巡检与续期操作">
        <WikiTable
          columns={['证书', '有效期', '续期与维护方式']}
          rows={[
            [
              'OpenVPN 服务端证书',
              '825 天',
              '网关后台每日巡检，剩余 <90 天自动续签并平滑重载；可在「概览」与「网关自检」查看剩余天数',
            ],
            [
              'OpenVPN 客户端设备证书',
              '365 天',
              '剩余 <30 天在门户提醒，重下 .ovpn 或执行 openvpn-sync sync 自动续签；吊销设备立即写 CRL',
            ],
            [
              '管理端 HTTPS 证书',
              '依 CA',
              'systemd 原生部署替换文件自动热重载；Docker 替换 secrets/tls.{crt,key} 后执行 docker compose restart admin（持久化会话不掉线）',
            ],
          ]}
        />
      </WikiSection>
    </>
  ),
}

export const clusterOpsArticle: WikiArticle = {
  slug: 'cluster-ops',
  category: '运维与操作',
  navTitle: '集群监控与灾备',
  title: '网关集群原理、多网关 mTLS 接入、流量监控与灾备手册',
  summary:
    '彻底讲清「网关集群」的定位以及与「接入节点」的本质区别，涵盖单机何时需要集群、多地域 mTLS 边缘网关接入步骤、NFLOG 流量异常处置、加密灾备恢复与 CLI 手册。',
  audience: 'SRE / 网络架构师 / 安全运营工程师',
  readMinutes: 9,
  keywords: [
    '网关集群',
    '接入节点区别',
    '集群',
    'mTLS',
    '多地域',
    'NFLOG',
    '安全异常',
    '加密备份',
    'restore',
    'OpenAPI',
    'openvpn-sync',
  ],
  headings: [
    { id: 'cluster-concept', title: '1. 什么是网关集群？与「接入节点」有何区别', level: 2 },
    { id: 'mtls-ops', title: '2. 多网关 mTLS 边缘节点接入实操步骤', level: 2 },
    { id: 'nflog-ops', title: '3. NFLOG 流量审计与异常自动隔离处置', level: 2 },
    { id: 'backup-restore', title: '4. 加密灾备与 openvpn-admin restore 恢复演练', level: 2 },
    { id: 'cli-ref', title: '5. Service Account API 与 openvpn-sync CLI 全命令', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="cluster-concept" title="1. 什么是网关集群？与「接入节点」有何区别">
        <p>
          一句话理解：<strong>网关集群</strong>就是<strong>只保留 1 个管理后台</strong>（
          <WikiCode>openvpn-admin</WikiCode> + 1 份数据库），同时远程统一管控
          <strong>多台拥有公网 IP 的 VPN 网关服务器</strong>（多台{' '}
          <WikiCode>openvpn-gateway</WikiCode>
          ）。例如上海阿里云放一台、新加坡放一台，或者同机房放两台做主备——你平时只需要登录主控后台管理账号和权限，系统会自动把同一份授权策略并发同步到集群里的每一台网关。
        </p>

        <WikiCallout tone="info" title="单台服务器部署需要配置集群吗？">
          <p>
            <strong>不需要。</strong>
            单机部署时，管理后台与本机 <WikiCode>openvpn-gateway</WikiCode> 默认已通过本地 Unix
            Socket（<WikiCode>Transport = unix</WikiCode>）组成 <WikiCode>default</WikiCode>{' '}
            默认网关直接工作，无需任何额外配置。只有在你需要<strong>多地域就近接入</strong>、
            <strong>多台公网网关高可用防单点</strong>，或<strong>多云/多 VPC 统一管控</strong>
            时，才需要向集群注册远程网关。
          </p>
        </WikiCallout>

        <WikiTable
          columns={['对比维度', '网关集群（集群与灾备菜单）', '接入节点（接入节点菜单）']}
          rows={[
            [
              <strong>是否有公网 IP</strong>,
              '有公网 IP（多台云服务器，如上海 + 新加坡）',
              '通常无公网 IP（躲在家庭宽带 / 办公路由器后）',
            ],
            [
              <strong>远端跑什么程序</strong>,
              'openvpn-gateway 服务端（不装后台和数据库）',
              '普通 WireGuard / OpenVPN 客户端',
            ],
            [
              <strong>连接方向</strong>,
              '员工/客户端直接连它；主控端经 TLS 1.3 mTLS (:9443) 主动给它推策略',
              '节点主动拨号连上云端网关，作为隧道一端桥接内网',
            ],
            [
              <strong>解决什么问题</strong>,
              '多地域加速、多云 VPC 直连、公网入口高可用',
              '把无公网 IP 的私网（如家庭 PVE 192.168.10.0/24、工厂机房）接进来',
            ],
          ]}
        />

        <WikiTable
          columns={['集群核心概念', '含义与作用']}
          rows={[
            [
              <strong>本机默认网关（unix）</strong>,
              '与 openvpn-admin 同机部署的数据面，通过本机 Unix Socket 通信，开箱即用、不可删除',
            ],
            [
              <strong>网关组（Gateway Group）</strong>,
              '按地域或用途给网关分组（如「华东区」「新加坡区」），标明主备（active_standby）或多活（active_active）模式',
            ],
            [
              <strong>远程网关节点（mtls）</strong>,
              '填写远端服务器的控制端点（如 https://<远端IP>:9443）和对外入口域名 PublicHost；远端只需运行单个 openvpn-gateway 进程',
            ],
            [
              <strong>一次性 mTLS 凭证包</strong>,
              '控制面用独立管理平面 CA 签发的双向认证证书（mtls-ca.crt / gateway.crt / gateway.key）；下发策略、同步撤权均受 TLS 1.3 双向认证保护',
            ],
          ]}
        />

        <p>
          <strong>运行机制：</strong>
          每次在主控后台增删授权或撤权时，控制面会将新版本策略快照<strong>并发扇出</strong>
          至所有已启用的集群网关，并在「集群与灾备」页面逐台展示每台网关的实际生效版本号与健康状态（单台故障仅标红降级，不影响其余健康网关）。终端用户可执行{' '}
          <WikiCode>openvpn-sync probe</WikiCode> 对集群内全部网关自动测速，择优连接最低延迟入口。
        </p>
      </WikiSection>

      <WikiSection id="mtls-ops" title="2. 多网关 mTLS 边缘节点接入实操步骤">
        <ol>
          <li>
            <strong>主控端开启静态加密主密钥</strong>：确保主控端已配置{' '}
            <WikiCode>-encryption-key-file</WikiCode>（或 Docker{' '}
            <WikiCode>secrets/encryption-key</WikiCode>），用于加密保护独立管理平面 mTLS CA 私钥。
          </li>
          <li>
            <strong>新建网关组并注册远程网关</strong>：在「系统配置 → 集群与灾备」创建网关组（如{' '}
            <WikiCode>新加坡区</WikiCode>），点击「注册远程网关」，填入远端管理地址（例如{' '}
            <WikiCode>https://203.0.113.20:9443</WikiCode>）与供用户连接的公网域名{' '}
            <WikiCode>PublicHost</WikiCode>（例如 <WikiCode>sg-vpn.example.com</WikiCode>）。
          </li>
          <li>
            <strong>签发并拷贝一次性 mTLS 凭证包</strong>：在刚创建的远程网关行点击「签发凭证包」，
            下载 <WikiCode>mtls-ca.crt</WikiCode>、<WikiCode>gateway.crt</WikiCode>、
            <WikiCode>gateway.key</WikiCode> 并上传至远端 Linux 主机（目录权限设为{' '}
            <WikiCode>0600</WikiCode>）。
          </li>
          <li>
            <strong>远端主机仅启动 openvpn-gateway</strong>（无需安装{' '}
            <WikiCode>openvpn-admin</WikiCode> 或数据库），安全组仅放行
            <strong>主控端 IP</strong> 访问 <WikiCode>9443/TCP</WikiCode>（以及给用户连的 VPN 端口如{' '}
            <WikiCode>51820/UDP</WikiCode> / <WikiCode>1194/UDP</WikiCode>）：
          </li>
        </ol>
        <WikiCodeBlock
          title="远端边缘网关启动命令（仅需运行 openvpn-gateway）"
          lang="bash"
          code={`openvpn-gateway serve \\
  -mtls-listen 0.0.0.0:9443 \\
  -mtls-ca /etc/openvpn-gateway/mtls-ca.crt \\
  -mtls-cert /etc/openvpn-gateway/gateway.crt \\
  -mtls-key /etc/openvpn-gateway/gateway.key \\
  tun-vpn /run/openvpn-management/gateway.sock /var/lib/openvpn-management sg-vpn.example.com`}
        />
        <ol start={5}>
          <li>
            <strong>联通测试与首次同步</strong>：回到主控端「集群与灾备」点击该网关的「测试」确认
            mTLS 握手成功，再点击「同步」或全局发布，待状态变为 <WikiCode>已生效</WikiCode>{' '}
            且版本号与主控一致即完成扩容。
          </li>
        </ol>
      </WikiSection>

      <WikiSection id="nflog-ops" title="3. NFLOG 流量审计与异常自动隔离处置">
        <ul>
          <li>
            在「安全与告警 → 流量审计与异常检测」选择仅审计拒绝连接（<WikiCode>deny</WikiCode>
            ）或全量新建连接（<WikiCode>all</WikiCode>），内核仅截取前 64B L3/L4 包头不抓载荷。
          </li>
          <li>
            开启三类异常检测规则：<strong>内网扫描</strong>（短时大量拒绝）、
            <strong>不可能旅行</strong>（结合离线 GeoIP 识别跨地域瞬移）与
            <strong>非工作时段大流量外传</strong>。
          </li>
          <li>
            触发自动隔离时仅隔离用户个人设备（绝不隔离接入节点）；安全员在「在线会话 →
            安全异常」核验详情后可标记「误报 / 已解决」并一键解除隔离。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="backup-restore" title="4. 加密灾备与 openvpn-admin restore 恢复演练">
        <p>
          在「集群与灾备 → 加密备份与灾备」设置独立恢复口令与计划任务（支持本地目录 + S3
          兼容对象存储）。建议每季度在隔离环境执行一次离线校验演练：
        </p>
        <WikiCodeBlock
          title="离线解密校验与灾难恢复命令"
          lang="bash"
          code={`# 只读校验备份归档与 SHA-256 清单（零侵入）
openvpn-admin restore \\
  -archive /var/backups/backup-20261225.ovpnbackup \\
  -passphrase-file /etc/openvpn-management/backup.pass \\
  -verify-only

# 停服后完整恢复 SQLite 数据库与网关 PKI 目录
systemctl stop openvpn-admin openvpn-managed openvpn-gateway
openvpn-admin restore \\
  -archive /var/backups/backup-20261225.ovpnbackup \\
  -passphrase-file /etc/openvpn-management/backup.pass \\
  -db /var/lib/openvpn-admin/openvpn.db \\
  -pki-dir /var/lib/openvpn-management
systemctl start openvpn-gateway openvpn-managed openvpn-admin`}
        />
      </WikiSection>

      <WikiSection id="cli-ref" title="5. Service Account API 与 openvpn-sync CLI 全命令">
        <p>
          自动化脚本与 AI 巡检可在「安全与告警 → API 令牌与 OpenAPI」签发最小模块权限的{' '}
          <WikiCode>gax_sa_*</WikiCode> 令牌（支持<strong>只读模式</strong>
          物理拦截写操作）并拉取 <WikiCode>GET /api/openapi.json</WikiCode>
          ；终端用户与 AI 客户端可使用零依赖的 <WikiCode>openvpn-sync</WikiCode> CLI（MCP
          一键接入见「快速开始 → 外部中间件对接」第 9 节）：
        </p>
        <WikiCodeBlock
          title="openvpn-sync 全命令速查"
          lang="bash"
          code={`export OPENVPN_SYNC_SERVER="https://vpn.example.com"
export OPENVPN_SYNC_TOKEN="gax_me_xxxxxxxxxxxxxxxx"

openvpn-sync status                                         # 查看授权资源、证书剩余天数与路由漂移
openvpn-sync sync -protocol all -out-dir ~/.vpn-profiles    # 自动拉取/续签 OpenVPN & WireGuard 配置
openvpn-sync probe                                          # 多网关节点 RTT 延迟与路径 MTU 测速选路
openvpn-sync tunnel -listen 127.0.0.1:51820                 # 启动 WG-over-TLS 443 本地抗封锁中继
openvpn-sync check -host 10.10.20.15 -port 5432 -protocol tcp  # 端到端诊断内网目标连通性
openvpn-sync mcp -server https://vpn.example.com -token-file ~/.config/goairix-openvpn/mcp.token  # 启动 AI 只读 MCP Server`}
        />
      </WikiSection>
    </>
  ),
}

export const troubleshootingArticle: WikiArticle = {
  slug: 'troubleshooting',
  category: '运维与操作',
  navTitle: '故障排查手册',
  title: '常见故障排查手册与一线诊断命令集',
  summary:
    '涵盖策略状态标签全解析、8 大高频故障定位排查表（握手超时、Clash Fake-IP、已连不通、网段冲突、反代 403、LDAP 解密失败等）以及宿主机/Docker 诊断命令。',
  audience: '管理员 / 值班 SRE / 桌面支持',
  readMinutes: 7,
  keywords: ['故障排查', '超时', 'Clash', 'Fake-IP', '403', '网段重叠', 'nftables', 'gateway.sock'],
  headings: [
    { id: 'policy-states', title: '1. 右上角策略状态标签速查', level: 2 },
    { id: 'issue-matrix', title: '2. 8 大高频故障根因与标准处置', level: 2 },
    { id: 'clash-coexist', title: '3. 终端 Clash Verge / Mihomo TUN 共存配置模板', level: 2 },
    { id: 'cli-diag', title: '4. 宿主机与 Docker 一线排障命令集', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="policy-states" title="1. 右上角策略状态标签速查">
        <WikiTable
          columns={['策略状态', '含义', '处置建议']}
          rows={[
            [
              <strong>已生效</strong>,
              '网关内核 nftables 与协议运行时已确认与最新期望版本一致',
              '正常状态',
            ],
            [
              <strong>发布中</strong>,
              '策略已原子落库，正在同步或等待对账确认',
              '1–3 秒内自动转绿；若持续卡住请检查网关日志',
            ],
            [
              <strong>已隔离</strong>,
              '撤权发布未确认，网关已隔离失步设备防越权',
              '修复网关连通性后点击「重试发布」',
            ],
            [
              <strong>发布失败 / 撤权未生效</strong>,
              '网关应用策略报错',
              '检查 gateway.sock / mTLS、nftables 与端口冲突后重试',
            ],
            [
              <strong>转发已暂停</strong>,
              '正在执行 OpenVPN 配置变更屏障',
              '等待重载或自动回滚完成，严禁手工 nft flush',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="issue-matrix" title="2. 8 大高频故障根因与标准处置">
        <WikiTable
          columns={['现象', '常见根因', '标准修复步骤']}
          rows={[
            [
              '客户端一直握手超时',
              '云安全组漏放 UDP 1194/51820；VPN 域名套了 CDN；客户端 Clash/Surge Fake-IP 劫持解析（198.18.x.x）',
              '在客户端执行 dig +short 域名 A 确认是真实公网 IP；将域名加入 fake-ip-filter 并排除服务器 IP 与内网网段',
            ],
            [
              '已连上 VPN 但业务不通',
              '未授权或 L4 端口未放行；直接 ping 网关隧道 IP；Docker/云 VPC 错选路由模式未配回程；目标不在 OpenVPN 业务路由内',
              '先用「权限模拟」验证策略；核对「网关运行态自检」放行设备数；Docker/VPC 改 NAT 并重连测真实业务端口',
            ],
            [
              '提示「与节点网段重叠」',
              '误将网关直连同 VPC 网段建成了接入节点',
              '删旧资源 → 删多余接入节点 → 重建资源选「公网网关（直接可达）」→ 重新授权',
            ],
            [
              'Nginx 反代后登录/保存 403',
              '反代未透传原始 Host / X-Forwarded-Proto 触发 CSRF 保护',
              '配置 proxy_set_header Host $host;、X-Forwarded-Proto https; 与 TRUSTED_PROXIES',
            ],
            [
              'LDAP 提示无法解密密码',
              '丢失或更换了 secrets/encryption-key',
              '恢复原主密钥文件重启 admin，或在「身份集成」重填绑定密码保存覆盖',
            ],
            [
              '容器概览只显示 1 个 eth0',
              'gateway 容器未同步升级至支持 /net-metrics 的版本',
              '重新构建并重启 admin 与 gateway 两个容器即可显示「网关侧」完整网卡',
            ],
            [
              '原生 IPsec 发布失败',
              '宿主机缺少 xfrm_interface 内核模块或 500/4500 端口被占用',
              '执行 modprobe xfrm_interface 并确认 ss -lunp | grep -E "500|4500" 无冲突进程',
            ],
            [
              'WireGuard Split DNS 不生效',
              '用户未获对应 DNS 资源授权或未在个人门户勾选',
              '授予用户内网 DNS 的 udp:53 权限，并在个人门户勾选含内网 Split DNS 后重下配置',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="clash-coexist" title="3. 终端 Clash Verge / Mihomo TUN 共存配置模板">
        <p>
          开发者电脑同时开启 Clash Verge / Mihomo / Surge 的 <strong>TUN + Fake-IP</strong>{' '}
          模式时，代理软件容易劫持 VPN 域名（返回 <WikiCode>198.18.x.x</WikiCode>
          ）或吞掉内网网段路由。在代理客户端的「覆写配置 / Merge」中加入以下排除规则即可与 OpenVPN /
          WireGuard 稳定共存：
        </p>
        <WikiCodeBlock
          title="Clash Verge / Mihomo 共存覆写 YAML（按实际域名与内网网段替换）"
          lang="yaml"
          code={`dns:
  fake-ip-filter:
    - 'vpn.example.com'          # 替换为你的 VPN 公网域名
    - '*.corp.internal'          # 替换为你的企业私有域名后缀

tun:
  route-exclude-address:
    - 10.8.0.0/24                # OpenVPN 隧道网段
    - 10.68.0.0/24               # WireGuard 隧道网段
    - 10.10.0.0/16               # 企业内网业务网段
    - 172.16.0.0/16              # 云 VPC 业务网段
    - 203.0.113.10/32            # 替换为你的 VPN 网关真实公网 IP`}
        />
      </WikiSection>

      <WikiSection id="cli-diag" title="4. 宿主机与 Docker 一线排障命令集">
        <WikiCodeBlock
          title="Linux systemd 宿主机诊断"
          lang="bash"
          code={`/usr/local/bin/openvpn-admin version
/usr/local/bin/openvpn-gateway version
systemctl status openvpn-gateway openvpn-admin openvpn-managed --no-pager
curl -s --unix-socket /run/openvpn-management/gateway.sock http://gateway/ready
curl -s --unix-socket /run/openvpn-management/gateway.sock http://gateway/policy | jq '.Status'
curl -s --unix-socket /run/openvpn-management/gateway.sock http://gateway/net-metrics | jq '{Network, Interfaces: (.Interfaces | length)}'
nft list table inet openvpn_management
journalctl -u openvpn-gateway -u openvpn-admin -n 80 --no-pager`}
        />
        <WikiCodeBlock
          title="Docker Compose 诊断"
          lang="bash"
          code={`cd deploy/docker
docker compose ps
docker compose exec admin healthcheck.py admin
docker compose exec gateway healthcheck.py gateway
docker compose exec gateway supervisorctl -c /etc/openvpn-supervisord.conf status
docker compose exec gateway nft list table inet openvpn_management
docker compose logs --tail=120 admin gateway`}
        />
      </WikiSection>
    </>
  ),
}
