import {
  WikiCallout,
  WikiCode,
  WikiCodeBlock,
  WikiFigure,
  WikiQuickCards,
  WikiSection,
  WikiTable,
} from '@/pages/docs/components'
import { SystemArchSvg } from '@/pages/docs/diagrams'
import type { WikiArticle } from '@/pages/docs/types'

export const overviewArticle: WikiArticle = {
  slug: 'overview',
  category: '快速开始',
  navTitle: '平台概览',
  title: '平台概览与总体能力矩阵',
  summary:
    '全面了解 GoAirix OpenVPN v1.2.2 的零信任定位、控制面与数据面解耦架构、核心领域概念、双入口会话边界以及推荐阅读路径。',
  audience: '架构师 / 管理员 / 运维工程师',
  readMinutes: 5,
  keywords: ['概览', '架构', 'DDD', '个人门户', '管理端', '默认拒绝', '概念'],
  headings: [
    { id: 'quick-entry', title: '1. 快速导航', level: 2 },
    { id: 'capability-matrix', title: '2. 全平台核心能力矩阵', level: 2 },
    { id: 'arch-diagram', title: '3. 总体架构与运行概览', level: 2 },
    { id: 'core-concepts', title: '4. 核心概念词汇表', level: 2 },
    { id: 'portals', title: '5. 三个访问入口与权限边界', level: 2 },
  ],
  render: (onNavigate) => (
    <>
      <WikiSection id="quick-entry" title="1. 快速导航">
        <p>
          <strong>GoAirix OpenVPN</strong> 是基于 Go 1.26（4 层 DDD）与 React 19
          构建的企业级零信任网络接入与调度平台，不止于传统远程拨号 VPN——它在统一纳管{' '}
          <strong>OpenVPN 2.6</strong>、<strong>WireGuard</strong>、
          <strong>原生 IPsec / IKEv2</strong> 与 <strong>无客户端 ZTNA</strong> 的基础上，进一步提供{' '}
          <strong>统一边缘入口（443 SNI 复用 / 出向反向穿透 / 托管代理）</strong> 与{' '}
          <strong>轻量级 SD-WAN（wg-mesh 骨干网 / 多出口 PBR / 链路 SLA 自动容灾）</strong>。
        </p>
        <WikiTable
          columns={['能力板块', '最主要解决的真实网络问题', '典型场景']}
          rows={[
            [
              <strong>传统多协议 VPN + ZTNA</strong>,
              '解决「人连进内网」与最小权限逐包隔离，淘汰粗放共享网段与明文跳板',
              '日常办公接入云 VPC、多分支内网、Web 监控看板免客户端访问',
            ],
            [
              <strong>统一边缘入口（443 复用 / 反向穿透 / 托管代理）</strong>,
              '解决「无公网 IP、禁入站与 UDP、终端禁装 VPN 客户端、单一 443 端口复用、临时外放风险高、CLI/CI 需轻量受控代理」的接入最后一公里难题',
              '银行/政企严苛防火墙机房穿透、单 443 端口透传 MQTT/Git、48h 限时 Webhook、curl/git 零信任代理',
            ],
            [
              <strong>轻量级 SD-WAN（wg-mesh / 多出口 PBR / SLA 容灾）</strong>,
              '解决「多地域网关各自为战需频繁换配置、全局出口一刀切绕路且易危及内网、跨境线路抖动中断靠人工救火」的流量调度与高可用难题',
              '国内就近接入 + AI/GitHub 走新加坡 + 白名单 API 走美西 + 国内直出 + 主链路劣化自动切备',
            ],
          ]}
        />
        <WikiQuickCards
          onNavigate={onNavigate}
          items={[
            {
              slug: 'deployment',
              tag: '部署上线',
              title: '快速部署（Docker / systemd）',
              desc: '内核检查、全端口矩阵、Compose 生产启动与 5 分钟完成首个客户端联通。',
            },
            {
              slug: 'edge-ingress',
              tag: '边缘入口',
              title: '443 SNI 复用、反向穿透与托管代理',
              desc: '无公网 IP 出向 443 穿透、单端口多协议透传、受控公开熔断与防私网逃逸代理。',
            },
            {
              slug: 'sdwan-routing',
              tag: 'SD-WAN 组网',
              title: 'wg-mesh 骨干、多出口 PBR 与 SLA 容灾',
              desc: '多地域加密骨干互联、网关级域名/GeoIP/CIDR 智能分流与迟滞防抖自动切路。',
            },
            {
              slug: 'case-1-vpc',
              tag: '实战组网',
              title: '8 大实战组网案例',
              desc: '涵盖单云 VPC、多分支 HA、重叠映射、跨国抗封锁、零信任闭环、家庭 PVE、443 反向穿透与 SD-WAN 多出口容灾。',
            },
          ]}
        />
      </WikiSection>

      <WikiSection id="capability-matrix" title="2. 全平台核心能力矩阵">
        <WikiTable
          columns={['能力域', '核心特性', '承载组件']}
          rows={[
            [
              <strong>三协议 + IPv6 双栈</strong>,
              'OpenVPN（tls-crypt-v2 / 多接入点回退）、WireGuard（PQ-PSK 抗量子密钥 / WSS 443 抗封锁 / 重叠网段 netns 映射）、原生 IPsec/IKEv2（strongSwan xfrm-vpn + Apple/Windows 一键脚本）',
              <WikiCode key="gw">openvpn-gateway</WikiCode>,
            ],
            [
              <strong>私有 DNS 与无客户端 ZTNA</strong>,
              '纯 Go RFC 1035 私有 DNS 代理（:53 权限感知 Split-Horizon + 查询审计）；/ztna/<app-id>/ HTTP & WebSocket 零客户端应用网关（实时授权、Cookie 剥离、反 SSRF）',
              <>
                <WikiCode>openvpn-admin</WikiCode> + <WikiCode>openvpn-gateway</WikiCode>
              </>,
            ],
            [
              <strong>统一边缘入口与反向穿透</strong>,
              '端口 443 TLS SNI 零解密透明复用；无公网 IP 出向 WSS 443 反向连接器（零信任 L7/L4 + 限时限流一键熔断受控公开模式）；托管零信任 HTTP CONNECT / SOCKS5 代理（防私网逃逸）',
              <>
                <WikiCode>openvpn-admin</WikiCode> + <WikiCode>openvpn-sync</WikiCode>
              </>,
            ],
            [
              <strong>轻量级 SD-WAN 与智能分流</strong>,
              '多网关 wg-mesh 加密骨干网（0600 本地密钥 + 默认拒绝）；命名多出口（唯一 fwmark + Linux 路由表 101–249）；DNS→nftables 动态分流（@exit_private 强豁免）；linkprobe + 迟滞防抖 SLA 自动容灾',
              <>
                <WikiCode>openvpn-gateway</WikiCode> + <WikiCode>openvpn-admin</WikiCode>
              </>,
            ],
            [
              <strong>零信任访问治理</strong>,
              '多 IPv4/IPv6 CIDR、动态 FQDN、L4 端口段、资源级 ICMP、资源组、访问模板、时间窗/CIDR/离线 GeoIP 条件访问、JIT 临时审批、Step-Up 重认证、定期权限复核、只读策略模拟器',
              <WikiCode key="zt">openvpn-admin</WikiCode>,
            ],
            [
              <strong>企业身份与无密码认证</strong>,
              '本地账号、LDAP/LDAPS/StartTLS、飞书/企微/钉钉云目录、SCIM 2.0（RFC 7643/7644）、OIDC（PKCE）、TOTP 2FA、WebAuthn Passkeys（FIDO2）',
              <WikiCode key="id">openvpn-admin</WikiCode>,
            ],
            [
              <strong>可观测、集群与灾备</strong>,
              '运行概览仪表盘（含容器模式网关侧 /net-metrics 遥测）、NFLOG 连接审计、异常自动隔离、多网关 TLS 1.3 mTLS 集群、Site HA、Argon2id+AES-256-GCM 加密备份、Prometheus/Syslog/Webhook、openvpn-sync CLI',
              <>
                <WikiCode>openvpn-admin</WikiCode> + <WikiCode>openvpn-sync</WikiCode>
              </>,
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="arch-diagram" title="3. 总体架构与运行概览">
        <SystemArchSvg />
        <WikiFigure
          src="/docs-images/overview.jpg"
          alt="GoAirix OpenVPN 运行概览首页"
          caption="图 1：管理端首页「运行概览」——实时展示主机 CPU/内存/磁盘/网络、部署模式探测、网关接口（eth0 / tun-vpn / wg-vpn / xfrm-vpn）、服务健康与进程构建元信息"
        />
      </WikiSection>

      <WikiSection id="core-concepts" title="4. 核心概念词汇表">
        <WikiTable
          columns={['核心概念', '技术定义', '实践边界']}
          rows={[
            [
              <strong>公网网关（直接可达）</strong>,
              '目标服务器与当前 VPN 网关处于同一云 VPC 或同一局域网，网关路由可直接访问。',
              '最常见模式。直接建资源并选此项，严禁在「接入节点」重复登记网关直连网段。',
            ],
            [
              <strong>专用接入节点（Access Node）</strong>,
              '部署在远端隔离内网中的专用主机，主动出站拨号连回公网网关，承载远端网段或本机访问。',
              '拥有独立凭证与固定隧道 IP；节点不得主动访问普通用户或其他未授权节点。',
            ],
            [
              <strong>资源（Resource）与资源组</strong>,
              '由多 IPv4/IPv6 CIDR、FQDN 域名、可选 L4 端口段与 ICMP 开关构成的受控访问目标。',
              '默认拒绝：账号连上 VPN 后仅能访问显式获授的资源与端口。',
            ],
            [
              <strong>授权关系（Grant）</strong>,
              '将资源/资源组授予用户、部门（递归包含下级子部门）或目录组，可叠加 TTL 与条件访问。',
              '最终权限取并集；同目标同时有 L3 全端口与 L4 端口规则时以 L3 为准。',
            ],
            [
              <strong>期望策略快照（Desired Policy）</strong>,
              '每次权限/账号/设备/节点变更都在仓储事务中原子递增策略版本并记录审计，再交网关核验。',
              '旧版本不得覆盖新版本；网关原子确认后右上角才显示绿色「已生效」。',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="portals" title="5. 三个访问入口与权限边界">
        <WikiTable
          columns={['入口', '路径', '认证与会话', '面向人群']}
          rows={[
            [
              <strong>个人门户</strong>,
              <WikiCode key="p">/</WikiCode>,
              'Realm = personal；SHA-256 哈希持久化于数据库 sessions 表，重启不掉线，与管理端会话隔离。',
              '全部已启用账号（下载个人配置、访问 ZTNA、申请 JIT 临时权限、绑定 2FA/Passkeys）',
            ],
            [
              <strong>管理控制台</strong>,
              <WikiCode key="a">/admin</WikiCode>,
              'Realm = admin；仅管理员可入，每次 API 请求重新读取实时模块权限并按模块裁剪响应。',
              '超级管理员（全模块）与普通管理员（按模块精细授权）',
            ],
            [
              <strong>技术与运维 Wiki</strong>,
              <WikiCode key="d">/docs</WikiCode>,
              '公开只读文档中心，免登录鉴权，新窗口打开，支持全文搜索与章节锚点分享。',
              '运维、网络工程师、架构师与管理员',
            ],
          ]}
        />
        <WikiCallout tone="tip" title="管理员角色与 VPN 资源访问权相互独立">
          <p>
            具备管理员角色仅代表可操作控制台模块，不会自动放行任何内网业务访问。管理员个人电脑使用
            VPN 访问内网时，同样需要显式配置资源授权。系统始终强制保留至少 1
            个可用的本地超级管理员。
          </p>
        </WikiCallout>
      </WikiSection>
    </>
  ),
}

export const deploymentArticle: WikiArticle = {
  slug: 'deployment',
  category: '快速开始',
  navTitle: '快速部署',
  title: '快速部署指南（Docker Compose 与 Linux systemd）',
  summary:
    '从宿主机内核检查、全端口规划出发，提供 Docker Compose 生产部署与 Linux 二进制 + systemd 原生部署的完整命令及上线首检流程。',
  audience: '部署工程师 / SRE / 系统管理员',
  readMinutes: 9,
  keywords: ['Docker', 'Compose', 'systemd', '端口', 'encryption-key', 'TLS', '编译', '上线'],
  headings: [
    { id: 'prereq', title: '1. 内核前置要求与全端口规划表', level: 2 },
    { id: 'docker-compose', title: '2. Docker Compose 生产部署（推荐）', level: 2 },
    { id: 'linux-systemd', title: '3. Linux 二进制 + systemd 原生部署', level: 2 },
    { id: 'quick-launch', title: '4. 5 分钟首次联通检查清单', level: 2 },
  ],
  render: (onNavigate) => (
    <>
      <WikiSection id="prereq" title="1. 内核前置要求与全端口规划表">
        <p>
          网关需运行在支持 TUN、WireGuard、<WikiCode>nftables</WikiCode> 与 network namespace 的
          Linux 主机上（推荐 Debian 12/13 或 Ubuntu 22.04/24.04 LTS，内核 ≥ 5.15）。启用原生 IPsec /
          IKEv2 时内核需支持 <WikiCode>xfrm_interface</WikiCode>。
        </p>
        <WikiCodeBlock
          title="宿主机内核模块核验"
          lang="bash"
          code={`sudo modprobe tun wireguard
test -c /dev/net/tun && echo "TUN OK"
nft --version
# 如启用原生 IPsec / IKEv2：
sudo modprobe xfrm_interface 2>/dev/null || true`}
        />
        <WikiTable
          columns={['用途', '默认端口 / 协议', '必要性', '说明']}
          rows={[
            [
              '门户、管理端、ZTNA、WG-over-TLS',
              <WikiCode key="443">TCP 443</WikiCode>,
              '必需',
              'systemd 默认 8443（可按需改为 443）；需配置匹配域名的正式证书链',
            ],
            [
              'OpenVPN 隧道',
              <WikiCode key="1194">UDP 1194（可选 TCP）</WikiCode>,
              '启用 OpenVPN 时必需',
              '管理页、Docker .env 与云安全组三处须完全一致',
            ],
            [
              'WireGuard 主实例 / 普通节点',
              <WikiCode key="51820">UDP 51820</WikiCode>,
              '启用 WireGuard 时必需',
              '承载个人客户端、直连内网节点与 /32 隧道节点',
            ],
            [
              'WireGuard 重叠网段地址映射',
              <WikiCode key="52000">UDP 52000–52199</WikiCode>,
              '仅使用地址映射时需要',
              '每个映射节点预约范围内 1 个独立 UDP 端口',
            ],
            [
              '原生 IPsec / IKEv2',
              <WikiCode key="500">UDP 500、UDP 4500</WikiCode>,
              '仅启用 IPsec 时需要',
              'IKEv2 协商（500）与 NAT-T 封装（4500）',
            ],
            [
              '远程边缘网关控制通道',
              <WikiCode key="9443">TCP 9443</WikiCode>,
              '仅多网关 mTLS 集群',
              '双向 TLS 1.3 mTLS，仅允许控制面 IP 访问',
            ],
            [
              'Prometheus 监控抓取',
              <WikiCode key="9090">TCP 9090</WikiCode>,
              '可选',
              '建议绑定 127.0.0.1；非回环监听强制 Bearer Token + HTTPS',
            ],
          ]}
        />
      </WikiSection>

      <WikiSection id="docker-compose" title="2. Docker Compose 生产部署（推荐）">
        <p>
          Compose 使用同一镜像运行两个隔离容器：<WikiCode>admin</WikiCode>（非特权 UID{' '}
          <WikiCode>10001</WikiCode>）与 <WikiCode>gateway</WikiCode>（仅网关持有{' '}
          <WikiCode>NET_ADMIN</WikiCode> / <WikiCode>SYS_ADMIN</WikiCode> 与{' '}
          <WikiCode>/dev/net/tun</WikiCode>），两者通过共享卷 <WikiCode>gateway-socket</WikiCode>{' '}
          通信，不挂载宿主机 Docker Socket。
        </p>
        <WikiCodeBlock
          title="步骤 1：准备配置、初始密码、静态加密主密钥与 HTTPS 证书"
          lang="bash"
          code={`cd openvpn/deploy/docker
cp .env.example .env
mkdir -p secrets && chmod 700 secrets

# 1. 编辑 .env：至少设置 VPN_PUBLIC_HOST=vpn.example.com（不带协议/端口）
# 2. 写入初始超级管理员密码（>= 8 字符，仅首次建库生效）
umask 077
read -r -s -p '初始 admin 密码: ' pw && printf '\n%s\n' "$pw" > secrets/admin-password && unset pw

# 3. 生成 32 字节静态加密主密钥（启用 2FA / OIDC / 目录密钥 / mTLS / 加密备份必需）
openssl rand -base64 32 > secrets/encryption-key
chmod 600 secrets/encryption-key

# 4. 复制 Nginx 格式完整证书链与未加密私钥
install -m 600 /path/to/fullchain.pem secrets/tls.crt
install -m 600 /path/to/privkey.pem   secrets/tls.key`}
        />
        <WikiCodeBlock
          title="步骤 2：拉取官方 GHCR 多架构镜像并启动（也支持 docker compose build 本地自建）"
          lang="bash"
          code={`docker compose config --quiet
# 直接拉取 ghcr.io/goairix/openvpn（linux/amd64 + linux/arm64）；如需本地源码构建请改为 docker compose build
docker compose pull
docker compose up -d --wait --wait-timeout 180

# 验证健康状态与打入二进制的构建元数据
docker compose ps
docker compose exec admin openvpn-admin version
docker compose exec gateway openvpn-gateway version`}
        />
        <WikiCallout tone="danger" title="严禁执行带 -v 的 docker compose down -v">
          <p>
            日常重启执行不带 <WikiCode>-v</WikiCode> 的 <WikiCode>docker compose down</WikiCode>{' '}
            是安全的（保留全部数据卷）；但带 <WikiCode>-v</WikiCode> 会永久删除{' '}
            <WikiCode>admin-data</WikiCode>、<WikiCode>postgres-data</WikiCode> 与{' '}
            <WikiCode>gateway-data</WikiCode> 中的全部业务库、VPN CA 与私钥。更新镜像只需修改{' '}
            <WikiCode>IMAGE_TAG</WikiCode> 后执行{' '}
            <WikiCode>docker compose pull && docker compose up -d --wait</WikiCode>（本地自建则用{' '}
            <WikiCode>docker compose build</WikiCode>）。如需对接外部 PostgreSQL / S3 / LDAP /
            Prometheus，请继续阅读{' '}
            <button
              type="button"
              className="wiki-inline-link"
              onClick={() => onNavigate('integrations')}
            >
              外部中间件对接指南 →
            </button>
          </p>
        </WikiCallout>
      </WikiSection>

      <WikiSection id="linux-systemd" title="3. Linux 二进制 + systemd 原生部署">
        <p>
          若希望零容器桥接开销、直接使用宿主机网络命名空间（例如需要「路由转发」模式或宿主机级网络排障），推荐直接下载
          GitHub Releases 预编译的服务端完整安装包（同时包含 <WikiCode>openvpn-admin</WikiCode>、
          <WikiCode>openvpn-gateway</WikiCode>、<WikiCode>openvpn-sync</WikiCode>、
          <WikiCode>web/</WikiCode> 与 <WikiCode>systemd/</WikiCode>），也支持自行从源码交叉编译。
        </p>
        <WikiCodeBlock
          title="方式 A：直接下载 GitHub Releases 预编译服务端合包（推荐，免装 Go / Node.js）"
          lang="bash"
          code={`# 以 v1.2.0、linux/amd64 为例（ARM64 服务器将 amd64 改为 arm64）
TAG=v1.2.0
ARCH=amd64
PKG="goairix-openvpn-\${TAG}-linux-\${ARCH}"

curl -fSLO "https://github.com/goairix/openvpn/releases/download/\${TAG}/\${PKG}.tar.gz"
curl -fSLO "https://github.com/goairix/openvpn/releases/download/\${TAG}/SHA256SUMS.txt"
grep " \${PKG}.tar.gz$" SHA256SUMS.txt | sha256sum -c -

install -d -m 0755 /opt/openvpn-management/releases
tar -xzf "\${PKG}.tar.gz" -C /opt/openvpn-management/releases
RELEASE_DIR="/opt/openvpn-management/releases/\${PKG}"
(cd "\${RELEASE_DIR}" && sha256sum -c SHA256SUMS)`}
        />
        <WikiCodeBlock
          title="方式 B：从源码交叉编译（自定义构建时使用）"
          lang="bash"
          code={`COMMIT=$(git rev-parse --short HEAD)
BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)
PKG=github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo
LDFLAGS="-s -w -X \${PKG}.Commit=\${COMMIT} -X \${PKG}.BuildTime=\${BUILD_TIME}"

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" -o bin/openvpn-admin ./cmd/openvpn-admin
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" -o bin/openvpn-gateway ./cmd/openvpn-gateway
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" -o bin/openvpn-sync ./cmd/openvpn-sync
npm --prefix web ci && npm --prefix web run build`}
        />
        <WikiCodeBlock
          title="目标 Linux 服务器安装与启用服务（以预编译包 RELEASE_DIR 为例）"
          lang="bash"
          code={`apt-get update && apt-get install -y openvpn nftables iproute2 wireguard-tools openssl sqlite3
# 如启用原生 IPsec / IKEv2，追加安装：
# apt-get install -y strongswan-swanctl strongswan-charon libstrongswan-standard-plugins libcharon-extra-plugins

id -u openvpn-admin >/dev/null 2>&1 || {
  groupadd --system openvpn-admin
  useradd --system --gid openvpn-admin --home-dir /var/lib/openvpn-admin --no-create-home --shell /usr/sbin/nologin openvpn-admin
}
install -m 0755 "\${RELEASE_DIR}/bin/openvpn-admin"   /usr/local/bin/openvpn-admin
install -m 0755 "\${RELEASE_DIR}/bin/openvpn-gateway" /usr/local/bin/openvpn-gateway
install -m 0755 "\${RELEASE_DIR}/bin/openvpn-sync"    /usr/local/bin/openvpn-sync
rm -rf /usr/local/share/openvpn-management/web
install -d -m 0755 /usr/local/share/openvpn-management/web
cp -R "\${RELEASE_DIR}/web/." /usr/local/share/openvpn-management/web/
install -m 0644 "\${RELEASE_DIR}/systemd/"*.service /etc/systemd/system/

cat > /etc/sysctl.d/90-openvpn-management.conf <<'EOF'
net.ipv4.ip_forward=1
# net.ipv6.conf.all.forwarding=1
EOF
sysctl -p /etc/sysctl.d/90-openvpn-management.conf

systemctl daemon-reload
systemctl enable --now openvpn-gateway.service openvpn-admin.service openvpn-managed.service
openvpn-admin version && openvpn-gateway version`}
        />
        <WikiCodeBlock
          title="场景 B：多网关集群仅安装独立边缘网关（只装 openvpn-gateway，免装控制面与 Web）"
          lang="bash"
          code={`# 1. 下载纯网关发布包（仅含 openvpn-gateway 与 gateway/managed 两个 systemd unit）
TAG=v1.2.0
ARCH=amd64
PKG="goairix-openvpn-gateway-\${TAG}-linux-\${ARCH}"
curl -fSLO "https://github.com/goairix/openvpn/releases/download/\${TAG}/\${PKG}.tar.gz"
curl -fSLO "https://github.com/goairix/openvpn/releases/download/\${TAG}/SHA256SUMS.txt"
grep " \${PKG}.tar.gz$" SHA256SUMS.txt | sha256sum -c -
install -d -m 0755 /opt/openvpn-management/releases
tar -xzf "\${PKG}.tar.gz" -C /opt/openvpn-management/releases

# 2. 安装二进制与单元（仅需 openvpn-admin 系统组，无需安装 openvpn-admin 二进制与数据库）
GW_DIR="/opt/openvpn-management/releases/\${PKG}"
(cd "\${GW_DIR}" && sha256sum -c SHA256SUMS)
getent group openvpn-admin >/dev/null || groupadd --system openvpn-admin
install -m 0755 "\${GW_DIR}/bin/openvpn-gateway" /usr/local/bin/openvpn-gateway
install -m 0644 "\${GW_DIR}/systemd/openvpn-gateway.service" /etc/systemd/system/
install -m 0644 "\${GW_DIR}/systemd/openvpn-managed.service" /etc/systemd/system/

# 3. 放入主控端签发的 mTLS 证书（ca.crt / server.crt / server.key -> /etc/openvpn-management/mtls/）并写入 gateway.env
install -d -m 0750 /etc/openvpn-management /etc/openvpn-management/mtls
cat > /etc/openvpn-management/gateway.env <<'EOF'
OPENVPN_PUBLIC_HOST=gw-edge-1.example.com
GW_MTLS_LISTEN=0.0.0.0:9443
GW_MTLS_CA=/etc/openvpn-management/mtls/ca.crt
GW_MTLS_CERT=/etc/openvpn-management/mtls/server.crt
GW_MTLS_KEY=/etc/openvpn-management/mtls/server.key
GW_MTLS_CLIENT_CN=openvpn-admin
EOF
chmod 0640 /etc/openvpn-management/gateway.env

# 4. 开启转发并仅启动网关相关服务（安全组 TCP 9443 仅放行主控机 IP）
sysctl -w net.ipv4.ip_forward=1
systemctl daemon-reload
systemctl enable --now openvpn-gateway.service openvpn-managed.service
openvpn-gateway version`}
        />
        <WikiCallout tone="tip" title="非特权账号监听 443、免费泛域名证书与热重载">
          <p>
            为 <WikiCode>openvpn-admin.service</WikiCode> 添加 systemd drop-in 设置{' '}
            <WikiCode>AmbientCapabilities=CAP_NET_BIND_SERVICE</WikiCode> 即可让非特权账号直接监听
            443 端口；原生部署支持 HTTPS 证书文件变更自动热重载。若计划使用 ZTNA 独立子域名模式，
            可免费通过 Let’s Encrypt + <WikiCode>acme.sh</WikiCode> 签发含主域与泛域名的自动续签证书
            ——完整步骤见{' '}
            <button
              type="button"
              className="wiki-inline-link"
              onClick={() => onNavigate('dns-ztna')}
            >
              私有 DNS 与 ZTNA（第 5 节）→
            </button>
            。
          </p>
        </WikiCallout>
      </WikiSection>

      <WikiSection id="quick-launch" title="4. 5 分钟首次联通检查清单">
        <ol>
          <li>
            登录 <WikiCode>https://你的域名/admin</WikiCode>（本地账号 <WikiCode>admin</WikiCode>
            ），在「运行概览」确认部署模式、网卡与进程信息正常。
          </li>
          <li>
            在「VPN配置」或「WireGuard配置」填写公网域名、端口与隧道池（Docker/云 VPC 选{' '}
            <strong>NAT</strong>），预览差异并发布。
          </li>
          <li>
            在「资源授权 → 资源管理」添加目标业务 IP/CIDR（网关同 VPC
            内网保持默认「公网网关（直接可达）」），按需限定 TCP/UDP 端口。
          </li>
          <li>
            在「用户管理」建号并授予上述资源，确认右上角策略状态变为绿色 <strong>「已生效」</strong>
            。
          </li>
          <li>
            用户登录个人门户 <WikiCode>https://你的域名/</WikiCode>{' '}
            下载配置并连接，直接测试已授权业务 IP/端口。
          </li>
        </ol>
      </WikiSection>
    </>
  ),
}
