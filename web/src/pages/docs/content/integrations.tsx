import {
  WikiCallout,
  WikiCode,
  WikiCodeBlock,
  WikiSection,
  WikiTable,
} from '@/pages/docs/components'
import type { WikiArticle } from '@/pages/docs/types'

export const integrationsArticle: WikiArticle = {
  slug: 'integrations',
  category: '快速开始',
  navTitle: '外部中间件对接',
  title: '外部中间件与基础设施对接指南',
  summary:
    '全面说明生产环境如何将 GoAirix OpenVPN 对接至外部 PostgreSQL/RDS、S3/MinIO 对象存储、LDAP/AD、OIDC/SCIM 2.0、Prometheus/Grafana、Syslog SIEM、前置 Nginx 反代及上游内网 DNS。',
  audience: '部署工程师 / SRE / 安全集成工程师',
  readMinutes: 12,
  keywords: [
    '外部中间件',
    'PostgreSQL',
    'RDS',
    'S3',
    'MinIO',
    'OSS',
    'R2',
    'LDAP',
    'Active Directory',
    'OIDC',
    'Keycloak',
    'SCIM',
    'Prometheus',
    'Syslog',
    'SIEM',
    'Nginx',
    'CoreDNS',
    'GeoIP',
  ],
  headings: [
    { id: 'ext-postgres', title: '1. 外部 PostgreSQL / 云 RDS 对接', level: 2 },
    { id: 'ext-s3', title: '2. S3 兼容对象存储（MinIO / R2 / AWS S3 / OSS）', level: 2 },
    { id: 'ext-ldap', title: '3. 企业目录中间件（OpenLDAP / Windows AD / FreeIPA）', level: 2 },
    { id: 'ext-idp', title: '4. 身份 IdP（OIDC / SCIM 2.0 / 飞书 / 企微 / 钉钉）', level: 2 },
    { id: 'ext-prometheus', title: '5. 监控中间件（Prometheus + Grafana）', level: 2 },
    { id: 'ext-siem', title: '6. 安全日志中间件（Syslog SIEM + Webhook）', level: 2 },
    { id: 'ext-proxy', title: '7. 前置反向代理（Nginx / Caddy / 云 ALB）', level: 2 },
    { id: 'ext-dns-geoip', title: '8. 上游内网 DNS 与离线 GeoIP 库', level: 2 },
  ],
  render: () => (
    <>
      <WikiSection id="ext-postgres" title="1. 外部 PostgreSQL / 云 RDS 对接">
        <p>
          对于海量流量/DNS 审计留存或已有高可用云数据库（PostgreSQL 16 / 17）的企业，推荐替换默认
          SQLite 为外部 PostgreSQL。平台启动时会自动执行幂等迁移脚本 <WikiCode>001</WikiCode>–
          <WikiCode>009</WikiCode>，应用角色无需 superuser 权限。
        </p>
        <WikiCodeBlock
          title="步骤 1：在 PostgreSQL 创建专用最小权限角色与空库"
          lang="sql"
          code={`CREATE ROLE openvpn_app LOGIN PASSWORD '请替换为强随机密码';
CREATE DATABASE openvpn OWNER openvpn_app ENCODING 'UTF8';
REVOKE ALL ON DATABASE openvpn FROM PUBLIC;
GRANT ALL PRIVILEGES ON DATABASE openvpn TO openvpn_app;`}
        />
        <WikiCodeBlock
          title="步骤 2A：Docker Compose 对接外部 PostgreSQL（含私有 CA）"
          lang="bash"
          code={`# 1. 在 deploy/docker/.env 中设置（保持 COMPOSE_PROFILES 未启用内置 postgres）：
DB_DRIVER=postgres

# 2. 将连接串写入 secrets/db-dsn（密码中 @ : / ? # 等字符必须做 URL 百分号编码）
umask 077
cat > secrets/db-dsn <<'EOF'
postgres://openvpn_app:EncodedPassword@pg-prod.internal:5432/openvpn?sslmode=verify-full&sslrootcert=/run/admin-private/pg-ca.crt
EOF
chmod 600 secrets/db-dsn

# 3. 如数据库使用私有/云商 CA，将 CA 证书放入 secrets/pg-ca.crt（容器启动自动复制到 /run/admin-private/pg-ca.crt）
install -m 600 /path/to/rds-ca-bundle.pem secrets/pg-ca.crt`}
        />
        <WikiCodeBlock
          title="步骤 2B：Linux systemd 对接外部 PostgreSQL（drop-in 覆盖）"
          lang="ini"
          code={`# /etc/systemd/system/openvpn-admin.service.d/database.conf
[Service]
ExecStart=
ExecStart=/usr/local/bin/openvpn-admin \\
  -listen 0.0.0.0:443 \\
  -db-driver postgres \\
  -db-dsn-file /etc/openvpn-management/postgres-dsn \\
  -encryption-key-file /etc/openvpn-management/encryption-key \\
  -password-file /etc/openvpn-management/admin-password \\
  -web /usr/local/share/openvpn-management/web \\
  -tls-cert /etc/openvpn-management/admin.crt \\
  -tls-key /etc/openvpn-management/admin.key`}
        />
        <WikiCallout tone="warning" title="切库约束与连接隔离">
          <p>
            不要让多个 <WikiCode>openvpn-admin</WikiCode>{' '}
            实例同时操作同一个业务库；切换数据库引擎不会自动迁移旧 SQLite
            数据。如果仅希望单机容器化使用 PostgreSQL，可在 <WikiCode>.env</WikiCode> 设置{' '}
            <WikiCode>DB_DRIVER=postgres</WikiCode> 与{' '}
            <WikiCode>COMPOSE_PROFILES=postgres</WikiCode> 并准备{' '}
            <WikiCode>secrets/postgres-password</WikiCode> 即可启用内置隔离 PostgreSQL 容器。
          </p>
        </WikiCallout>
      </WikiSection>

      <WikiSection id="ext-s3" title="2. S3 兼容对象存储（MinIO / R2 / AWS S3 / OSS）">
        <p>
          在「集群与灾备 → 加密备份与灾备」可将每日/每周的 <WikiCode>.ovpnbackup</WikiCode>{' '}
          端到端加密归档（Argon2id + AES-256-GCM）通过纯 Go AWS SigV4 推送至外部对象存储。
        </p>
        <WikiTable
          columns={['对象存储产品', 'Endpoint 示例', 'Path-Style 开关', 'Region 示例']}
          rows={[
            [
              '自建 MinIO',
              <WikiCode key="m">https://minio.internal:9000</WikiCode>,
              '开启（true）',
              <WikiCode key="mr">us-east-1</WikiCode>,
            ],
            [
              'AWS S3',
              <WikiCode key="a">https://s3.ap-southeast-1.amazonaws.com</WikiCode>,
              '关闭（Virtual-Host）',
              <WikiCode key="ar">ap-southeast-1</WikiCode>,
            ],
            [
              'Cloudflare R2',
              <WikiCode key="r">https://&lt;accountid&gt;.r2.cloudflarestorage.com</WikiCode>,
              '开启（true）',
              <WikiCode key="rr">auto</WikiCode>,
            ],
            [
              '阿里云 OSS（S3 兼容）',
              <WikiCode key="o">https://oss-cn-shanghai.aliyuncs.com</WikiCode>,
              '关闭（Virtual-Host）',
              <WikiCode key="or">cn-shanghai</WikiCode>,
            ],
          ]}
        />
        <WikiCodeBlock
          title="最小权限 S3 / MinIO Bucket Policy 示例（仅允许写入与轮转指定前缀）"
          lang="json"
          code={`{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::corp-vpn-backups/goairix/*"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::corp-vpn-backups",
      "Condition": { "StringLike": { "s3:prefix": ["goairix/*"] } }
    }
  ]
}`}
        />
      </WikiSection>

      <WikiSection id="ext-ldap" title="3. 企业目录中间件（OpenLDAP / Windows AD / FreeIPA）">
        <p>
          在「身份集成 → LDAP / Active Directory」配置只读绑定账号。生产环境强制建议使用{' '}
          <WikiCode>ldaps://:636</WikiCode> 或 <WikiCode>ldap://:389 + StartTLS</WikiCode>。
        </p>
        <WikiTable
          columns={['映射字段', 'OpenLDAP 默认', 'Windows Active Directory', '说明']}
          rows={[
            [
              'UserFilter',
              <WikiCode key="ou">(objectClass=inetOrgPerson)</WikiCode>,
              <WikiCode key="au">(&(objectClass=user)(objectCategory=person))</WikiCode>,
              '不要填登录占位符如 (uid=%s)',
            ],
            [
              'UserID',
              <WikiCode key="oi">entryUUID</WikiCode>,
              <WikiCode key="ai">objectGUID</WikiCode>,
              '外部稳定 ID，切勿绑定易变属性',
            ],
            [
              'Username',
              <WikiCode key="on">uid</WikiCode>,
              <WikiCode key="an">sAMAccountName</WikiCode>,
              '平台登录名',
            ],
            [
              'UserName',
              <WikiCode key="od">cn</WikiCode>,
              <WikiCode key="ad">displayName</WikiCode>,
              '界面展示姓名',
            ],
            [
              'GroupFilter',
              <WikiCode key="og">(objectClass=groupOfNames)</WikiCode>,
              <WikiCode key="ag">(objectClass=group)</WikiCode>,
              'POSIX 组改用 (objectClass=posixGroup)',
            ],
            [
              'GroupMember / By',
              <WikiCode key="om">member / dn</WikiCode>,
              <WikiCode key="am">member / dn</WikiCode>,
              'POSIX 组改用 memberUid / username',
            ],
            [
              'Disabled / Value',
              <WikiCode key="ox">pwdAccountLockedTime / 000001010000Z</WikiCode>,
              <WikiCode key="ax">userAccountControl（或独立属性）</WikiCode>,
              '精确匹配判定停用并触发撤权',
            ],
          ]}
        />
        <WikiCodeBlock
          title="信任内网私有 CA（LDAPS / StartTLS 证书校验）"
          lang="bash"
          code={`# Linux systemd 宿主机导入私有 CA：
install -m 0644 corp-root-ca.crt /usr/local/share/ca-certificates/corp-root-ca.crt
update-ca-certificates
systemctl restart openvpn-admin

# Docker Compose 挂载自定义 CA 信任链：
# 在 compose.override.yaml 将合并后的 ca-certificates.crt 挂载到 admin 的 /etc/ssl/certs/ca-certificates.crt:ro`}
        />
      </WikiSection>

      <WikiSection id="ext-idp" title="4. 身份 IdP（OIDC / SCIM 2.0 / 飞书 / 企微 / 钉钉）">
        <ul>
          <li>
            <strong>OIDC 单点登录（Keycloak / Entra ID / Okta / Authing / 飞书）</strong>：
            <ul>
              <li>
                在外部 IdP 创建 Confidential Client，启用 <strong>Authorization Code + PKCE</strong>
                ，添加回调地址：<WikiCode>https://你的域名/api/auth/oidc/callback</WikiCode>。
              </li>
              <li>
                在管理端「安全与告警 → OIDC 单点登录」填入 Issuer URL、Client ID、Client
                Secret（需配置静态加密主密钥）以及唯一匹配字段（<WikiCode>email</WikiCode> 或{' '}
                <WikiCode>preferred_username</WikiCode>）。
              </li>
            </ul>
          </li>
          <li>
            <strong>SCIM 2.0 自动供号（Okta / Entra ID / Keycloak）</strong>：
            <ul>
              <li>
                在「身份集成 → SCIM 2.0 自动供号」开启服务并签发 <WikiCode>gax_scim_*</WikiCode>{' '}
                Bearer 令牌。
              </li>
              <li>
                在外部 IdP 的 SCIM Connector 中填入 Base URL：
                <WikiCode>https://你的域名/scim/v2</WikiCode> 及 Bearer Token，测试{' '}
                <WikiCode>/scim/v2/ServiceProviderConfig</WikiCode>{' '}
                连通性即可实现秒级入离职与改组撤权。
              </li>
            </ul>
          </li>
          <li>
            <strong>飞书 / 企业微信 / 钉钉云目录</strong>
            ：在对应开放平台创建企业自建应用并授予通讯录只读权限，将 AppID / CorpID 与 Secret
            填入「身份集成 → 飞书 / 企微 / 钉钉目录」，先点「测试连接」再开启定时周期同步。
          </li>
        </ul>
      </WikiSection>

      <WikiSection id="ext-prometheus" title="5. 监控中间件（Prometheus + Grafana）">
        <p>
          通过启动参数 <WikiCode>-metrics-addr</WikiCode>（Docker 对应 <WikiCode>.env</WikiCode> 的{' '}
          <WikiCode>METRICS_ADDR</WikiCode>）启用独立监听的 Prometheus
          指标端点。若监听地址为非回环网卡，强制要求提供 ≥16 字节的{' '}
          <WikiCode>-metrics-token-file</WikiCode>（Docker 为{' '}
          <WikiCode>secrets/metrics-token</WikiCode>）并自动复用 HTTPS 证书。
        </p>
        <WikiCodeBlock
          title="prometheus.yml 抓取配置示例"
          lang="yaml"
          code={`scrape_configs:
  - job_name: 'goairix-openvpn'
    scheme: https
    scrape_interval: 15s
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/goairix-metrics-token
    static_configs:
      - targets: ['vpn.example.com:9090']
        labels:
          env: 'prod'
          region: 'cn-east'`}
        />
      </WikiSection>

      <WikiSection id="ext-siem" title="6. 安全日志中间件（Syslog SIEM + Webhook）">
        <p>
          在「安全与告警 → Syslog SIEM 外发」配置目标地址与传输协议（生产强烈推荐{' '}
          <strong>TLS / RFC 5425 端口 6514</strong>），并勾选需要外发的事件类别（审计日志、NFLOG
          流量、安全异常、平台告警）。
        </p>
        <WikiCodeBlock
          title="Vector / Logstash 接收 RFC 5424 TLS Syslog 示例（Vector TOML）"
          lang="toml"
          code={`[sources.goairix_syslog]
type = "syslog"
address = "0.0.0.0:6514"
mode = "tcp"
tls.enabled = true
tls.crt_file = "/etc/vector/siem.crt"
tls.key_file = "/etc/vector/siem.key"

[sinks.es_siem]
type = "elasticsearch"
inputs = ["goairix_syslog"]
endpoints = ["https://es-siem.internal:9200"]
bulk.index = "goairix-vpn-%Y.%m.%d"`}
        />
        <p>
          Webhook 告警支持在「安全与告警 → Webhook 告警」配置飞书、钉钉、企业微信、Slack
          机器人地址或自定义通用 JSON 接口。若配置了签名密钥，平台每次回调都会附加请求头{' '}
          <WikiCode>X-Webhook-Signature: sha256=&lt;hex&gt;</WikiCode>（对原始请求体执行
          HMAC-SHA256），对端接收服务按如下逻辑验签即可防伪造：
        </p>
        <WikiCodeBlock
          title="对端自定义 Webhook 接收服务 HMAC-SHA256 验签示例（Python）"
          lang="python"
          code={`import hashlib, hmac

def verify_goairix_webhook(raw_body: bytes, header_sig: str, secret: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header_sig.strip())`}
        />
      </WikiSection>

      <WikiSection id="ext-proxy" title="7. 前置反向代理（Nginx / Caddy / 云 ALB）">
        <p>当管理端位于 Nginx、Caddy、Traefik 或云 ALB 之后时，必须满足以下 3 项硬性要求：</p>
        <ol>
          <li>
            透传原始 <WikiCode>Host</WikiCode> 与 <WikiCode>X-Forwarded-Proto: https</WikiCode>
            ，否则后端防 CSRF 的 Origin/Host 校验会返回 403。
          </li>
          <li>
            透传 <WikiCode>Upgrade</WikiCode> / <WikiCode>Connection: upgrade</WikiCode>{' '}
            并调大读超时（如 300s），否则 ZTNA WebSSH 与 WireGuard-over-TLS 443 WebSocket 无法建立。
          </li>
          <li>
            在后端设置 <WikiCode>TRUSTED_PROXIES</WikiCode>（如{' '}
            <WikiCode>127.0.0.1/32,172.16.0.0/12</WikiCode>），让登录限流与审计记录读取{' '}
            <WikiCode>X-Forwarded-For</WikiCode> 中的真实客户端公网 IP。
          </li>
        </ol>
        <WikiCodeBlock
          title="Nginx 完整反代片段"
          lang="nginx"
          code={`location / {
    proxy_pass https://127.0.0.1:8443;
    proxy_ssl_verify off; # 仅限同机回环；跨机反代请开启 proxy_ssl_verify on
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 300s;
}`}
        />
      </WikiSection>

      <WikiSection id="ext-dns-geoip" title="8. 上游内网 DNS 与离线 GeoIP 库">
        <ul>
          <li>
            <strong>上游内网 DNS（CoreDNS / Bind / Windows AD DNS）</strong>：在「安全与告警 → 私有
            DNS 代理」填入 1–3 个上游 DNS 地址（如 <WikiCode>10.10.0.53:53</WikiCode>
            ）与受控私有后缀（如 <WikiCode>corp.internal</WikiCode>）。网关监听隧道口{' '}
            <WikiCode>:53</WikiCode>，对已授权域名转发上游解析，对未授权私有域名直接返回{' '}
            <WikiCode>NXDOMAIN</WikiCode>。
          </li>
          <li>
            <strong>离线 GeoIP 地域库</strong>：在「安全与告警 → 离线地域 IP 库」上传标准
            CSV（格式：<WikiCode>CIDR,CountryCode</WikiCode>，例如{' '}
            <WikiCode>1.0.1.0/24,CN</WikiCode>
            ），即可无外网依赖地为条件访问与不可能旅行检测提供毫秒级内存二分检索。
          </li>
        </ul>
      </WikiSection>
    </>
  ),
}
