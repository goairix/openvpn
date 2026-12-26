import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Form,
  Grid,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Spin,
  Switch,
  Table,
  Tabs,
  Tag,
  Typography,
} from 'antd'
import { useSession } from '@/auth/sessionContext'
import { Icon } from '@/components/ui'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { ApiTokensTab } from '@/pages/security/ApiTokensTab'
import { GeoIPTab } from '@/pages/security/GeoIPTab'
import { FlowAnomalyTab } from '@/pages/security/FlowAnomalyTab'
import { DNSProxyTab } from '@/pages/security/DNSProxyTab'
import { ExitNodeTab } from '@/pages/security/ExitNodeTab'
import { SyslogTab } from '@/pages/security/SyslogTab'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

type SecurityPolicyResponse = {
  Policy: {
    RequireAdminMFA: boolean
    DataPlaneReAuthHours?: number
    StepUpTTLHours?: number
    StepUpRequireMFA?: boolean
  }
  MaxDevicesPerProtocol: number
  EncryptionConfigured: boolean
  SelfMFAEnabled: boolean
}

type OIDCResponse = {
  Config: {
    Enabled: boolean
    DisplayName: string
    IssuerURL: string
    ClientID: string
    RedirectURL: string
    Scopes?: string[]
    UsernameClaim: string
    AllowedSources?: string[]
  }
  HasClientSecret: boolean
  EncryptionConfigured: boolean
}

type AlertWebhook = {
  ID: string
  Name: string
  URL: string
  Format: string
  HasSecret?: boolean
  Secret?: string
  ClearSecret?: boolean
  Events: string[]
  Enabled: boolean
}

const alertEventOptions = [
  { value: 'policy.publish_failed', label: '网关策略发布失败' },
  { value: 'device.isolated', label: '设备进入隔离状态' },
  { value: 'gateway.unhealthy', label: '网关健康异常' },
  { value: 'cert.expiring', label: '服务端证书临近到期' },
  { value: 'ldap.sync_failed', label: 'LDAP 自动同步失败' },
  { value: 'admin.role_changed', label: '管理员角色/权限变更' },
  { value: 'access_request.created', label: '新的 JIT 临时权限申请' },
  { value: 'access_request.decided', label: 'JIT 权限申请审批结果' },
  { value: 'review.campaign_started', label: '定期权限复核活动启动' },
  { value: 'review.campaign_due_soon', label: '权限复核活动临期提醒' },
  { value: 'review.campaign_overdue', label: '权限复核活动逾期告警' },
  { value: 'security.anomaly_detected', label: '检测到安全异常行为' },
  { value: 'gateway.node_offline', label: '远程网关节点失联' },
  { value: 'site.ha_failover', label: '接入节点 HA 主备切换' },
  { value: 'backup.failed', label: '加密灾备备份失败' },
]

const formatOptions = [
  { value: 'generic', label: '通用 JSON（带 HMAC 签名头）' },
  { value: 'feishu', label: '飞书群机器人' },
  { value: 'dingtalk', label: '钉钉群机器人' },
  { value: 'wecom', label: '企业微信机器人' },
  { value: 'slack', label: 'Slack Incoming Webhook' },
]

export function SecurityPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { refresh: refreshAdmin } = useAdminData()
  const screens = Grid.useBreakpoint()
  const { act, busy, error, clear } = useAction()
  const [notice, setNotice] = useState('')
  const [activeTab, setActiveTab] = useState('policy')
  const [policyData, setPolicyData] = useState<SecurityPolicyResponse>()
  const [maxDevices, setMaxDevices] = useState<number>(3)
  const [reAuthHours, setReAuthHours] = useState<number>(0)
  const [stepUpTTLHours, setStepUpTTLHours] = useState<number>(8)
  const [stepUpRequireMFA, setStepUpRequireMFA] = useState<boolean>(false)
  const [oidcData, setOidcData] = useState<OIDCResponse>()
  const [alerts, setAlerts] = useState<AlertWebhook[]>([])
  const [alertsEnc, setAlertsEnc] = useState(false)
  const [loading, setLoading] = useState(true)
  const [editingWebhook, setEditingWebhook] = useState<AlertWebhook>()
  const [loadError, setLoadError] = useState('')
  const loadAbortRef = useRef<AbortController | null>(null)
  const [oidcForm] = Form.useForm()
  const [webhookForm] = Form.useForm()

  const toWebhookPayload = (item: AlertWebhook) => ({
    ID: item.ID || '',
    Name: item.Name,
    URL: item.URL,
    Format: item.Format,
    Secret: item.Secret || '',
    ClearSecret: Boolean(item.ClearSecret),
    Events: item.Events || [],
    Enabled: Boolean(item.Enabled),
  })

  const loadAll = useCallback(async () => {
    loadAbortRef.current?.abort()
    const controller = new AbortController()
    loadAbortRef.current = controller
    setLoading(true)
    setLoadError('')
    try {
      const [pRes, oRes, aRes] = await Promise.all([
        request('security/policy', 'GET', undefined, undefined, controller.signal).then(
          (r) => r.json() as Promise<SecurityPolicyResponse>,
        ),
        request('auth/oidc', 'GET', undefined, undefined, controller.signal).then(
          (r) => r.json() as Promise<OIDCResponse>,
        ),
        request('alerts', 'GET', undefined, undefined, controller.signal).then(
          (r) => r.json() as Promise<{ Alerts: AlertWebhook[]; EncryptionConfigured: boolean }>,
        ),
      ])
      if (controller.signal.aborted) return
      setPolicyData(pRes)
      setMaxDevices(pRes.MaxDevicesPerProtocol || 3)
      setReAuthHours(pRes.Policy.DataPlaneReAuthHours || 0)
      setStepUpTTLHours(pRes.Policy.StepUpTTLHours || 8)
      setStepUpRequireMFA(Boolean(pRes.Policy.StepUpRequireMFA))
      setOidcData(oRes)
      setAlerts(aRes.Alerts || [])
      setAlertsEnc(aRes.EncryptionConfigured)
    } catch (failure) {
      if (controller.signal.aborted) return
      setLoadError(failure instanceof Error ? failure.message : '加载安全配置失败')
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }, [request])

  useEffect(() => {
    void loadAll()
    return () => {
      loadAbortRef.current?.abort()
    }
  }, [loadAll])

  useEffect(() => {
    if (!loading && oidcData) {
      oidcForm.setFieldsValue({
        ...oidcData.Config,
        ScopesText: (oidcData.Config.Scopes || ['openid', 'profile', 'email']).join(' '),
        AllowedSourcesText: (oidcData.Config.AllowedSources || []).join(','),
        ClientSecret: '',
      })
    }
  }, [loading, oidcData, oidcForm])

  useEffect(() => {
    if (editingWebhook) {
      webhookForm.resetFields()
      webhookForm.setFieldsValue(editingWebhook)
    }
  }, [editingWebhook, webhookForm])

  const savePolicy = (patch: {
    RequireAdminMFA?: boolean
    MaxDevicesPerProtocol?: number
    DataPlaneReAuthHours?: number
    StepUpTTLHours?: number
    StepUpRequireMFA?: boolean
  }) =>
    void act(async () => {
      setNotice('')
      const next: SecurityPolicyResponse = await (
        await request('security/policy', 'PUT', patch)
      ).json()
      setPolicyData(next)
      setMaxDevices(next.MaxDevicesPerProtocol || 3)
      setReAuthHours(next.Policy.DataPlaneReAuthHours || 0)
      setStepUpTTLHours(next.Policy.StepUpTTLHours || 8)
      setStepUpRequireMFA(Boolean(next.Policy.StepUpRequireMFA))
      await refreshAdmin().catch(() => {})
      setNotice('全局安全策略已更新')
    })

  const buildOIDCPayload = () => {
    const values = oidcForm.getFieldsValue(true)
    const scopes = String(values.ScopesText || '')
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    const allowedSources = String(values.AllowedSourcesText || '')
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    return {
      Enabled: Boolean(values.Enabled),
      DisplayName: String(values.DisplayName || ''),
      IssuerURL: String(values.IssuerURL || ''),
      ClientID: String(values.ClientID || ''),
      ClientSecret: String(values.ClientSecret || ''),
      RedirectURL: String(values.RedirectURL || ''),
      UsernameClaim: String(values.UsernameClaim || 'preferred_username'),
      Scopes: scopes,
      AllowedSources: allowedSources,
    }
  }

  const saveOIDC = () =>
    void act(async () => {
      setNotice('')
      const next: OIDCResponse = await (
        await request('auth/oidc', 'PUT', buildOIDCPayload())
      ).json()
      setOidcData(next)
      oidcForm.setFieldValue('ClientSecret', '')
      setNotice('OIDC 单点登录配置已保存')
    })

  const testOIDC = () =>
    void act(async () => {
      setNotice('')
      const doc: { issuer: string; authorization_endpoint: string } = await (
        await request('auth/oidc/test', 'POST', buildOIDCPayload())
      ).json()
      setNotice(`Discovery 探测成功（Issuer：${doc.issuer}）`)
    })

  const persistAlerts = async (nextList: AlertWebhook[], successText: string) => {
    setNotice('')
    const res: { Alerts: AlertWebhook[]; EncryptionConfigured: boolean } = await (
      await request('alerts', 'PUT', { Alerts: nextList.map(toWebhookPayload) })
    ).json()
    setAlerts(res.Alerts || [])
    setAlertsEnc(res.EncryptionConfigured)
    setNotice(successText)
  }

  const openWebhookEditor = (item?: AlertWebhook) => {
    clear()
    const draft: AlertWebhook = item
      ? { ...item, Secret: '', ClearSecret: false }
      : {
          ID: '',
          Name: '',
          URL: '',
          Format: 'feishu',
          Secret: '',
          Events: ['policy.publish_failed', 'device.isolated', 'gateway.unhealthy'],
          Enabled: true,
        }
    setEditingWebhook(draft)
  }

  const saveWebhookModal = (values: AlertWebhook) =>
    void act(async () => {
      const updated: AlertWebhook = {
        ID: editingWebhook?.ID || '',
        Name: values.Name,
        URL: values.URL,
        Format: values.Format,
        Secret: values.Secret || '',
        ClearSecret: Boolean(values.ClearSecret),
        Events: values.Events || [],
        Enabled: Boolean(values.Enabled),
      }
      const nextList = updated.ID
        ? alerts.map((a) => (a.ID === updated.ID ? updated : a))
        : [...alerts, updated]
      await persistAlerts(nextList, 'Webhook 告警配置已保存')
      setEditingWebhook(undefined)
    })

  const testWebhook = (item: AlertWebhook) =>
    void act(async () => {
      setNotice('')
      const res: { StatusCode: number; LatencyMs: number } = await (
        await request('alerts/test', 'POST', toWebhookPayload(item))
      ).json()
      setNotice(`测试告警已发送（HTTP ${res.StatusCode}，耗时 ${res.LatencyMs} ms）`)
    })

  return (
    <AdminPage page={page} refresh={loadAll}>
      <Card className="settings-card">
        {(error || loadError) && (
          <Alert className="settings-notice" type="error" showIcon title={error || loadError} />
        )}
        {notice && <Alert className="settings-notice" type="success" showIcon title={notice} />}
        {loading ? (
          <div className="loading-panel">
            <Spin />
          </div>
        ) : (
          <Tabs
            className="settings-tabs"
            tabPlacement={screens.md ? 'start' : 'top'}
            activeKey={activeTab}
            onChange={setActiveTab}
            items={[
              {
                key: 'policy',
                label: '安全策略与 2FA',
                icon: <Icon name="shield" />,
                children: (
                  <>
                    <div className="settings-section-heading">
                      <h2>安全策略与设备上限</h2>
                      <p>控制管理员两步验证要求及单账号每协议最大设备签发数量。</p>
                    </div>
                    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                      {!policyData?.EncryptionConfigured && (
                        <Alert
                          type="warning"
                          showIcon
                          title="未配置静态加密主密钥（-encryption-key-file），暂不能启用 2FA 或 OIDC 密钥加密。"
                        />
                      )}
                      <Card
                        className="security-subcard"
                        size="small"
                        title="强制管理员启用两步验证（TOTP 2FA）"
                      >
                        <Space orientation="vertical" size="small">
                          <Typography.Text type="secondary">
                            开启后，所有未绑定 2FA 的管理员（包括本地与 LDAP/OIDC
                            管理员）登录管理端时必须先完成验证器绑定才能操作。
                          </Typography.Text>
                          <Space>
                            <Switch
                              checked={Boolean(policyData?.Policy.RequireAdminMFA)}
                              loading={busy}
                              disabled={
                                !policyData?.EncryptionConfigured ||
                                (!policyData?.Policy.RequireAdminMFA && !policyData?.SelfMFAEnabled)
                              }
                              onChange={(checked) => savePolicy({ RequireAdminMFA: checked })}
                            />
                            <span>
                              {policyData?.Policy.RequireAdminMFA ? '已开启强制策略' : '当前为可选'}
                            </span>
                          </Space>
                          {!policyData?.SelfMFAEnabled && !policyData?.Policy.RequireAdminMFA && (
                            <Typography.Text type="warning">
                              请先前往「我的连接 → 两步验证
                              (2FA)」为当前超级管理员完成绑定后再开启。
                            </Typography.Text>
                          )}
                        </Space>
                      </Card>
                      <Card
                        className="security-subcard"
                        size="small"
                        title="每账号每协议最大设备数（OpenVPN / WireGuard）"
                      >
                        <Space orientation="vertical" size="small">
                          <Typography.Text type="secondary">
                            控制单个用户在 OpenVPN 与 WireGuard
                            协议下各自最多可同时签发的有效设备数量（默认 3 台，可配置 1–10
                            台）。调低上限不会自动吊销已签发设备，但会阻止继续新增。
                          </Typography.Text>
                          <Space>
                            <InputNumber
                              aria-label="每协议最大设备数"
                              min={1}
                              max={10}
                              precision={0}
                              value={maxDevices}
                              onChange={(val) => {
                                if (typeof val === 'number') setMaxDevices(val)
                              }}
                              disabled={busy}
                            />
                            <span>台 / 协议</span>
                            <Button
                              type="primary"
                              loading={busy}
                              onClick={() =>
                                savePolicy({
                                  RequireAdminMFA: Boolean(policyData?.Policy.RequireAdminMFA),
                                  MaxDevicesPerProtocol: maxDevices,
                                })
                              }
                            >
                              保存设备上限
                            </Button>
                          </Space>
                        </Space>
                      </Card>
                      <Card
                        className="security-subcard"
                        size="small"
                        title="VPN 数据面会话重认证（Step-Up Re-Auth）"
                      >
                        <Space orientation="vertical" size="small" style={{ width: '100%' }}>
                          <Typography.Text type="secondary">
                            即使客户端证书或 WireGuard
                            私钥已下发，也可要求用户每隔一定周期在门户完成一次重认证，到期后由网关防火墙自动拦截内网转发。
                          </Typography.Text>
                          <Space wrap>
                            <span>全局强制重认证周期（0=仅高敏资源启用，1–168 小时）：</span>
                            <InputNumber
                              min={0}
                              max={168}
                              precision={0}
                              value={reAuthHours}
                              onChange={(v) => {
                                if (typeof v === 'number') setReAuthHours(v)
                              }}
                              disabled={busy}
                            />
                            <span>小时</span>
                          </Space>
                          <Space wrap>
                            <span>单次重认证通行证有效时长（1–72 小时）：</span>
                            <InputNumber
                              min={1}
                              max={72}
                              precision={0}
                              value={stepUpTTLHours}
                              onChange={(v) => {
                                if (typeof v === 'number') setStepUpTTLHours(v)
                              }}
                              disabled={busy}
                            />
                            <span>小时</span>
                          </Space>
                          <Space>
                            <Switch
                              checked={stepUpRequireMFA}
                              onChange={setStepUpRequireMFA}
                              disabled={busy}
                            />
                            <span>激活重认证强制要求已绑定 TOTP 2FA（禁用本地密码兜底）</span>
                          </Space>
                          <div>
                            <Button
                              type="primary"
                              loading={busy}
                              onClick={() =>
                                savePolicy({
                                  DataPlaneReAuthHours: reAuthHours,
                                  StepUpTTLHours: stepUpTTLHours,
                                  StepUpRequireMFA: stepUpRequireMFA,
                                })
                              }
                            >
                              保存重认证策略并同步网关
                            </Button>
                          </div>
                        </Space>
                      </Card>
                    </Space>
                  </>
                ),
              },
              {
                key: 'oidc',
                label: 'OIDC 单点登录',
                icon: <Icon name="globe" />,
                forceRender: true,
                children: (
                  <>
                    <div className="settings-section-heading">
                      <h2>OIDC 单点登录</h2>
                      <p>接入企业标准 OpenID Connect 身份源（支持 PKCE 与 JWKS 验签）。</p>
                    </div>
                    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                      {!oidcData?.EncryptionConfigured && (
                        <Alert
                          type="warning"
                          showIcon
                          title="启用 OIDC 登录或保存 ClientSecret 前，必须先配置静态加密主密钥（-encryption-key-file）。"
                        />
                      )}
                      <Alert
                        type="info"
                        showIcon
                        title="账号匹配安全边界"
                        description="OIDC 仅匹配平台内已存在且启用的账号（按唯一用户名或外部 ID 精确匹配，不自动建号、不自动授予管理员权限）；同名多账号冲突时自动拒绝。"
                      />
                      <Form form={oidcForm} layout="vertical" onFinish={saveOIDC}>
                        <Form.Item name="Enabled" label="启用 OIDC 登录" valuePropName="checked">
                          <Switch disabled={!oidcData?.EncryptionConfigured} />
                        </Form.Item>
                        <div className="settings-grid">
                          <Form.Item name="DisplayName" label="登录按钮名称">
                            <Input placeholder="例如：企业单点登录（OIDC）" />
                          </Form.Item>
                          <Form.Item name="IssuerURL" label="Issuer URL（须为 HTTPS）">
                            <Input placeholder="https://idp.example.com/realms/corp" />
                          </Form.Item>
                          <Form.Item name="ClientID" label="Client ID">
                            <Input placeholder="openvpn-admin" />
                          </Form.Item>
                          <Form.Item
                            name="ClientSecret"
                            label="Client Secret（留空保持原值）"
                            extra={
                              oidcData?.HasClientSecret
                                ? '已加密保存（修改 Issuer/ClientID 须重填）'
                                : ''
                            }
                          >
                            <Input.Password autoComplete="new-password" />
                          </Form.Item>
                          <Form.Item
                            name="RedirectURL"
                            label="回调地址（Redirect URL）"
                            extra="需在 IdP 后台登记为 https://<你的域名>/api/auth/oidc/callback"
                          >
                            <Input placeholder="https://vpn.example.com/api/auth/oidc/callback" />
                          </Form.Item>
                          <Form.Item name="UsernameClaim" label="用户名声明（Claim）">
                            <Select
                              options={[
                                {
                                  value: 'preferred_username',
                                  label: 'preferred_username（默认）',
                                },
                                { value: 'email', label: 'email（强制要求 email_verified=true）' },
                                { value: 'sub', label: 'sub（外部唯一 ID）' },
                              ]}
                            />
                          </Form.Item>
                          <Form.Item name="ScopesText" label="Scopes（空格分隔）">
                            <Input placeholder="openid profile email" />
                          </Form.Item>
                          <Form.Item
                            name="AllowedSourcesText"
                            label="允许匹配的账号来源（留空不限）"
                            extra="例如填 ldap 仅匹配 LDAP 账号，或填 local 仅匹配本地账号"
                          >
                            <Input placeholder="留空表示允许全部来源" />
                          </Form.Item>
                        </div>
                        <Space>
                          <Button onClick={testOIDC} loading={busy}>
                            测试 Discovery 连通性
                          </Button>
                          <Button type="primary" htmlType="submit" loading={busy}>
                            保存 OIDC 配置
                          </Button>
                        </Space>
                      </Form>
                    </Space>
                  </>
                ),
              },
              {
                key: 'alerts',
                label: 'Webhook 告警',
                icon: <Icon name="activity" />,
                children: (
                  <>
                    <div className="settings-section-heading">
                      <h2>Webhook 关键事件告警</h2>
                      <p>在策略发布失败、设备隔离、证书即将到期或目录同步异常时推送即时通知。</p>
                    </div>
                    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                      <div className="webhook-toolbar">
                        <Typography.Text type="secondary">
                          支持飞书、钉钉、企业微信、Slack 及通用 JSON Webhook，内置 SSRF
                          防护、禁重定向与事件冷却去重。
                        </Typography.Text>
                        <Button
                          type="primary"
                          onClick={() => openWebhookEditor()}
                          disabled={busy || alerts.length >= 16}
                        >
                          添加告警目标
                        </Button>
                      </div>
                      {!alertsEnc && (
                        <Alert
                          type="info"
                          showIcon
                          title="未配置主密钥时可保存无签名密钥的 Webhook；如需配置 HMAC 签名密钥请先配置 -encryption-key-file。"
                        />
                      )}
                      <Table
                        rowKey="ID"
                        size="middle"
                        pagination={false}
                        scroll={{ x: 840 }}
                        dataSource={alerts}
                        columns={[
                          { title: '名称', dataIndex: 'Name', width: 130 },
                          {
                            title: '格式',
                            dataIndex: 'Format',
                            width: 100,
                            render: (v: string) => <Tag>{v}</Tag>,
                          },
                          {
                            title: '目标地址',
                            dataIndex: 'URL',
                            width: 210,
                            ellipsis: true,
                          },
                          {
                            title: '订阅事件',
                            width: 170,
                            render: (_, item) => (
                              <Space size={4} wrap>
                                {item.Events.map((ev) => (
                                  <Tag color="blue" key={ev}>
                                    {alertEventOptions.find((o) => o.value === ev)?.label || ev}
                                  </Tag>
                                ))}
                              </Space>
                            ),
                          },
                          {
                            title: '状态',
                            width: 90,
                            render: (_, item) => (
                              <Tag color={item.Enabled ? 'green' : 'default'}>
                                {item.Enabled ? '已启用' : '已停用'}
                              </Tag>
                            ),
                          },
                          {
                            title: '操作',
                            width: 210,
                            render: (_, item) => (
                              <Space size={4}>
                                <Button
                                  type="link"
                                  size="small"
                                  disabled={busy}
                                  onClick={() => testWebhook(item)}
                                >
                                  测试
                                </Button>
                                <Button
                                  type="link"
                                  size="small"
                                  disabled={busy}
                                  onClick={() => openWebhookEditor(item)}
                                >
                                  编辑
                                </Button>
                                <Popconfirm
                                  title="删除此 Webhook 告警目标？"
                                  onConfirm={() =>
                                    void act(() =>
                                      persistAlerts(
                                        alerts.filter((a) => a.ID !== item.ID),
                                        '已删除告警目标',
                                      ),
                                    )
                                  }
                                >
                                  <Button type="link" size="small" danger disabled={busy}>
                                    删除
                                  </Button>
                                </Popconfirm>
                              </Space>
                            ),
                          },
                        ]}
                      />
                    </Space>
                  </>
                ),
              },
              {
                key: 'geoip',
                label: '离线地域 IP 库',
                icon: <Icon name="mapPin" />,
                children: <GeoIPTab />,
              },
              {
                key: 'flow-anomaly',
                label: '流量审计与异常检测',
                icon: <Icon name="audit" />,
                children: <FlowAnomalyTab />,
              },
              {
                key: 'dns-proxy',
                label: '私有 DNS 代理',
                icon: <Icon name="server" />,
                children: <DNSProxyTab />,
              },
              {
                key: 'exit-node',
                label: '出口节点 (Exit Node)',
                icon: <Icon name="route" />,
                children: <ExitNodeTab />,
              },
              {
                key: 'api-tokens',
                label: 'API 令牌与 OpenAPI',
                icon: <Icon name="key" />,
                children: <ApiTokensTab />,
              },
              {
                key: 'syslog',
                label: 'Syslog SIEM 外发',
                icon: <Icon name="send" />,
                children: <SyslogTab />,
              },
            ]}
          />
        )}
      </Card>

      <Modal
        open={Boolean(editingWebhook)}
        title={editingWebhook?.ID ? '编辑 Webhook 告警目标' : '添加 Webhook 告警目标'}
        okText="保存"
        cancelText="取消"
        onCancel={() => {
          clear()
          setEditingWebhook(undefined)
        }}
        onOk={webhookForm.submit}
        confirmLoading={busy}
        destroyOnHidden
      >
        {error && <Alert type="error" showIcon title={error} style={{ marginBottom: 16 }} />}
        <Form form={webhookForm} layout="vertical" onFinish={saveWebhookModal}>
          <Form.Item name="Name" label="名称" rules={required}>
            <Input placeholder="例如：运维值班飞书群" />
          </Form.Item>
          <Form.Item name="Format" label="消息格式" rules={required}>
            <Select options={formatOptions} />
          </Form.Item>
          <Form.Item
            name="URL"
            label="Webhook URL（须为 HTTPS）"
            rules={required}
            extra="禁止环回地址、链路本地地址与云元数据地址，且不跟随 30x 重定向。"
          >
            <Input placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..." />
          </Form.Item>
          <Form.Item
            name="Secret"
            label="签名密钥（可选，留空保持原值）"
            extra={editingWebhook?.HasSecret ? '已加密保存（修改 URL 时需重填或勾选清除）' : ''}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          {editingWebhook?.HasSecret && (
            <Form.Item name="ClearSecret" valuePropName="checked">
              <Checkbox>清除已保存的签名密钥</Checkbox>
            </Form.Item>
          )}
          <Form.Item name="Events" label="订阅事件" rules={required}>
            <Checkbox.Group options={alertEventOptions} />
          </Form.Item>
          <Form.Item name="Enabled" label="启用此目标" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </AdminPage>
  )
}
