import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Col,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Segmented,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import type {
  EdgeConnector,
  EdgeTunnelPolicy,
  IssuedEdgeConnector,
  TunnelService,
} from '@/api/types'
import { errorMessage } from '@/api/client'
import { useSession } from '@/auth/sessionContext'
import { useAdminData } from '@/layout/useAdminState'

function parseSemVer(raw: string): [number, number, number, string] | null {
  const s = raw.trim().replace(/^v/i, '').split('+')[0]
  const dash = s.indexOf('-')
  const core = dash >= 0 ? s.slice(0, dash) : s
  const pre = dash >= 0 ? s.slice(dash + 1) : ''
  const parts = core.split('.')
  if (parts.length !== 3) return null
  const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : NaN))
  if (nums.some((n) => Number.isNaN(n))) return null
  return [nums[0], nums[1], nums[2], pre]
}

function isOlderSemVer(current: string, target: string): boolean {
  const a = parseSemVer(current)
  const b = parseSemVer(target)
  if (!a || !b) return false
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] < b[i]
  }
  if (a[3] === b[3]) return false
  if (!a[3]) return false
  if (!b[3]) return true
  return a[3] < b[3]
}

export function ConnectorsTab() {
  const { me, request } = useSession()
  const { data: adminData } = useAdminData()
  const isSuper = Boolean(me.User.SuperAdmin)

  const [policy, setPolicy] = useState<EdgeTunnelPolicy>({
    AllowPublicTunnels: false,
    PortRangeStart: 30000,
    PortRangeEnd: 39999,
  })
  const [connectors, setConnectors] = useState<EdgeConnector[]>([])
  const [serverVersion, setServerVersion] = useState('')
  const [services, setServices] = useState<TunnelService[]>([])
  const [serviceFilter, setServiceFilter] = useState<'all' | 'l7' | 'l4' | 'public'>('all')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  const [connModalOpen, setConnModalOpen] = useState(false)
  const [connForm] = Form.useForm()
  const [issuedModal, setIssuedModal] = useState<IssuedEdgeConnector | null>(null)
  const [cmdModal, setCmdModal] = useState<EdgeConnector | null>(null)

  const [svcModalOpen, setSvcModalOpen] = useState(false)
  const [editingSvc, setEditingSvc] = useState<TunnelService | null>(null)
  const [svcForm] = Form.useForm()
  const svcAccessMode = Form.useWatch('AccessMode', svcForm)
  const svcProtocol = Form.useWatch('Protocol', svcForm)

  const resources = adminData?.Data.Resources || {}
  const resourceNames = adminData?.Data.ResourceNames || {}
  const resourceOptions = Object.keys(resources).map((id) => ({
    label: resourceNames[id] ? `${resourceNames[id]} (${id})` : id,
    value: id,
  }))

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const [connsResp, svcsRes] = await Promise.all([
        request('edge/connectors').then(async (r) => ({
          version: r.headers.get('X-GoAirix-Version') || '',
          body: (await r.json()) as { Connectors?: EdgeConnector[] },
        })),
        request('edge/tunnel-services').then(
          (r) => r.json() as Promise<{ Services?: TunnelService[] }>,
        ),
      ])
      setServerVersion(connsResp.version)
      setConnectors(connsResp.body.Connectors || [])
      setServices(svcsRes.Services || [])
      if (isSuper) {
        const polRes = (await request('edge/tunnels/policy').then((r) =>
          r.json(),
        )) as EdgeTunnelPolicy
        setPolicy(polRes)
      }
    } catch (e) {
      setErr(errorMessage(e, '加载反向穿透连接器失败'))
    } finally {
      setLoading(false)
    }
  }, [isSuper, request])

  useEffect(() => {
    void load()
  }, [load])

  const togglePublicPolicy = async (allowPublic: boolean) => {
    setBusy(true)
    setErr('')
    try {
      const next = { ...policy, AllowPublicTunnels: allowPublic }
      await request('edge/tunnels/policy', 'PUT', next)
      setPolicy(next)
      message.success(
        allowPublic
          ? '已允许创建与启用受控公开穿透服务'
          : '已关闭全局公开穿透开关，所有公开入口立即熔断',
      )
    } catch (e) {
      setErr(errorMessage(e, '更新全局公开穿透开关失败'))
    } finally {
      setBusy(false)
    }
  }

  const createConnector = async () => {
    try {
      const values = await connForm.validateFields()
      setBusy(true)
      const issued = (await request('edge/connectors', 'POST', {
        Name: values.Name,
        GatewayID: values.GatewayID || 'default',
        Description: values.Description || '',
      }).then((r) => r.json())) as IssuedEdgeConnector
      setConnModalOpen(false)
      connForm.resetFields()
      setIssuedModal(issued)
      await load()
    } catch (e) {
      if (e && typeof e === 'object' && 'errorFields' in e) return
      setErr(errorMessage(e, '注册连接器失败'))
    } finally {
      setBusy(false)
    }
  }

  const rotateConnector = async (id: string) => {
    setBusy(true)
    try {
      const issued = (await request(
        `edge/connectors/${encodeURIComponent(id)}/rotate`,
        'POST',
      ).then((r) => r.json())) as IssuedEdgeConnector
      setIssuedModal(issued)
      await load()
    } catch (e) {
      setErr(errorMessage(e, '轮换连接器令牌失败'))
    } finally {
      setBusy(false)
    }
  }

  const deleteConnector = async (id: string) => {
    try {
      await request(`edge/connectors/${encodeURIComponent(id)}`, 'DELETE')
      message.success('连接器已删除')
      await load()
    } catch (e) {
      setErr(errorMessage(e, '删除连接器失败'))
    }
  }

  const openSvcModal = (svc?: TunnelService) => {
    setEditingSvc(svc || null)
    svcForm.setFieldsValue({
      Name: svc?.Name || '',
      ConnectorID: svc?.ConnectorID || connectors[0]?.ID || '',
      Protocol: svc?.Protocol || 'https',
      LocalTarget: svc?.LocalTarget || '',
      AccessMode: svc?.AccessMode || 'zero_trust',
      ResourceID: svc?.ResourceID || '',
      PublicHost: svc?.PublicHost || '',
      AllowedSourceCIDRsText: (svc?.AllowedSourceCIDRs || []).join(', '),
      RateLimitRPS: svc?.RateLimitRPS ?? 20,
      MaxConnections: svc?.MaxConnections ?? 64,
      ExpiresAt: svc?.ExpiresAt || '',
      Enabled: svc ? svc.Enabled : true,
      Description: svc?.Description || '',
    })
    setSvcModalOpen(true)
  }

  const submitService = async () => {
    try {
      const v = await svcForm.validateFields()
      const cidrs = String(v.AllowedSourceCIDRsText || '')
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      const payload: Partial<TunnelService> = {
        ID: editingSvc?.ID || '',
        Name: v.Name,
        ConnectorID: v.ConnectorID,
        Protocol: v.Protocol,
        LocalTarget: v.LocalTarget,
        AccessMode: v.AccessMode,
        ResourceID: v.AccessMode === 'zero_trust' ? v.ResourceID : '',
        PublicHost: v.Protocol === 'http' || v.Protocol === 'https' ? v.PublicHost || '' : '',
        ListenPort: editingSvc?.ListenPort || 0,
        AllowedSourceCIDRs:
          v.AccessMode === 'public' ? cidrs : editingSvc?.AllowedSourceCIDRs || [],
        RateLimitRPS: v.AccessMode === 'public' ? Number(v.RateLimitRPS || 0) : 0,
        RateLimitBurst: v.AccessMode === 'public' ? editingSvc?.RateLimitBurst || 0 : 0,
        MaxConnections: Number(v.MaxConnections || 0),
        ExpiresAt: v.AccessMode === 'public' && v.ExpiresAt ? v.ExpiresAt : editingSvc?.ExpiresAt,
        ExitProfileID: editingSvc?.ExitProfileID || '',
        Enabled: Boolean(v.Enabled),
        Description: v.Description ?? editingSvc?.Description ?? '',
      }
      setBusy(true)
      if (editingSvc) {
        await request(`edge/tunnel-services/${encodeURIComponent(editingSvc.ID)}`, 'PUT', payload)
        message.success('穿透服务已更新并同步连接器白名单')
      } else {
        await request('edge/tunnel-services', 'POST', payload)
        message.success('穿透服务已发布并下发至连接器白名单')
      }
      setSvcModalOpen(false)
      await load()
    } catch (e) {
      if (e && typeof e === 'object' && 'errorFields' in e) return
      setErr(errorMessage(e, '保存穿透服务失败'))
    } finally {
      setBusy(false)
    }
  }

  const deleteService = async (id: string) => {
    try {
      await request(`edge/tunnel-services/${encodeURIComponent(id)}`, 'DELETE')
      message.success('穿透服务已移除并收回连接器白名单')
      await load()
    } catch (e) {
      setErr(errorMessage(e, '删除穿透服务失败'))
    }
  }

  const filteredServices = services.filter((s) => {
    if (serviceFilter === 'l7') return s.Protocol === 'http' || s.Protocol === 'https'
    if (serviceFilter === 'l4') return s.Protocol === 'tcp' || s.Protocol === 'udp'
    if (serviceFilter === 'public') return s.AccessMode === 'public'
    return true
  })

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://vpn.example.com'

  const copy = (text: string, notice = '已复制到剪贴板') => {
    void navigator.clipboard?.writeText(text)
    message.success(notice)
  }

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      {err && <Alert type="error" showIcon title={err} closable onClose={() => setErr('')} />}

      {isSuper && (
        <Card>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: 16,
              flexWrap: 'wrap',
            }}
          >
            <div>
              <div style={{ fontWeight: 600 }}>全局受控公开穿透开关（AllowPublicTunnels）</div>
              <Typography.Text type="secondary">
                开启后允许单个服务选择「受控公开（免登录 + 来源 IP 白名单 + 限流 +
                过期时间）」；关闭后所有公开穿透立即返回 403，零信任鉴权通道不受影响。
              </Typography.Text>
            </div>
            <Space>
              <Tag color={policy.AllowPublicTunnels ? 'warning' : 'success'}>
                {policy.AllowPublicTunnels ? '允许受控公开' : '仅零信任鉴权'}
              </Tag>
              <Switch
                checked={policy.AllowPublicTunnels}
                loading={busy}
                onChange={(v) => void togglePublicPolicy(v)}
              />
            </Space>
          </div>
        </Card>
      )}

      <Card
        title="出站连接器节点（openvpn-sync connector）"
        extra={
          <Button type="primary" onClick={() => setConnModalOpen(true)}>
            注册连接器
          </Button>
        }
      >
        <Table<EdgeConnector>
          rowKey="ID"
          loading={loading}
          dataSource={connectors}
          pagination={false}
          columns={[
            {
              title: '连接器名称 / ID',
              render: (_, c) => (
                <div>
                  <div style={{ fontWeight: 500 }}>{c.Name}</div>
                  <Typography.Text type="secondary" code>
                    {c.ID} · {c.TokenPrefix}***
                  </Typography.Text>
                </div>
              ),
            },
            { title: '归属网关', dataIndex: 'GatewayID', render: (v) => <Tag>{v}</Tag> },
            {
              title: '状态 / RTT',
              render: (_, c) => (
                <Tag color={c.Online ? 'success' : 'default'}>
                  {c.Online ? `在线 · ${c.RTTMs}ms` : '离线'}
                </Tag>
              ),
            },
            {
              title: '出口 IP / 版本',
              render: (_, c) => {
                const normalize = (v: string) => v.trim().replace(/^v/i, '')
                const outdated =
                  Boolean(serverVersion) &&
                  Boolean(c.LastVersion) &&
                  isOlderSemVer(c.LastVersion || '', serverVersion)
                return (
                  <div>
                    <div>{c.LastRemoteIP || '-'}</div>
                    <Space size={6} wrap>
                      <Typography.Text type="secondary">{c.LastVersion || '-'}</Typography.Text>
                      {outdated && (
                        <Tag color="warning" style={{ marginInlineEnd: 0 }}>
                          可升级至 v{normalize(serverVersion)}
                        </Tag>
                      )}
                    </Space>
                  </div>
                )
              },
            },
            { title: '活跃流', dataIndex: 'ActiveStreams' },
            {
              title: '操作',
              align: 'right',
              render: (_, c) => (
                <Space>
                  <Button type="link" size="small" onClick={() => setCmdModal(c)}>
                    启动命令
                  </Button>
                  <Popconfirm
                    title="轮换后旧令牌立即失效并断开当前连接，确认继续？"
                    onConfirm={() => void rotateConnector(c.ID)}
                  >
                    <Button type="link" size="small">
                      轮换令牌
                    </Button>
                  </Popconfirm>
                  <Popconfirm
                    title="确认删除此连接器？"
                    onConfirm={() => void deleteConnector(c.ID)}
                  >
                    <Button type="link" size="small" danger>
                      删除
                    </Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Card
        title={
          <Space wrap>
            <span>穿透服务发布清单（L7 / L4）</span>
            <Segmented
              size="small"
              value={serviceFilter}
              onChange={(v) => setServiceFilter(v as typeof serviceFilter)}
              options={[
                { label: '全部', value: 'all' },
                { label: 'L7 HTTP(S)', value: 'l7' },
                { label: 'L4 TCP/UDP', value: 'l4' },
                { label: '受控公开', value: 'public' },
              ]}
            />
          </Space>
        }
        extra={
          <Button type="primary" disabled={connectors.length === 0} onClick={() => openSvcModal()}>
            发布穿透服务
          </Button>
        }
      >
        <Table<TunnelService>
          rowKey="ID"
          loading={loading}
          dataSource={filteredServices}
          pagination={false}
          columns={[
            {
              title: '服务名称 / 协议',
              render: (_, s) => (
                <div>
                  <Space size={6}>
                    <span style={{ fontWeight: 500 }}>{s.Name}</span>
                    <Tag>{s.Protocol.toUpperCase()}</Tag>
                  </Space>
                  <div>
                    <Typography.Text type="secondary" code>
                      {s.ID}
                    </Typography.Text>
                  </div>
                </div>
              ),
            },
            {
              title: '连接器 → 内网目标',
              render: (_, s) => (
                <Typography.Text code>
                  {s.ConnectorID} → {s.LocalTarget}
                </Typography.Text>
              ),
            },
            {
              title: '访问模式与安全约束',
              render: (_, s) => {
                const blocked = s.AccessMode === 'public' && isSuper && !policy.AllowPublicTunnels
                return (
                  <div>
                    <Tag
                      color={s.AccessMode === 'zero_trust' ? 'blue' : blocked ? 'error' : 'warning'}
                    >
                      {s.AccessMode === 'zero_trust'
                        ? '零信任鉴权'
                        : blocked
                          ? '已熔断（全局关闭公开）'
                          : '受控公开'}
                    </Tag>
                    <div style={{ marginTop: 4 }}>
                      <Typography.Text type="secondary">
                        {s.AccessMode === 'zero_trust'
                          ? `资源：${resourceNames[s.ResourceID || ''] || s.ResourceID}`
                          : `白名单：${s.AllowedSourceCIDRs?.join(', ') || '不限'} · 限流 ${s.RateLimitRPS || 0} RPS`}
                      </Typography.Text>
                    </div>
                  </div>
                )
              },
            },
            {
              title: '访问入口',
              render: (_, s) => {
                const entry =
                  s.Protocol === 'http' || s.Protocol === 'https'
                    ? s.PublicHost
                      ? `https://${s.PublicHost}`
                      : '未绑定域名'
                    : `openvpn-sync forward -server ${origin} -listen 127.0.0.1:18080 ${s.ID}`
                return (
                  <Space>
                    <Typography.Text code ellipsis style={{ maxWidth: 260 }}>
                      {entry}
                    </Typography.Text>
                    <Button type="link" size="small" onClick={() => copy(entry, '已复制访问入口')}>
                      复制
                    </Button>
                  </Space>
                )
              },
            },
            {
              title: '操作',
              align: 'right',
              render: (_, s) => (
                <Space>
                  <Button type="link" size="small" onClick={() => openSvcModal(s)}>
                    编辑
                  </Button>
                  <Popconfirm
                    title="确认删除此穿透服务？"
                    onConfirm={() => void deleteService(s.ID)}
                  >
                    <Button type="link" size="small" danger>
                      删除
                    </Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>

      {/* Register Connector Modal */}
      <Modal
        open={connModalOpen}
        title="注册出站连接器"
        onCancel={() => setConnModalOpen(false)}
        onOk={() => void createConnector()}
        confirmLoading={busy}
      >
        <Form form={connForm} layout="vertical" initialValues={{ GatewayID: 'default' }}>
          <Form.Item
            name="Name"
            label="连接器名称"
            rules={[{ required: true, message: '请输入名称' }]}
          >
            <Input placeholder="如：深圳工厂无公网边缘机" />
          </Form.Item>
          <Form.Item name="GatewayID" label="归属网关 ID">
            <Input placeholder="default" />
          </Form.Item>
          <Form.Item name="Description" label="备注">
            <Input placeholder="可选说明" />
          </Form.Item>
        </Form>
      </Modal>

      {/* Issued One-Time Token Modal */}
      <Modal
        open={Boolean(issuedModal)}
        title="连接器令牌已签发（仅显示一次）"
        width={680}
        footer={
          issuedModal
            ? [
                <Button
                  key="copy-cmd"
                  onClick={() =>
                    copy(
                      `mkdir -p /etc/openvpn-sync\nprintf '%s' '${issuedModal.Token}' > /etc/openvpn-sync/${issuedModal.Connector.ID}.token\nchmod 600 /etc/openvpn-sync/${issuedModal.Connector.ID}.token\nopenvpn-sync connector \\\n  -server ${origin} \\\n  -token-file /etc/openvpn-sync/${issuedModal.Connector.ID}.token`,
                      '已复制完整启动命令',
                    )
                  }
                >
                  复制启动命令
                </Button>,
                <Button key="copy" onClick={() => copy(issuedModal.Token, '已复制连接器令牌')}>
                  复制令牌
                </Button>,
                <Button key="close" type="primary" onClick={() => setIssuedModal(null)}>
                  我已安全保存
                </Button>,
              ]
            : null
        }
        onCancel={() => setIssuedModal(null)}
      >
        {issuedModal && (
          <Space orientation="vertical" size={14} style={{ width: '100%' }}>
            <Alert
              type="warning"
              showIcon
              title="令牌仅在服务端保存 SHA-256 哈希，关闭弹窗后无法再次查看，请立即妥善保存。"
            />

            <div>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 6,
                }}
              >
                <Typography.Text strong style={{ fontSize: 13 }}>
                  连接器令牌（{issuedModal.Connector.Name} · {issuedModal.Connector.ID}）
                </Typography.Text>
                <Button
                  size="small"
                  type="link"
                  style={{ padding: 0 }}
                  onClick={() => copy(issuedModal.Token, '已复制连接器令牌')}
                >
                  复制令牌
                </Button>
              </div>
              <div
                style={{
                  padding: '10px 12px',
                  borderRadius: 8,
                  background: '#fafafa',
                  border: '1px solid #e5e7eb',
                  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                  fontSize: 12.5,
                  lineHeight: 1.5,
                  wordBreak: 'break-all',
                  color: '#111827',
                }}
              >
                {issuedModal.Token}
              </div>
            </div>

            <div>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 6,
                }}
              >
                <Typography.Text strong style={{ fontSize: 13 }}>
                  一键启动命令示例
                </Typography.Text>
                <Button
                  size="small"
                  type="link"
                  style={{ padding: 0 }}
                  onClick={() =>
                    copy(
                      `mkdir -p /etc/openvpn-sync\nprintf '%s' '${issuedModal.Token}' > /etc/openvpn-sync/${issuedModal.Connector.ID}.token\nchmod 600 /etc/openvpn-sync/${issuedModal.Connector.ID}.token\nopenvpn-sync connector \\\n  -server ${origin} \\\n  -token-file /etc/openvpn-sync/${issuedModal.Connector.ID}.token`,
                      '已复制完整启动命令',
                    )
                  }
                >
                  复制全部命令
                </Button>
              </div>
              <pre
                style={{
                  margin: 0,
                  padding: '12px 14px',
                  borderRadius: 8,
                  background: '#0f172a',
                  color: '#e2e8f0',
                  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                  fontSize: 12,
                  lineHeight: 1.65,
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                  overflowX: 'auto',
                }}
              >{`mkdir -p /etc/openvpn-sync
printf '%s' '${issuedModal.Token}' > /etc/openvpn-sync/${issuedModal.Connector.ID}.token
chmod 600 /etc/openvpn-sync/${issuedModal.Connector.ID}.token
openvpn-sync connector \\
  -server ${origin} \\
  -token-file /etc/openvpn-sync/${issuedModal.Connector.ID}.token`}</pre>
            </div>
          </Space>
        )}
      </Modal>

      {/* Install Command Modal */}
      <Modal
        open={Boolean(cmdModal)}
        title={`部署命令 · ${cmdModal?.Name || ''}`}
        width={640}
        footer={
          cmdModal
            ? [
                <Button
                  key="copy"
                  onClick={() =>
                    copy(
                      `openvpn-sync connector \\\n  -server ${origin} \\\n  -token-file /etc/openvpn-sync/${cmdModal.ID}.token`,
                      '已复制部署命令',
                    )
                  }
                >
                  复制命令
                </Button>,
                <Button key="close" type="primary" onClick={() => setCmdModal(null)}>
                  关闭
                </Button>,
              ]
            : null
        }
        onCancel={() => setCmdModal(null)}
      >
        {cmdModal && (
          <Space orientation="vertical" size={12} style={{ width: '100%' }}>
            <Typography.Text type="secondary">
              边缘主机无需公网 IP 或开放任何入站端口，仅需能够出站访问 TCP 443。
            </Typography.Text>
            <pre
              style={{
                margin: 0,
                padding: '12px 14px',
                borderRadius: 8,
                background: '#0f172a',
                color: '#e2e8f0',
                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                fontSize: 12,
                lineHeight: 1.65,
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-all',
                overflowX: 'auto',
              }}
            >{`openvpn-sync connector \\
  -server ${origin} \\
  -token-file /etc/openvpn-sync/${cmdModal.ID}.token`}</pre>
          </Space>
        )}
      </Modal>

      {/* Publish Service Modal */}
      <Modal
        open={svcModalOpen}
        title={editingSvc ? '编辑穿透服务' : '发布内网穿透服务'}
        onCancel={() => setSvcModalOpen(false)}
        onOk={() => void submitService()}
        confirmLoading={busy}
        width={600}
      >
        <Form form={svcForm} layout="vertical">
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item
                name="Name"
                label="服务名称"
                rules={[{ required: true, message: '请输入名称' }]}
              >
                <Input placeholder="如：产线 Grafana 看板" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="ConnectorID" label="所属连接器" rules={[{ required: true }]}>
                <Select
                  options={connectors.map((c) => ({ label: `${c.Name} (${c.ID})`, value: c.ID }))}
                />
              </Form.Item>
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={10}>
              <Form.Item name="Protocol" label="协议类型" rules={[{ required: true }]}>
                <Select
                  options={[
                    { label: 'L7 HTTPS', value: 'https' },
                    { label: 'L7 HTTP', value: 'http' },
                    { label: 'L4 TCP', value: 'tcp' },
                    { label: 'L4 UDP', value: 'udp' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={14}>
              <Form.Item
                name="LocalTarget"
                label="连接器内网目标（host:port）"
                rules={[{ required: true, message: '请输入目标 host:port' }]}
              >
                <Input placeholder="10.60.1.20:3000" />
              </Form.Item>
            </Col>
          </Row>
          {(svcProtocol === 'http' || svcProtocol === 'https') && (
            <Form.Item name="PublicHost" label="独立公网子域名（可选）">
              <Input placeholder="grafana-sz.vpn.example.com" />
            </Form.Item>
          )}
          <Form.Item name="AccessMode" label="访问安全模式" rules={[{ required: true }]}>
            <Select
              options={[
                { label: '零信任鉴权（推荐：继承受管资源授权 / Step-Up）', value: 'zero_trust' },
                {
                  label: '受控公开（免登录：需配合 IP 白名单与限流）',
                  value: 'public',
                  disabled: isSuper && !policy.AllowPublicTunnels,
                },
              ]}
            />
          </Form.Item>
          {svcAccessMode === 'zero_trust' ? (
            <Form.Item
              name="ResourceID"
              label="绑定受管资源"
              rules={[{ required: true, message: '请选择受管资源' }]}
            >
              <Select showSearch placeholder="选择受管资源" options={resourceOptions} />
            </Form.Item>
          ) : (
            <>
              <Form.Item
                name="AllowedSourceCIDRsText"
                label="允许来源 IP 白名单（CIDR，逗号分隔，强烈建议配置）"
              >
                <Input placeholder="198.51.100.0/24, 203.0.113.10/32" />
              </Form.Item>
              <Row gutter={12}>
                <Col span={12}>
                  <Form.Item name="RateLimitRPS" label="每 IP 限流（RPS，0 不限）">
                    <InputNumber min={0} max={10000} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="ExpiresAt" label="自动过期时间（RFC3339，可选）">
                    <Input placeholder="2027-01-31T23:59:59Z" />
                  </Form.Item>
                </Col>
              </Row>
            </>
          )}
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="MaxConnections" label="并发连接上限（0 不限）">
                <InputNumber min={0} max={65535} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="Enabled" label="启用服务" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>
    </Space>
  )
}
