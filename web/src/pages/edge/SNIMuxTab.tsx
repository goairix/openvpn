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
  SNIMuxConfig,
  SNIMuxTestResult,
  TLSPassthroughRoute,
} from '@/api/types'
import { errorMessage } from '@/api/client'
import { useSession } from '@/auth/sessionContext'

const targetKindLabels: Record<TLSPassthroughRoute['TargetKind'], string> = {
  direct: '直连内网 L4 TLS',
  connector: '反向连接器透传',
  local_wstunnel: '本机 WSTunnel',
  local_openvpn: '本机 OpenVPN TCP',
}

export function SNIMuxTab({ onChanged }: { onChanged?: () => void }) {
  const { request } = useSession()
  const [cfg, setCfg] = useState<SNIMuxConfig>({
    Enabled: false,
    DeployMode: 'unified',
    HandshakeTimeoutSec: 3,
    MaxHelloBytes: 16384,
  })
  const [routes, setRoutes] = useState<TLSPassthroughRoute[]>([])
  const [connectors, setConnectors] = useState<EdgeConnector[]>([])
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState('')

  const [testHost, setTestHost] = useState('')
  const [testResult, setTestResult] = useState<SNIMuxTestResult | null>(null)
  const [testing, setTesting] = useState(false)

  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<TLSPassthroughRoute | null>(null)
  const [form] = Form.useForm()
  const targetKind = Form.useWatch('TargetKind', form)

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const [cfgRes, routesRes] = await Promise.all([
        request('edge/sni-mux').then((r) => r.json() as Promise<SNIMuxConfig>),
        request('edge/sni-routes').then(
          (r) => r.json() as Promise<{ Routes?: TLSPassthroughRoute[] }>,
        ),
      ])
      setCfg(cfgRes)
      setRoutes(routesRes.Routes || [])
      void request('edge/connectors')
        .then((r) => r.json() as Promise<{ Connectors?: EdgeConnector[] }>)
        .then((d) => setConnectors(d.Connectors || []))
        .catch(() => {})
    } catch (e) {
      setErr(errorMessage(e, '加载 SNI 多路复用配置失败'))
    } finally {
      setLoading(false)
    }
  }, [request])

  useEffect(() => {
    void load()
  }, [load])

  const saveConfig = async (nextCfg: SNIMuxConfig) => {
    setSaving(true)
    setErr('')
    try {
      await request('edge/sni-mux', 'PUT', nextCfg)
      setCfg(nextCfg)
      message.success('443 SNI 多路复用配置已保存并生效')
      onChanged?.()
    } catch (e) {
      setErr(errorMessage(e, '保存 SNI 多路复用配置失败'))
    } finally {
      setSaving(false)
    }
  }

  const runTest = async () => {
    if (!testHost.trim()) return
    setTesting(true)
    setErr('')
    try {
      const res = (await request('edge/sni-mux/test', 'POST', {
        SNIHost: testHost.trim(),
      }).then((r) => r.json())) as SNIMuxTestResult
      setTestResult(res)
    } catch (e) {
      setErr(errorMessage(e, 'SNI 路由试算失败'))
    } finally {
      setTesting(false)
    }
  }

  const openModal = (route?: TLSPassthroughRoute) => {
    setEditing(route || null)
    form.setFieldsValue({
      Name: route?.Name || '',
      SNIHost: route?.SNIHost || '',
      TargetKind: route?.TargetKind || 'direct',
      TargetAddr: route?.TargetAddr || '',
      ConnectorID: route?.ConnectorID || '',
      AllowedCIDRsText: (route?.AllowedCIDRs || []).join(', '),
      MaxConnections: route?.MaxConnections ?? 256,
      Enabled: route ? route.Enabled : true,
      Description: route?.Description || '',
    })
    setModalOpen(true)
  }

  const submitRoute = async () => {
    try {
      const values = await form.validateFields()
      const allowedCIDRs = String(values.AllowedCIDRsText || '')
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      const payload: Partial<TLSPassthroughRoute> = {
        ID: editing?.ID || '',
        Name: values.Name,
        SNIHost: values.SNIHost,
        TargetKind: values.TargetKind,
        TargetAddr: values.TargetAddr || '',
        ConnectorID: values.TargetKind === 'connector' ? values.ConnectorID || '' : '',
        AllowedCIDRs: allowedCIDRs,
        MaxConnections: Number(values.MaxConnections || 0),
        Enabled: Boolean(values.Enabled),
        Description: values.Description ?? editing?.Description ?? '',
      }
      setSaving(true)
      if (editing) {
        await request(`edge/sni-routes/${encodeURIComponent(editing.ID)}`, 'PUT', payload)
        message.success('SNI 路由已更新')
      } else {
        await request('edge/sni-routes', 'POST', payload)
        message.success('SNI 路由已新增')
      }
      setModalOpen(false)
      await load()
      onChanged?.()
    } catch (e) {
      if (e && typeof e === 'object' && 'errorFields' in e) return
      setErr(errorMessage(e, '保存 SNI 路由失败'))
    } finally {
      setSaving(false)
    }
  }

  const toggleRoute = async (route: TLSPassthroughRoute) => {
    try {
      await request(`edge/sni-routes/${encodeURIComponent(route.ID)}`, 'PUT', {
        ...route,
        Enabled: !route.Enabled,
      })
      await load()
      onChanged?.()
    } catch (e) {
      setErr(errorMessage(e, '更新路由状态失败'))
    }
  }

  const deleteRoute = async (id: string) => {
    try {
      await request(`edge/sni-routes/${encodeURIComponent(id)}`, 'DELETE')
      message.success('SNI 路由已删除')
      await load()
      onChanged?.()
    } catch (e) {
      setErr(errorMessage(e, '删除路由失败'))
    }
  }

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      {err && <Alert type="error" showIcon title={err} closable onClose={() => setErr('')} />}

      <Card
        loading={loading}
        title="443 端口 TLS SNI 透明多路复用引擎"
        extra={
          <Space>
            <Typography.Text type="secondary">{cfg.Enabled ? '已启用' : '已关闭'}</Typography.Text>
            <Switch
              checked={cfg.Enabled}
              loading={saving}
              onChange={(checked) => void saveConfig({ ...cfg, Enabled: checked })}
            />
          </Space>
        }
      >
        <Typography.Paragraph type="secondary" style={{ marginBottom: 16 }}>
          纯 Go 零解密读取 TLS ClientHello（SNI / ALPN），单 443
          端口同时承载控制台/ZTNA、WSTunnel、OpenVPN TCP 及 L4 TLS 透传。单机模式需在启动参数开启{' '}
          <code>-enable-sni-mux</code>；边缘网关模式需配置 <code>-edge-listen :443</code>。
        </Typography.Paragraph>

        <Row gutter={[16, 16]}>
          <Col xs={24} md={8}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">部署挂载形态</Typography.Text>
            </div>
            <Segmented
              block
              value={cfg.DeployMode}
              onChange={(val) =>
                setCfg((prev) => ({ ...prev, DeployMode: val as SNIMuxConfig['DeployMode'] }))
              }
              options={[
                { label: '单机统一 443', value: 'unified' },
                { label: '多网关边缘 443', value: 'edge_gateway' },
              ]}
            />
          </Col>
          <Col xs={12} md={4}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">首包超时（秒）</Typography.Text>
            </div>
            <InputNumber
              min={1}
              max={15}
              style={{ width: '100%' }}
              value={cfg.HandshakeTimeoutSec}
              onChange={(v) => setCfg((prev) => ({ ...prev, HandshakeTimeoutSec: Number(v || 3) }))}
            />
          </Col>
          <Col xs={12} md={4}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">Hello 上限（字节）</Typography.Text>
            </div>
            <InputNumber
              min={512}
              max={65536}
              step={1024}
              style={{ width: '100%' }}
              value={cfg.MaxHelloBytes}
              onChange={(v) => setCfg((prev) => ({ ...prev, MaxHelloBytes: Number(v || 16384) }))}
            />
          </Col>
          <Col xs={24} md={8}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">本机隧道默认回环目标（可选）</Typography.Text>
            </div>
            <Space.Compact style={{ width: '100%' }}>
              <Input
                placeholder="WSTunnel 如 127.0.0.1:8443"
                value={cfg.LocalWSTunnelAddr || ''}
                onChange={(e) => setCfg((prev) => ({ ...prev, LocalWSTunnelAddr: e.target.value }))}
              />
              <Input
                placeholder="OpenVPN 如 127.0.0.1:1194"
                value={cfg.LocalOpenVPNAddr || ''}
                onChange={(e) => setCfg((prev) => ({ ...prev, LocalOpenVPNAddr: e.target.value }))}
              />
            </Space.Compact>
          </Col>
        </Row>

        <Row gutter={[16, 12]} align="middle" style={{ marginTop: 16 }}>
          <Col xs={24} md={14}>
            <Space.Compact style={{ width: '100%' }}>
              <Input
                placeholder="输入 SNI 域名试算命中路由，如 mqtt.iot.example.com"
                value={testHost}
                onChange={(e) => setTestHost(e.target.value)}
                onPressEnter={() => void runTest()}
              />
              <Button loading={testing} onClick={() => void runTest()}>
                SNI 试算
              </Button>
            </Space.Compact>
          </Col>
          <Col xs={24} md={10} style={{ textAlign: 'right' }}>
            <Button type="primary" loading={saving} onClick={() => void saveConfig(cfg)}>
              保存多路复用配置
            </Button>
          </Col>
        </Row>

        {testResult && (
          <Alert
            style={{ marginTop: 12 }}
            type={testResult.Matched ? 'success' : 'info'}
            showIcon
            title={
              testResult.Matched && testResult.Route
                ? `命中路由「${testResult.Route.Name}」→ ${targetKindLabels[testResult.Route.TargetKind]} (${testResult.Route.TargetAddr || '默认本机地址'})`
                : `未命中专用透传（Mux ${testResult.MuxEnabled ? '已启用' : '未启用'}）→ ${testResult.FallbackAction}`
            }
          />
        )}
      </Card>

      <Card
        title="SNI 透传与协议分发路由"
        extra={
          <Button type="primary" onClick={() => openModal()}>
            新增 SNI 路由
          </Button>
        }
      >
        <Table<TLSPassthroughRoute>
          rowKey="ID"
          loading={loading}
          dataSource={routes}
          pagination={false}
          columns={[
            {
              title: '名称 / SNI 域名',
              render: (_, r) => (
                <div>
                  <div style={{ fontWeight: 500 }}>{r.Name}</div>
                  <Typography.Text type="secondary" code>
                    {r.SNIHost}
                  </Typography.Text>
                </div>
              ),
            },
            {
              title: '转发类型',
              dataIndex: 'TargetKind',
              render: (v: TLSPassthroughRoute['TargetKind']) => (
                <Tag>{targetKindLabels[v] || v}</Tag>
              ),
            },
            {
              title: '目标后端',
              render: (_, r) => (
                <Typography.Text code>
                  {r.TargetKind === 'connector'
                    ? `${r.ConnectorID} -> ${r.TargetAddr}`
                    : r.TargetAddr || '使用默认本机地址'}
                </Typography.Text>
              ),
            },
            {
              title: '来源白名单 / 并发',
              render: (_, r) => (
                <div>
                  <div>{r.AllowedCIDRs?.length ? r.AllowedCIDRs.join(', ') : '全部来源'}</div>
                  <Typography.Text type="secondary">
                    {r.MaxConnections ? `并发上限 ${r.MaxConnections}` : '无并发限制'}
                  </Typography.Text>
                </div>
              ),
            },
            {
              title: '状态',
              render: (_, r) => (
                <Tag color={r.Enabled && cfg.Enabled ? 'success' : 'default'}>
                  {r.Enabled && cfg.Enabled ? '生效中' : '已暂停'}
                </Tag>
              ),
            },
            {
              title: '操作',
              align: 'right',
              render: (_, r) => (
                <Space>
                  <Button type="link" size="small" onClick={() => openModal(r)}>
                    编辑
                  </Button>
                  <Button type="link" size="small" onClick={() => void toggleRoute(r)}>
                    {r.Enabled ? '停用' : '启用'}
                  </Button>
                  <Popconfirm
                    title="确认删除此 SNI 路由？"
                    onConfirm={() => void deleteRoute(r.ID)}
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

      <Modal
        open={modalOpen}
        title={editing ? '编辑 SNI 路由' : '新增 443 SNI 透明路由'}
        onCancel={() => setModalOpen(false)}
        onOk={() => void submitRoute()}
        confirmLoading={saving}
      >
        <Form form={form} layout="vertical">
          <Form.Item
            name="Name"
            label="路由名称"
            rules={[{ required: true, message: '请输入名称' }]}
          >
            <Input placeholder="如：生产 MQTT-TLS 透传" />
          </Form.Item>
          <Form.Item
            name="SNIHost"
            label="SNI 域名（精确匹配，不含端口和通配符）"
            rules={[{ required: true, message: '请输入 SNI 域名' }]}
          >
            <Input placeholder="mqtt.iot.example.com" />
          </Form.Item>
          <Form.Item name="TargetKind" label="转发类型" rules={[{ required: true }]}>
            <Select
              options={[
                { label: '直连内网 L4 TLS（禁止环回/元数据）', value: 'direct' },
                { label: '经反向连接器透传（无公网 IP）', value: 'connector' },
                { label: '本机 WSTunnel（回环地址）', value: 'local_wstunnel' },
                { label: '本机 OpenVPN TCP（回环地址）', value: 'local_openvpn' },
              ]}
            />
          </Form.Item>
          {targetKind === 'connector' && (
            <Form.Item
              name="ConnectorID"
              label="目标反向连接器"
              rules={[{ required: true, message: '请选择连接器' }]}
            >
              <Select
                showSearch
                placeholder="选择已注册连接器"
                options={connectors.map((c) => ({
                  label: `${c.Name} (${c.ID})`,
                  value: c.ID,
                }))}
              />
            </Form.Item>
          )}
          <Form.Item
            name="TargetAddr"
            label="目标地址（host:port）"
            rules={[
              {
                required: targetKind === 'direct' || targetKind === 'connector',
                message: '请输入目标 host:port',
              },
            ]}
          >
            <Input
              placeholder={
                targetKind === 'local_wstunnel'
                  ? '留空使用默认配置或填 127.0.0.1:8443'
                  : '10.20.0.10:8883'
              }
            />
          </Form.Item>
          <Form.Item name="AllowedCIDRsText" label="来源 CIDR 白名单（逗号分隔，留空不限制）">
            <Input placeholder="203.0.113.0/24, 198.51.100.10/32" />
          </Form.Item>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="MaxConnections" label="并发连接上限（0 不限）">
                <InputNumber min={0} max={65535} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="Enabled" label="启用路由" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>
    </Space>
  )
}
