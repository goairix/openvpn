import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Col,
  Divider,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import { CheckCircleFilled, LockOutlined } from '@ant-design/icons'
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

const defaultConfig: SNIMuxConfig = {
  Enabled: false,
  DeployMode: 'unified',
  HandshakeTimeoutSec: 3,
  MaxHelloBytes: 16384,
}

export function SNIMuxTab({ onChanged }: { onChanged?: () => void }) {
  const { request } = useSession()
  const [cfg, setCfg] = useState<SNIMuxConfig>(defaultConfig)
  const [savedCfg, setSavedCfg] = useState<SNIMuxConfig>(defaultConfig)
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
      const alignedCfg: SNIMuxConfig =
        !cfgRes.Enabled && cfgRes.Runtime?.LockedMode
          ? { ...cfgRes, DeployMode: cfgRes.Runtime.LockedMode }
          : cfgRes
      setCfg(alignedCfg)
      setSavedCfg(cfgRes)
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

  const runtime = cfg.Runtime
  const unifiedReady = runtime ? runtime.UnifiedReady : true
  const edgeReady = runtime ? runtime.EdgeGatewayReady : true

  const unifiedDisableReason = !unifiedReady
    ? runtime?.UnifiedReason ||
      '控制面启动时未开启 -enable-sni-mux 参数，无法挂载单机统一 443 形态。'
    : savedCfg.Enabled && savedCfg.DeployMode === 'edge_gateway'
      ? '当前已启用「多网关边缘 443」形态；为避免 443 入口流量瞬断，请先关闭右上角总开关后再切换。'
      : ''

  const edgeDisableReason = !edgeReady
    ? runtime?.EdgeGatewayReason ||
      '集群中未检测到启用 --edge-listen 参数的在线边缘网关，无法切换至多网关边缘 443 形态。'
    : savedCfg.Enabled && savedCfg.DeployMode === 'unified'
      ? '当前已启用「单机统一 443」形态；为避免 443 入口流量瞬断，请先关闭右上角总开关后再切换。'
      : ''

  const selectedModeReady = cfg.DeployMode === 'unified' ? unifiedReady : edgeReady
  const enableSwitchDisabled = !cfg.Enabled && !selectedModeReady
  const enableSwitchTip = enableSwitchDisabled
    ? cfg.DeployMode === 'unified'
      ? unifiedDisableReason
      : edgeDisableReason
    : ''

  const runtimeMismatch =
    savedCfg.Enabled &&
    ((savedCfg.DeployMode === 'unified' && !unifiedReady) ||
      (savedCfg.DeployMode === 'edge_gateway' && !edgeReady))

  const hasUnsavedChanges =
    cfg.DeployMode !== savedCfg.DeployMode ||
    cfg.HandshakeTimeoutSec !== savedCfg.HandshakeTimeoutSec ||
    cfg.MaxHelloBytes !== savedCfg.MaxHelloBytes ||
    (cfg.LocalWSTunnelAddr || '') !== (savedCfg.LocalWSTunnelAddr || '') ||
    (cfg.LocalOpenVPNAddr || '') !== (savedCfg.LocalOpenVPNAddr || '')

  const saveConfig = async (nextCfg: SNIMuxConfig) => {
    setSaving(true)
    setErr('')
    try {
      const payload: SNIMuxConfig = {
        Enabled: nextCfg.Enabled,
        DeployMode: nextCfg.DeployMode,
        HandshakeTimeoutSec: nextCfg.HandshakeTimeoutSec,
        MaxHelloBytes: nextCfg.MaxHelloBytes,
        LocalWSTunnelAddr: nextCfg.LocalWSTunnelAddr || '',
        LocalOpenVPNAddr: nextCfg.LocalOpenVPNAddr || '',
      }
      await request('edge/sni-mux', 'PUT', payload)
      const merged: SNIMuxConfig = { ...payload, Runtime: cfg.Runtime }
      setCfg(merged)
      setSavedCfg(merged)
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

  const modeCards: Array<{
    value: SNIMuxConfig['DeployMode']
    title: string
    flag: string
    summary: string
    ready: boolean
    readyBadge: string
    disableReason: string
  }> = [
    {
      value: 'unified',
      title: '单机统一 443',
      flag: 'openvpn-admin -enable-sni-mux',
      summary:
        '由控制面进程在同一 443 端口前置挂载 SNI 分流器，未命中路由时无缝回退至管理端 HTTPS / ZTNA。',
      ready: unifiedReady,
      readyBadge: runtime?.UnifiedListenAddr
        ? `已就绪 · ${runtime.UnifiedListenAddr}`
        : '控制面已就绪',
      disableReason: unifiedDisableReason,
    },
    {
      value: 'edge_gateway',
      title: '多网关边缘 443',
      flag: 'openvpn-gateway serve --edge-listen 0.0.0.0:443',
      summary: '由边缘网关节点独立监听 443 承接多区域 TLS 透传与协议分发，控制面集中下发策略快照。',
      ready: edgeReady,
      readyBadge: runtime?.EdgeGateways?.length
        ? `${runtime.EdgeGateways.length} 个网关就绪 · ${runtime.EdgeGateways.map((g) => `${g.Name || g.GatewayID}(${g.ListenAddr})`).join(', ')}`
        : '边缘网关已就绪',
      disableReason: edgeDisableReason,
    },
  ]

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      {err && <Alert type="error" showIcon title={err} closable onClose={() => setErr('')} />}

      {runtime && !unifiedReady && !edgeReady && (
        <Alert
          type="warning"
          showIcon
          title="当前未检测到任何已启动的 443 SNI 多路复用监听进程"
          description={
            <span>
              两种部署形态均须在进程启动时确定：单机部署请为控制面添加 <code>-enable-sni-mux</code>
              （需配置 TLS 证书）；多网关边缘部署请为网关进程添加{' '}
              <code>--edge-listen 0.0.0.0:443</code> 后刷新本页。
            </span>
          }
        />
      )}

      {runtimeMismatch && (
        <Alert
          type="warning"
          showIcon
          title="已保存的部署形态与当前进程启动参数不一致"
          description="当前配置处于启用状态，但对应的 443 多路复用监听器未启动。请先关闭右上角总开关并对齐部署形态，或按对应启动参数重启进程。"
        />
      )}

      <Card
        loading={loading}
        title={
          <Space size={8} wrap>
            <span>443 端口 TLS SNI 透明多路复用引擎</span>
            <Tag color={cfg.Enabled ? 'success' : 'default'}>
              {cfg.Enabled ? '已启用' : '已关闭'}
            </Tag>
            {hasUnsavedChanges && <Tag color="processing">有未保存修改</Tag>}
          </Space>
        }
        extra={
          <Space size={12}>
            <Tooltip title={enableSwitchTip}>
              <Space size={6}>
                <Typography.Text type="secondary" style={{ fontSize: 13 }}>
                  引擎总开关
                </Typography.Text>
                <Switch
                  checked={cfg.Enabled}
                  disabled={enableSwitchDisabled}
                  loading={saving}
                  onChange={(checked) => void saveConfig({ ...cfg, Enabled: checked })}
                />
              </Space>
            </Tooltip>
            <Button
              type="primary"
              loading={saving}
              disabled={!selectedModeReady && cfg.Enabled}
              onClick={() => void saveConfig(cfg)}
            >
              保存配置
            </Button>
          </Space>
        }
      >
        <Typography.Paragraph type="secondary" style={{ marginBottom: 16 }}>
          纯 Go 零解密读取 TLS ClientHello（SNI / ALPN），在单一 443 端口上同时承载管理端 /
          ZTNA、WSTunnel、OpenVPN TCP 及内网 L4 TLS
          透传。部署形态由进程启动参数决定，未启动对应监听或引擎运行中时禁止随意切换。
        </Typography.Paragraph>

        {/* Section 1: Startup-locked Deploy Mode Selector */}
        <div style={{ marginBottom: 8 }}>
          <Typography.Text strong>部署挂载形态</Typography.Text>
          <Typography.Text type="secondary" style={{ marginLeft: 8, fontSize: 12 }}>
            同机 443
            端口严格二选一（避免端口冲突）；跨机可同时启动用于架构平滑迁移，但同一时刻仅有一种形态生效，引擎运行中禁止直接切换
          </Typography.Text>
        </div>

        <Row gutter={[12, 12]}>
          {modeCards.map((item) => {
            const selected = cfg.DeployMode === item.value
            const disabled = Boolean(item.disableReason) && !selected
            return (
              <Col xs={24} md={12} key={item.value}>
                <div
                  role="radio"
                  aria-checked={selected}
                  aria-disabled={disabled}
                  onClick={() => {
                    if (disabled || selected) return
                    setCfg((prev) => ({ ...prev, DeployMode: item.value }))
                  }}
                  style={{
                    height: '100%',
                    padding: '14px 16px',
                    borderRadius: 10,
                    border: selected
                      ? '1.5px solid #1677ff'
                      : disabled
                        ? '1px dashed #d9d9d9'
                        : '1px solid #d9d9d9',
                    background: selected ? '#f0f7ff' : disabled ? '#fafafa' : '#ffffff',
                    cursor: disabled ? 'not-allowed' : selected ? 'default' : 'pointer',
                    opacity: disabled ? 0.78 : 1,
                    transition: 'all 0.15s ease',
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'space-between',
                    gap: 8,
                  }}
                >
                  <div>
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 8,
                        flexWrap: 'wrap',
                        marginBottom: 6,
                      }}
                    >
                      <Space size={6}>
                        {selected ? (
                          <CheckCircleFilled style={{ color: '#1677ff' }} />
                        ) : disabled ? (
                          <LockOutlined style={{ color: '#8c8c8c' }} />
                        ) : null}
                        <Typography.Text strong>{item.title}</Typography.Text>
                        {selected && <Tag color="blue">当前形态</Tag>}
                      </Space>
                      <Tag color={item.ready ? 'success' : 'default'}>
                        {item.ready ? item.readyBadge : '未启动监听'}
                      </Tag>
                    </div>

                    <div style={{ marginBottom: 6 }}>
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        启动参数：
                      </Typography.Text>
                      <Typography.Text code style={{ fontSize: 12 }}>
                        {item.flag}
                      </Typography.Text>
                    </div>

                    <Typography.Text type="secondary" style={{ fontSize: 12, lineHeight: 1.6 }}>
                      {item.summary}
                    </Typography.Text>
                  </div>

                  {disabled && (
                    <div
                      style={{
                        marginTop: 4,
                        padding: '6px 10px',
                        borderRadius: 6,
                        background: '#f5f5f5',
                        border: '1px solid #ececec',
                        fontSize: 12,
                        color: '#595959',
                        lineHeight: 1.5,
                      }}
                    >
                      <LockOutlined style={{ marginRight: 6, color: '#8c8c8c' }} />
                      <strong>禁止切换：</strong>
                      {item.disableReason}
                    </div>
                  )}
                </div>
              </Col>
            )
          })}
        </Row>

        <Divider style={{ margin: '18px 0 16px' }} />

        {/* Section 2: Protocol Handshake & Loopback Targets */}
        <Row gutter={[16, 16]}>
          <Col xs={24} sm={12} lg={6}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">首包握手超时（秒）</Typography.Text>
            </div>
            <InputNumber
              min={1}
              max={15}
              style={{ width: '100%' }}
              value={cfg.HandshakeTimeoutSec}
              onChange={(v) => setCfg((prev) => ({ ...prev, HandshakeTimeoutSec: Number(v || 3) }))}
            />
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">ClientHello 上限（字节）</Typography.Text>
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
          <Col xs={24} sm={12} lg={6}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">本机 WSTunnel 回环地址（可选）</Typography.Text>
            </div>
            <Input
              placeholder="如 127.0.0.1:8443"
              value={cfg.LocalWSTunnelAddr || ''}
              onChange={(e) => setCfg((prev) => ({ ...prev, LocalWSTunnelAddr: e.target.value }))}
            />
          </Col>
          <Col xs={24} sm={12} lg={6}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">本机 OpenVPN TCP 回环地址（可选）</Typography.Text>
            </div>
            <Input
              placeholder="如 127.0.0.1:1194"
              value={cfg.LocalOpenVPNAddr || ''}
              onChange={(e) => setCfg((prev) => ({ ...prev, LocalOpenVPNAddr: e.target.value }))}
            />
          </Col>
        </Row>

        {/* Section 3: Dry-run Diagnostic Panel */}
        <div
          style={{
            marginTop: 18,
            padding: '12px 16px',
            borderRadius: 8,
            background: '#fafafa',
            border: '1px solid #f0f0f0',
          }}
        >
          <div style={{ marginBottom: 8 }}>
            <Typography.Text strong style={{ fontSize: 13 }}>
              SNI 路由试算
            </Typography.Text>
            <Typography.Text type="secondary" style={{ marginLeft: 8, fontSize: 12 }}>
              仅模拟校验命中结果，不会修改或下发配置
            </Typography.Text>
          </div>
          <Space.Compact style={{ width: '100%', maxWidth: 640 }}>
            <Input
              placeholder="输入 TLS SNI 域名试算，如 mqtt.iot.example.com"
              value={testHost}
              onChange={(e) => setTestHost(e.target.value)}
              onPressEnter={() => void runTest()}
            />
            <Button loading={testing} onClick={() => void runTest()}>
              SNI 试算
            </Button>
          </Space.Compact>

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
        </div>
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
          scroll={{ x: 760 }}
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
