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
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import type { EgressRouteRule, EgressSimulationResult, ExitProfile } from '@/api/types'
import { errorMessage } from '@/api/client'
import { useSession } from '@/auth/sessionContext'

const matchTypeLabels: Record<EgressRouteRule['MatchType'], string> = {
  domain_suffix: '域名后缀 (DNS 动态集)',
  geoip_country: 'GeoIP 国家代码',
  cidr: '目标公网 CIDR',
  default: '默认兜底',
}

export function ExitPBRTab({ onChanged }: { onChanged?: () => void }) {
  const { request } = useSession()
  const [exits, setExits] = useState<ExitProfile[]>([])
  const [rules, setRules] = useState<EgressRouteRule[]>([])
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState('')

  const [simTarget, setSimTarget] = useState('api.openai.com')
  const [simResult, setSimResult] = useState<EgressSimulationResult | null>(null)
  const [simBusy, setSimBusy] = useState(false)

  const [exitModalOpen, setExitModalOpen] = useState(false)
  const [editingExit, setEditingExit] = useState<ExitProfile | null>(null)
  const [exitForm] = Form.useForm()
  const exitTargetType = Form.useWatch('TargetType', exitForm)

  const [ruleModalOpen, setRuleModalOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<EgressRouteRule | null>(null)
  const [ruleForm] = Form.useForm()
  const ruleAction = Form.useWatch('Action', ruleForm)
  const ruleMatchType = Form.useWatch('MatchType', ruleForm)

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const [exRes, ruRes] = await Promise.all([
        request('sdwan/exits').then((r) => r.json() as Promise<{ Exits?: ExitProfile[] }>),
        request('sdwan/pbr-rules').then((r) => r.json() as Promise<{ Rules?: EgressRouteRule[] }>),
      ])
      setExits(exRes.Exits || [])
      setRules(ruRes.Rules || [])
    } catch (e) {
      setErr(errorMessage(e, '加载多出口与策略路由失败'))
    } finally {
      setLoading(false)
    }
  }, [request])

  useEffect(() => {
    void load()
  }, [load])

  const runSim = async (overrideTarget?: string) => {
    const t = (overrideTarget ?? simTarget).trim()
    if (!t) return
    if (overrideTarget !== undefined) setSimTarget(t)
    setSimBusy(true)
    setErr('')
    try {
      const res = (await request('sdwan/pbr/simulate', 'POST', { Target: t }).then((r) =>
        r.json(),
      )) as EgressSimulationResult
      setSimResult(res)
    } catch (e) {
      setErr(errorMessage(e, '策略路由模拟失败'))
    } finally {
      setSimBusy(false)
    }
  }

  const openExitModal = (ep?: ExitProfile) => {
    setEditingExit(ep || null)
    exitForm.setFieldsValue({
      Name: ep?.Name || '',
      GatewayID: ep?.GatewayID || 'default',
      TargetType: ep?.TargetType || 'gateway_nat',
      SiteID: ep?.SiteID || '',
      Priority: ep?.Priority ?? 100,
      FallbackID: ep?.FallbackID || '',
      ProbeTarget: ep?.ProbeTarget || '',
      EnableIPv6: ep?.EnableIPv6 ?? false,
      Enabled: ep ? ep.Enabled : true,
      Description: ep?.Description || '',
    })
    setExitModalOpen(true)
  }

  const submitExit = async () => {
    try {
      const v = await exitForm.validateFields()
      const payload: Partial<ExitProfile> = {
        ID: editingExit?.ID || '',
        RouteTableID: editingExit?.RouteTableID || 0,
        FWMark: editingExit?.FWMark || 0,
        Name: v.Name,
        GatewayID: v.GatewayID || 'default',
        TargetType: v.TargetType || 'gateway_nat',
        SiteID: v.SiteID || '',
        Priority: Number(v.Priority || 100),
        FallbackID: v.FallbackID || '',
        ProbeTarget: v.ProbeTarget || '',
        EnableIPv6: Boolean(v.EnableIPv6),
        Enabled: Boolean(v.Enabled),
        Description: v.Description || '',
      }
      setSaving(true)
      if (editingExit) {
        await request(`sdwan/exits/${encodeURIComponent(editingExit.ID)}`, 'PUT', payload)
        message.success('命名出口已更新')
      } else {
        await request('sdwan/exits', 'POST', payload)
        message.success('命名出口已创建并分配唯一 fwmark/路由表')
      }
      setExitModalOpen(false)
      await load()
      onChanged?.()
    } catch (e) {
      if (e && typeof e === 'object' && 'errorFields' in e) return
      setErr(errorMessage(e, '保存命名出口失败'))
    } finally {
      setSaving(false)
    }
  }

  const deleteExit = async (id: string) => {
    try {
      await request(`sdwan/exits/${encodeURIComponent(id)}`, 'DELETE')
      message.success('命名出口已删除')
      await load()
      onChanged?.()
    } catch (e) {
      setErr(errorMessage(e, '删除出口失败'))
    }
  }

  const openRuleModal = (rule?: EgressRouteRule) => {
    setEditingRule(rule || null)
    ruleForm.setFieldsValue({
      Name: rule?.Name || '',
      Priority: rule?.Priority ?? 20,
      MatchType: rule?.MatchType || 'domain_suffix',
      MatchValuesText: (rule?.MatchValues || []).join(', '),
      Action: rule?.Action || 'exit_profile',
      ExitProfileID: rule?.ExitProfileID || exits[0]?.ID || '',
      Enabled: rule ? rule.Enabled : true,
      Description: rule?.Description || '',
    })
    setRuleModalOpen(true)
  }

  const submitRule = async () => {
    try {
      const v = await ruleForm.validateFields()
      const values = String(v.MatchValuesText || '')
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      const payload: Partial<EgressRouteRule> = {
        ID: editingRule?.ID || '',
        Name: v.Name,
        Priority: Number(v.Priority || 20),
        Users: editingRule?.Users || [],
        Departments: editingRule?.Departments || [],
        Groups: editingRule?.Groups || [],
        MatchType: v.MatchType,
        MatchValues: v.MatchType === 'default' ? [] : values,
        Action: v.Action,
        ExitProfileID: v.Action === 'exit_profile' ? v.ExitProfileID : '',
        Enabled: Boolean(v.Enabled),
        Description: v.Description ?? editingRule?.Description ?? '',
      }
      setSaving(true)
      if (editingRule) {
        await request(`sdwan/pbr-rules/${encodeURIComponent(editingRule.ID)}`, 'PUT', payload)
        message.success('分流规则已更新并发布至网关')
      } else {
        await request('sdwan/pbr-rules', 'POST', payload)
        message.success('分流规则已新增并发布至网关')
      }
      setRuleModalOpen(false)
      await load()
      onChanged?.()
    } catch (e) {
      if (e && typeof e === 'object' && 'errorFields' in e) return
      setErr(errorMessage(e, '保存分流规则失败'))
    } finally {
      setSaving(false)
    }
  }

  const deleteRule = async (id: string) => {
    try {
      await request(`sdwan/pbr-rules/${encodeURIComponent(id)}`, 'DELETE')
      message.success('分流规则已删除')
      await load()
      onChanged?.()
    } catch (e) {
      setErr(errorMessage(e, '删除分流规则失败'))
    }
  }

  const exitById = Object.fromEntries(exits.map((e) => [e.ID, e]))

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      {err && <Alert type="error" showIcon title={err} closable onClose={() => setErr('')} />}

      <Card
        loading={loading}
        title="命名出口节点池（Exit Profiles）"
        extra={
          <Button type="primary" onClick={() => openExitModal()}>
            新增命名出口
          </Button>
        }
      >
        <Typography.Paragraph type="secondary" style={{ marginBottom: 16 }}>
          策略路由在网关内核态统一执行（<code>dnsproxy</code> → <code>nftables</code> 动态超时集合 →{' '}
          <code>fwmark</code> → Linux <code>ip rule</code>），OpenVPN / WireGuard / IPsec /
          托管代理全协议零改造生效，且强制跳过 RFC 1918 / CGNAT / ULA 私网前缀。
        </Typography.Paragraph>

        <Row gutter={[12, 12]}>
          {exits.map((ep) => (
            <Col xs={24} sm={12} lg={8} key={ep.ID}>
              <Card
                size="small"
                title={ep.Name}
                extra={
                  <Tag color={ep.Enabled ? 'success' : 'default'}>
                    {ep.Enabled ? '启用' : '停用'}
                  </Tag>
                }
                actions={[
                  <Button key="edit" type="link" size="small" onClick={() => openExitModal(ep)}>
                    编辑
                  </Button>,
                  <Popconfirm
                    key="del"
                    title="确认删除此命名出口？"
                    onConfirm={() => void deleteExit(ep.ID)}
                  >
                    <Button type="link" size="small" danger>
                      删除
                    </Button>
                  </Popconfirm>,
                ]}
              >
                <Space orientation="vertical" size={4} style={{ width: '100%' }}>
                  <Typography.Text type="secondary">
                    网关：<code>{ep.GatewayID}</code> · 类型：<code>{ep.TargetType}</code>
                  </Typography.Text>
                  <Space wrap size={4}>
                    <Tag color="blue">mark 0x{ep.FWMark.toString(16)}</Tag>
                    <Tag>table {ep.RouteTableID}</Tag>
                    {ep.EnableIPv6 && <Tag color="purple">IPv6</Tag>}
                  </Space>
                  {ep.Description && (
                    <Typography.Text type="secondary">{ep.Description}</Typography.Text>
                  )}
                </Space>
              </Card>
            </Col>
          ))}
        </Row>
      </Card>

      <Card title="出口策略路由在线模拟器">
        <Space wrap style={{ width: '100%', marginBottom: 12 }}>
          <Space.Compact style={{ minWidth: 320 }}>
            <Input
              value={simTarget}
              onChange={(e) => setSimTarget(e.target.value)}
              onPressEnter={() => void runSim()}
              placeholder="输入目标域名或 IP（如 api.openai.com / 10.10.1.5）"
            />
            <Button type="primary" loading={simBusy} onClick={() => void runSim()}>
              模拟路由
            </Button>
          </Space.Compact>
          <Button size="small" onClick={() => void runSim('api.openai.com')}>
            api.openai.com
          </Button>
          <Button size="small" onClick={() => void runSim('10.10.1.5')}>
            10.10.1.5（私网保护）
          </Button>
          <Button size="small" onClick={() => void runSim('8.8.8.8')}>
            8.8.8.8（GeoIP）
          </Button>
        </Space>
        {simResult && (
          <Alert
            type={
              simResult.PrivateBypassed
                ? 'warning'
                : simResult.Action === 'block'
                  ? 'error'
                  : 'success'
            }
            showIcon
            title={simResult.Reason}
            description={
              simResult.ExitProfile
                ? `目标：${simResult.Target} · 出口：${simResult.ExitProfile.Name}（fwmark 0x${simResult.ExitProfile.FWMark.toString(16)} / table ${simResult.ExitProfile.RouteTableID}）`
                : `目标：${simResult.Target}${simResult.Country ? ` · GeoIP: ${simResult.Country}` : ''}`
            }
          />
        )}
      </Card>

      <Card
        title="出站策略路由规则表（按优先级升序匹配）"
        extra={
          <Button type="primary" onClick={() => openRuleModal()}>
            新增分流规则
          </Button>
        }
      >
        <Table<EgressRouteRule>
          rowKey="ID"
          loading={loading}
          dataSource={rules}
          pagination={false}
          columns={[
            { title: '优先级', dataIndex: 'Priority', width: 90 },
            {
              title: '规则名称 / 匹配条件',
              render: (_, r) => (
                <div>
                  <div style={{ fontWeight: 500 }}>{r.Name}</div>
                  <Typography.Text type="secondary">
                    {matchTypeLabels[r.MatchType]}：
                    <code>{r.MatchValues?.join(', ') || '全部'}</code>
                  </Typography.Text>
                </div>
              ),
            },
            {
              title: '路由动作',
              render: (_, r) => {
                if (r.Action === 'direct') return <Tag color="success">本网关直出</Tag>
                if (r.Action === 'block') return <Tag color="error">策略阻断</Tag>
                const ep = exitById[r.ExitProfileID || '']
                return (
                  <Tag color="blue">
                    出口 → {ep ? `${ep.Name} (0x${ep.FWMark.toString(16)})` : r.ExitProfileID}
                  </Tag>
                )
              },
            },
            {
              title: '状态',
              dataIndex: 'Enabled',
              render: (v: boolean) => (
                <Tag color={v ? 'success' : 'default'}>{v ? '生效' : '停用'}</Tag>
              ),
            },
            {
              title: '操作',
              align: 'right',
              render: (_, r) => (
                <Space>
                  <Button type="link" size="small" onClick={() => openRuleModal(r)}>
                    编辑
                  </Button>
                  <Popconfirm title="确认删除此分流规则？" onConfirm={() => void deleteRule(r.ID)}>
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

      {/* Exit Profile Modal */}
      <Modal
        open={exitModalOpen}
        title={editingExit ? '编辑命名出口' : '新增命名出口'}
        onCancel={() => setExitModalOpen(false)}
        onOk={() => void submitExit()}
        confirmLoading={saving}
      >
        <Form form={exitForm} layout="vertical">
          <Form.Item
            name="Name"
            label="出口名称"
            rules={[{ required: true, message: '请输入名称' }]}
          >
            <Input placeholder="如：新加坡海外出口 / 静态白名单出口" />
          </Form.Item>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="GatewayID" label="出口网关 ID" rules={[{ required: true }]}>
                <Input placeholder="default 或 sg-edge-02" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="TargetType" label="出口类型" rules={[{ required: true }]}>
                <Select
                  options={[
                    { label: '网关公网 NAT 出口', value: 'gateway_nat' },
                    { label: '接入节点出口', value: 'site_egress' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>
          {exitTargetType === 'site_egress' && (
            <Form.Item
              name="SiteID"
              label="目标接入节点 SiteID"
              rules={[{ required: true, message: '站点出口类型必须填写目标接入节点 SiteID' }]}
            >
              <Input placeholder="如：site-hk-01" />
            </Form.Item>
          )}
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="Priority" label="优先级">
                <InputNumber min={1} max={1000} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="FallbackID" label="备用容灾出口（可选）">
                <Select
                  allowClear
                  placeholder="主出口 SLA 退化时自动切换至备用出口"
                  options={exits
                    .filter((e) => e.ID !== editingExit?.ID)
                    .map((e) => ({
                      label: `${e.Name} (${e.GatewayID})`,
                      value: e.ID,
                    }))}
                />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="ProbeTarget" label="健康探测目标（host:port，可选）">
            <Input placeholder="1.1.1.1:443" />
          </Form.Item>
          <Form.Item name="Description" label="备注说明">
            <Input placeholder="如：供调用海外 SaaS 或固定白名单 API" />
          </Form.Item>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="EnableIPv6" label="启用 IPv6 出口" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="Enabled" label="启用出口" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>

      {/* PBR Rule Modal */}
      <Modal
        open={ruleModalOpen}
        title={editingRule ? '编辑分流规则' : '新增出站分流规则'}
        onCancel={() => setRuleModalOpen(false)}
        onOk={() => void submitRule()}
        confirmLoading={saving}
      >
        <Form form={ruleForm} layout="vertical">
          <Row gutter={12}>
            <Col span={8}>
              <Form.Item name="Priority" label="优先级" rules={[{ required: true }]}>
                <InputNumber min={1} max={10000} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={16}>
              <Form.Item
                name="Name"
                label="规则名称"
                rules={[{ required: true, message: '请输入名称' }]}
              >
                <Input placeholder="如：AI 与 GitHub 走新加坡出口" />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="MatchType" label="匹配维度" rules={[{ required: true }]}>
            <Select
              options={[
                { label: '域名后缀（经内置 DNS 动态注入 nftables）', value: 'domain_suffix' },
                { label: 'GeoIP 国家代码（如 US, SG, CN）', value: 'geoip_country' },
                { label: '公网 CIDR 网段（严禁填私网段）', value: 'cidr' },
                { label: '默认兜底规则', value: 'default' },
              ]}
            />
          </Form.Item>
          {ruleMatchType !== 'default' && (
            <Form.Item
              name="MatchValuesText"
              label="匹配值（逗号或空格分隔）"
              rules={[{ required: true, message: '请输入至少一个匹配值' }]}
            >
              <Input
                placeholder={
                  ruleMatchType === 'domain_suffix'
                    ? 'openai.com, github.com'
                    : ruleMatchType === 'geoip_country'
                      ? 'US, SG'
                      : '1.1.1.0/24'
                }
              />
            </Form.Item>
          )}
          <Form.Item name="Action" label="路由动作" rules={[{ required: true }]}>
            <Select
              options={[
                { label: '导向指定命名出口', value: 'exit_profile' },
                { label: '当前接入网关直出', value: 'direct' },
                { label: '策略阻断', value: 'block' },
              ]}
            />
          </Form.Item>
          {ruleAction === 'exit_profile' && (
            <Form.Item
              name="ExitProfileID"
              label="目标命名出口"
              rules={[{ required: true, message: '请选择目标出口' }]}
            >
              <Select
                placeholder="选择已创建的命名出口"
                options={exits.map((e) => ({
                  label: `${e.Name} (${e.GatewayID} · 0x${e.FWMark.toString(16)})`,
                  value: e.ID,
                }))}
              />
            </Form.Item>
          )}
          <Form.Item name="Description" label="备注说明">
            <Input placeholder="可选：记录该分流规则的业务用途" />
          </Form.Item>
          <Form.Item name="Enabled" label="启用规则" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </Space>
  )
}
