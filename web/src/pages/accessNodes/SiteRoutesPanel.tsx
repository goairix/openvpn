import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd'
import type { ApiRequest } from '@/api/client'
import type { PortRule, SiteRoute } from '@/api/types'
import { useAdminData } from '@/layout/useAdminState'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

type DraftValues = {
  ID?: string
  Name: string
  SourceSiteID: string
  DestSiteID: string
  PortsText?: string
  Bidirectional: boolean
  Enabled: boolean
  Description?: string
}

function parsePortLines(raw?: string): PortRule[] {
  const out: PortRule[] = []
  for (const line of String(raw || '')
    .split(/[\n;]+/)
    .map((s) => s.trim())
    .filter(Boolean)) {
    const [proto, spec] = line.split(':').map((s) => s.trim())
    const p = (proto || '').toLowerCase()
    if ((p !== 'tcp' && p !== 'udp') || !spec) {
      throw new Error(`无效端口规则 "${line}"，格式如 tcp:5432 或 udp:53`)
    }
    for (const part of spec
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)) {
      const [a, b] = part.split('-').map((s) => Number(s.trim()))
      const from = a
      const to = b || a
      if (!Number.isInteger(from) || !Number.isInteger(to) || from < 1 || to > 65535 || from > to) {
        throw new Error(`无效端口范围 "${line}"`)
      }
      out.push({ Protocol: p, From: from, To: to })
    }
  }
  return out
}

const formatPort = (r: PortRule) =>
  r.From === r.To ? `${r.Protocol}:${r.From}` : `${r.Protocol}:${r.From}-${r.To}`

export function SiteRoutesPanel({ send }: { send: ApiRequest }) {
  const { data, refresh: refreshAdmin } = useAdminData()
  const [routes, setRoutes] = useState<SiteRoute[]>([])
  const [editing, setEditing] = useState<DraftValues>()
  const [form] = Form.useForm<DraftValues>()
  const { act, busy, error, notice, clear } = useAction()

  const siteNames = data?.Data?.SiteNames || {}
  const siteOptions = Object.entries(siteNames).map(([value, label]) => ({ value, label }))

  const fetchRoutes = useCallback(async () => {
    const res: { Routes?: SiteRoute[] } = await (await send('site-routes')).json()
    setRoutes(res.Routes || [])
  }, [send])

  const load = useCallback(() => void act(fetchRoutes), [act, fetchRoutes])

  useEffect(() => {
    load()
  }, [load])

  useEffect(() => {
    if (editing) {
      form.resetFields()
      form.setFieldsValue(editing)
    }
  }, [editing, form])

  const openEditor = (item?: SiteRoute) => {
    clear()
    const draft: DraftValues = item
      ? {
          ID: item.ID,
          Name: item.Name,
          SourceSiteID: item.SourceSiteID,
          DestSiteID: item.DestSiteID,
          PortsText: (item.Ports || []).map(formatPort).join('\n'),
          Bidirectional: Boolean(item.Bidirectional),
          Enabled: Boolean(item.Enabled),
          Description: item.Description || '',
        }
      : {
          Name: '',
          SourceSiteID: '',
          DestSiteID: '',
          PortsText: '',
          Bidirectional: false,
          Enabled: true,
          Description: '',
        }
    setEditing(draft)
  }

  const saveRoute = (values: DraftValues) =>
    void act(async () => {
      const ports = parsePortLines(values.PortsText)
      const payload = {
        ID: editing?.ID || '',
        Name: values.Name,
        SourceSiteID: values.SourceSiteID,
        DestSiteID: values.DestSiteID,
        Ports: ports,
        Bidirectional: Boolean(values.Bidirectional),
        Enabled: Boolean(values.Enabled),
        Description: values.Description || '',
      }
      await send(
        editing?.ID ? `site-routes/${encodeURIComponent(editing.ID)}` : 'site-routes',
        editing?.ID ? 'PUT' : 'POST',
        payload,
      )
      setEditing(undefined)
      await fetchRoutes()
      await refreshAdmin().catch(() => {})
    }, '站点互联策略已保存并发布至网关。')

  return (
    <Card
      className="table-card"
      title="受控站点互联策略（Site-to-Site）"
      extra={
        <Space>
          <Button onClick={load} loading={busy}>
            刷新
          </Button>
          <Button type="primary" onClick={() => openEditor()} disabled={siteOptions.length < 2}>
            新增互联策略
          </Button>
        </Space>
      }
    >
      <div className="table-toolbar">
        <Typography.Text type="secondary">
          默认情况下各接入节点之间严格隔离禁止互访；仅此处显式声明且两端节点均处于活跃状态的互联规则会由网关
          nftables 放行。
        </Typography.Text>
      </div>
      {error && <Alert type="error" showIcon title={error} style={{ margin: '0 24px 16px' }} />}
      {notice && <Alert type="success" showIcon title={notice} style={{ margin: '0 24px 16px' }} />}
      <Table<SiteRoute>
        rowKey="ID"
        size="middle"
        loading={busy}
        pagination={false}
        dataSource={routes}
        scroll={{ x: 860 }}
        columns={[
          {
            title: '策略名称',
            dataIndex: 'Name',
            render: (v: string, r) => (
              <Space orientation="vertical" size={0}>
                <strong>{v}</strong>
                {r.Description && (
                  <Typography.Text type="secondary">{r.Description}</Typography.Text>
                )}
              </Space>
            ),
          },
          {
            title: '互联方向',
            render: (_, r) => (
              <Space size={6}>
                <Tag color="blue">{siteNames[r.SourceSiteID] || r.SourceSiteID}</Tag>
                <span>{r.Bidirectional ? '⇄' : '→'}</span>
                <Tag color="purple">{siteNames[r.DestSiteID] || r.DestSiteID}</Tag>
              </Space>
            ),
          },
          {
            title: '允许协议端口',
            render: (_, r) =>
              r.Ports?.length ? (
                <Space size={4} wrap>
                  {r.Ports.map((p) => (
                    <Tag color="geekblue" key={formatPort(p)}>
                      {formatPort(p)}
                    </Tag>
                  ))}
                </Space>
              ) : (
                <Typography.Text type="secondary">全部 L3/L4</Typography.Text>
              ),
          },
          {
            title: '状态',
            width: 90,
            render: (_, r) => (
              <Tag color={r.Enabled ? 'green' : 'default'}>{r.Enabled ? '已启用' : '已停用'}</Tag>
            ),
          },
          {
            title: '操作',
            width: 140,
            render: (_, r) => (
              <Space size={4}>
                <Button type="link" size="small" onClick={() => openEditor(r)}>
                  编辑
                </Button>
                <Popconfirm
                  title="删除此站点互联策略？"
                  onConfirm={() =>
                    void act(async () => {
                      await send(`site-routes/${encodeURIComponent(r.ID)}`, 'DELETE')
                      await fetchRoutes()
                      await refreshAdmin().catch(() => {})
                    }, '已删除站点互联策略并更新网关规则。')
                  }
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

      <Modal
        open={Boolean(editing)}
        title={editing?.ID ? '编辑站点互联策略' : '新增站点互联策略'}
        okText="保存并发布"
        cancelText="取消"
        onCancel={() => setEditing(undefined)}
        onOk={form.submit}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={saveRoute}>
          <Form.Item name="Name" label="策略名称" rules={required}>
            <Input placeholder="例如：北京办公网 -> 上海机房数据库" maxLength={80} />
          </Form.Item>
          <Form.Item name="SourceSiteID" label="源接入节点" rules={required}>
            <Select options={siteOptions} placeholder="选择源节点" />
          </Form.Item>
          <Form.Item name="DestSiteID" label="目标接入节点" rules={required}>
            <Select options={siteOptions} placeholder="选择目标节点" />
          </Form.Item>
          <Form.Item
            name="PortsText"
            label="允许端口与协议（可选）"
            extra="留空表示允许两站内网全部协议端口；填写格式如 tcp:5432、tcp:80,443 或 udp:53（每行一条）。"
          >
            <Input.TextArea rows={2} placeholder={'tcp:5432\ntcp:443'} />
          </Form.Item>
          <Form.Item name="Bidirectional" label="双向互通" valuePropName="checked">
            <Switch checkedChildren="双向 ⇄" unCheckedChildren="单向 →" />
          </Form.Item>
          <Form.Item name="Enabled" label="启用策略" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item name="Description" label="备注（可选）">
            <Input maxLength={256} />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  )
}
