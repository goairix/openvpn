import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd'
import type { ApiRequest } from '@/api/client'
import type { AnomalyEvent, AnomalyPage } from '@/api/types'
import { useAction } from '@/shared/useAction'

const ruleLabels: Record<string, string> = {
  internal_scan: '内网横向/端口扫描',
  impossible_travel: '不可能旅行（异地跨国接入）',
  offhours_exfil: '非工作时段异常大流量',
}

const statusLabels: Record<string, { text: string; color: string }> = {
  open: { text: '待处置', color: 'error' },
  acknowledged: { text: '已确认跟进', color: 'warning' },
  resolved: { text: '已解决', color: 'success' },
  false_positive: { text: '误报忽略', color: 'default' },
}

const severityColors: Record<string, string> = {
  critical: 'red',
  high: 'volcano',
  medium: 'orange',
}

type ResolveValues = {
  Status: 'acknowledged' | 'resolved' | 'false_positive'
  Comment: string
  Unisolate: boolean
}

export function AnomaliesPanel({
  send,
  onPolicyChanged,
  refreshKey = 0,
}: {
  send: ApiRequest
  onPolicyChanged?: () => Promise<void>
  refreshKey?: number
}) {
  const [statusFilter, setStatusFilter] = useState('')
  const [ruleFilter, setRuleFilter] = useState('')
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(false)
  const [data, setData] = useState<AnomalyPage>({ Items: [], Total: 0, Page: 1, PageSize: 30 })
  const [resolving, setResolving] = useState<AnomalyEvent>()
  const [form] = Form.useForm<ResolveValues>()
  const { act, busy, error, notice } = useAction()

  const fetchAnomalies = useCallback(
    async (p = page) => {
      setLoading(true)
      try {
        const params = new URLSearchParams()
        if (statusFilter) params.set('status', statusFilter)
        if (ruleFilter) params.set('ruleKind', ruleFilter)
        params.set('page', String(p))
        params.set('pageSize', '30')
        const res: AnomalyPage = await (await send('anomalies?' + params.toString())).json()
        setData(res)
      } finally {
        setLoading(false)
      }
    },
    [page, ruleFilter, send, statusFilter],
  )

  const load = useCallback(
    (p = page) => void act(() => fetchAnomalies(p)),
    [act, fetchAnomalies, page],
  )

  useEffect(() => {
    load(page)
  }, [load, page, refreshKey])

  useEffect(() => {
    if (resolving) {
      form.resetFields()
      form.setFieldsValue({
        Status: 'resolved',
        Comment: '',
        Unisolate: Boolean(resolving.AutoIsolated),
      })
    }
  }, [form, resolving])

  const openResolve = (ev: AnomalyEvent) => {
    setResolving(ev)
  }

  const submitResolve = (values: ResolveValues) => {
    if (!resolving) return
    void act(async () => {
      await send('anomalies/' + encodeURIComponent(resolving.ID) + '/resolve', 'POST', {
        Status: values.Status,
        Comment: values.Comment || '',
        Unisolate: Boolean(values.Unisolate),
      })
      setResolving(undefined)
      await fetchAnomalies(page)
      if (values.Unisolate) {
        await onPolicyChanged?.().catch(() => {})
      }
    }, '异常记录已更新')
  }

  return (
    <Card
      className="table-card"
      title="安全异常事件与自动隔离处置"
      extra={
        <Button onClick={() => load(page)} loading={loading || busy}>
          刷新
        </Button>
      }
    >
      {error && <Alert type="error" showIcon title={error} className="table-card-alert" />}
      {notice && <Alert type="success" showIcon title={notice} className="table-card-alert" />}
      <div className="table-toolbar">
        <Select
          style={{ width: 150 }}
          value={statusFilter}
          onChange={(v) => {
            setStatusFilter(v)
            setPage(1)
          }}
          options={[
            { value: '', label: '全部状态' },
            { value: 'open', label: '待处置' },
            { value: 'acknowledged', label: '已确认跟进' },
            { value: 'resolved', label: '已解决' },
            { value: 'false_positive', label: '误报忽略' },
          ]}
        />
        <Select
          style={{ width: 210 }}
          value={ruleFilter}
          onChange={(v) => {
            setRuleFilter(v)
            setPage(1)
          }}
          options={[
            { value: '', label: '全部规则' },
            { value: 'internal_scan', label: ruleLabels.internal_scan },
            { value: 'impossible_travel', label: ruleLabels.impossible_travel },
            { value: 'offhours_exfil', label: ruleLabels.offhours_exfil },
          ]}
        />
      </div>
      <Table<AnomalyEvent>
        size="middle"
        rowKey="ID"
        loading={loading || busy}
        scroll={{ x: 'max-content' }}
        dataSource={data.Items || []}
        pagination={{
          current: page,
          pageSize: 30,
          total: data.Total,
          onChange: (p) => setPage(p),
        }}
        columns={[
          {
            title: '检测时间',
            dataIndex: 'DetectedAt',
            width: 170,
            render: (v: string) => (v ? new Date(v).toLocaleString() : '—'),
          },
          {
            title: '级别 / 规则',
            render: (_, r) => (
              <Space size={4} wrap>
                <Tag color={severityColors[r.Severity] || 'default'}>{r.Severity}</Tag>
                <span>{ruleLabels[r.RuleKind] || r.RuleKind}</span>
              </Space>
            ),
          },
          {
            title: '用户 / 设备',
            render: (_, r) => (
              <div>
                <strong>{r.Username || r.UserID}</strong>
                {r.DeviceName && (
                  <Typography.Text type="secondary" style={{ marginLeft: 6 }}>
                    {r.DeviceName}
                  </Typography.Text>
                )}
                {r.TunnelIP && (
                  <div>
                    <Typography.Text code>{r.TunnelIP}</Typography.Text>
                  </div>
                )}
              </div>
            ),
          },
          {
            title: '摘要',
            dataIndex: 'Summary',
            render: (v: string, r) => (
              <div>
                <div>{v}</div>
                {r.AutoIsolated && <Tag color="magenta">已自动隔离</Tag>}
                {r.ResolveComment && (
                  <div>
                    <Typography.Text type="secondary">处置说明：{r.ResolveComment}</Typography.Text>
                  </div>
                )}
              </div>
            ),
          },
          {
            title: '状态',
            dataIndex: 'Status',
            width: 110,
            render: (v: string) => {
              const s = statusLabels[v] || { text: v, color: 'default' }
              return <Tag color={s.color}>{s.text}</Tag>
            },
          },
          {
            title: '操作',
            width: 100,
            render: (_, r) => (
              <Button type="link" size="small" onClick={() => openResolve(r)}>
                处置
              </Button>
            ),
          },
        ]}
      />
      <Modal
        open={Boolean(resolving)}
        title="处置安全异常事件"
        okText="提交处置"
        cancelText="取消"
        onCancel={() => setResolving(undefined)}
        onOk={form.submit}
        confirmLoading={busy}
        destroyOnHidden
      >
        {resolving && (
          <Space orientation="vertical" style={{ width: '100%' }}>
            <Alert type="warning" showIcon title={resolving.Summary} />
            <Form form={form} layout="vertical" onFinish={submitResolve}>
              <Form.Item name="Status" label="处置结论" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'acknowledged', label: '已确认跟进（保留观察）' },
                    { value: 'resolved', label: '已解决' },
                    { value: 'false_positive', label: '误报忽略' },
                  ]}
                />
              </Form.Item>
              <Form.Item name="Comment" label="处置备注（可选）">
                <Input.TextArea rows={3} maxLength={512} placeholder="记录核查过程与处理结果" />
              </Form.Item>
              {resolving.AutoIsolated && (
                <Form.Item name="Unisolate" valuePropName="checked">
                  <Checkbox>同步重新发布策略以解除该设备的网关隔离状态</Checkbox>
                </Form.Item>
              )}
            </Form>
          </Space>
        )}
      </Modal>
    </Card>
  )
}
