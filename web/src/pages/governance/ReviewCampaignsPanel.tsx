import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Drawer,
  Form,
  Input,
  Modal,
  Popconfirm,
  Progress,
  Radio,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd'
import type {
  AdminState,
  ReviewCampaign,
  ReviewCampaignDetail,
  ReviewDecision,
  ReviewItem,
  ReviewScopeKind,
} from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'
import { resourceOptions } from '@/pages/resources/resourceOptions'

const statusTags: Record<string, { label: string; color: string }> = {
  open: { label: '进行中', color: 'processing' },
  completed: { label: '已完成', color: 'success' },
  cancelled: { label: '已取消', color: 'default' },
}

const decisionTags: Record<string, { label: string; color: string }> = {
  pending: { label: '待复核', color: 'processing' },
  keep: { label: '已保留', color: 'success' },
  revoke: { label: '已撤销', color: 'error' },
  set_ttl: { label: '已设期限', color: 'blue' },
}

export function ReviewCampaignsPanel({
  data,
  openCreate,
  onCloseCreate,
  onPolicyChanged,
  refreshKey = 0,
}: {
  data?: AdminState['Data']
  openCreate: boolean
  onCloseCreate: () => void
  onPolicyChanged?: () => Promise<void> | void
  refreshKey?: number
}) {
  const { request } = useSession()
  const { act, busy, error, clear } = useAction()
  const [campaigns, setCampaigns] = useState<ReviewCampaign[]>([])
  const [loading, setLoading] = useState(false)
  const [detail, setDetail] = useState<ReviewCampaignDetail | null>(null)
  const [deciding, setDeciding] = useState<ReviewItem | null>(null)
  const [notice, setNotice] = useState('')
  const [createForm] = Form.useForm<{
    Name: string
    ScopeKind: ReviewScopeKind
    ScopeID?: string
    DueAt: string
    AutoRevokeOnOverdue?: boolean
  }>()
  const [decideForm] = Form.useForm<{
    Decision: Exclude<ReviewDecision, 'pending'>
    NewExpiresAt?: string
    Comment?: string
  }>()
  const scopeKind = Form.useWatch<ReviewScopeKind>('ScopeKind', createForm) || 'all_permanent'
  const decision = Form.useWatch('Decision', decideForm)

  const loadList = useCallback(async () => {
    setLoading(true)
    try {
      const res = (await (await request('reviews/campaigns', 'GET')).json()) as {
        Campaigns: ReviewCampaign[]
      }
      setCampaigns(res.Campaigns || [])
    } finally {
      setLoading(false)
    }
  }, [request])

  const loadDetail = useCallback(
    async (id: string) => {
      const res = (await (
        await request('reviews/campaigns/' + encodeURIComponent(id), 'GET')
      ).json()) as ReviewCampaignDetail
      setDetail(res)
    },
    [request],
  )

  useEffect(() => {
    void loadList()
  }, [loadList, refreshKey])

  useEffect(() => {
    if (deciding) {
      decideForm.resetFields()
      decideForm.setFieldsValue({ Decision: 'keep', Comment: '' })
    }
  }, [decideForm, deciding])

  const groupOptions = Object.values(data?.ResourceGroups || {}).map((g) => ({
    value: g.ID,
    label: g.Name,
  }))
  const deptOptions = Object.entries(data?.DepartmentNames || {}).map(([value, label]) => ({
    value,
    label: label || value,
  }))

  const submitCreate = (values: {
    Name: string
    ScopeKind: ReviewScopeKind
    ScopeID?: string
    DueAt: string
    AutoRevokeOnOverdue?: boolean
  }) =>
    void act(async () => {
      clear()
      const parsed = new Date(values.DueAt)
      if (Number.isNaN(parsed.getTime())) throw new Error('请选择有效的截止时间')
      const created = (await (
        await request('reviews/campaigns', 'POST', {
          Name: values.Name,
          ScopeKind: values.ScopeKind,
          ScopeID: values.ScopeID || '',
          DueAt: parsed.toISOString(),
          AutoRevokeOnOverdue: Boolean(values.AutoRevokeOnOverdue),
        })
      ).json()) as ReviewCampaignDetail
      onCloseCreate()
      createForm.resetFields()
      setNotice(`已启动复核活动「${created.Campaign.Name}」（共 ${created.Items.length} 条待复核）`)
      await loadList()
      setDetail(created)
    })

  const submitDecide = (values: {
    Decision: Exclude<ReviewDecision, 'pending'>
    NewExpiresAt?: string
    Comment?: string
  }) =>
    void act(async () => {
      if (!deciding || !detail) return
      clear()
      let expISO: string | undefined
      if (values.Decision === 'set_ttl') {
        const d = values.NewExpiresAt ? new Date(values.NewExpiresAt) : null
        if (!d || Number.isNaN(d.getTime())) throw new Error('请选择有效到期时间')
        expISO = d.toISOString()
      }
      await request(`reviews/items/${encodeURIComponent(deciding.ID)}/decide`, 'POST', {
        Decision: values.Decision,
        ...(expISO ? { NewExpiresAt: expISO } : {}),
        Comment: values.Comment || '',
      })
      setDeciding(null)
      setNotice('复核决策已生效')
      await loadDetail(detail.Campaign.ID)
      await loadList()
      if (values.Decision !== 'keep') await onPolicyChanged?.()
    })

  const exportReport = (campaignID: string, format: 'csv' | 'json') =>
    void act(async () => {
      const res = await request(
        `reviews/campaigns/${encodeURIComponent(campaignID)}/export?format=${format}`,
        'GET',
      )
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `access-review-${campaignID}.${format}`
      a.click()
      URL.revokeObjectURL(url)
    })

  return (
    <>
      {error && <Alert type="error" showIcon title={error} className="table-card-alert" />}
      {notice && <Alert type="success" showIcon title={notice} className="table-card-alert" />}

      <Table
        size="middle"
        rowKey="ID"
        loading={loading}
        scroll={{ x: 'max-content' }}
        dataSource={campaigns}
        pagination={false}
        columns={[
          { title: '复核活动', dataIndex: 'Name' },
          {
            title: '状态',
            width: 90,
            render: (_, c) => {
              const m = statusTags[c.Status] || { label: c.Status, color: 'default' }
              return <Tag color={m.color}>{m.label}</Tag>
            },
          },
          {
            title: '进度',
            width: 200,
            render: (_, c) => {
              const done = c.TotalItems - c.PendingItems
              const pct = c.TotalItems > 0 ? Math.round((done / c.TotalItems) * 100) : 100
              return (
                <Space orientation="vertical" size={0} style={{ width: '100%' }}>
                  <Progress percent={pct} size="small" />
                  <Typography.Text type="secondary">
                    已审 {done}/{c.TotalItems}（保留 {c.KeptItems} / 撤销 {c.RevokedItems} / 设期限{' '}
                    {c.SetTTLItems}）
                  </Typography.Text>
                </Space>
              )
            },
          },
          {
            title: '截止时间',
            width: 190,
            render: (_, c) => (
              <Space orientation="vertical" size={0}>
                <span>{new Date(c.DueAt).toLocaleString()}</span>
                {c.AutoRevokeOnOverdue && <Tag color="orange">逾期自动撤权</Tag>}
              </Space>
            ),
          },
          {
            title: '操作',
            width: 220,
            render: (_, c) => (
              <Space size={4} wrap>
                <Button type="link" size="small" onClick={() => void loadDetail(c.ID)}>
                  查看明细
                </Button>
                <Button type="link" size="small" onClick={() => exportReport(c.ID, 'csv')}>
                  导出 CSV
                </Button>
                {c.Status === 'open' && (
                  <Popconfirm
                    title="取消此复核活动？（已应用的撤权不会回滚）"
                    onConfirm={() =>
                      act(async () => {
                        await request(
                          `reviews/campaigns/${encodeURIComponent(c.ID)}/cancel`,
                          'POST',
                        )
                        await loadList()
                      })
                    }
                  >
                    <Button type="link" size="small" danger disabled={busy}>
                      取消
                    </Button>
                  </Popconfirm>
                )}
              </Space>
            ),
          },
        ]}
      />

      <Modal
        open={openCreate}
        title="发起定期权限复核活动"
        okText="创建并快照授权"
        cancelText="取消"
        onOk={createForm.submit}
        onCancel={onCloseCreate}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form
          form={createForm}
          layout="vertical"
          initialValues={{ ScopeKind: 'all_permanent', AutoRevokeOnOverdue: false }}
          onFinish={submitCreate}
        >
          <Form.Item name="Name" label="活动名称" rules={required}>
            <Input placeholder="例如：2026 Q4 生产权限合规复核" maxLength={80} />
          </Form.Item>
          <Form.Item name="ScopeKind" label="复核范围">
            <Select
              options={[
                { value: 'all_permanent', label: '全部永久或超 30 天长期授权（推荐）' },
                { value: 'all', label: '全部当前有效授权' },
                { value: 'resource', label: '指定单个资源' },
                { value: 'group', label: '指定资源组' },
                { value: 'department', label: '指定部门' },
              ]}
              onChange={() => createForm.setFieldValue('ScopeID', undefined)}
            />
          </Form.Item>
          {scopeKind === 'resource' && (
            <Form.Item name="ScopeID" label="目标资源" rules={required}>
              <Select showSearch={{ optionFilterProp: 'label' }} options={resourceOptions(data)} />
            </Form.Item>
          )}
          {scopeKind === 'group' && (
            <Form.Item name="ScopeID" label="目标资源组" rules={required}>
              <Select showSearch={{ optionFilterProp: 'label' }} options={groupOptions} />
            </Form.Item>
          )}
          {scopeKind === 'department' && (
            <Form.Item name="ScopeID" label="目标部门" rules={required}>
              <Select showSearch={{ optionFilterProp: 'label' }} options={deptOptions} />
            </Form.Item>
          )}
          <Form.Item name="DueAt" label="复核截止时间" rules={required}>
            <Input type="datetime-local" />
          </Form.Item>
          <Form.Item
            name="AutoRevokeOnOverdue"
            label="逾期未审自动撤权"
            valuePropName="checked"
            extra="默认关闭（仅发告警）；开启后超过截止时间仍待复核的条目将被系统自动撤权。"
          >
            <Switch />
          </Form.Item>
        </Form>
      </Modal>

      <Drawer
        open={Boolean(detail)}
        width={820}
        title={detail ? `复核明细：${detail.Campaign.Name}` : ''}
        onClose={() => setDetail(null)}
        extra={
          detail && (
            <Space>
              <Button size="small" onClick={() => exportReport(detail.Campaign.ID, 'csv')}>
                导出 CSV
              </Button>
              <Button size="small" onClick={() => exportReport(detail.Campaign.ID, 'json')}>
                导出 JSON
              </Button>
            </Space>
          )
        }
      >
        {detail && (
          <Table
            size="small"
            rowKey="ID"
            pagination={{ pageSize: 20 }}
            dataSource={detail.Items}
            columns={[
              { title: '授权对象', dataIndex: 'SubjectName' },
              {
                title: '目标资源 / 组',
                render: (_, r) => (
                  <Space size={4}>
                    {r.TargetKind === 'group' && <Tag color="purple">资源组</Tag>}
                    <span>{r.TargetName}</span>
                  </Space>
                ),
              },
              {
                title: '原有效期',
                render: (_, r) =>
                  r.OriginalExpiresAt ? new Date(r.OriginalExpiresAt).toLocaleString() : '永久',
              },
              {
                title: '决策',
                width: 90,
                render: (_, r) => {
                  const m = decisionTags[r.Decision] || { label: r.Decision, color: 'default' }
                  return <Tag color={m.color}>{m.label}</Tag>
                },
              },
              {
                title: '复核人与意见',
                render: (_, r) =>
                  r.DecidedBy ? (
                    <span>
                      {r.DecidedBy}
                      {r.Comment ? `：${r.Comment}` : ''}
                    </span>
                  ) : (
                    '—'
                  ),
              },
              {
                title: '操作',
                width: 90,
                render: (_, r) =>
                  detail.Campaign.Status === 'open' && r.Decision === 'pending' ? (
                    <Button
                      type="link"
                      size="small"
                      onClick={() => {
                        clear()
                        setDeciding(r)
                      }}
                    >
                      复核
                    </Button>
                  ) : null,
              },
            ]}
          />
        )}
      </Drawer>

      <Modal
        open={Boolean(deciding)}
        title={deciding ? `提交复核：${deciding.SubjectName} → ${deciding.TargetName}` : ''}
        okText="确认提交"
        cancelText="取消"
        onOk={decideForm.submit}
        onCancel={() => setDeciding(null)}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={decideForm} layout="vertical" onFinish={submitDecide}>
          <Form.Item name="Decision" label="复核结论" rules={required}>
            <Radio.Group
              options={[
                { value: 'keep', label: '保留授权' },
                { value: 'set_ttl', label: '收敛为限时授权' },
                { value: 'revoke', label: '立即撤销' },
              ]}
            />
          </Form.Item>
          {decision === 'set_ttl' && (
            <Form.Item name="NewExpiresAt" label="新到期时间" rules={required}>
              <Input type="datetime-local" />
            </Form.Item>
          )}
          <Form.Item name="Comment" label="复核意见（可选）">
            <Input.TextArea rows={3} maxLength={500} />
          </Form.Item>
        </Form>
      </Modal>
    </>
  )
}
