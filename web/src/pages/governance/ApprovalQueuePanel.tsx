import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd'
import type { AccessRequest, AccessRequestPage } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

const statusMeta: Record<string, { label: string; color: string }> = {
  pending: { label: '待审批', color: 'processing' },
  approved: { label: '已批准', color: 'success' },
  rejected: { label: '已拒绝', color: 'error' },
  cancelled: { label: '已撤销', color: 'default' },
  expired: { label: '已超时', color: 'warning' },
}

export function ApprovalQueuePanel({
  onDecided,
  refreshKey = 0,
}: {
  onDecided?: () => Promise<void> | void
  refreshKey?: number
}) {
  const { request } = useSession()
  const { act, busy, error, clear } = useAction()
  const [status, setStatus] = useState<string>('pending')
  const [page, setPage] = useState(1)
  const [data, setData] = useState<AccessRequestPage>({
    Items: [],
    Total: 0,
    Page: 1,
    PageSize: 20,
  })
  const [loading, setLoading] = useState(false)
  const [notice, setNotice] = useState('')
  const [deciding, setDeciding] = useState<{ req: AccessRequest; approve: boolean } | null>(null)
  const [form] = Form.useForm<{ Comment?: string; OverrideDurationMinutes?: number }>()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const qs = new URLSearchParams({
        page: String(page),
        pageSize: '20',
        ...(status ? { status } : {}),
      })
      const res = (await (
        await request('access-requests?' + qs.toString(), 'GET')
      ).json()) as AccessRequestPage
      setData(res)
    } finally {
      setLoading(false)
    }
  }, [page, request, status])

  useEffect(() => {
    void load()
  }, [load, refreshKey])

  useEffect(() => {
    if (deciding) {
      form.resetFields()
      form.setFieldsValue({
        Comment: '',
        ...(deciding.approve ? { OverrideDurationMinutes: deciding.req.DurationMinutes } : {}),
      })
    }
  }, [deciding, form])

  const submitDecision = (values: { Comment?: string; OverrideDurationMinutes?: number }) =>
    void act(async () => {
      if (!deciding) return
      clear()
      setNotice('')
      await request(`access-requests/${encodeURIComponent(deciding.req.ID)}/decide`, 'POST', {
        Approve: deciding.approve,
        Comment: values.Comment || '',
        ...(deciding.approve && values.OverrideDurationMinutes
          ? { OverrideDurationMinutes: values.OverrideDurationMinutes }
          : {}),
      })
      setNotice(
        deciding.approve
          ? `已批准 ${deciding.req.RequesterUsername} 访问「${deciding.req.TargetName}」并发布网关策略。`
          : `已拒绝 ${deciding.req.RequesterUsername} 的权限申请。`,
      )
      setDeciding(null)
      await load()
      await onDecided?.()
    })

  return (
    <>
      {error && <Alert type="error" showIcon title={error} className="table-card-alert" />}
      {notice && <Alert type="success" showIcon title={notice} className="table-card-alert" />}
      <div className="table-toolbar">
        <Select
          style={{ width: 160 }}
          value={status}
          onChange={(v) => {
            setStatus(v)
            setPage(1)
          }}
          options={[
            { value: 'pending', label: '待审批' },
            { value: '', label: '全部状态' },
            { value: 'approved', label: '已批准' },
            { value: 'rejected', label: '已拒绝' },
            { value: 'cancelled', label: '已撤销' },
            { value: 'expired', label: '已超时' },
          ]}
        />
        <Button onClick={() => void load()} loading={loading}>
          刷新
        </Button>
      </div>

      <Table
        size="middle"
        rowKey="ID"
        loading={loading}
        scroll={{ x: 'max-content' }}
        dataSource={data.Items || []}
        pagination={{
          current: data.Page,
          pageSize: data.PageSize,
          total: data.Total,
          onChange: (p) => setPage(p),
        }}
        columns={[
          { title: '申请人', dataIndex: 'RequesterUsername', width: 130 },
          {
            title: '申请目标',
            render: (_, r) => (
              <Space size={4} wrap>
                {r.TargetKind === 'group' && <Tag color="purple">资源组</Tag>}
                <strong>{r.TargetName}</strong>
              </Space>
            ),
          },
          {
            title: '时长与理由',
            render: (_, r) => (
              <Space orientation="vertical" size={0}>
                <span>{r.DurationMinutes} 分钟</span>
                <Typography.Text type="secondary">{r.Reason}</Typography.Text>
              </Space>
            ),
          },
          {
            title: '状态',
            width: 90,
            render: (_, r) => {
              const meta = statusMeta[r.Status] || { label: r.Status, color: 'default' }
              return <Tag color={meta.color}>{meta.label}</Tag>
            },
          },
          {
            title: '提交 / 审批信息',
            render: (_, r) => (
              <Space orientation="vertical" size={0}>
                <Typography.Text type="secondary">
                  提交：{new Date(r.CreatedAt).toLocaleString()}
                </Typography.Text>
                {r.ReviewerUsername && (
                  <Typography.Text type="secondary">
                    审批人：{r.ReviewerUsername}
                    {r.ReviewComment ? `（${r.ReviewComment}）` : ''}
                  </Typography.Text>
                )}
                {r.GrantedExpiresAt && (
                  <Typography.Text type="secondary">
                    授权至：{new Date(r.GrantedExpiresAt).toLocaleString()}
                  </Typography.Text>
                )}
              </Space>
            ),
          },
          {
            title: '操作',
            width: 140,
            render: (_, r) =>
              r.Status === 'pending' ? (
                <Space size={4}>
                  <Button
                    type="link"
                    size="small"
                    onClick={() => {
                      clear()
                      setDeciding({ req: r, approve: true })
                    }}
                  >
                    批准
                  </Button>
                  <Button
                    type="link"
                    size="small"
                    danger
                    onClick={() => {
                      clear()
                      setDeciding({ req: r, approve: false })
                    }}
                  >
                    拒绝
                  </Button>
                </Space>
              ) : null,
          },
        ]}
      />

      <Modal
        open={Boolean(deciding)}
        title={
          deciding
            ? `${deciding.approve ? '批准' : '拒绝'}申请：${deciding.req.RequesterUsername} → ${deciding.req.TargetName}`
            : ''
        }
        okText={deciding?.approve ? '确认批准并发布策略' : '确认拒绝'}
        okButtonProps={deciding?.approve ? undefined : { danger: true }}
        cancelText="取消"
        onOk={form.submit}
        onCancel={() => setDeciding(null)}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={submitDecision}>
          {deciding?.approve && (
            <Form.Item
              name="OverrideDurationMinutes"
              label={`批准时长（分钟，上限 ${deciding.req.DurationMinutes}）`}
              rules={required}
            >
              <InputNumber min={15} max={deciding.req.DurationMinutes} style={{ width: '100%' }} />
            </Form.Item>
          )}
          <Form.Item name="Comment" label="审批意见（可选）">
            <Input.TextArea rows={3} maxLength={500} />
          </Form.Item>
        </Form>
      </Modal>
    </>
  )
}
