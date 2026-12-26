import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Empty,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Space,
  Table,
  Tabs,
  Tag,
  Typography,
} from 'antd'
import type { AccessRequest, AccessRequestPage, RequestableItem } from '@/api/types'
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

export function AccessRequestPanel({
  cardClassName,
  refreshKey = 0,
  onChanged,
}: {
  cardClassName?: string
  refreshKey?: number
  onChanged?: () => void | Promise<void>
}) {
  const { request, refresh: refreshSession } = useSession()
  const { act, busy, error, clear } = useAction()
  const [notice, setNotice] = useState('')
  const [catalog, setCatalog] = useState<RequestableItem[]>([])
  const [hasOwned, setHasOwned] = useState(false)
  const [mine, setMine] = useState<AccessRequest[]>([])
  const [approvals, setApprovals] = useState<AccessRequest[]>([])
  const [applyTarget, setApplyTarget] = useState<RequestableItem | null>(null)
  const [deciding, setDeciding] = useState<{ req: AccessRequest; approve: boolean } | null>(null)
  const [form] = Form.useForm<{ DurationMinutes: number; Reason: string }>()
  const [decideForm] = Form.useForm<{ Comment?: string; OverrideDurationMinutes?: number }>()

  const loadAll = useCallback(async () => {
    try {
      const [catRes, mineRes] = await Promise.all([
        request('me/requestable', 'GET').then(
          (r) => r.json() as Promise<{ Items: RequestableItem[]; HasOwnedTargets: boolean }>,
        ),
        request('me/access-requests?page=1&pageSize=30', 'GET').then(
          (r) => r.json() as Promise<AccessRequestPage>,
        ),
      ])
      setCatalog(catRes.Items || [])
      setHasOwned(Boolean(catRes.HasOwnedTargets))
      setMine(mineRes.Items || [])
      if (catRes.HasOwnedTargets) {
        const appRes = (await (
          await request('me/approvals?page=1&pageSize=30', 'GET')
        ).json()) as AccessRequestPage
        setApprovals(appRes.Items || [])
      }
    } catch {
      // ignore initial read errors in portal
    }
  }, [request])

  useEffect(() => {
    void loadAll()
  }, [loadAll, refreshKey])

  useEffect(() => {
    if (applyTarget) {
      form.resetFields()
      form.setFieldsValue({
        DurationMinutes: Math.min(120, applyTarget.MaxGrantTTLHours * 60),
        Reason: '',
      })
    }
  }, [applyTarget, form])

  useEffect(() => {
    if (deciding) {
      decideForm.resetFields()
      decideForm.setFieldsValue({
        Comment: '',
        ...(deciding.approve ? { OverrideDurationMinutes: deciding.req.DurationMinutes } : {}),
      })
    }
  }, [decideForm, deciding])

  if (!catalog.length && !mine.length && !hasOwned) {
    return null
  }

  const submitRequest = (values: { DurationMinutes: number; Reason: string }) =>
    void act(async () => {
      if (!applyTarget) return
      clear()
      setNotice('')
      await request('me/access-requests', 'POST', {
        TargetKind: applyTarget.TargetKind,
        TargetID: applyTarget.TargetID,
        DurationMinutes: values.DurationMinutes,
        Reason: values.Reason,
      })
      setApplyTarget(null)
      setNotice(`已提交「${applyTarget.Name}」的临时权限申请，请等待审批。`)
      await loadAll()
    })

  const submitDecision = (values: { Comment?: string; OverrideDurationMinutes?: number }) =>
    void act(async () => {
      if (!deciding) return
      clear()
      setNotice('')
      await request(`me/approvals/${encodeURIComponent(deciding.req.ID)}/decide`, 'POST', {
        Approve: deciding.approve,
        Comment: values.Comment || '',
        ...(deciding.approve && values.OverrideDurationMinutes
          ? { OverrideDurationMinutes: values.OverrideDurationMinutes }
          : {}),
      })
      setNotice(
        deciding.approve
          ? `已批准 ${deciding.req.RequesterUsername} 访问「${deciding.req.TargetName}」并下发网关策略。`
          : `已拒绝 ${deciding.req.RequesterUsername} 的申请。`,
      )
      setDeciding(null)
      await loadAll()
      await refreshSession(true).catch(() => {})
      await onChanged?.()
    })

  const pendingApprovalsCount = approvals.filter((a) => a.Status === 'pending').length

  const tabItems = [
    {
      key: 'catalog',
      label: `可申请权限（${catalog.length}）`,
      children: catalog.length ? (
        <Table
          size="small"
          pagination={false}
          rowKey={(r) => `${r.TargetKind}:${r.TargetID}`}
          dataSource={catalog}
          columns={[
            {
              title: '名称',
              render: (_, item) => (
                <Space orientation="vertical" size={2}>
                  <Space size={6} wrap>
                    {item.TargetKind === 'group' && <Tag color="purple">资源组</Tag>}
                    <strong>{item.Name}</strong>
                    {item.RequireStepUp && <Tag color="volcano">需重认证</Tag>}
                    {item.AlreadyAuthorized && <Tag color="green">已授权</Tag>}
                  </Space>
                  {item.Description && (
                    <Typography.Text type="secondary">{item.Description}</Typography.Text>
                  )}
                </Space>
              ),
            },
            {
              title: '单次上限',
              width: 110,
              render: (_, item) => `${item.MaxGrantTTLHours} 小时`,
            },
            {
              title: '操作',
              width: 100,
              render: (_, item) => (
                <Button
                  type="link"
                  size="small"
                  onClick={() => {
                    clear()
                    setApplyTarget(item)
                  }}
                >
                  申请访问
                </Button>
              ),
            },
          ]}
        />
      ) : (
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="当前无可自助申请的资源" />
      ),
    },
    {
      key: 'mine',
      label: `我的申请（${mine.length}）`,
      children: (
        <Table
          size="small"
          pagination={false}
          rowKey="ID"
          dataSource={mine}
          locale={{ emptyText: '暂无申请记录' }}
          columns={[
            { title: '目标', dataIndex: 'TargetName' },
            {
              title: '申请时长',
              width: 110,
              render: (_, r) => `${r.DurationMinutes} 分钟`,
            },
            {
              title: '状态',
              width: 100,
              render: (_, r) => {
                const meta = statusMeta[r.Status] || { label: r.Status, color: 'default' }
                return <Tag color={meta.color}>{meta.label}</Tag>
              },
            },
            {
              title: '时间 / 备注',
              render: (_, r) => (
                <Space orientation="vertical" size={0}>
                  <Typography.Text type="secondary">
                    提交：{new Date(r.CreatedAt).toLocaleString()}
                  </Typography.Text>
                  {r.GrantedExpiresAt && (
                    <Typography.Text type="secondary">
                      授权至：{new Date(r.GrantedExpiresAt).toLocaleString()}
                    </Typography.Text>
                  )}
                  {r.ReviewComment && <Typography.Text>意见：{r.ReviewComment}</Typography.Text>}
                </Space>
              ),
            },
            {
              title: '操作',
              width: 80,
              render: (_, r) =>
                r.Status === 'pending' ? (
                  <Popconfirm
                    title="撤销此申请？"
                    onConfirm={() =>
                      act(async () => {
                        await request(
                          `me/access-requests/${encodeURIComponent(r.ID)}/cancel`,
                          'POST',
                        )
                        setNotice('已撤销申请')
                        await loadAll()
                      })
                    }
                  >
                    <Button type="link" size="small" danger disabled={busy}>
                      撤销
                    </Button>
                  </Popconfirm>
                ) : null,
            },
          ]}
        />
      ),
    },
  ]

  if (hasOwned) {
    tabItems.push({
      key: 'approvals',
      label: `待我审批${pendingApprovalsCount > 0 ? `（${pendingApprovalsCount}）` : ''}`,
      children: (
        <Table
          size="small"
          pagination={false}
          rowKey="ID"
          dataSource={approvals}
          locale={{ emptyText: '暂无名下资源审批单' }}
          columns={[
            { title: '申请人', dataIndex: 'RequesterUsername', width: 120 },
            { title: '目标', dataIndex: 'TargetName', width: 150 },
            {
              title: '申请时长与理由',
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
              title: '操作',
              width: 130,
              render: (_, r) =>
                r.Status === 'pending' ? (
                  <Space size={4}>
                    <Button
                      type="link"
                      size="small"
                      onClick={() => {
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
      ),
    })
  }

  return (
    <Card className={cardClassName || 'portal-card'} title="临时权限自助申请（JIT）">
      {notice && <Alert type="success" showIcon title={notice} style={{ marginBottom: 12 }} />}
      {error && <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} />}
      <Tabs items={tabItems} />

      <Modal
        open={Boolean(applyTarget)}
        title={applyTarget ? `申请临时访问：${applyTarget.Name}` : '申请权限'}
        okText="提交申请"
        cancelText="取消"
        onOk={form.submit}
        onCancel={() => setApplyTarget(null)}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={submitRequest}>
          <Form.Item
            name="DurationMinutes"
            label={`申请时长（分钟，15 – ${(applyTarget?.MaxGrantTTLHours || 24) * 60}）`}
            rules={required}
          >
            <InputNumber
              min={15}
              max={(applyTarget?.MaxGrantTTLHours || 24) * 60}
              style={{ width: '100%' }}
            />
          </Form.Item>
          <Form.Item name="Reason" label="申请理由" rules={required}>
            <Input.TextArea rows={3} maxLength={500} placeholder="请说明变更单号或排查原因" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={Boolean(deciding)}
        title={
          deciding
            ? `${deciding.approve ? '批准' : '拒绝'}申请：${deciding.req.RequesterUsername} → ${deciding.req.TargetName}`
            : ''
        }
        okText={deciding?.approve ? '确认批准并生效' : '确认拒绝'}
        okButtonProps={deciding?.approve ? undefined : { danger: true }}
        cancelText="取消"
        onOk={decideForm.submit}
        onCancel={() => setDeciding(null)}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={decideForm} layout="vertical" onFinish={submitDecision}>
          {deciding?.approve && (
            <Form.Item
              name="OverrideDurationMinutes"
              label={`批准时长（分钟，可缩短，上限 ${deciding.req.DurationMinutes}）`}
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
    </Card>
  )
}
