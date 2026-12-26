import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Form, Input, Modal, Radio, Space, Table, Tag } from 'antd'
import type { ReviewDecision, ReviewItem } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

export function OwnerReviewPanel({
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
  const [items, setItems] = useState<ReviewItem[]>([])
  const [deciding, setDeciding] = useState<ReviewItem | null>(null)
  const [notice, setNotice] = useState('')
  const [form] = Form.useForm<{
    Decision: Exclude<ReviewDecision, 'pending'>
    NewExpiresAt?: string
    Comment?: string
  }>()
  const decision = Form.useWatch('Decision', form)

  const load = useCallback(async () => {
    try {
      const res = (await (await request('me/reviews', 'GET')).json()) as { Items: ReviewItem[] }
      setItems(res.Items || [])
    } catch {
      // ignore portal read errors
    }
  }, [request])

  useEffect(() => {
    void load()
  }, [load, refreshKey])

  useEffect(() => {
    if (deciding) {
      form.resetFields()
      form.setFieldsValue({ Decision: 'keep', Comment: '' })
    }
  }, [deciding, form])

  if (!items.length) return null

  const submit = (values: {
    Decision: Exclude<ReviewDecision, 'pending'>
    NewExpiresAt?: string
    Comment?: string
  }) =>
    void act(async () => {
      if (!deciding) return
      clear()
      let expISO: string | undefined
      if (values.Decision === 'set_ttl') {
        const d = values.NewExpiresAt ? new Date(values.NewExpiresAt) : null
        if (!d || Number.isNaN(d.getTime())) throw new Error('请选择有效到期时间')
        expISO = d.toISOString()
      }
      await request(`me/reviews/${encodeURIComponent(deciding.ID)}/decide`, 'POST', {
        Decision: values.Decision,
        ...(expISO ? { NewExpiresAt: expISO } : {}),
        Comment: values.Comment || '',
      })
      setDeciding(null)
      setNotice('复核决策已提交并立即生效。')
      await load()
      await refreshSession(true).catch(() => {})
      await onChanged?.()
    })

  return (
    <Card className={cardClassName || 'portal-card'} title={`待我复核的授权（${items.length}）`}>
      {notice && <Alert type="success" showIcon title={notice} style={{ marginBottom: 12 }} />}
      {error && <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} />}
      <Table
        size="small"
        rowKey="ID"
        pagination={false}
        dataSource={items}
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
            title: '操作',
            width: 100,
            render: (_, r) => (
              <Button
                type="link"
                size="small"
                onClick={() => {
                  clear()
                  setDeciding(r)
                }}
              >
                提交复核
              </Button>
            ),
          },
        ]}
      />
      <Modal
        open={Boolean(deciding)}
        title={deciding ? `复核授权：${deciding.SubjectName} → ${deciding.TargetName}` : ''}
        okText="确认提交"
        cancelText="取消"
        onOk={form.submit}
        onCancel={() => setDeciding(null)}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={submit}>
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
          <Form.Item name="Comment" label="复核理由（可选）">
            <Input.TextArea rows={3} maxLength={500} />
          </Form.Item>
        </Form>
      </Modal>
    </Card>
  )
}
