import { Alert, Form, Input, Modal, Radio, Select } from 'antd'
import type { AdminState, Grant, TargetKind } from '@/api/types'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'
import { resourceOptions, subjectLabels, subjectOptions } from '@/pages/resources/resourceOptions'

type GrantFormValues = Grant & {
  TargetKind: TargetKind
  Duration: 'permanent' | '2h' | '8h' | '24h' | '7d' | 'custom'
  CustomExpiresAt?: string
}

const durationOptions = [
  { value: 'permanent', label: '永久有效' },
  { value: '2h', label: '2 小时（临时排查）' },
  { value: '8h', label: '8 小时（当天有效）' },
  { value: '24h', label: '24 小时' },
  { value: '7d', label: '7 天' },
  { value: 'custom', label: '自定义到期时间' },
]

function resolveExpiresAt(values: GrantFormValues): string | undefined {
  const now = Date.now()
  switch (values.Duration) {
    case 'permanent':
      return undefined
    case '2h':
      return new Date(now + 2 * 3600 * 1000).toISOString()
    case '8h':
      return new Date(now + 8 * 3600 * 1000).toISOString()
    case '24h':
      return new Date(now + 24 * 3600 * 1000).toISOString()
    case '7d':
      return new Date(now + 7 * 24 * 3600 * 1000).toISOString()
    case 'custom': {
      const parsed = values.CustomExpiresAt ? new Date(values.CustomExpiresAt) : null
      if (!parsed || Number.isNaN(parsed.getTime())) {
        throw new Error('请选择有效的自定义到期时间')
      }
      if (parsed.getTime() <= now) {
        throw new Error('到期时间必须晚于当前时间')
      }
      if (parsed.getTime() > now + 365 * 24 * 3600 * 1000) {
        throw new Error('限时授权有效期不能超过 365 天')
      }
      return parsed.toISOString()
    }
  }
}

export function GrantForm({
  data,
  save,
  close,
  onSaved,
}: {
  data?: AdminState['Data']
  save: (path: string, method: string, body: unknown) => Promise<void>
  close: () => void
  onSaved: () => void
}) {
  const [form] = Form.useForm<GrantFormValues>()
  const kind = Form.useWatch<Grant['Kind']>('Kind', form) || 'user'
  const targetKind = Form.useWatch<TargetKind>('TargetKind', form) || 'resource'
  const duration = Form.useWatch<GrantFormValues['Duration']>('Duration', form) || 'permanent'
  const { act, error, busy } = useAction()
  const groupOptions = Object.values(data?.ResourceGroups || {})
    .sort((a, b) => a.Name.localeCompare(b.Name))
    .map((g) => ({
      value: g.ID,
      label: `${g.Name}（${(g.ResourceIDs || []).length} 个资源）`,
    }))

  const submit = (values: GrantFormValues) =>
    void act(async () => {
      const expiresAt = resolveExpiresAt(values)
      const payload: Grant = {
        Kind: values.Kind,
        SubjectID: values.SubjectID,
        TargetKind: values.TargetKind,
        ResourceID: values.ResourceID,
        ...(expiresAt ? { ExpiresAt: expiresAt } : {}),
      }
      await save('grants', 'POST', payload)
      onSaved()
    })

  return (
    <Modal
      open
      title="授予访问"
      okText="保存"
      cancelText="取消"
      onCancel={close}
      onOk={form.submit}
      confirmLoading={busy}
    >
      {error && <Alert type="error" showIcon title={error} />}
      <Form
        form={form}
        layout="vertical"
        initialValues={{ Kind: 'user', TargetKind: 'resource', Duration: 'permanent' }}
        onFinish={submit}
      >
        <Form.Item name="Kind" label="对象类型">
          <Select
            options={Object.entries(subjectLabels).map(([value, label]) => ({ value, label }))}
            onChange={() => form.setFieldValue('SubjectID', undefined)}
          />
        </Form.Item>
        <Form.Item name="SubjectID" label="授权对象" rules={required}>
          <Select showSearch={{ optionFilterProp: 'label' }} options={subjectOptions(data)[kind]} />
        </Form.Item>
        <Form.Item name="TargetKind" label="目标类型">
          <Radio.Group
            optionType="button"
            options={[
              { value: 'resource', label: '单个资源' },
              { value: 'group', label: '资源组' },
            ]}
            onChange={() => form.setFieldValue('ResourceID', undefined)}
          />
        </Form.Item>
        <Form.Item
          name="ResourceID"
          label={targetKind === 'group' ? '资源组' : '资源'}
          rules={required}
        >
          <Select
            showSearch={{ optionFilterProp: 'label' }}
            options={targetKind === 'group' ? groupOptions : resourceOptions(data)}
          />
        </Form.Item>
        <Form.Item
          name="Duration"
          label="有效期"
          extra="限时授权到期后将在 5 秒内自动撤销并下发网关规则阻断已有流量；重复授予同一对象和目标会更新有效期。"
        >
          <Select options={durationOptions} />
        </Form.Item>
        {duration === 'custom' && (
          <Form.Item name="CustomExpiresAt" label="到期时间（最长 365 天）" rules={required}>
            <Input type="datetime-local" />
          </Form.Item>
        )}
      </Form>
    </Modal>
  )
}
