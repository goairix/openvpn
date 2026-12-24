import { Alert, Checkbox, Collapse, Form, Input, Modal, Radio, Select, Space } from 'antd'
import type { AccessCondition, AdminState, Grant, TargetKind } from '@/api/types'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'
import { resourceOptions, subjectLabels, subjectOptions } from '@/pages/resources/resourceOptions'

type GrantFormValues = Grant & {
  TargetKind: TargetKind
  Duration: 'permanent' | '2h' | '8h' | '24h' | '7d' | 'custom'
  CustomExpiresAt?: string
  EnableWindow?: boolean
  WindowTimezone?: string
  WindowWeekdays?: number[]
  WindowStart?: string
  WindowEnd?: string
  AllowedSourceCIDRsText?: string
  DeniedSourceCIDRsText?: string
  AllowedCountriesText?: string
  DeniedCountriesText?: string
}

const durationOptions = [
  { value: 'permanent', label: '永久有效' },
  { value: '2h', label: '2 小时（临时排查）' },
  { value: '8h', label: '8 小时（当天有效）' },
  { value: '24h', label: '24 小时' },
  { value: '7d', label: '7 天' },
  { value: 'custom', label: '自定义到期时间' },
]

const weekdayOptions = [
  { value: 1, label: '周一' },
  { value: 2, label: '周二' },
  { value: 3, label: '周三' },
  { value: 4, label: '周四' },
  { value: 5, label: '周五' },
  { value: 6, label: '周六' },
  { value: 0, label: '周日' },
]

const timezoneOptions = [
  { value: 'Asia/Shanghai', label: 'Asia/Shanghai (UTC+8)' },
  { value: 'UTC', label: 'UTC' },
  { value: 'Asia/Singapore', label: 'Asia/Singapore (UTC+8)' },
  { value: 'Asia/Tokyo', label: 'Asia/Tokyo (UTC+9)' },
  { value: 'America/New_York', label: 'America/New_York' },
  { value: 'Europe/London', label: 'Europe/London' },
]

function parseHHMM(raw: string | undefined, allow2400: boolean): number {
  const value = (raw || '').trim()
  if (allow2400 && value === '24:00') return 1440
  const m = /^(\d{1,2}):(\d{2})$/.exec(value)
  if (!m) throw new Error(`无效的时间格式：${raw}（应为 HH:MM）`)
  const h = Number(m[1])
  const min = Number(m[2])
  if (h < 0 || h > 23 || min < 0 || min > 59) throw new Error(`时间超出范围：${raw}`)
  return h * 60 + min
}

function splitTokens(raw?: string): string[] {
  return (raw || '')
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function resolveCondition(values: GrantFormValues): AccessCondition | undefined {
  const cond: AccessCondition = {}
  if (values.EnableWindow) {
    const start = parseHHMM(values.WindowStart || '09:00', false)
    const end = parseHHMM(values.WindowEnd || '18:00', true)
    cond.TimeWindows = [
      {
        Timezone: values.WindowTimezone || 'Asia/Shanghai',
        Weekdays: values.WindowWeekdays || [],
        StartMinute: start,
        EndMinute: end,
      },
    ]
  }
  const allowedCIDRs = splitTokens(values.AllowedSourceCIDRsText)
  const deniedCIDRs = splitTokens(values.DeniedSourceCIDRsText)
  const allowedCountries = splitTokens(values.AllowedCountriesText).map((c) => c.toUpperCase())
  const deniedCountries = splitTokens(values.DeniedCountriesText).map((c) => c.toUpperCase())
  if (allowedCIDRs.length) cond.AllowedSourceCIDRs = allowedCIDRs
  if (deniedCIDRs.length) cond.DeniedSourceCIDRs = deniedCIDRs
  if (allowedCountries.length) cond.AllowedCountries = allowedCountries
  if (deniedCountries.length) cond.DeniedCountries = deniedCountries
  if (
    !cond.TimeWindows &&
    !cond.AllowedSourceCIDRs &&
    !cond.DeniedSourceCIDRs &&
    !cond.AllowedCountries &&
    !cond.DeniedCountries
  ) {
    return undefined
  }
  return cond
}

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
  const enableWindow = Form.useWatch<boolean>('EnableWindow', form)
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
      const condition = resolveCondition(values)
      const payload: Grant = {
        Kind: values.Kind,
        SubjectID: values.SubjectID,
        TargetKind: values.TargetKind,
        ResourceID: values.ResourceID,
        ...(expiresAt ? { ExpiresAt: expiresAt } : {}),
        ...(condition ? { Condition: condition } : {}),
      }
      await save('grants', 'POST', payload)
      onSaved()
    })

  return (
    <Modal
      open
      width={620}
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
        initialValues={{
          Kind: 'user',
          TargetKind: 'resource',
          Duration: 'permanent',
          WindowTimezone: 'Asia/Shanghai',
          WindowWeekdays: [1, 2, 3, 4, 5],
          WindowStart: '09:00',
          WindowEnd: '18:00',
        }}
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
          extra="限时授权到期后将在 5 秒内自动撤销并下发网关规则阻断已有流量；重复授予同一对象和目标会更新有效期与条件。"
        >
          <Select options={durationOptions} />
        </Form.Item>
        {duration === 'custom' && (
          <Form.Item name="CustomExpiresAt" label="到期时间（最长 365 天）" rules={required}>
            <Input type="datetime-local" />
          </Form.Item>
        )}
        <Collapse
          size="small"
          items={[
            {
              key: 'condition',
              label: '高级条件访问（时间窗 / 来源公网 IP / 地域，可选）',
              children: (
                <>
                  <Form.Item name="EnableWindow" valuePropName="checked">
                    <Checkbox>启用访问时间窗限制</Checkbox>
                  </Form.Item>
                  {enableWindow && (
                    <>
                      <Form.Item name="WindowTimezone" label="时区">
                        <Select options={timezoneOptions} />
                      </Form.Item>
                      <Form.Item name="WindowWeekdays" label="允许星期（留空表示每日）">
                        <Checkbox.Group options={weekdayOptions} />
                      </Form.Item>
                      <Space size="middle">
                        <Form.Item name="WindowStart" label="开始时间 (HH:MM)">
                          <Input placeholder="09:00" style={{ width: 120 }} />
                        </Form.Item>
                        <Form.Item
                          name="WindowEnd"
                          label="结束时间 (HH:MM)"
                          extra="结束小于开始表示跨午夜"
                        >
                          <Input placeholder="18:00" style={{ width: 120 }} />
                        </Form.Item>
                      </Space>
                    </>
                  )}
                  <Form.Item
                    name="AllowedSourceCIDRsText"
                    label="允许公网来源 CIDR（可选）"
                    extra="逗号或空格分隔，例如 203.0.113.0/24；填写后仅观测到匹配来源公网 IP 的设备放行。"
                  >
                    <Input placeholder="203.0.113.0/24" />
                  </Form.Item>
                  <Form.Item
                    name="DeniedSourceCIDRsText"
                    label="拒绝公网来源 CIDR（可选，优先于允许）"
                  >
                    <Input placeholder="198.51.100.0/24" />
                  </Form.Item>
                  <Form.Item
                    name="AllowedCountriesText"
                    label="允许来源国家/地区（ISO 2 位码，需先导入离线 GeoIP）"
                  >
                    <Input placeholder="CN, SG" />
                  </Form.Item>
                  <Form.Item name="DeniedCountriesText" label="拒绝来源国家/地区（优先于允许）">
                    <Input placeholder="US" />
                  </Form.Item>
                </>
              ),
            },
          ]}
        />
      </Form>
    </Modal>
  )
}
