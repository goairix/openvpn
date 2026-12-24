import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Divider, Form, InputNumber, Select, Space, Switch } from 'antd'
import type { BandwidthLimit, QoSPolicy, User, UserSummary } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { useAction } from '@/shared/useAction'

type OverrideRow = {
  UserID: string
  DownlinkKbps: number
  UplinkKbps: number
}

type QoSFormValues = {
  Enabled: boolean
  DefaultDownlinkKbps: number
  DefaultUplinkKbps: number
  Overrides: OverrideRow[]
}

export function QoSSettings({
  users,
  onSaved,
}: {
  users?: (User | UserSummary)[] | null
  onSaved: () => Promise<void>
}) {
  const { request } = useSession()
  const [form] = Form.useForm<QoSFormValues>()
  const { act, busy, error } = useAction()
  const [saved, setSaved] = useState(false)

  const userOptions = (users || []).map((u) => ({
    value: u.ID,
    label:
      u.DisplayName && u.DisplayName !== u.Username
        ? `${u.DisplayName}（${u.Username}）`
        : u.Username,
  }))

  const load = useCallback(async () => {
    try {
      const policy: QoSPolicy = await (await request('qos')).json()
      const overrides: OverrideRow[] = Object.entries(policy.UserOverrides || {}).map(
        ([UserID, lim]) => ({
          UserID,
          DownlinkKbps: lim.DownlinkKbps || 0,
          UplinkKbps: lim.UplinkKbps || 0,
        }),
      )
      form.setFieldsValue({
        Enabled: Boolean(policy.Enabled),
        DefaultDownlinkKbps: policy.DefaultLimit?.DownlinkKbps || 0,
        DefaultUplinkKbps: policy.DefaultLimit?.UplinkKbps || 0,
        Overrides: overrides,
      })
    } catch {
      // Handled gracefully when caller lacks access or endpoint is initializing.
    }
  }, [form, request])

  useEffect(() => {
    void load()
  }, [load])

  const submit = (values: QoSFormValues) =>
    void act(async () => {
      setSaved(false)
      const userOverrides: Record<string, BandwidthLimit> = {}
      for (const row of values.Overrides || []) {
        if (row.UserID) {
          userOverrides[row.UserID] = {
            DownlinkKbps: row.DownlinkKbps || 0,
            UplinkKbps: row.UplinkKbps || 0,
          }
        }
      }
      const payload: QoSPolicy = {
        Enabled: Boolean(values.Enabled),
        DefaultLimit:
          values.DefaultDownlinkKbps || values.DefaultUplinkKbps
            ? {
                DownlinkKbps: values.DefaultDownlinkKbps || 0,
                UplinkKbps: values.DefaultUplinkKbps || 0,
              }
            : null,
        UserOverrides: Object.keys(userOverrides).length > 0 ? userOverrides : null,
      }
      await request('qos', 'PUT', payload)
      await onSaved()
      setSaved(true)
    })

  return (
    <Card className="settings-card" style={{ marginTop: 16 }}>
      <div className="settings-section-heading">
        <h2>带宽限速（Per-User / Device QoS）</h2>
        <p>
          按用户设备对 OpenVPN 与 WireGuard 隧道执行带宽整形（下行通过 Linux tc HTB + fq_codel，
          上行通过 nftables 令牌桶限流）。专用接入节点始终豁免，不受个人限速影响。
        </p>
      </div>
      {error && <Alert className="settings-notice" type="error" showIcon title={error} />}
      {saved && (
        <Alert className="settings-notice" type="success" showIcon title="带宽限速策略已发布生效" />
      )}
      <Form
        form={form}
        layout="vertical"
        initialValues={{
          Enabled: false,
          DefaultDownlinkKbps: 0,
          DefaultUplinkKbps: 0,
          Overrides: [],
        }}
        onFinish={submit}
      >
        <Form.Item name="Enabled" label="启用全局带宽限速" valuePropName="checked">
          <Switch checkedChildren="开启" unCheckedChildren="关闭" />
        </Form.Item>
        <div className="settings-grid">
          <Form.Item
            name="DefaultDownlinkKbps"
            label="默认下行限速（kbps，0 表示不限）"
            extra="示例：10240 kbps ≈ 10 Mbps；最小非零限速为 64 kbps。"
          >
            <InputNumber
              min={0}
              max={10000000}
              precision={0}
              suffix="kbps"
              style={{ width: '100%' }}
            />
          </Form.Item>
          <Form.Item
            name="DefaultUplinkKbps"
            label="默认上行限速（kbps，0 表示不限）"
            extra="示例：5120 kbps ≈ 5 Mbps；最小非零限速为 64 kbps。"
          >
            <InputNumber
              min={0}
              max={10000000}
              precision={0}
              suffix="kbps"
              style={{ width: '100%' }}
            />
          </Form.Item>
        </div>
        <Divider plain>
          按用户单独覆盖限速（优先级高于全局默认；设为 0 可为 VIP 用户免限速）
        </Divider>
        <Form.List name="Overrides">
          {(fields, { add, remove }) => (
            <Space orientation="vertical" style={{ width: '100%' }}>
              {fields.map(({ key, name, ...rest }) => (
                <Space key={key} align="baseline" wrap>
                  <Form.Item
                    {...rest}
                    name={[name, 'UserID']}
                    rules={[{ required: true, message: '选择用户' }]}
                  >
                    <Select
                      showSearch={{ optionFilterProp: 'label' }}
                      style={{ width: 220 }}
                      placeholder="选择用户"
                      options={userOptions}
                    />
                  </Form.Item>
                  <Form.Item {...rest} name={[name, 'DownlinkKbps']} initialValue={0}>
                    <InputNumber min={0} max={10000000} precision={0} prefix="下行" suffix="kbps" />
                  </Form.Item>
                  <Form.Item {...rest} name={[name, 'UplinkKbps']} initialValue={0}>
                    <InputNumber min={0} max={10000000} precision={0} prefix="上行" suffix="kbps" />
                  </Form.Item>
                  <Button danger type="text" onClick={() => remove(name)}>
                    移除
                  </Button>
                </Space>
              ))}
              <Button
                type="dashed"
                onClick={() => add({ UserID: undefined, DownlinkKbps: 0, UplinkKbps: 0 })}
              >
                添加用户专属限速
              </Button>
            </Space>
          )}
        </Form.List>
        <div className="settings-footer" style={{ marginTop: 16 }}>
          <span>保存后立即原子发布至网关防火墙与 Linux tc 队列</span>
          <Button type="primary" htmlType="submit" loading={busy}>
            保存并发布 QoS 策略
          </Button>
        </div>
      </Form>
    </Card>
  )
}
