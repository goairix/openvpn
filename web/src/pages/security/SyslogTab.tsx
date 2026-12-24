import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Checkbox,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Tag,
} from 'antd'
import { useSession } from '@/auth/sessionContext'
import { useAction } from '@/shared/useAction'

type SyslogConfig = {
  Enabled: boolean
  Protocol: 'tls' | 'tcp' | 'udp'
  Host: string
  Port: number
  Facility: number
  AppName: string
  TLSServerName?: string
  CACertPEM?: string
  InsecureSkipVerify?: boolean
  Categories: string[]
}

type SyslogStats = {
  Queued: number
  Sent: number
  Dropped: number
  Errors: number
  LastError?: string
}

type SyslogStatus = {
  Config: SyslogConfig
  Stats: SyslogStats
}

const categoryOptions = [
  { value: 'audit', label: '管理审计日志 (audit)' },
  { value: 'flow', label: 'NFLOG 流量聚合日志 (flow)' },
  { value: 'anomaly', label: '安全异常检测事件 (anomaly)' },
  { value: 'alert', label: '平台告警事件 (alert)' },
]

export function SyslogTab() {
  const { request } = useSession()
  const { act, busy, error } = useAction()
  const [form] = Form.useForm<SyslogConfig>()
  const [stats, setStats] = useState<SyslogStats>({ Queued: 0, Sent: 0, Dropped: 0, Errors: 0 })
  const [notice, setNotice] = useState('')
  const proto = Form.useWatch('Protocol', form) || 'tls'

  const load = useCallback(async () => {
    try {
      const res: SyslogStatus = await (await request('syslog')).json()
      form.setFieldsValue(res.Config)
      setStats(res.Stats)
    } catch {
      // Handled on interaction.
    }
  }, [form, request])

  useEffect(() => {
    void load()
  }, [load])

  const save = (values: SyslogConfig) =>
    void act(async () => {
      setNotice('')
      const res: SyslogStatus = await (await request('syslog', 'PUT', values)).json()
      form.setFieldsValue(res.Config)
      setStats(res.Stats)
      setNotice('Syslog RFC 5424 外发配置已保存并热生效')
    })

  const testConn = () =>
    void act(async () => {
      setNotice('')
      const values = form.getFieldsValue(true)
      const res: { OK: boolean; LatencyMs: number } = await (
        await request('syslog/test', 'POST', values)
      ).json()
      setNotice(`Syslog 连通性测试成功（耗时 ${res.LatencyMs} ms）`)
    })

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      <Alert
        type="info"
        showIcon
        title="RFC 5424 / RFC 5425 实时 SIEM 外发"
        description="采用有界异步队列（2048 条）与结构化 SD-VALUE 防注入转义，永不阻塞管理请求或网关策略发布；TLS 模式默认使用 RFC 5425 octet-counting 帧格式。"
      />
      {error && <Alert type="error" showIcon title={error} />}
      {notice && <Alert type="success" showIcon title={notice} />}

      <Descriptions size="small" bordered column={4}>
        <Descriptions.Item label="队列待发">{stats.Queued}</Descriptions.Item>
        <Descriptions.Item label="累计已发">{stats.Sent}</Descriptions.Item>
        <Descriptions.Item label="满队丢弃">
          <Tag color={stats.Dropped > 0 ? 'orange' : 'green'}>{stats.Dropped}</Tag>
        </Descriptions.Item>
        <Descriptions.Item label="发送错误">
          <Tag color={stats.Errors > 0 ? 'red' : 'green'}>{stats.Errors}</Tag>
        </Descriptions.Item>
        {stats.LastError && (
          <Descriptions.Item label="最近错误" span={4}>
            {stats.LastError}
          </Descriptions.Item>
        )}
      </Descriptions>

      <Form form={form} layout="vertical" onFinish={save}>
        <Form.Item name="Enabled" label="启用 Syslog 实时外发" valuePropName="checked">
          <Switch checkedChildren="开启" unCheckedChildren="关闭" />
        </Form.Item>
        <Space wrap size="middle" style={{ width: '100%' }}>
          <Form.Item name="Protocol" label="传输协议" style={{ width: 160 }}>
            <Select
              options={[
                { value: 'tls', label: 'TLS (RFC 5425)' },
                { value: 'tcp', label: 'TCP' },
                { value: 'udp', label: 'UDP' },
              ]}
              onChange={(p) => {
                const curPort = form.getFieldValue('Port')
                if (p === 'tls' && curPort === 514) form.setFieldValue('Port', 6514)
                if (p !== 'tls' && curPort === 6514) form.setFieldValue('Port', 514)
              }}
            />
          </Form.Item>
          <Form.Item name="Host" label="SIEM / Syslog 主机" style={{ width: 260 }}>
            <Input placeholder="siem.corp.internal 或 10.20.0.10" />
          </Form.Item>
          <Form.Item name="Port" label="端口" style={{ width: 120 }}>
            <InputNumber min={1} max={65535} precision={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="Facility" label="Facility (0–23)" style={{ width: 140 }}>
            <InputNumber min={0} max={23} precision={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="AppName" label="App-Name" style={{ width: 180 }}>
            <Input placeholder="openvpn-admin" maxLength={48} />
          </Form.Item>
        </Space>

        <Form.Item name="Categories" label="外发事件类别">
          <Checkbox.Group options={categoryOptions} />
        </Form.Item>

        {proto === 'tls' && (
          <>
            <Form.Item
              name="TLSServerName"
              label="TLS SNI 主机名（可选）"
              extra="留空默认使用上方主机地址校验服务端证书。"
            >
              <Input placeholder="siem.corp.internal" />
            </Form.Item>
            <Form.Item
              name="CACertPEM"
              label="自定义 CA 根证书 PEM（可选）"
              extra="若 SIEM 使用私有 CA 签发证书，请粘贴完整 -----BEGIN CERTIFICATE----- PEM。"
            >
              <Input.TextArea rows={3} placeholder="-----BEGIN CERTIFICATE-----" />
            </Form.Item>
            <Form.Item
              name="InsecureSkipVerify"
              label="跳过 TLS 证书校验（仅限内网自签测试）"
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
          </>
        )}

        <Space>
          <Button type="primary" htmlType="submit" loading={busy}>
            保存配置
          </Button>
          <Button onClick={testConn} loading={busy}>
            发送测试消息
          </Button>
          <Button onClick={() => void load()} disabled={busy}>
            刷新统计
          </Button>
        </Space>
      </Form>
    </Space>
  )
}
