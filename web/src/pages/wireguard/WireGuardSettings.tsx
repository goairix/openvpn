import { useEffect, useState } from 'react'
import { Alert, Button, Card, Form, Input, InputNumber, Space, Switch } from 'antd'
import type { ApiRequest } from '../../api/client'
import type { UDPPortRange } from '../../api/types'

type Config = {
  MappingPorts?: UDPPortRange
  Enabled: boolean
  Port: number
  PublicHost: string
  TunnelNetwork: string
  MTU: number
}
const defaults: Config = {
  Enabled: true,
  Port: 51820,
  PublicHost: '',
  TunnelNetwork: '',
  MTU: 1420,
  MappingPorts: { Start: 52000, End: 52199 },
}
export function WireGuardSettings({
  send,
  refresh,
}: {
  send: ApiRequest
  refresh: () => Promise<void>
}) {
  const [form] = Form.useForm<Config>(),
    [busy, setBusy] = useState(false),
    [ready, setReady] = useState(false),
    [error, setError] = useState(''),
    [notice, setNotice] = useState('')
  useEffect(() => {
    let active = true
    void send('wireguard', 'GET')
      .then((r) => r.json())
      .then((c) => {
        if (active) {
          form.setFieldsValue(c || defaults)
          setReady(true)
        }
      })
      .catch((e) => {
        if (active) setError(e.message)
      })
    return () => {
      active = false
    }
  }, [form, send])
  return (
    <Card title="WireGuard 网关">
      <Space orientation="vertical" size="large" style={{ width: '100%' }}>
        <Alert
          type="info"
          showIcon
          title="独立隧道，共用账号与资源授权"
          description="仅分流已授权的 IPv4 资源，不设置默认路由或 DNS。地址池须与 OpenVPN、节点及实际本地网络错开。"
        />
        {error && <Alert type="error" showIcon title={error} />}
        {notice && <Alert type="success" showIcon title={notice} />}
        <Form
          form={form}
          layout="vertical"
          disabled={!ready || busy}
          onFinish={async (values) => {
            setBusy(true)
            setError('')
            setNotice('')
            try {
              await send('wireguard', 'PUT', values)
              setNotice('配置已保存，发布结果以网关状态为准。')
            } catch (e) {
              setError(e instanceof Error ? e.message : '保存失败')
            } finally {
              await refresh()
              setBusy(false)
            }
          }}
        >
          <Form.Item
            name="Enabled"
            label="启用 WireGuard"
            valuePropName="checked"
            extra="关闭将阻断所有 WireGuard 用户和节点；重新启用沿用已有密钥。"
          >
            <Switch />
          </Form.Item>
          <Form.Item
            name="PublicHost"
            label="公网端点"
            rules={[{ required: true, message: '填写公网域名或 IPv4 地址' }]}
            extra="仅填写域名或 IPv4，不含协议和端口；修改后需要重新下载客户端配置。"
          >
            <Input placeholder="vpn.example.com" />
          </Form.Item>
          <Form.Item
            name="Port"
            label="UDP 监听端口"
            rules={[{ required: true, message: '填写 UDP 端口' }]}
          >
            <InputNumber min={1} max={65535} />
          </Form.Item>
          <Form.Item
            name="TunnelNetwork"
            label="隧道 IPv4 地址池"
            rules={[{ required: true, message: '填写独立 IPv4 CIDR' }]}
            extra="部署前核对网络占用；已有未吊销凭证时不能更换地址池。"
          >
            <Input placeholder="选择未占用的 IPv4 CIDR" />
          </Form.Item>
          <Form.Item
            label="映射节点 UDP 端口范围"
            extra="推荐 52000–52199。请在安全组和主机防火墙放行相同范围；普通节点和个人客户端仍使用主监听端口。"
          >
            <Space align="baseline">
              <Form.Item
                name={['MappingPorts', 'Start']}
                noStyle
                rules={[
                  {
                    required: true,
                    type: 'integer',
                    min: 1024,
                    max: 65535,
                    message: '起始端口须为 1024–65535 的整数',
                  },
                ]}
              >
                <InputNumber aria-label="映射起始端口" min={1024} max={65535} />
              </Form.Item>
              <span>至</span>
              <Form.Item
                name={['MappingPorts', 'End']}
                noStyle
                rules={[
                  {
                    required: true,
                    type: 'integer',
                    min: 1024,
                    max: 65535,
                    message: '结束端口须为 1024–65535 的整数',
                  },
                  ({ getFieldValue }) => ({
                    validator: (_, value) =>
                      value >= getFieldValue(['MappingPorts', 'Start'])
                        ? Promise.resolve()
                        : Promise.reject(new Error('结束端口不能小于起始端口')),
                  }),
                ]}
              >
                <InputNumber aria-label="映射结束端口" min={1024} max={65535} />
              </Form.Item>
            </Space>
          </Form.Item>
          <Form.Item
            name="MTU"
            label="隧道 MTU"
            rules={[{ required: true, message: '填写 MTU' }]}
            extra="默认 1420；允许 1280–1500 字节。"
          >
            <InputNumber min={1280} max={1500} />
          </Form.Item>
          <Button type="primary" htmlType="submit" loading={busy} disabled={!ready}>
            保存并发布
          </Button>
        </Form>
      </Space>
    </Card>
  )
}
