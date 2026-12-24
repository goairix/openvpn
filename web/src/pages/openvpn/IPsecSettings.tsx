import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Form, Input, InputNumber, Space, Spin, Switch } from 'antd'
import type { ApiRequest } from '@/api/client'
import type { IPsecConfig } from '@/api/types'
import { useAction } from '@/shared/useAction'

type FormValues = {
  Enabled: boolean
  PublicHost: string
  ServerID?: string
  IKEPort: number
  NATTPort: number
  TunnelNetwork: string
  TunnelNetworkV6?: string
  MTU: number
  DNSText?: string
  DNSDomainsText?: string
}

function splitItems(raw?: string): string[] {
  return String(raw || '')
    .split(/[\s,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export function IPsecSettings({
  send,
  onSaved,
}: {
  send: ApiRequest
  onSaved: () => Promise<void>
}) {
  const [form] = Form.useForm<FormValues>()
  const { act, busy, error, notice } = useAction()
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const cfg: IPsecConfig = await (await send('ipsec')).json()
      form.setFieldsValue({
        Enabled: Boolean(cfg.Enabled),
        PublicHost: cfg.PublicHost || '',
        ServerID: cfg.ServerID || '',
        IKEPort: cfg.IKEPort || 500,
        NATTPort: cfg.NATTPort || 4500,
        TunnelNetwork: cfg.TunnelNetwork || '',
        TunnelNetworkV6: cfg.TunnelNetworkV6 || '',
        MTU: cfg.MTU || 1400,
        DNSText: (cfg.DNS || []).join('\n'),
        DNSDomainsText: (cfg.DNSDomains || []).join('\n'),
      })
    } finally {
      setLoading(false)
    }
  }, [form, send])

  useEffect(() => {
    void load()
  }, [load])

  const submit = (values: FormValues) =>
    void act(async () => {
      const payload: IPsecConfig = {
        Enabled: Boolean(values.Enabled),
        PublicHost: (values.PublicHost || '').trim(),
        ServerID: (values.ServerID || '').trim(),
        IKEPort: values.IKEPort || 500,
        NATTPort: values.NATTPort || 4500,
        TunnelNetwork: (values.TunnelNetwork || '').trim(),
        ...(values.TunnelNetworkV6?.trim()
          ? { TunnelNetworkV6: values.TunnelNetworkV6.trim() }
          : {}),
        InterfaceName: 'xfrm-vpn',
        XFRMInterfaceID: 42,
        MTU: values.MTU || 1400,
        DNS: splitItems(values.DNSText),
        DNSDomains: splitItems(values.DNSDomainsText),
      }
      await send('ipsec', 'PUT', payload)
      await onSaved()
    }, '原生 IPsec / IKEv2 网关配置已保存并发布至网关。')

  return (
    <Card title="原生 IPsec / IKEv2 网关（strongSwan + Linux XFRM）">
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <Alert
          type="info"
          showIcon
          title="零第三方客户端原生接入（macOS / iOS / Windows）"
          description="基于现代 AEAD 套件（AES-256-GCM + SHA-384 + ECP-384）与 Linux xfrm-vpn 路由接口，统一纳入网关 nftables 默认拒绝与资源授权。启用后用户可在个人门户直接下载 Apple .mobileconfig 与 Windows PowerShell 分流脚本。"
        />
        {error && <Alert type="error" showIcon title={error} />}
        {notice && <Alert type="success" showIcon title={notice} />}
        {loading ? (
          <div className="loading-panel">
            <Spin />
          </div>
        ) : (
          <Form form={form} layout="vertical" onFinish={submit}>
            <Form.Item name="Enabled" label="启用原生 IPsec / IKEv2 网关" valuePropName="checked">
              <Switch checkedChildren="已启用" unCheckedChildren="关闭" />
            </Form.Item>
            <div className="settings-grid">
              <Form.Item name="PublicHost" label="公网端点（域名或 IPv4）">
                <Input placeholder="vpn.example.com" />
              </Form.Item>
              <Form.Item name="ServerID" label="IKEv2 服务端身份标识（可选，默认同公网端点）">
                <Input placeholder="vpn.example.com" />
              </Form.Item>
              <Form.Item
                name="TunnelNetwork"
                label="IPsec 隧道 IPv4 地址池（须与 OpenVPN/WG 错开）"
              >
                <Input placeholder="例如：10.99.0.0/24" />
              </Form.Item>
              <Form.Item name="TunnelNetworkV6" label="IPsec 隧道 IPv6 地址池（可选）">
                <Input placeholder="例如：fd00:99::/64" />
              </Form.Item>
              <Form.Item name="IKEPort" label="IKE UDP 端口">
                <InputNumber min={1} max={65535} style={{ width: '100%' }} />
              </Form.Item>
              <Form.Item name="NATTPort" label="NAT-T UDP 端口">
                <InputNumber min={1} max={65535} style={{ width: '100%' }} />
              </Form.Item>
              <Form.Item name="MTU" label="XFRM 接口 MTU">
                <InputNumber min={1280} max={1500} style={{ width: '100%' }} />
              </Form.Item>
            </div>
            <Form.Item name="DNSText" label="下发内网 DNS（可选，每行一个 IP）">
              <Input.TextArea rows={2} placeholder="10.0.0.53" />
            </Form.Item>
            <Form.Item name="DNSDomainsText" label="匹配私有域名后缀（可选，每行一个）">
              <Input.TextArea rows={2} placeholder="corp.internal" />
            </Form.Item>
            <Button type="primary" htmlType="submit" loading={busy}>
              保存并发布
            </Button>
          </Form>
        )}
      </Space>
    </Card>
  )
}
