import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Form, Input, InputNumber, Space, Spin, Switch } from 'antd'
import type { DNSProxyConfig } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { useAdminData } from '@/layout/useAdminState'
import { useAction } from '@/shared/useAction'

type FormValues = {
  Enabled: boolean
  ListenPort: number
  UpstreamsText: string
  PrivateDomainsText: string
  EnforceAuthorization: boolean
  RetentionDays: number
}

function splitTokens(raw?: string): string[] {
  return String(raw || '')
    .split(/[\s,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export function DNSProxyTab() {
  const { request } = useSession()
  const { refresh: refreshAdmin } = useAdminData()
  const [form] = Form.useForm<FormValues>()
  const { act, busy, error, notice } = useAction()
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const cfg: DNSProxyConfig = await (await request('dns-proxy/config')).json()
      form.setFieldsValue({
        Enabled: Boolean(cfg.Enabled),
        ListenPort: cfg.ListenPort || 53,
        UpstreamsText: (cfg.Upstreams || []).join('\n'),
        PrivateDomainsText: (cfg.PrivateDomains || []).join('\n'),
        EnforceAuthorization: cfg.EnforceAuthorization ?? true,
        RetentionDays: cfg.RetentionDays || 14,
      })
    } finally {
      setLoading(false)
    }
  }, [form, request])

  useEffect(() => {
    void load()
  }, [load])

  const onSave = (values: FormValues) =>
    void act(async () => {
      const payload: DNSProxyConfig = {
        Enabled: Boolean(values.Enabled),
        ListenPort: values.ListenPort || 53,
        Upstreams: splitTokens(values.UpstreamsText),
        PrivateDomains: splitTokens(values.PrivateDomainsText),
        EnforceAuthorization: Boolean(values.EnforceAuthorization),
        RetentionDays: values.RetentionDays || 14,
      }
      await request('dns-proxy/config', 'PUT', payload)
      await load()
      await refreshAdmin().catch(() => {})
    }, '网关内置私有 DNS 代理配置已保存并发布至网关。')

  return (
    <>
      <div className="settings-section-heading">
        <h2>网关内置私有 DNS 代理（权限感知解析）</h2>
        <p>
          在网关隧道口（OpenVPN / WireGuard 网关 IP）监听纯 Go RFC 1035 DNS
          代理，按设备授权过滤私有域名（未授权直接返回 NXDOMAIN）并自动记录 DNS 查询审计日志。
        </p>
      </div>
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <Alert
          type="info"
          showIcon
          title="默认拒绝安全边界"
          description="仅当启用此功能时，nftables 才在 vpn_input/vpn_output 精确放行隧道接口到网关本机隧道 IP 的 53 端口；其余宿主机端口保持默认拒绝。启用后可在 OpenVPN 或 WireGuard 的 Split DNS 中填入网关隧道 IP（如 10.8.0.1 / 10.88.0.1）。"
        />
        {error && <Alert type="error" showIcon title={error} />}
        {notice && <Alert type="success" showIcon title={notice} />}
        <Spin spinning={loading}>
          <Form form={form} layout="vertical" onFinish={onSave}>
            <Form.Item name="Enabled" label="启用网关内置 DNS 代理" valuePropName="checked">
              <Switch checkedChildren="已启用" unCheckedChildren="关闭" />
            </Form.Item>
            <div className="settings-grid">
              <Form.Item name="ListenPort" label="隧道口监听端口" extra="标准 DNS 端口为 53。">
                <InputNumber min={1} max={65535} style={{ width: '100%' }} />
              </Form.Item>
              <Form.Item
                name="RetentionDays"
                label="DNS 查询日志保留天数"
                extra="1–365 天，默认 14 天，后台定时清理过期记录。"
              >
                <InputNumber min={1} max={365} style={{ width: '100%' }} />
              </Form.Item>
            </div>
            <Form.Item
              name="EnforceAuthorization"
              label="私有域名权限感知过滤（Split-Horizon NXDOMAIN）"
              valuePropName="checked"
              extra="开启后，若用户查询下方「受控私有域名」列表中的域名但无对应资源或解析目标 IP 授权，网关直接返回 NXDOMAIN 防止内网拓扑探测。"
            >
              <Switch checkedChildren="强制鉴权" unCheckedChildren="仅转发并审计" />
            </Form.Item>
            <Form.Item
              name="UpstreamsText"
              label="上游内网 DNS 服务器（最多 4 个）"
              extra="每行填写一个 IP 或 IP:端口，例如 10.0.0.53 或 10.0.0.53:53。"
            >
              <Input.TextArea rows={2} placeholder={'10.0.0.53\n10.0.0.54:53'} />
            </Form.Item>
            <Form.Item
              name="PrivateDomainsText"
              label="受控私有域名后缀"
              extra="每行填写一个私有域名后缀，例如 corp.internal、prod.local；命中这些后缀的查询将受权限感知过滤保护。"
            >
              <Input.TextArea rows={2} placeholder={'corp.internal\nprod.local'} />
            </Form.Item>
            <Button type="primary" htmlType="submit" loading={busy}>
              保存并发布至网关
            </Button>
          </Form>
        </Spin>
      </Space>
    </>
  )
}
