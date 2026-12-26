import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Form, Input, InputNumber, Popconfirm, Space, Switch, Tag } from 'antd'
import type { ApiRequest } from '@/api/client'
import type { UDPPortRange } from '@/api/types'

type WireGuardAPIConfig = {
  MappingPorts?: UDPPortRange
  Enabled: boolean
  Port: number
  PublicHost: string
  TunnelNetwork: string
  TunnelNetworkV6?: string
  MTU: number
  EnablePSK?: boolean
  PSKGeneration?: number
  WSTunnelEnabled?: boolean
  WSTunnelPort?: number
  WSTunnelPath?: string
  SplitDNS?: string[] | null
  SplitDNSDomains?: string[] | null
}

type FormValues = {
  MappingPorts?: UDPPortRange
  Enabled: boolean
  Port: number
  PublicHost: string
  TunnelNetwork: string
  TunnelNetworkV6?: string
  MTU: number
  EnablePSK?: boolean
  WSTunnelEnabled?: boolean
  WSTunnelPort?: number
  WSTunnelPath?: string
  SplitDNSText?: string
  SplitDNSDomainsText?: string
}

const defaults: FormValues = {
  Enabled: true,
  Port: 51820,
  PublicHost: '',
  TunnelNetwork: '',
  TunnelNetworkV6: '',
  MTU: 1420,
  EnablePSK: false,
  WSTunnelEnabled: false,
  WSTunnelPort: 443,
  WSTunnelPath: '/wg-tunnel',
  MappingPorts: { Start: 52000, End: 52199 },
  SplitDNSText: '',
  SplitDNSDomainsText: '',
}

function splitList(raw?: string): string[] {
  return String(raw || '')
    .split(/[\s,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export function WireGuardSettings({
  send,
  refresh,
}: {
  send: ApiRequest
  refresh: () => Promise<void>
}) {
  const [form] = Form.useForm<FormValues>(),
    [busy, setBusy] = useState(false),
    [ready, setReady] = useState(false),
    [pskGen, setPskGen] = useState(0),
    [pskEnabledSaved, setPskEnabledSaved] = useState(false),
    [error, setError] = useState(''),
    [notice, setNotice] = useState('')
  const applyConfig = useCallback(
    (c: WireGuardAPIConfig | null) => {
      if (c) {
        setPskGen(c.PSKGeneration || 0)
        setPskEnabledSaved(Boolean(c.Enabled && c.EnablePSK))
        form.setFieldsValue({
          Enabled: c.Enabled,
          Port: c.Port,
          PublicHost: c.PublicHost,
          TunnelNetwork: c.TunnelNetwork,
          TunnelNetworkV6: c.TunnelNetworkV6 || '',
          MTU: c.MTU,
          EnablePSK: Boolean(c.EnablePSK),
          WSTunnelEnabled: Boolean(c.WSTunnelEnabled),
          WSTunnelPort: c.WSTunnelPort || 443,
          WSTunnelPath: c.WSTunnelPath || '/wg-tunnel',
          MappingPorts: c.MappingPorts || defaults.MappingPorts,
          SplitDNSText: (c.SplitDNS || []).join('\n'),
          SplitDNSDomainsText: (c.SplitDNSDomains || []).join('\n'),
        })
      } else {
        setPskGen(0)
        setPskEnabledSaved(false)
        form.setFieldsValue(defaults)
      }
    },
    [form],
  )

  useEffect(() => {
    let active = true
    void send('wireguard', 'GET')
      .then((r) => r.json())
      .then((c: WireGuardAPIConfig | null) => {
        if (active) {
          applyConfig(c)
          setReady(true)
        }
      })
      .catch((e) => {
        if (active) setError(e.message)
      })
    return () => {
      active = false
    }
  }, [applyConfig, send])

  const rotatePSK = async () => {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await send('wireguard/psk/rotate', 'POST', {})
      const refreshed: WireGuardAPIConfig | null = await (await send('wireguard', 'GET')).json()
      setPskGen(refreshed?.PSKGeneration || pskGen + 1)
      setNotice(
        '已轮换所有 WireGuard 设备的抗量子预共享密钥并发布至网关，客户端需重新下载或通过 openvpn-sync 同步最新配置。',
      )
    } catch (e) {
      setError(e instanceof Error ? e.message : '轮换 PSK 失败')
    } finally {
      await refresh().catch(() => {})
      setBusy(false)
    }
  }
  return (
    <Card title="WireGuard 网关">
      <Space orientation="vertical" size="large" style={{ width: '100%' }}>
        <Alert
          type="info"
          showIcon
          title="独立隧道，共用账号与资源授权"
          description="仅分流已授权的 IPv4 资源，不设置默认路由。地址池须与 OpenVPN、节点及实际本地网络错开。"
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
              const splitDNS = splitList(values.SplitDNSText)
              const splitDomains = splitList(values.SplitDNSDomainsText)
              const payload: WireGuardAPIConfig = {
                Enabled: Boolean(values.Enabled),
                Port: values.Port,
                PublicHost: values.PublicHost,
                TunnelNetwork: values.TunnelNetwork,
                ...(values.TunnelNetworkV6?.trim()
                  ? { TunnelNetworkV6: values.TunnelNetworkV6.trim() }
                  : {}),
                MTU: values.MTU,
                EnablePSK: Boolean(values.EnablePSK),
                WSTunnelEnabled: Boolean(values.WSTunnelEnabled),
                ...(values.WSTunnelEnabled
                  ? {
                      WSTunnelPort: values.WSTunnelPort || 443,
                      WSTunnelPath: values.WSTunnelPath?.trim() || '/wg-tunnel',
                    }
                  : {}),
                MappingPorts: values.MappingPorts,
                SplitDNS: splitDNS.length > 0 ? splitDNS : [],
                SplitDNSDomains: splitDomains.length > 0 ? splitDomains : [],
              }
              await send('wireguard', 'PUT', payload)
              const refreshed: WireGuardAPIConfig | null = await (
                await send('wireguard', 'GET')
              ).json()
              applyConfig(refreshed)
              setNotice('配置已保存，发布结果以网关状态为准。')
            } catch (e) {
              setError(e instanceof Error ? e.message : '保存失败')
            } finally {
              await refresh().catch(() => {})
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
            name="TunnelNetworkV6"
            label="隧道 IPv6 地址池（可选，双栈）"
            extra="留空保持纯 IPv4；填写规范 IPv6 单播网段（/48–/96，如 fd00:9::/64），须与 OpenVPN IPv6 地址池错开。开启后设备自动按确定性偏移分配 IPv6 隧道地址。"
          >
            <Input placeholder="留空关闭，例如 fd00:9::/64" />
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
          <Form.Item
            name="EnablePSK"
            label="抗量子预共享密钥（Per-Peer PQ-PSK）"
            valuePropName="checked"
            extra="开启后网关为每个 WireGuard Peer 生成独立 256-bit PresharedKey（仅存于网关 0600 文件，不落库），抵御未来量子计算机「先截获后解密」攻击。开启或轮换后客户端需重新下载或通过 openvpn-sync 同步配置。"
          >
            <Switch checkedChildren="已启用" unCheckedChildren="关闭" />
          </Form.Item>
          {pskEnabledSaved && (
            <Space style={{ marginBottom: 16 }} wrap>
              <Tag color="purple">PSK 代次：v{pskGen}</Tag>
              <Popconfirm
                title="轮换所有 WireGuard 设备的预共享密钥？"
                description="轮换后网关立即生效新 PSK，现有 WireGuard 客户端需重新下载 .conf 或运行 openvpn-sync 才能继续通信。"
                okText="确认轮换"
                cancelText="取消"
                onConfirm={() => void rotatePSK()}
              >
                <Button danger disabled={busy}>
                  一键轮换全量 PSK
                </Button>
              </Popconfirm>
            </Space>
          )}

          <Form.Item
            name="WSTunnelEnabled"
            label="抗封锁 WireGuard-over-TLS（WSS 443 封装）"
            valuePropName="checked"
            extra="在酒店、机场或封锁 UDP 的企业防火墙环境中，将 WireGuard UDP 封装在 TLS WebSocket 中穿透 443 端口；客户端运行 openvpn-sync tunnel 即可自动发现并建立本地中继。"
          >
            <Switch checkedChildren="已启用" unCheckedChildren="关闭" />
          </Form.Item>
          <Space wrap style={{ marginBottom: 8 }}>
            <Form.Item name="WSTunnelPort" label="TLS 监听端口">
              <InputNumber min={1} max={65535} placeholder="443" />
            </Form.Item>
            <Form.Item name="WSTunnelPath" label="WebSocket 升级路径">
              <Input placeholder="/wg-tunnel" style={{ width: 220 }} />
            </Form.Item>
          </Space>

          <Alert
            style={{ marginBottom: 16 }}
            type="warning"
            showIcon
            title="可选受控内网 Split DNS（按需勾选下发）"
            description="须成对填写内网 DNS 服务器 IPv4（1–3 个）与私有域名后缀（1–16 个）。仅对已获得对应 DNS 服务器访问权限（全端口或 udp:53）且在个人页手动勾选开启的用户下发。注意：仅 macOS / iOS 官方 WireGuard 客户端支持原生按域分流，Windows / Android / Linux 客户端可能接管全局 DNS。"
          />
          <Form.Item
            name="SplitDNSText"
            label="受控内网 DNS 服务器（可选，IPv4）"
            extra="每行或逗号分隔填写 1–3 个内网 DNS IPv4 地址（留空表示不提供 Split DNS）。"
          >
            <Input.TextArea rows={2} placeholder="例如：10.0.0.53" />
          </Form.Item>
          <Form.Item
            name="SplitDNSDomainsText"
            label="私有域名后缀（可选，与 DNS 成对配置）"
            extra="每行或逗号分隔填写 1–16 个受控内网后缀（不含 ~ 前缀），如 corp.internal；生成的 WireGuard 配置输出 DNS = 10.0.0.53, corp.internal。"
          >
            <Input.TextArea rows={2} placeholder="例如：corp.internal" />
          </Form.Item>

          <Button type="primary" htmlType="submit" loading={busy} disabled={!ready}>
            保存并发布
          </Button>
        </Form>
      </Space>
    </Card>
  )
}
