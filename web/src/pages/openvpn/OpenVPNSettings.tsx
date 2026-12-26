import type { Config, RemoteEndpoint } from '@/api/types'
import { useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Divider,
  Form,
  Grid,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Switch,
  Table,
  Tabs,
} from 'antd'

import { Icon } from '@/components/ui'

type Preview = { Current: Config | null; Candidate: Config; Revision: string; Redownload: boolean }
const defaults: Config = {
  ListenIP: '0.0.0.0',
  Port: 1194,
  TunnelNetwork: '10.8.0.0/24',
  TunnelNetworkV6: '',
  Routes: [],
  DNS: [],
  Protocol: 'udp',
  PublicHost: '',
  Forwarding: 'route',
  DNSSearch: [],
  TLSMinimum: '',
  DataCiphers: [],
  KeepaliveInterval: 10,
  KeepaliveTimeout: 60,
  SessionTimeout: 0,
  MaxClients: 0,
  MTU: 0,
  TLSCryptV2: false,
  ExtraRemotes: [],
}
const names: Record<keyof Config, string> = {
  ListenIP: '监听 IPv4',
  Port: '监听端口',
  TunnelNetwork: 'IPv4 隧道网段',
  TunnelNetworkV6: 'IPv6 隧道网段（可选）',
  Routes: '业务路由（IPv4/IPv6）',
  DNS: 'DNS 服务器（IPv4/IPv6）',
  Protocol: '传输协议',
  PublicHost: '客户端连接地址',
  Forwarding: '转发模式',
  DNSSearch: 'DNS 搜索域',
  TLSMinimum: '最低 TLS 版本',
  DataCiphers: '数据通道算法',
  KeepaliveInterval: '保活间隔',
  KeepaliveTimeout: '保活超时',
  SessionTimeout: '最长会话时间',
  MaxClients: '连接上限',
  MTU: '隧道 MTU',
  TLSCryptV2: '控制通道隐藏 (tls-crypt-v2)',
  ExtraRemotes: '备用接入点 (<connection>)',
}
type Section = 'listener' | 'routes' | 'dns' | 'security'
const sections: Record<Section, (keyof Config)[]> = {
  listener: ['PublicHost', 'ListenIP', 'Protocol', 'Port', 'ExtraRemotes'],
  routes: ['TunnelNetwork', 'TunnelNetworkV6', 'Forwarding', 'Routes'],
  dns: ['DNS', 'DNSSearch'],
  security: [
    'TLSMinimum',
    'DataCiphers',
    'TLSCryptV2',
    'KeepaliveInterval',
    'KeepaliveTimeout',
    'SessionTimeout',
    'MaxClients',
    'MTU',
  ],
}
function initial(config?: Config | null): Config {
  if (!config) return defaults
  return {
    ...defaults,
    ...config,
    Protocol: config.Protocol || 'udp',
    Forwarding: config.Forwarding || 'route',
    KeepaliveInterval: config.KeepaliveInterval || 10,
    KeepaliveTimeout: config.KeepaliveTimeout || 60,
    TLSCryptV2: Boolean(config.TLSCryptV2),
    ExtraRemotes: config.ExtraRemotes || [],
  }
}

export function VPNSettings({
  config,
  paused,
  send,
  onStatusChange,
}: {
  config?: Config | null
  paused: boolean
  send: (
    path: string,
    method: string,
    body: unknown,
    headers?: Record<string, string>,
  ) => Promise<Response>
  onStatusChange: () => Promise<void>
}) {
  const [form] = Form.useForm<Config>()
  const screens = Grid.useBreakpoint()
  const [tab, setTab] = useState<Section>('listener')
  const [preview, setPreview] = useState<Preview>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [published, setPublished] = useState(false)
  const handleError = (failure: unknown) => {
    const message = failure instanceof Error ? failure.message : '操作失败'
    const field = message.split(':')[0] as keyof Config
    const section = (Object.keys(sections) as Section[]).find((key) =>
      sections[key].includes(field),
    )
    if (section) {
      setTab(section)
      form.setFields([{ name: field, errors: [message.slice(field.length + 1).trim()] }])
    }
    setError(message)
  }
  const previewChanges = async () => {
    setBusy(true)
    setError('')
    setPublished(false)
    try {
      const values = form.getFieldsValue(true)
      const payload: Config = {
        ...values,
        TunnelNetworkV6: values.TunnelNetworkV6?.trim() || undefined,
      }
      setPreview(await (await send('config/preview', 'POST', payload)).json())
    } catch (error) {
      handleError(error)
    } finally {
      setBusy(false)
    }
  }
  const publish = async () => {
    if (!preview) return
    setBusy(true)
    setError('')
    try {
      await send('config', 'PUT', preview.Candidate, { 'X-Config-Revision': preview.Revision })
      form.setFieldsValue(initial(preview.Candidate))
      setPreview(undefined)
      setPublished(true)
    } catch (failure) {
      setPreview(undefined)
      handleError(failure)
    } finally {
      setBusy(false)
      await onStatusChange().catch(() => {})
    }
  }
  const input = (name: keyof Config, placeholder?: string) => (
    <Form.Item name={name} label={names[name]}>
      <Input placeholder={placeholder} />
    </Form.Item>
  )
  const select = (name: keyof Config, options: { value: string; label: string }[]) => (
    <Form.Item name={name} label={names[name]}>
      <Select options={options} />
    </Form.Item>
  )
  const list = (name: keyof Config, placeholder: string) => (
    <Form.Item name={name} label={names[name]}>
      <Select mode="tags" tokenSeparators={[',', ' ']} open={false} placeholder={placeholder} />
    </Form.Item>
  )
  const number = (name: keyof Config, max: number, suffix?: string) => (
    <Form.Item name={name} label={names[name]}>
      <InputNumber min={0} max={max} precision={0} suffix={suffix} style={{ width: '100%' }} />
    </Form.Item>
  )
  const show = (value: Config[keyof Config]) => {
    if (typeof value === 'boolean') return value ? '开启' : '关闭'
    if (Array.isArray(value)) {
      if (value.length === 0) return '—'
      if (typeof value[0] === 'object' && value[0] !== null) {
        return (value as RemoteEndpoint[])
          .map((r) => `${r.Host}:${r.Port}/${r.Protocol || 'udp'}`)
          .join('、')
      }
      return value.join('、')
    }
    return value === '' || value == null ? '—' : String(value)
  }
  const previous = initial(preview?.Current)
  const changed = preview
    ? (Object.keys(names) as (keyof Config)[]).filter(
        (key) => !preview.Current || show(previous[key]) !== show(preview.Candidate[key]),
      )
    : []

  return (
    <Card className="settings-card">
      <div>
        {error && <Alert className="settings-notice" type="error" showIcon title={error} />}
        {published && (
          <Alert className="settings-notice" type="success" showIcon title="配置已生效" />
        )}
        <Form form={form} layout="vertical" initialValues={initial(config)}>
          <Tabs
            className="settings-tabs"
            tabPlacement={screens.md ? 'start' : 'top'}
            activeKey={tab}
            onChange={(key) => setTab(key as Section)}
            items={[
              {
                key: 'listener',
                label: '连接设置',
                icon: <Icon name="settings" />,
                forceRender: true,
                children: (
                  <>
                    <div className="settings-section-heading">
                      <h2>连接设置</h2>
                      <p>设置客户端连接地址，以及网关监听的协议和端口。</p>
                    </div>
                    <div className="settings-grid">
                      {input('PublicHost', '留空使用部署地址')}
                      {input('ListenIP')}
                      {select('Protocol', [
                        { value: 'udp', label: 'UDP' },
                        { value: 'tcp', label: 'TCP' },
                      ])}
                      {number('Port', 65535)}
                    </div>
                    <Alert
                      type="info"
                      showIcon
                      title="修改连接地址、端口、协议或备用接入点后，用户需要重新下载连接配置。"
                    />
                    <Divider plain>备用接入点与自动回退（可选，最多 5 个）</Divider>
                    <Form.List name="ExtraRemotes">
                      {(fields, { add, remove }) => (
                        <Space orientation="vertical" style={{ width: '100%' }}>
                          {fields.map(({ key, name, ...rest }) => (
                            <Space key={key} align="baseline" wrap>
                              <Form.Item
                                {...rest}
                                name={[name, 'Host']}
                                rules={[{ required: true, message: '请输入地址' }]}
                              >
                                <Input placeholder="备用域名或 IP，如 tcp-vpn.example.com" />
                              </Form.Item>
                              <Form.Item
                                {...rest}
                                name={[name, 'Port']}
                                rules={[{ required: true, message: '端口' }]}
                              >
                                <InputNumber min={1} max={65535} placeholder="443" />
                              </Form.Item>
                              <Form.Item {...rest} name={[name, 'Protocol']} initialValue="tcp">
                                <Select
                                  style={{ width: 96 }}
                                  options={[
                                    { value: 'udp', label: 'UDP' },
                                    { value: 'tcp', label: 'TCP' },
                                  ]}
                                />
                              </Form.Item>
                              <Button danger type="text" onClick={() => remove(name)}>
                                移除
                              </Button>
                            </Space>
                          ))}
                          {fields.length < 5 && (
                            <Button
                              type="dashed"
                              onClick={() => add({ Host: '', Port: 443, Protocol: 'tcp' })}
                            >
                              添加备用接入点（如 TCP/443 回退）
                            </Button>
                          )}
                        </Space>
                      )}
                    </Form.List>
                  </>
                ),
              },
              {
                key: 'routes',
                label: '地址路由',
                icon: <Icon name="route" />,
                forceRender: true,
                children: (
                  <>
                    <div className="settings-section-heading">
                      <h2>地址路由</h2>
                      <p>配置隧道地址池与需要向客户端下发的业务路由。</p>
                    </div>
                    <div className="settings-grid">
                      {input('TunnelNetwork')}
                      {input('TunnelNetworkV6', '留空关闭，如 fd00:8::/64（/48–/96）')}
                      {select('Forwarding', [
                        { value: 'route', label: '路由转发' },
                        { value: 'nat', label: '源地址转换（NAT）' },
                      ])}
                      {list('Routes', '输入 IPv4 或 IPv6 CIDR 后按 Enter')}
                    </div>
                    <Alert
                      type="info"
                      showIcon
                      title="转发模式与业务路由说明"
                      description="Docker 容器部署或未配置内网回程路由的云 VPC 环境建议选择「源地址转换（NAT）」；「路由转发」需在业务网络/路由器配置指向本网关的回程路由。两种模式均严格执行资源授权策略；业务路由需包含目标内网网段，修改后客户端需重新连接生效。"
                    />
                  </>
                ),
              },
              {
                key: 'dns',
                label: '域名解析',
                icon: <Icon name="globe" />,
                forceRender: true,
                children: (
                  <>
                    <div className="settings-section-heading">
                      <h2>域名解析</h2>
                      <p>向客户端下发内部 DNS 服务器与域名。DNS 服务器需要对应的路由与资源授权。</p>
                    </div>
                    <div className="settings-grid">
                      {list('DNS', '输入 IPv4 或 IPv6 后按 Enter')}
                      {list('DNSSearch', '输入域名后按 Enter')}
                    </div>
                  </>
                ),
              },
              {
                key: 'security',
                label: '安全会话',
                icon: <Icon name="shield" />,
                forceRender: true,
                children: (
                  <>
                    <div className="settings-section-heading">
                      <h2>安全会话</h2>
                      <p>配置传输加密、会话保活与连接限制。</p>
                    </div>
                    <div className="settings-grid">
                      {select('TLSMinimum', [
                        { value: '', label: 'OpenVPN 默认' },
                        { value: '1.2', label: 'TLS 1.2' },
                        { value: '1.3', label: 'TLS 1.3' },
                      ])}
                      <Form.Item name="DataCiphers" label={names.DataCiphers}>
                        <Select
                          mode="multiple"
                          placeholder="留空使用 OpenVPN 默认"
                          options={['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'].map(
                            (value) => ({ value }),
                          )}
                        />
                      </Form.Item>
                      {number('KeepaliveInterval', 3600, '秒')}
                      {number('KeepaliveTimeout', 86400, '秒')}
                      {number('SessionTimeout', 604800, '秒')}
                      {number('MaxClients', 65535)}
                      {number('MTU', 9000, '字节')}
                      <Form.Item
                        name="TLSCryptV2"
                        label={names.TLSCryptV2}
                        valuePropName="checked"
                        extra="启用 OpenVPN 2.6 每设备独立 tls-crypt-v2 密钥，隐藏 TLS 握手特征并抵御未授权探测。切换此开关后，所有 OpenVPN 用户和接入节点须重新下载 .ovpn 配置。"
                      >
                        <Switch checkedChildren="开启" unCheckedChildren="关闭" />
                      </Form.Item>
                    </div>
                  </>
                ),
              },
            ]}
          />
          <div className="settings-footer">
            <span>
              <Icon name="info" />
              配置修改后，预览差异并发布生效
            </span>
            <Space>
              <Button
                disabled={busy}
                onClick={() => {
                  form.resetFields()
                  form.setFieldsValue(initial(config))
                  setError('')
                  setPublished(false)
                }}
              >
                重置修改
              </Button>
              <Button
                type="primary"
                loading={busy && !preview}
                onClick={() => void previewChanges()}
              >
                预览变更
              </Button>
            </Space>
          </div>
        </Form>
      </div>
      <Modal
        title="确认发布 VPN 配置"
        open={Boolean(preview)}
        width={680}
        onCancel={() => setPreview(undefined)}
        okText="发布配置"
        cancelText="返回编辑"
        confirmLoading={busy}
        okButtonProps={{ disabled: changed.length === 0 && !paused }}
        onOk={() => void publish()}
      >
        <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
          <Alert type="warning" showIcon title="发布将重启 OpenVPN，在线会话会断开。" />
          {preview?.Redownload && (
            <Alert
              type="info"
              showIcon
              title="连接地址、端口、协议、MTU、备用接入点或 tls-crypt-v2 有变更，用户和 OpenVPN 接入节点需要重新下载 .ovpn。"
            />
          )}
          <Table
            size="small"
            rowKey="field"
            pagination={false}
            dataSource={changed.map((field) => ({
              field,
              label: names[field],
              before: preview?.Current ? show(previous[field]) : '—',
              after: preview ? show(preview.Candidate[field]) : '—',
            }))}
            columns={[
              { title: '字段', dataIndex: 'label' },
              { title: '当前值', dataIndex: 'before' },
              { title: '候选值', dataIndex: 'after' },
            ]}
          />
        </Space>
      </Modal>
    </Card>
  )
}
