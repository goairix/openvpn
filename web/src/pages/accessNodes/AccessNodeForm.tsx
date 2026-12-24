import { Alert, Form, Input, InputNumber, Modal, Select, Switch } from 'antd'
import { errorMessage } from '@/api/client'
import { splitAddresses } from '@/shared/addressInput'
import { useAction } from '@/shared/useAction'
import type { AccessNode, AccessNodesStatus } from '@/pages/accessNodes/types'

type AccessNodeFields = {
  Name: string
  Protocol: NonNullable<AccessNode['Protocol']>
  AccessMode: NonNullable<AccessNode['AccessMode']>
  Prefixes?: string
  Enabled: boolean
  Mapped: boolean
  MappingText?: string
  MappingPort?: number
  HAGroupID?: string
  HAPriority?: number
}

export function AccessNodeForm({
  node,
  status,
  close,
  save,
}: {
  node: Partial<AccessNode>
  status: AccessNodesStatus
  close: () => void
  save: (path: string, method: string, body: unknown) => Promise<void>
}) {
  const initialValues: Partial<AccessNodeFields> = {
    Name: node.Name,
    Enabled: node.Enabled,
    Protocol: node.Protocol || 'openvpn',
    AccessMode: node.AccessMode || 'lan',
    Prefixes: node.Prefixes?.join('\n'),
    Mapped: Boolean(node.Mappings?.length),
    MappingText: node.Mappings?.map((item) => item.Access).join('\n'),
    MappingPort: node.MappingPort,
    HAGroupID: node.HAGroupID || '',
    HAPriority: node.HAPriority || 100,
  }
  const [form] = Form.useForm<AccessNodeFields>()
  const protocol = Form.useWatch('Protocol', form) ?? initialValues.Protocol
  const mode = Form.useWatch('AccessMode', form) ?? initialValues.AccessMode
  const mapped = Form.useWatch('Mapped', form) ?? initialValues.Mapped
  const portRange = status.MappingPorts
  const { act, busy, error } = useAction()

  function submit(values: AccessNodeFields) {
    void act(async () => {
      const accessMode = values.Protocol === 'wireguard' ? values.AccessMode : 'lan'
      const prefixes = accessMode === 'tunnel' ? [] : splitAddresses(values.Prefixes)
      const mapped = values.Protocol === 'wireguard' && accessMode === 'lan' && values.Mapped
      const access = splitAddresses(values.MappingText)
      try {
        await save(
          node.ID ? 'sites/' + encodeURIComponent(node.ID) : 'sites',
          node.ID ? 'PUT' : 'POST',
          {
            Protocol: values.Protocol,
            Name: values.Name,
            Enabled: values.Enabled,
            AccessMode: accessMode,
            Prefixes: prefixes,
            ...(!mapped &&
              accessMode === 'lan' && {
                HAGroupID: (values.HAGroupID || '').trim(),
                HAPriority: values.HAPriority || 100,
              }),
            ...(mapped && {
              MappingPort: values.MappingPort,
              Mappings: prefixes.map((prefix, index) => ({ Real: prefix, Access: access[index] })),
            }),
          },
        )
      } catch (failure) {
        const message = errorMessage(failure)
        if (mapped && /UDP|端口/.test(message))
          form.setFields([{ name: 'MappingPort', errors: [message] }])
        throw failure
      }
      close()
    })
  }

  return (
    <Modal
      open
      title={node.ID ? '编辑节点' : '添加节点'}
      okText="保存并发布"
      cancelText="取消"
      confirmLoading={busy}
      onCancel={close}
      onOk={form.submit}
    >
      {error && <Alert type="error" title={error} showIcon />}
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        title="仅用于远端隔离内网或专用目标主机"
        description="如果目标内网可由当前 VPN 网关直接访问（例如同 VPC 内网），无需创建节点，请直接在「资源授权」中选择「公网网关（直接可达）」。"
      />
      <Form
        name="node"
        form={form}
        layout="vertical"
        initialValues={initialValues}
        onFinish={submit}
      >
        <Form.Item
          name="Name"
          label="节点名称"
          rules={[{ required: true, message: '填写节点名称' }]}
        >
          <Input placeholder="例如：运维服务器" />
        </Form.Item>
        <Form.Item name="Protocol" label="接入协议" extra="更换协议前须先停用并确认旧凭证已吊销。">
          <Select
            onChange={(value) =>
              form.setFieldValue('AccessMode', value === 'wireguard' ? 'tunnel' : 'lan')
            }
            options={[
              { value: 'openvpn', label: 'OpenVPN' },
              { value: 'wireguard', label: 'WireGuard' },
            ]}
          />
        </Form.Item>
        {protocol === 'wireguard' && (
          <Form.Item name="AccessMode" label="访问方式">
            <Select
              options={[
                { value: 'tunnel', label: '隧道地址访问' },
                { value: 'lan', label: '内网资源访问' },
              ]}
            />
          </Form.Item>
        )}
        {protocol === 'wireguard' && mode === 'tunnel' ? (
          <Alert
            type="info"
            showIcon
            title="通过固定 WireGuard 地址访问节点本机，无需内网地址或转发设置。"
          />
        ) : (
          <Form.Item
            name="Prefixes"
            label="承载 IPv4 网段"
            rules={[{ required: true, message: '填写 CIDR 网段' }]}
            extra="每行一个 CIDR，不得与 VPN 地址池重叠；重复内网需启用地址映射。"
          >
            <Input.TextArea rows={4} placeholder="例如：192.168.20.0/24" />
          </Form.Item>
        )}
        {protocol === 'wireguard' && mode === 'lan' && (
          <>
            <Form.Item
              name="Mapped"
              label="地址映射"
              valuePropName="checked"
              extra="多个节点使用相同内网时开启。用户通过独立访问地址连接；已有节点需先停用并吊销旧凭证。"
            >
              <Switch />
            </Form.Item>
            {mapped && (
              <>
                <Form.Item
                  name="MappingText"
                  label="VPN 访问网段"
                  extra="与上面的承载网段逐行对应，前缀长度相同；访问网段须在平台内唯一。"
                  rules={[
                    { required: true, message: '填写映射访问网段' },
                    ({ getFieldValue }) => ({
                      validator: (_, v) => {
                        return splitAddresses(v).length ===
                          splitAddresses(getFieldValue('Prefixes')).length
                          ? Promise.resolve()
                          : Promise.reject(new Error('访问网段数量须与承载网段一致'))
                      },
                    }),
                  ]}
                >
                  <Input.TextArea rows={3} placeholder="例如：172.22.102.0/24" />
                </Form.Item>
                <Form.Item
                  name="MappingPort"
                  label="节点 UDP 端口"
                  extra={
                    portRange
                      ? `允许范围：${portRange.Start}–${portRange.End}；停用或删除待清理节点仍占用端口。`
                      : '端口范围加载失败，请刷新后重试。'
                  }
                  rules={[
                    { required: true, message: '填写节点 UDP 端口' },
                    () => ({
                      validator: (_, v) => {
                        if (
                          !portRange ||
                          !Number.isInteger(v) ||
                          v < portRange.Start ||
                          v > portRange.End
                        )
                          return Promise.reject(new Error('端口必须是允许范围内的整数'))
                        if (status.nodes.some((s) => s.ID !== node.ID && s.MappingPort === v))
                          return Promise.reject(new Error('UDP 端口已被其他节点占用'))
                        return Promise.resolve()
                      },
                    }),
                  ]}
                >
                  <InputNumber min={portRange?.Start} max={portRange?.End} disabled={!portRange} />
                </Form.Item>
              </>
            )}
          </>
        )}
        {protocol === 'wireguard' && mode === 'lan' && (
          <Form.Item>
            <Alert
              type="info"
              showIcon
              title="内网资源访问需要配置转发"
              description={
                <>
                  <ol style={{ paddingLeft: 18, margin: '8px 0' }}>
                    <li>
                      在接入节点启用 IPv4 转发，允许流量在 WireGuard 隧道网卡与内网网卡之间转发。
                    </li>
                    <li>
                      在内网网关或目标设备添加回程静态路由：目的网段填本平台 VPN
                      客户端地址池，下一跳填接入节点的内网 IP，让响应流量经节点返回隧道。
                    </li>
                    <li>节点与目标设备的防火墙需放行相应业务流量及回包。</li>
                  </ol>
                  <span>保存节点不会自动完成内网侧配置；仅建立隧道连接还不能保证资源可达。</span>
                </>
              }
            />
          </Form.Item>
        )}
        {protocol === 'openvpn' && (
          <Form.Item>
            <Alert
              type="info"
              showIcon
              title="OpenVPN 接入节点使用说明"
              description="保存后需在节点列表点击「下载配置」并部署到远端节点机器，使节点连回本网关，同时在远端节点开启 IPv4 转发与回程路由（或 SNAT）；节点未签发凭证并上线前，关联资源不会生效。"
            />
          </Form.Item>
        )}
        {mode === 'lan' && !mapped && (
          <>
            <Form.Item
              name="HAGroupID"
              label="主备高可用组 ID（HA Group，可选）"
              extra="为同一内网部署主/备双节点时填写相同组名（如 dc-bj），同组节点须声明相同协议与承载网段，网关任一时刻仅激活优先级最高的健康节点。"
            >
              <Input placeholder="留空表示独立单节点，例如：dc-bj" maxLength={64} />
            </Form.Item>
            <Form.Item
              name="HAPriority"
              label="HA 选举优先级（1–1000，数值越小越优先）"
              extra="主节点建议填 10，备节点填 20；默认 100。"
            >
              <InputNumber min={1} max={1000} precision={0} style={{ width: '100%' }} />
            </Form.Item>
          </>
        )}
        <Form.Item
          name="Enabled"
          label="启用节点"
          valuePropName="checked"
          extra="停用会撤销访问并吊销旧凭证；重新启用后需下载新配置。"
        >
          <Switch />
        </Form.Item>
      </Form>
    </Modal>
  )
}
