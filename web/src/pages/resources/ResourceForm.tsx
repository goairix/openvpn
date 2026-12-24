import { Alert, Divider, Form, Input, InputNumber, Modal, Select, Switch } from 'antd'
import type { AdminState } from '@/api/types'
import { splitAddresses } from '@/shared/addressInput'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

export type ResourceDraft = {
  id?: string
  Name: string
  SiteID: string
  Addresses: string
  Domains?: string
  Ports: string
  Description?: string
  Tags?: string[]
  OwnerIDs?: string[]
  Requestable?: boolean
  MaxGrantTTLHours?: number
  RequireStepUp?: boolean
  GatewayGroupID?: string
  AllowICMP?: boolean
}

export function ResourceForm({
  draft,
  data,
  save,
  close,
  onSaved,
}: {
  draft: ResourceDraft
  data?: AdminState['Data']
  save: (path: string, method: string, body: unknown) => Promise<void>
  close: () => void
  onSaved: () => void
}) {
  const [form] = Form.useForm<ResourceDraft>()
  const { act, busy, error } = useAction()
  const selectedNodeID = Form.useWatch('SiteID', form) ?? draft.SiteID
  const selectedNode = data?.SiteOptions?.find((node) => node.ID === selectedNodeID)
  const nodes = Object.entries(data?.SiteNames || {}).map(([value, label]) => ({ value, label }))
  const userOptions = (data?.Users || []).map((u) => ({
    value: u.ID,
    label:
      u.DisplayName && u.DisplayName !== u.Username
        ? `${u.DisplayName}（${u.Username}）`
        : u.Username,
  }))

  const submit = (values: ResourceDraft) =>
    void act(async () => {
      await save(
        draft.id ? 'resources/' + encodeURIComponent(draft.id) : 'resources',
        draft.id ? 'PUT' : 'POST',
        {
          Name: values.Name,
          SiteID: values.SiteID || '',
          Addresses: splitAddresses(values.Addresses),
          Domains: (values.Domains || '')
            .split(/[\n,;]+/)
            .map((item) => item.trim())
            .filter(Boolean),
          Ports: (values.Ports || '')
            .split(/[\n;]+/)
            .map((item) => item.trim())
            .filter(Boolean),
          Description: values.Description || '',
          Tags: values.Tags || [],
          OwnerIDs: values.OwnerIDs || [],
          Requestable: Boolean(values.Requestable),
          MaxGrantTTLHours: values.MaxGrantTTLHours || 0,
          RequireStepUp: Boolean(values.RequireStepUp),
          GatewayGroupID: (values.GatewayGroupID || '').trim(),
          AllowICMP: Boolean(values.AllowICMP),
        },
      )
      onSaved()
    })

  return (
    <Modal
      open
      width={620}
      title={draft.id ? '编辑资源' : '添加资源'}
      okText="保存"
      cancelText="取消"
      onOk={form.submit}
      onCancel={close}
      confirmLoading={busy}
    >
      {error && <Alert type="error" showIcon title={error} />}
      <Form form={form} layout="vertical" initialValues={draft} onFinish={submit}>
        <Form.Item name="Name" label="资源名称" rules={required}>
          <Input />
        </Form.Item>
        <Form.Item
          name="SiteID"
          label="关联节点"
          extra="目标与当前 VPN 网关直连（如同 VPC / 局域网）选「公网网关（直接可达）」；目标位于远端隔离内网且已部署接入节点时才选择对应节点。"
        >
          <Select
            options={[{ value: '', label: '公网网关（直接可达）' }, ...nodes]}
            onChange={(id) => {
              const node = data?.SiteOptions?.find((option) => option.ID === id)
              if (node?.AccessMode === 'tunnel')
                form.setFieldValue('Addresses', node.TunnelAddress + '/32')
              else if (selectedNode?.AccessMode === 'tunnel') form.setFieldValue('Addresses', '')
            }}
          />
        </Form.Item>
        <Form.Item
          name="Addresses"
          label="IPv4 / IPv6 地址或 CIDR"
          rules={[
            ({ getFieldValue }) => ({
              validator(_, value: string) {
                const hasAddr = splitAddresses(value || '').length > 0
                const hasDom = String(getFieldValue('Domains') || '')
                  .split(/[\n,;]+/)
                  .some((item) => item.trim().length > 0)
                if (hasAddr || hasDom) return Promise.resolve()
                return Promise.reject(new Error('请至少填写一个 IPv4/IPv6 地址/CIDR 或内网域名'))
              },
            }),
          ]}
          extra="每行一个 IPv4/IPv6 地址或网段，也可使用逗号分隔；如已填写下方内网域名则此处可留空"
        >
          <Input.TextArea
            readOnly={selectedNode?.AccessMode === 'tunnel'}
            rows={3}
            placeholder={'10.20.0.0/24\n10.30.0.8\nfd10:20::/64'}
          />
        </Form.Item>
        {selectedNode?.AccessMode !== 'tunnel' && (
          <Form.Item
            name="Domains"
            label="内网域名（FQDN，可选）"
            extra="每行一个完整域名（不支持通配符，最多 16 个），如 git.corp.internal。后台定期解析 A（及可选 AAAA）记录并自动过滤环回/元数据/隧道池地址。"
          >
            <Input.TextArea rows={2} placeholder={'git.corp.internal\ndb-ro.corp.internal'} />
          </Form.Item>
        )}
        <Form.Item
          name="Ports"
          label="端口与协议限制（可选）"
          extra="留空表示不限制协议和端口；填写格式如 tcp:5432、tcp:80,443、tcp:8000-8080 或 udp:53（每行一条）。"
        >
          <Input.TextArea rows={2} placeholder={'留空表示允许全部端口\n例如：tcp:5432'} />
        </Form.Item>
        <Form.Item
          name="AllowICMP"
          label="允许 ICMP 探测（Ping / Echo）"
          valuePropName="checked"
          extra="即使上面限制了 TCP/UDP 端口，开启此项也会在网关防火墙精确放行 ICMPv4/ICMPv6 Echo Request & Reply，便于运维排障（核心数据库建议保持关闭）。"
        >
          <Switch checkedChildren="允许 Ping" unCheckedChildren="禁止" />
        </Form.Item>
        <Divider plain>零信任治理属性（可选）</Divider>
        <Form.Item name="Description" label="业务说明">
          <Input placeholder="例如：核心生产 PostgreSQL 只读集群" maxLength={256} />
        </Form.Item>
        <Form.Item name="Tags" label="标签" extra="按回车添加标签（如 prod、db、core）">
          <Select mode="tags" tokenSeparators={[',', ' ']} placeholder="输入标签" />
        </Form.Item>
        <Form.Item
          name="OwnerIDs"
          label="资源负责人（Owner）"
          extra="资源负责人可在个人门户审批该资源的临时权限申请与定期复核（不可自批）。"
        >
          <Select
            mode="multiple"
            allowClear
            showSearch={{ optionFilterProp: 'label' }}
            options={userOptions}
            placeholder="选择负责人"
          />
        </Form.Item>
        <Form.Item name="Requestable" label="开放自助申请（JIT）" valuePropName="checked">
          <Switch checkedChildren="开放" unCheckedChildren="关闭" />
        </Form.Item>
        <Form.Item
          name="MaxGrantTTLHours"
          label="单次自助申请最长时长（小时）"
          extra="0 表示使用默认上限 24 小时，最大 720 小时（30 天）。"
        >
          <InputNumber min={0} max={720} style={{ width: '100%' }} />
        </Form.Item>
        <Form.Item
          name="RequireStepUp"
          label="访问需数据面重认证（Step-Up）"
          valuePropName="checked"
          extra="开启后，用户在访问此资源前必须在个人门户完成有效期内的数据面重认证。"
        >
          <Switch checkedChildren="强制" unCheckedChildren="不强制" />
        </Form.Item>
        <Form.Item
          name="GatewayGroupID"
          label="归属网关组 ID（多网关集群可选）"
          extra="留空默认归属内置默认网关组（default）；多地域部署时可填写在「集群与灾备」创建的网关组 ID。"
        >
          <Input placeholder="留空表示 default" maxLength={64} />
        </Form.Item>
      </Form>
    </Modal>
  )
}
