import { Alert, Form, Input, Modal, Select } from 'antd'
import type { AdminState } from '@/api/types'
import { splitAddresses } from '@/shared/addressInput'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

export type ResourceDraft = {
  id?: string
  Name: string
  SiteID: string
  Addresses: string
  Ports: string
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

  const submit = ({ Name, SiteID, Addresses, Ports }: ResourceDraft) =>
    void act(async () => {
      await save(
        draft.id ? 'resources/' + encodeURIComponent(draft.id) : 'resources',
        draft.id ? 'PUT' : 'POST',
        {
          Name,
          SiteID: SiteID || '',
          Addresses: splitAddresses(Addresses),
          Ports: (Ports || '')
            .split(/[\n;\s]+/)
            .map((item) => item.trim())
            .filter(Boolean),
        },
      )
      onSaved()
    })

  return (
    <Modal
      open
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
          label="IPv4 地址或 CIDR"
          rules={required}
          extra="每行一个地址或网段，也可使用逗号分隔"
        >
          <Input.TextArea
            readOnly={selectedNode?.AccessMode === 'tunnel'}
            rows={5}
            placeholder={'10.20.0.0/24\n10.30.0.8'}
          />
        </Form.Item>
        <Form.Item
          name="Ports"
          label="端口与协议限制（可选）"
          extra="留空表示不限制协议和端口；填写格式如 tcp:5432、tcp:80,443、tcp:8000-8080 或 udp:53（每行一条）。"
        >
          <Input.TextArea
            rows={3}
            placeholder={'留空表示允许全部端口\n例如：\ntcp:5432\ntcp:8000-8080'}
          />
        </Form.Item>
      </Form>
    </Modal>
  )
}
