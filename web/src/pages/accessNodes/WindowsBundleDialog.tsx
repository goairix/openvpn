import { Alert, Form, Input, Modal, Typography } from 'antd'
import { useAction } from '@/shared/useAction'
import type { AccessNode } from '@/pages/accessNodes/types'

export function WindowsBundleDialog({
  node,
  close,
  download,
}: {
  node: AccessNode
  close: () => void
  download: (address?: string) => Promise<void>
}) {
  const [form] = Form.useForm<{ LanAddress?: string }>()
  const { act, error, busy } = useAction()

  return (
    <Modal
      open
      title="下载 Windows 节点部署包"
      okText="下载部署包"
      cancelText="取消"
      confirmLoading={busy}
      onCancel={close}
      onOk={form.submit}
    >
      <Alert
        type="info"
        showIcon
        title="安装到专用 Windows 接入节点"
        description={
          '安装官方 WireGuard 后，解压部署包，以管理员身份运行 install.ps1。' +
          (node.AccessMode === 'tunnel'
            ? '仅安装隧道服务，无需内网地址或转发设置。'
            : '按指定内网地址配置接口转发、开机服务和重连恢复。')
        }
      />
      {error && <Alert type="error" showIcon title={error} />}
      <Form
        form={form}
        onFinish={({ LanAddress }) =>
          void act(async () => {
            await download(LanAddress)
            close()
          })
        }
        layout="vertical"
        name="windows-node"
      >
        {node.AccessMode === 'tunnel' ? (
          <Alert
            type="info"
            showIcon
            title="只安装节点隧道服务，不配置内网转发；也可直接下载配置导入官方客户端。"
          />
        ) : (
          <Form.Item
            name="LanAddress"
            label="Windows 内网 IPv4"
            rules={[{ required: true, message: '填写 Windows 的内网 IPv4 地址' }]}
            extra={'应位于本节点承载网段：' + (node.Prefixes?.join('、') || '')}
          >
            <Input placeholder="填写此节点实际内网地址" />
          </Form.Item>
        )}
      </Form>
      <Typography.Paragraph type="secondary">
        部署包含节点私钥，请仅交给本节点管理员。内网方式需配置回程路由；业务服务的本机防火墙规则由节点管理员设置，本包不会自动开放
        RDP 或其他端口。
      </Typography.Paragraph>
    </Modal>
  )
}
