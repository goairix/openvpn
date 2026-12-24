import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd'
import { useSession } from '@/auth/sessionContext'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

type PersonalToken = {
  ID: string
  Name: string
  TokenPrefix: string
  CreatedAt: string
  ExpiresAt?: string
  LastUsedAt?: string
  RevokedAt?: string
}

export function SyncTokenModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { request } = useSession()
  const { act, busy, error, clear } = useAction()
  const [items, setItems] = useState<PersonalToken[]>([])
  const [createdToken, setCreatedToken] = useState('')
  const [form] = Form.useForm()

  const load = useCallback(async () => {
    try {
      const list: PersonalToken[] = await (await request('me/tokens')).json()
      setItems(Array.isArray(list) ? list : [])
    } catch {
      // Ignore if endpoint is unavailable.
    }
  }, [request])

  useEffect(() => {
    if (open) {
      clear()
      setCreatedToken('')
      void load()
    }
  }, [open, clear, load])

  const create = (values: { Name: string; ExpiresInDays: number }) =>
    void act(async () => {
      const res: { Token: string } = await (
        await request('me/tokens', 'POST', {
          Name: values.Name,
          ExpiresInDays: values.ExpiresInDays || 90,
        })
      ).json()
      setCreatedToken(res.Token)
      form.resetFields()
      await load()
    })

  const revoke = (id: string) =>
    void act(async () => {
      await request(`me/tokens/${encodeURIComponent(id)}`, 'DELETE')
      await load()
    })

  return (
    <Modal
      open={open}
      onCancel={onClose}
      footer={null}
      title="CLI 配置同步令牌 (openvpn-sync)"
      width={680}
    >
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <Alert
          type="info"
          showIcon
          title="最小权限个人同步令牌"
          description="仅允许 openvpn-sync CLI 查询个人已授权资源与自动同步/续签个人 .ovpn/.conf 配置，无法修改密码、停用 MFA 或访问管理端。每账号最多 5 个活跃令牌。"
        />
        {error && <Alert type="error" showIcon title={error} />}
        {createdToken && (
          <Alert
            type="success"
            showIcon
            title="新令牌已生成（仅展示一次，请保存到本地 0600 文件）"
            description={
              <Space orientation="vertical" size="small" style={{ width: '100%', marginTop: 8 }}>
                <Typography.Paragraph copyable={{ text: createdToken }} code style={{ margin: 0 }}>
                  {createdToken}
                </Typography.Paragraph>
                <Typography.Paragraph
                  code
                  style={{ margin: 0 }}
                  copyable={{
                    text: `OPENVPN_SYNC_TOKEN="${createdToken}" openvpn-sync sync -server ${window.location.origin} -out-dir ~/.vpn`,
                  }}
                >
                  {`OPENVPN_SYNC_TOKEN="${createdToken}" openvpn-sync sync -server ${window.location.origin} -out-dir ~/.vpn`}
                </Typography.Paragraph>
              </Space>
            }
          />
        )}

        <Form
          form={form}
          layout="inline"
          initialValues={{ ExpiresInDays: 90 }}
          onFinish={create}
          style={{ rowGap: 8 }}
        >
          <Form.Item name="Name" rules={required} style={{ flex: 1, minWidth: 200 }}>
            <Input placeholder="设备/用途名称，如 MacBook Pro" maxLength={64} />
          </Form.Item>
          <Form.Item name="ExpiresInDays" label="有效天数">
            <InputNumber min={0} max={365} precision={0} style={{ width: 90 }} />
          </Form.Item>
          <Form.Item>
            <Button type="primary" htmlType="submit" loading={busy}>
              生成令牌
            </Button>
          </Form.Item>
        </Form>

        <Table
          size="small"
          rowKey="ID"
          pagination={false}
          dataSource={items}
          columns={[
            { title: '名称', dataIndex: 'Name' },
            {
              title: '前缀',
              dataIndex: 'TokenPrefix',
              render: (v: string) => <Typography.Text code>{v}…</Typography.Text>,
            },
            {
              title: '状态',
              width: 80,
              render: (_, item) =>
                item.RevokedAt ? (
                  <Tag>已吊销</Tag>
                ) : item.ExpiresAt && new Date(item.ExpiresAt).getTime() <= Date.now() ? (
                  <Tag color="orange">已过期</Tag>
                ) : (
                  <Tag color="green">有效</Tag>
                ),
            },
            {
              title: '最近使用',
              dataIndex: 'LastUsedAt',
              render: (v?: string) => (v ? new Date(v).toLocaleString() : '—'),
            },
            {
              title: '操作',
              width: 80,
              render: (_, item) =>
                !item.RevokedAt ? (
                  <Popconfirm title="确定吊销此同步令牌？" onConfirm={() => revoke(item.ID)}>
                    <Button type="link" size="small" danger disabled={busy}>
                      吊销
                    </Button>
                  </Popconfirm>
                ) : (
                  '—'
                ),
            },
          ]}
        />
      </Space>
    </Modal>
  )
}
