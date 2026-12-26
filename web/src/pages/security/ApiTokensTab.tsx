import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd'
import { useSession } from '@/auth/sessionContext'
import { downloadFile } from '@/api/download'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

type APITokenRecord = {
  ID: string
  Kind: string
  Name: string
  TokenPrefix: string
  Modules?: string[]
  ReadOnly?: boolean
  CreatedBy: string
  CreatedAt: string
  ExpiresAt?: string
  LastUsedAt?: string
  LastUsedIP?: string
  RevokedAt?: string
}

type IssuedAPIToken = {
  Token: string
  Record: APITokenRecord
}

const moduleOptions = [
  { value: 'resources', label: '资源与授权 (resources)' },
  { value: 'accounts', label: '用户账号 (accounts)' },
  { value: 'sessions', label: '在线会话与流日志 (sessions)' },
  { value: 'audit', label: '审计日志 (audit)' },
  { value: 'vpn', label: 'OpenVPN 配置 (vpn)' },
  { value: 'wireguard', label: 'WireGuard 配置 (wireguard)' },
  { value: 'sites', label: '接入节点 (sites)' },
  { value: 'directory', label: '企业目录 (directory)' },
]

export function ApiTokensTab() {
  const { request } = useSession()
  const { act, busy, error, clear } = useAction()
  const [items, setItems] = useState<APITokenRecord[]>([])
  const [createOpen, setCreateOpen] = useState(false)
  const [issued, setIssued] = useState<IssuedAPIToken>()
  const [notice, setNotice] = useState('')
  const [form] = Form.useForm()

  const load = useCallback(async () => {
    try {
      const list: APITokenRecord[] = await (await request('tokens')).json()
      setItems(Array.isArray(list) ? list : [])
    } catch {
      // Handled by user actions if needed.
    }
  }, [request])

  useEffect(() => {
    void load()
  }, [load])

  const createToken = (values: {
    Name: string
    Modules: string[]
    ExpiresInDays: number
    ReadOnly?: boolean
  }) =>
    void act(async () => {
      setNotice('')
      const res: IssuedAPIToken = await (
        await request('tokens', 'POST', {
          Name: values.Name,
          Modules: values.Modules,
          ExpiresInDays: values.ExpiresInDays || 0,
          ReadOnly: Boolean(values.ReadOnly),
        })
      ).json()
      setCreateOpen(false)
      form.resetFields()
      setIssued(res)
      await load()
    })

  const rotateToken = (id: string) =>
    void act(async () => {
      setNotice('')
      const res: IssuedAPIToken = await (
        await request(`tokens/${encodeURIComponent(id)}/rotate`, 'POST', {})
      ).json()
      setIssued(res)
      await load()
    })

  const revokeToken = (id: string) =>
    void act(async () => {
      setNotice('')
      await request(`tokens/${encodeURIComponent(id)}`, 'DELETE')
      setNotice('令牌已吊销')
      await load()
    })

  const downloadOpenAPI = () =>
    void act(async () => {
      const res = await request('openapi.json')
      await downloadFile(res, 'openapi.json')
      setNotice('已下载 OpenAPI 3.1.0 规范文件 openapi.json')
    })

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      <div className="settings-section-heading" style={{ marginBottom: 4 }}>
        <h2>Service Account API 令牌与 OpenAPI 3.1</h2>
        <p>
          供 CI/CD、工单/OA 审批系统或 IaC 脚本通过 <code>Authorization: Bearer gax_sa_...</code>{' '}
          调用平台 API（最小模块权限，永不授予超管）。审计日志独立记录操作人{' '}
          <code>sa:&lt;id&gt;</code>，明文仅在签发或轮换时展示一次。
        </p>
      </div>
      {error && <Alert type="error" showIcon title={error} />}
      {notice && <Alert type="success" showIcon title={notice} />}
      <Space wrap>
        <Button
          type="primary"
          onClick={() => {
            clear()
            form.setFieldsValue({
              Name: '',
              Modules: ['sessions', 'resources', 'audit', 'sites'],
              ExpiresInDays: 90,
              ReadOnly: true,
            })
            setCreateOpen(true)
          }}
        >
          签发 Service Account 令牌
        </Button>
        <Button onClick={downloadOpenAPI} loading={busy}>
          下载 OpenAPI 3.1 (openapi.json)
        </Button>
      </Space>

      <Table
        size="middle"
        rowKey="ID"
        pagination={false}
        scroll={{ x: 'max-content' }}
        dataSource={items}
        columns={[
          { title: '名称', dataIndex: 'Name' },
          {
            title: '前缀',
            dataIndex: 'TokenPrefix',
            render: (v: string) => <Typography.Text code>{v}…</Typography.Text>,
          },
          {
            title: '模块权限',
            dataIndex: 'Modules',
            render: (mods?: string[]) => (
              <Space size={4} wrap>
                {(mods || []).map((m) => (
                  <Tag color="blue" key={m}>
                    {m}
                  </Tag>
                ))}
              </Space>
            ),
          },
          {
            title: '模式',
            width: 84,
            render: (_, item) =>
              item.ReadOnly ? <Tag color="cyan">只读</Tag> : <Tag color="orange">读写</Tag>,
          },
          {
            title: '状态',
            width: 90,
            render: (_, item) => {
              if (item.RevokedAt) return <Tag color="default">已吊销</Tag>
              if (item.ExpiresAt && new Date(item.ExpiresAt).getTime() <= Date.now()) {
                return <Tag color="orange">已过期</Tag>
              }
              return <Tag color="green">有效</Tag>
            },
          },
          {
            title: '到期时间',
            dataIndex: 'ExpiresAt',
            render: (v?: string) => (v ? new Date(v).toLocaleDateString() : '永不过期'),
          },
          {
            title: '最近使用',
            render: (_, item) =>
              item.LastUsedAt ? (
                <Typography.Text type="secondary">
                  {new Date(item.LastUsedAt).toLocaleString()}
                  {item.LastUsedIP ? ` (${item.LastUsedIP})` : ''}
                </Typography.Text>
              ) : (
                '—'
              ),
          },
          {
            title: '操作',
            width: 140,
            render: (_, item) =>
              !item.RevokedAt ? (
                <Space size={4}>
                  <Popconfirm
                    title="轮换后旧令牌立即失效，确定轮换？"
                    onConfirm={() => rotateToken(item.ID)}
                  >
                    <Button type="link" size="small" disabled={busy}>
                      轮换
                    </Button>
                  </Popconfirm>
                  <Popconfirm
                    title="吊销后不可恢复，确定吊销？"
                    onConfirm={() => revokeToken(item.ID)}
                  >
                    <Button type="link" size="small" danger disabled={busy}>
                      吊销
                    </Button>
                  </Popconfirm>
                </Space>
              ) : (
                '—'
              ),
          },
        ]}
      />

      <Modal
        open={createOpen}
        title="签发 Service Account API 令牌"
        okText="立即签发"
        cancelText="取消"
        onCancel={() => setCreateOpen(false)}
        onOk={form.submit}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={createToken}>
          <Form.Item name="Name" label="令牌名称" rules={required}>
            <Input placeholder="例如：OA 自动审批 / Terraform CI" maxLength={64} />
          </Form.Item>
          <Form.Item
            name="Modules"
            label="允许访问的模块权限"
            rules={[{ required: true, type: 'array', min: 1, message: '至少选择一个模块' }]}
            extra="Service Account 令牌永远不具备超级管理员权限，无法升降级管理员或修改安全/备份策略。"
          >
            <Select mode="multiple" options={moduleOptions} placeholder="选择模块权限" />
          </Form.Item>
          <Form.Item
            name="ReadOnly"
            label="只读模式（推荐用于 AI 治理 / MCP / 监控巡检）"
            valuePropName="checked"
            extra="开启后该令牌仅允许调用 GET 只读查询及策略模拟 / 配置预览接口，服务端物理拦截所有新增、修改与删除操作。"
          >
            <Switch checkedChildren="只读" unCheckedChildren="读写" />
          </Form.Item>
          <Form.Item
            name="ExpiresInDays"
            label="有效期（天，0 表示永不过期，最大 365 天）"
            initialValue={90}
          >
            <InputNumber min={0} max={365} precision={0} style={{ width: '100%' }} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={Boolean(issued)}
        title="请立即保存 API 令牌（仅展示一次）"
        footer={
          <Button type="primary" onClick={() => setIssued(undefined)}>
            我已妥善保存
          </Button>
        }
        onCancel={() => setIssued(undefined)}
        width={620}
      >
        {issued && (
          <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
            <Alert
              type="warning"
              showIcon
              title="关闭此窗口后无法再次查看明文令牌；若遗失请使用「轮换」生成新密钥。"
            />
            <Typography.Paragraph copyable={{ text: issued.Token }} code>
              {issued.Token}
            </Typography.Paragraph>
            <Typography.Text type="secondary">API 调用示例：</Typography.Text>
            <Typography.Paragraph
              code
              copyable={{
                text: `curl -H "Authorization: Bearer ${issued.Token}" ${window.location.origin}/api/openapi.json`,
              }}
            >
              {`curl -H "Authorization: Bearer ${issued.Token}" ${window.location.origin}/api/openapi.json`}
            </Typography.Paragraph>
            {issued.Record.ReadOnly && (
              <>
                <Typography.Text type="secondary">MCP（AI 运维代理）启动示例：</Typography.Text>
                <Typography.Paragraph
                  code
                  copyable={{
                    text: `OPENVPN_SYNC_SERVER=${window.location.origin} OPENVPN_SYNC_TOKEN=${issued.Token} openvpn-sync mcp`,
                  }}
                >
                  {`OPENVPN_SYNC_SERVER=${window.location.origin} OPENVPN_SYNC_TOKEN=${issued.Token} openvpn-sync mcp`}
                </Typography.Paragraph>
              </>
            )}
          </Space>
        )}
      </Modal>
    </Space>
  )
}
