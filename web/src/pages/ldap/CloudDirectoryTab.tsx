import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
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
import { useAdminData } from '@/layout/useAdminState'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

type CloudDirectoryItem = {
  ID: string
  Provider: 'feishu' | 'wecom' | 'dingtalk'
  Name: string
  Enabled: boolean
  AppID: string
  HasSecret: boolean
  BaseURL?: string
  RootDepartmentID?: string
  SyncIntervalMinutes: number
  SyncStatus?: {
    Running?: boolean
    LastSuccessAt?: string
    LastError?: string
    UsersCount?: number
    DisabledCount?: number
  }
}

type CloudDraft = {
  ID: string
  Provider: 'feishu' | 'wecom' | 'dingtalk'
  Name: string
  Enabled: boolean
  AppID: string
  AppSecret?: string
  BaseURL?: string
  RootDepartmentID?: string
  SyncIntervalMinutes: number
  isEdit?: boolean
}

const providerLabel: Record<string, string> = {
  feishu: '飞书 (Feishu / Lark)',
  wecom: '企业微信 (WeCom)',
  dingtalk: '钉钉 (DingTalk)',
}

export function CloudDirectoryTab() {
  const { request } = useSession()
  const { refresh: refreshAdmin } = useAdminData()
  const { act, busy, error, clear } = useAction()
  const [items, setItems] = useState<CloudDirectoryItem[]>([])
  const [encReady, setEncReady] = useState(true)
  const [draft, setDraft] = useState<CloudDraft>()
  const [notice, setNotice] = useState('')
  const [form] = Form.useForm<CloudDraft>()

  const load = useCallback(async () => {
    try {
      const res: { Items: CloudDirectoryItem[]; EncryptionConfigured: boolean } = await (
        await request('directory/cloud')
      ).json()
      setItems(Array.isArray(res.Items) ? res.Items : [])
      setEncReady(Boolean(res.EncryptionConfigured))
    } catch {
      // Handled on action.
    }
  }, [request])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    if (draft) {
      form.resetFields()
      form.setFieldsValue(draft)
    }
  }, [draft, form])

  const persist = async (nextList: CloudDraft[], msg: string) => {
    setNotice('')
    const res: { Items: CloudDirectoryItem[]; EncryptionConfigured: boolean } = await (
      await request('directory/cloud', 'PUT', {
        Items: nextList.map((item) => ({
          ID: item.ID,
          Provider: item.Provider,
          Name: item.Name,
          Enabled: item.Enabled,
          AppID: item.AppID,
          ...(item.AppSecret ? { AppSecret: item.AppSecret } : {}),
          BaseURL: item.BaseURL || '',
          RootDepartmentID: item.RootDepartmentID || '',
          SyncIntervalMinutes: item.SyncIntervalMinutes || 0,
        })),
      })
    ).json()
    setItems(Array.isArray(res.Items) ? res.Items : [])
    setEncReady(Boolean(res.EncryptionConfigured))
    setNotice(msg)
  }

  const saveDraft = (values: CloudDraft) =>
    void act(async () => {
      const existing = items.map<CloudDraft>((it) => ({
        ID: it.ID,
        Provider: it.Provider,
        Name: it.Name,
        Enabled: it.Enabled,
        AppID: it.AppID,
        BaseURL: it.BaseURL,
        RootDepartmentID: it.RootDepartmentID,
        SyncIntervalMinutes: it.SyncIntervalMinutes,
      }))
      const idx = existing.findIndex((x) => x.ID === values.ID)
      if (idx >= 0) existing[idx] = values
      else existing.push(values)
      await persist(existing, '云目录配置已保存')
      setDraft(undefined)
    })

  const testDraft = () =>
    void act(async () => {
      setNotice('')
      const v = form.getFieldsValue(true)
      const res: { Users: number; Departments: number; Groups: number } = await (
        await request('directory/cloud/test', 'POST', {
          ID: v.ID,
          Provider: v.Provider,
          Name: v.Name,
          Enabled: true,
          AppID: v.AppID,
          ...(v.AppSecret ? { AppSecret: v.AppSecret } : {}),
          BaseURL: v.BaseURL || '',
          RootDepartmentID: v.RootDepartmentID || '',
          SyncIntervalMinutes: v.SyncIntervalMinutes || 0,
        })
      ).json()
      setNotice(`连接测试成功：读取到 ${res.Users} 位员工、${res.Departments} 个部门`)
    })

  const syncNow = (id: string) =>
    void act(async () => {
      setNotice('')
      const st: { UsersCount: number; DisabledCount: number; RevokedDevices: number } = await (
        await request(`directory/cloud/${encodeURIComponent(id)}/sync`, 'POST', {})
      ).json()
      setNotice(
        `同步完成：员工 ${st.UsersCount} 人，停用 ${st.DisabledCount} 人，吊销失效设备 ${st.RevokedDevices} 台`,
      )
      await load()
      await refreshAdmin().catch(() => {})
    })

  return (
    <div className="page-stack">
      <Alert
        type="info"
        showIcon
        title="飞书 / 企业微信 / 钉钉企业目录同步"
        description="与 LDAP 共用统一目录与部门授权模型，按外部稳定 ID 映射员工并保护本地账号；离职或停用员工将在同步时自动清理会话、阻断流量并吊销凭证。"
      />
      {!encReady && (
        <Alert
          type="warning"
          showIcon
          title="未配置静态加密主密钥（-encryption-key-file），无法保存云目录 AppSecret。"
        />
      )}
      {error && <Alert type="error" showIcon title={error} />}
      {notice && <Alert type="success" showIcon title={notice} />}

      <Card
        className="table-card"
        title="已配置的云目录同步源"
        extra={
          <Button
            type="primary"
            disabled={!encReady}
            onClick={() => {
              clear()
              const init: CloudDraft = {
                ID: 'feishu',
                Provider: 'feishu',
                Name: '飞书企业目录',
                Enabled: true,
                AppID: '',
                AppSecret: '',
                BaseURL: '',
                RootDepartmentID: '',
                SyncIntervalMinutes: 30,
              }
              setDraft(init)
            }}
          >
            添加云目录同步源
          </Button>
        }
      >
        <Table
          size="middle"
          rowKey="ID"
          pagination={false}
          scroll={{ x: 'max-content' }}
          dataSource={items}
          columns={[
            {
              title: '源 ID',
              dataIndex: 'ID',
              render: (v: string) => <Typography.Text code>{v}</Typography.Text>,
            },
            { title: '名称', dataIndex: 'Name' },
            {
              title: '类型',
              dataIndex: 'Provider',
              render: (p: string) => <Tag color="blue">{providerLabel[p] || p}</Tag>,
            },
            { title: 'AppID / CorpID', dataIndex: 'AppID' },
            {
              title: '自动同步',
              render: (_, item) =>
                item.Enabled && item.SyncIntervalMinutes >= 5
                  ? `每 ${item.SyncIntervalMinutes} 分钟`
                  : '仅手动',
            },
            {
              title: '最近同步',
              render: (_, item) =>
                item.SyncStatus?.LastError ? (
                  <Tag color="red">失败：{item.SyncStatus.LastError}</Tag>
                ) : item.SyncStatus?.LastSuccessAt ? (
                  <Typography.Text type="secondary">
                    {new Date(item.SyncStatus.LastSuccessAt).toLocaleString()}（
                    {item.SyncStatus.UsersCount ?? 0} 人）
                  </Typography.Text>
                ) : (
                  '—'
                ),
            },
            {
              title: '操作',
              width: 190,
              render: (_, item) => (
                <Space size={4}>
                  <Button type="link" size="small" disabled={busy} onClick={() => syncNow(item.ID)}>
                    立即同步
                  </Button>
                  <Button
                    type="link"
                    size="small"
                    disabled={busy}
                    onClick={() => {
                      clear()
                      const next: CloudDraft = {
                        ID: item.ID,
                        Provider: item.Provider,
                        Name: item.Name,
                        Enabled: item.Enabled,
                        AppID: item.AppID,
                        AppSecret: '',
                        BaseURL: item.BaseURL || '',
                        RootDepartmentID: item.RootDepartmentID || '',
                        SyncIntervalMinutes: item.SyncIntervalMinutes,
                        isEdit: true,
                      }
                      setDraft(next)
                    }}
                  >
                    编辑
                  </Button>
                  <Popconfirm
                    title="删除此云目录同步源配置？"
                    onConfirm={() =>
                      void act(() =>
                        persist(
                          items
                            .filter((x) => x.ID !== item.ID)
                            .map((it) => ({
                              ID: it.ID,
                              Provider: it.Provider,
                              Name: it.Name,
                              Enabled: it.Enabled,
                              AppID: it.AppID,
                              BaseURL: it.BaseURL,
                              RootDepartmentID: it.RootDepartmentID,
                              SyncIntervalMinutes: it.SyncIntervalMinutes,
                            })),
                          '已删除云目录同步源',
                        ),
                      )
                    }
                  >
                    <Button type="link" size="small" danger disabled={busy}>
                      删除
                    </Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        open={Boolean(draft)}
        title={draft?.isEdit ? '编辑云目录同步源' : '添加云目录同步源'}
        onCancel={() => setDraft(undefined)}
        footer={
          <Space>
            <Button onClick={() => setDraft(undefined)} disabled={busy}>
              取消
            </Button>
            <Button onClick={testDraft} loading={busy}>
              测试连接
            </Button>
            <Button type="primary" onClick={form.submit} loading={busy}>
              保存
            </Button>
          </Space>
        }
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={saveDraft}>
          <Form.Item name="Provider" label="目录平台" rules={required}>
            <Select
              disabled={draft?.isEdit}
              options={[
                { value: 'feishu', label: '飞书 (Feishu / Lark)' },
                { value: 'wecom', label: '企业微信 (WeCom)' },
                { value: 'dingtalk', label: '钉钉 (DingTalk)' },
              ]}
              onChange={(val: 'feishu' | 'wecom' | 'dingtalk') => {
                if (!draft?.isEdit) {
                  form.setFieldsValue({ ID: val, Name: providerLabel[val] })
                }
              }}
            />
          </Form.Item>
          <Form.Item name="ID" label="目录源标识（唯一 ID）" rules={required}>
            <Input disabled={draft?.isEdit} placeholder="例如 feishu / wecom / dingtalk" />
          </Form.Item>
          <Form.Item name="Name" label="显示名称" rules={required}>
            <Input placeholder="例如 飞书企业目录" />
          </Form.Item>
          <Form.Item name="Enabled" label="启用自动同步" valuePropName="checked">
            <Switch checkedChildren="开启" unCheckedChildren="关闭" />
          </Form.Item>
          <Form.Item name="AppID" label="AppID / CorpID / AppKey" rules={required}>
            <Input placeholder="飞书 cli_xxx / 企微 wwxxx / 钉钉 dingxxx" />
          </Form.Item>
          <Form.Item
            name="AppSecret"
            label={
              draft?.isEdit ? 'AppSecret / CorpSecret（留空保持不变）' : 'AppSecret / CorpSecret'
            }
            rules={draft?.isEdit ? [] : required}
          >
            <Input.Password placeholder="AES-256-GCM 静态加密存储" />
          </Form.Item>
          <Form.Item
            name="RootDepartmentID"
            label="根部门 ID（可选）"
            extra="飞书默认 0，企业微信与钉钉默认 1。"
          >
            <Input placeholder="留空使用默认根部门" />
          </Form.Item>
          <Form.Item
            name="BaseURL"
            label="私有化 API BaseURL（可选）"
            extra="公有云留空即可；私有化部署填写 https:// 开头的根地址。"
          >
            <Input placeholder="留空使用官方公有云端点" />
          </Form.Item>
          <Form.Item
            name="SyncIntervalMinutes"
            label="自动同步周期（分钟，0 表示仅手动）"
            extra="支持 0 或 5–1440 分钟。"
          >
            <InputNumber min={0} max={1440} precision={0} style={{ width: '100%' }} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
