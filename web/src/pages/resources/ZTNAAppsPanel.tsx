import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd'
import type { AdminState, ZTNAApp } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { useAdminData } from '@/layout/useAdminState'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

type ZTNAFormValues = ZTNAApp & {
  EnableSubpathRewrite: boolean
}

export function ZTNAAppsPanel({
  data,
  refreshKey = 0,
}: {
  data?: AdminState['Data']
  refreshKey?: number
}) {
  const { request } = useSession()
  const { refresh: refreshAdmin } = useAdminData()
  const [apps, setApps] = useState<ZTNAApp[]>([])
  const [editing, setEditing] = useState<Partial<ZTNAFormValues>>()
  const [form] = Form.useForm<ZTNAFormValues>()
  const { act, busy, error, notice, clear } = useAction()

  const resourceNames = data?.ResourceNames || {}
  const resourceOptions = Object.entries(resourceNames).map(([value, label]) => ({
    value,
    label: label || value,
  }))

  const fetchApps = useCallback(async () => {
    const res: { Apps?: ZTNAApp[] } = await (await request('ztna/apps')).json()
    setApps(res.Apps || [])
  }, [request])

  const load = useCallback(() => void act(fetchApps), [act, fetchApps])

  useEffect(() => {
    load()
  }, [load, refreshKey])

  useEffect(() => {
    if (editing) {
      form.resetFields()
      form.setFieldsValue(editing as ZTNAFormValues)
    }
  }, [editing, form])

  const openEditor = (app?: ZTNAApp) => {
    clear()
    const draft: Partial<ZTNAFormValues> = app
      ? {
          ...app,
          PublicHost: app.PublicHost || '',
          EnableSubpathRewrite: !app.DisableSubpathRewrite,
        }
      : {
          ID: '',
          Name: '',
          ResourceID: '',
          UpstreamURL: '',
          PublicHost: '',
          AllowWebSocket: true,
          InsecureSkipVerify: false,
          StripPrefix: true,
          EnableSubpathRewrite: true,
          InjectIdentityHeaders: true,
          Enabled: true,
          Description: '',
        }
    setEditing(draft)
  }

  const saveApp = (values: ZTNAFormValues) =>
    void act(async () => {
      const id = (editing?.ID || values.ID || '').trim()
      const payload: ZTNAApp = {
        ID: id,
        Name: values.Name,
        ResourceID: values.ResourceID,
        UpstreamURL: values.UpstreamURL,
        PublicHost: (values.PublicHost || '').trim(),
        AllowWebSocket: Boolean(values.AllowWebSocket),
        InsecureSkipVerify: Boolean(values.InsecureSkipVerify),
        StripPrefix: Boolean(values.StripPrefix),
        DisableSubpathRewrite: !values.EnableSubpathRewrite,
        InjectIdentityHeaders: Boolean(values.InjectIdentityHeaders),
        Enabled: Boolean(values.Enabled),
        Description: values.Description || '',
      }
      await request(
        editing?.ID ? `ztna/apps/${encodeURIComponent(editing.ID)}` : 'ztna/apps',
        editing?.ID ? 'PUT' : 'POST',
        payload,
      )
      setEditing(undefined)
      await fetchApps()
      await refreshAdmin().catch(() => {})
    }, '无客户端 ZTNA 应用已保存。')

  return (
    <>
      <div className="table-toolbar" style={{ justifyContent: 'space-between' }}>
        <Typography.Text type="secondary">
          将内网 Web、仪表盘或 WebSSH 应用通过浏览器反向代理 <code>/ztna/&lt;id&gt;/</code>{' '}
          零客户端发布，自动复用绑定资源的授权、有效期、条件策略与 Step-Up 二次验证。
        </Typography.Text>
        <Space>
          <Button onClick={load} loading={busy}>
            刷新
          </Button>
          <Button type="primary" onClick={() => openEditor()} disabled={!resourceOptions.length}>
            添加 ZTNA 应用
          </Button>
        </Space>
      </div>
      {error && <Alert type="error" showIcon title={error} style={{ margin: '0 24px 16px' }} />}
      {notice && <Alert type="success" showIcon title={notice} style={{ margin: '0 24px 16px' }} />}
      <Table<ZTNAApp>
        rowKey="ID"
        size="middle"
        loading={busy}
        pagination={false}
        dataSource={apps}
        scroll={{ x: 920 }}
        columns={[
          {
            title: '应用名称 / 入口',
            render: (_, app) => (
              <Space orientation="vertical" size={0}>
                <strong>{app.Name}</strong>
                {app.PublicHost ? (
                  <Typography.Text code>https://{app.PublicHost}</Typography.Text>
                ) : (
                  <Typography.Text code>/ztna/{app.ID}/</Typography.Text>
                )}
              </Space>
            ),
          },
          {
            title: '绑定受管资源',
            dataIndex: 'ResourceID',
            render: (id: string) => <Tag color="blue">{resourceNames[id] || id}</Tag>,
          },
          {
            title: '内部后端地址',
            dataIndex: 'UpstreamURL',
            render: (u: string) => <Typography.Text code>{u}</Typography.Text>,
          },
          {
            title: '特性',
            render: (_, app) => (
              <Space size={4} wrap>
                {app.PublicHost ? (
                  <Tag color="geekblue">独立子域名</Tag>
                ) : (
                  app.StripPrefix &&
                  !app.DisableSubpathRewrite && <Tag color="gold">子路径重写</Tag>
                )}
                {app.AllowWebSocket && <Tag color="purple">WebSocket</Tag>}
                {app.InjectIdentityHeaders && <Tag color="cyan">身份头注入</Tag>}
                <Tag color={app.Enabled ? 'green' : 'default'}>
                  {app.Enabled ? '已启用' : '已停用'}
                </Tag>
              </Space>
            ),
          },
          {
            title: '操作',
            width: 190,
            render: (_, app) => (
              <Space size={4}>
                {app.Enabled && (
                  <Button
                    type="link"
                    size="small"
                    href={`/ztna/${encodeURIComponent(app.ID)}/`}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    打开
                  </Button>
                )}
                <Button type="link" size="small" onClick={() => openEditor(app)}>
                  编辑
                </Button>
                <Popconfirm
                  title="删除此 ZTNA 应用？"
                  onConfirm={() =>
                    void act(async () => {
                      await request(`ztna/apps/${encodeURIComponent(app.ID)}`, 'DELETE')
                      await fetchApps()
                      await refreshAdmin().catch(() => {})
                    }, '已删除 ZTNA 应用。')
                  }
                >
                  <Button type="link" size="small" danger>
                    删除
                  </Button>
                </Popconfirm>
              </Space>
            ),
          },
        ]}
      />

      <Modal
        open={Boolean(editing)}
        title={editing?.ID ? '编辑 ZTNA 应用' : '添加无客户端 ZTNA 应用'}
        okText="保存"
        cancelText="取消"
        onCancel={() => setEditing(undefined)}
        onOk={form.submit}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={saveApp}>
          <Form.Item
            name="ID"
            label="应用短标识（可选，留空自动生成）"
            extra="仅支持小写字母、数字、横线，如 grafana，将映射至 /ztna/grafana/。"
          >
            <Input disabled={Boolean(editing?.ID)} placeholder="例如：grafana" maxLength={64} />
          </Form.Item>
          <Form.Item name="Name" label="应用名称" rules={required}>
            <Input placeholder="例如：监控平台 Grafana" maxLength={80} />
          </Form.Item>
          <Form.Item name="ResourceID" label="绑定受管资源（继承权限与 Step-Up）" rules={required}>
            <Select
              showSearch={{ optionFilterProp: 'label' }}
              options={resourceOptions}
              placeholder="选择既有资源"
            />
          </Form.Item>
          <Form.Item
            name="UpstreamURL"
            label="内网后端 URL"
            rules={required}
            extra="支持 http:// 或 https:// 内网地址（禁止 localhost / 环回 / 169.254.169.254）。"
          >
            <Input placeholder="http://10.20.0.15:3000" />
          </Form.Item>
          <Form.Item
            name="PublicHost"
            label="独立子域名（可选，推荐用于 PVE / 群晖等写死根路径的应用）"
            extra="仅填写纯域名（如 pve.vpn.example.com），需将该子域解析至网关并配置对应或泛域名 TLS 证书；留空则使用 /ztna/<id>/ 子路径模式。"
          >
            <Input placeholder="例如：pve.vpn.example.com" maxLength={253} />
          </Form.Item>
          <Space wrap size="large" style={{ marginBottom: 12 }}>
            <Form.Item name="AllowWebSocket" label="允许 WebSocket" valuePropName="checked">
              <Switch />
            </Form.Item>
            <Form.Item name="StripPrefix" label="剥离 /ztna/<id> 前缀" valuePropName="checked">
              <Switch />
            </Form.Item>
            <Form.Item
              name="EnableSubpathRewrite"
              label="子路径资源自动重写"
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
            <Form.Item
              name="InjectIdentityHeaders"
              label="注入 X-ZTNA-User 头"
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
            <Form.Item
              name="InsecureSkipVerify"
              label="跳过后端自签 TLS 校验"
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
            <Form.Item name="Enabled" label="启用" valuePropName="checked">
              <Switch />
            </Form.Item>
          </Space>
          <Form.Item name="Description" label="说明（可选）">
            <Input maxLength={256} />
          </Form.Item>
        </Form>
      </Modal>
    </>
  )
}
