import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Form,
  Input,
  Popconfirm,
  Space,
  Switch,
  Typography,
} from 'antd'
import { useSession } from '@/auth/sessionContext'
import { useAction } from '@/shared/useAction'

type SCIMView = {
  Enabled: boolean
  SourceID: string
  HasToken: boolean
  TokenPrefix?: string
  Endpoint: string
}

export function SCIMTab() {
  const { request } = useSession()
  const { act, busy, error } = useAction()
  const [form] = Form.useForm<{ Enabled: boolean; SourceID: string }>()
  const [view, setView] = useState<SCIMView>()
  const [newToken, setNewToken] = useState('')
  const [notice, setNotice] = useState('')

  const load = useCallback(async () => {
    try {
      const res: SCIMView = await (await request('scim/config')).json()
      setView(res)
      form.setFieldsValue({ Enabled: res.Enabled, SourceID: res.SourceID || 'scim' })
    } catch {
      // Handled by action.
    }
  }, [form, request])

  useEffect(() => {
    void load()
  }, [load])

  const save = (values: { Enabled: boolean; SourceID: string }) =>
    void act(async () => {
      setNotice('')
      const res: SCIMView = await (await request('scim/config', 'PUT', values)).json()
      setView(res)
      setNotice('SCIM 2.0 供号配置已保存')
    })

  const rotate = () =>
    void act(async () => {
      setNotice('')
      const res: { Token: string; Config: SCIMView } = await (
        await request('scim/token/rotate', 'POST', {})
      ).json()
      setView(res.Config)
      setNewToken(res.Token)
      setNotice('新的 SCIM 2.0 Bearer 密钥已生成，请立即复制到 IdP 控制台')
    })

  const scimURL = `${window.location.origin}${view?.Endpoint || '/scim/v2'}`

  return (
    <Card>
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <div className="settings-section-heading" style={{ marginBottom: 4 }}>
          <h2>SCIM 2.0 自动供号服务端（RFC 7643 / 7644）</h2>
          <p>
            适用于 Okta、Microsoft Entra ID (Azure AD)、Keycloak、JumpCloud 等企业 IdP
            实时推送用户与组生命周期。SCIM 严格隔离独立来源，绝不覆盖本地账号或自动授予管理员权限，
            停用或删除用户即时触发撤权发布。
          </p>
        </div>
        {error && <Alert type="error" showIcon title={error} />}
        {notice && <Alert type="success" showIcon title={notice} />}
        {newToken && (
          <Alert
            type="warning"
            showIcon
            title="SCIM Bearer 密钥（仅展示一次）"
            description={
              <Typography.Paragraph
                copyable={{ text: newToken }}
                code
                style={{ margin: '8px 0 0' }}
              >
                {newToken}
              </Typography.Paragraph>
            }
          />
        )}

        <Descriptions size="small" bordered column={2}>
          <Descriptions.Item label="SCIM Base URL">
            <Typography.Text code copyable={{ text: scimURL }}>
              {scimURL}
            </Typography.Text>
          </Descriptions.Item>
          <Descriptions.Item label="当前密钥状态">
            {view?.HasToken ? (
              <Typography.Text code>{view.TokenPrefix}…</Typography.Text>
            ) : (
              '尚未生成'
            )}
          </Descriptions.Item>
        </Descriptions>

        <Form form={form} layout="vertical" onFinish={save} style={{ maxWidth: 480 }}>
          <Form.Item name="Enabled" label="启用 SCIM 2.0 入站接口" valuePropName="checked">
            <Switch checkedChildren="开启" unCheckedChildren="关闭" />
          </Form.Item>
          <Form.Item
            name="SourceID"
            label="SCIM 来源标识"
            extra="用于隔离 SCIM 供号账号的来源名，默认 scim。"
          >
            <Input placeholder="scim" maxLength={48} />
          </Form.Item>
          <Space>
            <Button type="primary" htmlType="submit" loading={busy}>
              保存配置
            </Button>
            <Popconfirm
              title={
                view?.HasToken
                  ? '轮换后旧 SCIM 密钥立即失效，IdP 需同步更新，确定继续？'
                  : '生成新的 SCIM 2.0 Bearer 密钥？'
              }
              onConfirm={rotate}
            >
              <Button loading={busy}>
                {view?.HasToken ? '轮换 Bearer 密钥' : '生成 Bearer 密钥'}
              </Button>
            </Popconfirm>
          </Space>
        </Form>
      </Space>
    </Card>
  )
}
