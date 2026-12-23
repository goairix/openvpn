import { useEffect, useState } from 'react'
import { Alert, Button, Card, Form, Grid, Input, Space, Spin, Switch, Tabs } from 'antd'

import type { ApiRequest } from '@/api/client'
import { Icon } from '@/components/ui'

const mappings = [
  ['UserID', '用户 ID', 'entryUUID'],
  ['Username', '登录名', 'uid'],
  ['UserName', '显示名', 'cn'],
  ['UserDepartment', '用户部门 ID', '按 DN 推导'],
  ['DepartmentID', '部门 ID', 'entryUUID'],
  ['DepartmentName', '部门名称', 'ou'],
  ['DepartmentParent', '父部门 ID', '按 DN 推导'],
  ['GroupID', '目录组 ID', 'entryUUID'],
  ['GroupName', '目录组名称', 'cn'],
  ['GroupMember', '组成员属性', 'member'],
  ['GroupMemberBy', '组成员匹配方式', 'dn / id / username'],
  ['Disabled', '停用属性', 'pwdAccountLockedTime'],
  ['DisabledValue', '停用值', '000001010000Z'],
]
const fields = [
  ['ID', '身份源 ID', 'ldap'],
  ['URL', '服务器地址', 'ldap://192.0.2.10:389 或 ldaps://ldap.example.com:636'],
  ['BindDN', '绑定 DN', 'cn=reader,dc=example,dc=com'],
  ['BaseDN', 'Base DN', 'dc=example,dc=com'],
  ['UserFilter', '用户过滤器', '(objectClass=inetOrgPerson)'],
  ['DepartmentFilter', '部门过滤器', '(objectClass=organizationalUnit)'],
  ['GroupFilter', '组过滤器', '(objectClass=groupOfNames)'],
]
type Settings = {
  Config: { URL: string; ID: string; Fields: Record<string, string> }
  HasPassword: boolean
  EncryptionConfigured?: boolean
  PasswordEncrypted?: boolean
  DecryptError?: string
}

export function LDAPSettings({
  request,
  onSync,
}: {
  request: ApiRequest
  onSync: () => Promise<void>
}) {
  const [form] = Form.useForm()
  const screens = Grid.useBreakpoint()
  const endpoint = Form.useWatch('URL', form) as string | undefined
  const startTLS = Form.useWatch('StartTLS', form) as boolean | undefined
  const [tab, setTab] = useState('connection')
  const [settings, setSettings] = useState<Settings>()
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  useEffect(() => {
    request('directory')
      .then((result) => result.json())
      .then(setSettings)
      .catch((failure) => setError(failure.message))
  }, [request])
  async function action(work: () => Promise<void>) {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await work()
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : '操作失败')
    } finally {
      setBusy(false)
    }
  }
  async function submit(testing: boolean) {
    await form
      .validateFields()
      .then(() =>
        action(async () => {
          const values = form.getFieldsValue(true)
          const result = await (
            await request(
              testing ? 'directory/test' : 'directory',
              testing ? 'POST' : 'PUT',
              values,
            )
          ).json()
          if (testing)
            setNotice(
              `连接成功，读取到 ${result.Users} 位用户、${result.Departments} 个部门和 ${result.Groups} 个目录组。`,
            )
          else {
            setSettings(result)
            form.setFieldValue('Password', '')
            setNotice('LDAP 配置已保存')
          }
        }),
      )
      .catch(() => {
        setTab('connection')
      })
  }
  const field = ([key, label, placeholder]: string[]) => (
    <Form.Item
      key={key}
      name={key}
      label={label}
      rules={
        ['URL', 'BindDN', 'BaseDN'].includes(key)
          ? [{ required: true, message: '请填写' + label }]
          : undefined
      }
    >
      <Input placeholder={placeholder} readOnly={key === 'ID' && Boolean(settings?.Config.URL)} />
    </Form.Item>
  )
  return (
    <Card className="settings-card">
      {error && <Alert className="settings-notice" type="error" showIcon title={error} />}
      {notice && <Alert className="settings-notice" type="success" showIcon title={notice} />}
      {settings?.DecryptError && (
        <Alert
          className="settings-notice"
          type="error"
          showIcon
          title="无法解密已存储的 LDAP 绑定密码"
          description={`${settings.DecryptError}。请恢复原主密钥文件，或在此重新输入绑定密码并保存以覆盖旧密文。`}
        />
      )}
      {settings && settings.EncryptionConfigured === false && (
        <Alert
          className="settings-notice"
          type="warning"
          showIcon
          title="未配置静态加密主密钥，LDAP 绑定密码将以明文存储在数据库中"
          description="建议在部署中提供 secrets/encryption-key（Docker）或 -encryption-key-file 参数启用 AES-256-GCM 静态加密，保存配置后即可自动加密。"
        />
      )}
      {!settings ? (
        !error && (
          <div className="loading-panel">
            <Spin />
          </div>
        )
      ) : (
        <Form
          form={form}
          layout="vertical"
          initialValues={{ ...settings.Config, ID: settings.Config.ID || 'ldap' }}
          onFinish={() => void submit(false)}
          onFinishFailed={() => setTab('connection')}
        >
          <Tabs
            className="settings-tabs"
            tabPlacement={screens.md ? 'start' : 'top'}
            activeKey={tab}
            onChange={setTab}
            items={[
              {
                key: 'connection',
                label: '连接设置',
                icon: <Icon name="directory" />,
                forceRender: true,
                children: (
                  <>
                    <div className="settings-section-heading">
                      <h2>LDAP 连接</h2>
                      <p>支持 LDAP、StartTLS 和 LDAPS。绑定账号用于查询人员与组织信息。</p>
                    </div>
                    <div className="settings-grid">
                      {fields.slice(0, 4).map(field)}
                      <Form.Item
                        name="StartTLS"
                        label="启用 StartTLS"
                        valuePropName="checked"
                        extra="仅用于 ldap:// 地址；ldaps:// 已直接使用 TLS，无需开启。"
                      >
                        <Switch />
                      </Form.Item>
                      <Form.Item
                        name="Password"
                        label="绑定密码"
                        rules={
                          settings.HasPassword
                            ? undefined
                            : [{ required: true, message: '请输入绑定密码' }]
                        }
                      >
                        <Input.Password
                          autoComplete="new-password"
                          placeholder={settings.HasPassword ? '留空使用已保存的密码' : undefined}
                        />
                      </Form.Item>
                    </div>
                    {endpoint?.startsWith('ldap://') && !startTLS && (
                      <Alert
                        type="warning"
                        showIcon
                        title="普通 LDAP 不加密连接，绑定密码和用户登录密码以明文传输。仅在可信网络中使用。"
                      />
                    )}
                    <p>
                      Base DN
                      示例：cn=Members,ou=Users,dc=example,dc=com；需要同时同步其他目录下的组时，可使用
                      dc=example,dc=com。
                    </p>
                  </>
                ),
              },
              {
                key: 'scope',
                label: '同步范围',
                icon: <Icon name="users" />,
                forceRender: true,
                children: (
                  <>
                    <div className="settings-section-heading">
                      <h2>同步范围</h2>
                      <p>设置目录中需要读取的用户、部门与目录组。</p>
                    </div>
                    <div className="settings-grid">{fields.slice(4).map(field)}</div>
                  </>
                ),
              },
              {
                key: 'mapping',
                label: '字段映射',
                icon: <Icon name="settings" />,
                forceRender: true,
                children: (
                  <>
                    <div className="settings-section-heading">
                      <h2>字段映射</h2>
                      <p>按企业目录结构映射稳定身份、组织关系与停用状态。</p>
                    </div>
                    <div className="settings-grid">
                      {mappings.map(([key, label, placeholder]) => (
                        <Form.Item key={key} name={['Fields', key]} label={label}>
                          <Input placeholder={placeholder} />
                        </Form.Item>
                      ))}
                    </div>
                  </>
                ),
              },
            ]}
          />
          <div className="settings-footer">
            <span>
              <Icon name="info" />
              配置保存与目录同步分别执行
            </span>
            <Space wrap>
              <Button disabled={busy} onClick={() => void submit(true)}>
                测试连接
              </Button>
              <Button
                disabled={busy || !settings.Config.URL}
                onClick={() =>
                  void action(async () => {
                    await onSync()
                    setNotice('目录同步完成')
                  })
                }
              >
                立即同步
              </Button>
              <Button type="primary" htmlType="submit" loading={busy}>
                保存配置
              </Button>
            </Space>
          </div>
        </Form>
      )}
    </Card>
  )
}
