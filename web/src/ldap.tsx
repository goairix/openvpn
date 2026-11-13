import { useEffect, useState } from 'react'
import { Alert, Button, Card, Collapse, Form, Input, Space, Spin } from 'antd'

const mappings = [
  ['UserID', '用户 ID', 'entryUUID'], ['Username', '登录名', 'uid'], ['UserName', '显示名', 'cn'],
  ['UserDepartment', '用户部门 ID', '按 DN 推导'], ['DepartmentID', '部门 ID', 'entryUUID'],
  ['DepartmentName', '部门名称', 'ou'], ['DepartmentParent', '父部门 ID', '按 DN 推导'],
  ['GroupID', '目录组 ID', 'entryUUID'], ['GroupName', '目录组名称', 'cn'],
  ['GroupMember', '组成员属性', 'member'], ['GroupMemberBy', '组成员匹配方式', 'dn / id / username'],
  ['Disabled', '停用属性', 'pwdAccountLockedTime'], ['DisabledValue', '停用值', '000001010000Z'],
]
const fields = [
  ['ID', '身份源 ID', 'ldap'], ['URL', 'LDAPS 地址', 'ldaps://ldap.example.com:636'],
  ['BindDN', '绑定 DN', 'cn=reader,dc=example,dc=com'], ['BaseDN', 'Base DN', 'dc=example,dc=com'],
  ['UserFilter', '用户过滤器', '(objectClass=inetOrgPerson)'],
  ['DepartmentFilter', '部门过滤器', '(objectClass=organizationalUnit)'],
  ['GroupFilter', '组过滤器', '(objectClass=groupOfNames)'],
]
type Settings = { Config: { URL: string; ID: string; Fields: Record<string, string> }; HasPassword: boolean }

export function LDAPSettings({ csrf, request, onSync }: {
  csrf: string
  request: (path: string, method?: string, body?: unknown, csrf?: string) => Promise<Response>
  onSync: () => Promise<void>
}) {
  const [form] = Form.useForm()
  const [settings, setSettings] = useState<Settings>()
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  useEffect(() => {
    request('directory').then(result => result.json()).then(setSettings).catch(failure => setError(failure.message))
  }, [request])
  async function action(work: () => Promise<void>) {
    setBusy(true); setError(''); setNotice('')
    try { await work() } catch (failure) { setError(failure instanceof Error ? failure.message : '操作失败') }
    finally { setBusy(false) }
  }
  async function submit(testing: boolean) {
    await form.validateFields().then(() => action(async () => {
      const values = form.getFieldsValue(true)
      const result = await (await request(testing ? 'directory/test' : 'directory', testing ? 'POST' : 'PUT', values, csrf)).json()
      if (testing) setNotice(`连接成功，读取到 ${result.Users} 位用户、${result.Departments} 个部门和 ${result.Groups} 个目录组。`)
      else { setSettings(result); form.setFieldValue('Password',''); setNotice('LDAP 配置已保存') }
    })).catch(() => {})
  }
  return <Card title="LDAP 身份源">
    <Space orientation="vertical" size="middle" style={{width:'100%'}}>
      {error && <Alert type="error" showIcon title={error}/>}
      {notice && <Alert type="success" showIcon title={notice}/>}
      {!settings ? !error && <Spin/> : <Form form={form} layout="vertical" initialValues={{...settings.Config, ID:settings.Config.ID || 'ldap'}} onFinish={() => void submit(false)}>
        <div className="settings-grid">
          {fields.map(([key,label,placeholder]) => <Form.Item key={key} name={key} label={label}
            rules={['URL','BindDN','BaseDN'].includes(key) ? [{required:true,message:'请填写'+label}] : undefined}>
            <Input placeholder={placeholder} readOnly={key==='ID' && Boolean(settings.Config.URL)}/>
          </Form.Item>)}
          <Form.Item name="Password" label="绑定密码" rules={settings.HasPassword ? undefined : [{required:true,message:'请输入绑定密码'}]}>
            <Input.Password autoComplete="new-password" placeholder={settings.HasPassword ? '留空使用已保存的密码' : undefined}/>
          </Form.Item>
        </div>
        <Collapse items={[{key:'mapping',label:'高级字段映射',forceRender:true,children:<div className="settings-grid">
          {mappings.map(([key,label,placeholder])=><Form.Item key={key} name={['Fields',key]} label={label}><Input placeholder={placeholder}/></Form.Item>)}
        </div>}]}/>
        <Space wrap style={{marginTop:20}}>
          <Button type="primary" htmlType="submit" loading={busy}>保存配置</Button>
          <Button disabled={busy} onClick={() => void submit(true)}>测试连接</Button>
          <Button disabled={busy || !settings.Config.URL} onClick={() => void action(async()=>{await onSync();setNotice('目录同步完成')})}>立即同步</Button>
        </Space>
      </Form>}
    </Space>
  </Card>
}
