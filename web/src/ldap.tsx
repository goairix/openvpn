import { useEffect, useState, type FormEvent } from 'react'

const mappings = [
  ['UserID', '用户 ID', 'entryUUID'], ['Username', '登录名', 'uid'], ['UserName', '显示名', 'cn'],
  ['UserDepartment', '用户部门 ID', '按 DN 推导'], ['DepartmentID', '部门 ID', 'entryUUID'],
  ['DepartmentName', '部门名称', 'ou'], ['DepartmentParent', '父部门 ID', '按 DN 推导'],
  ['GroupID', '目录组 ID', 'entryUUID'], ['GroupName', '目录组名称', 'cn'],
  ['GroupMember', '组成员属性', 'member'], ['GroupMemberBy', '组成员匹配方式', 'dn / id / username'],
  ['Disabled', '停用属性', 'pwdAccountLockedTime'], ['DisabledValue', '停用值', '000001010000Z'],
]

type Settings = { Config: Record<string, string> & { Fields: Record<string, string> }; HasPassword: boolean }

export function LDAPSettings({ csrf, request, onSync }: {
  csrf: string
  request: (path: string, method?: string, body?: unknown, csrf?: string) => Promise<Response>
  onSync: () => Promise<void>
}) {
  const [settings, setSettings] = useState<Settings>()
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  useEffect(() => {
    request('directory').then(result => result.json()).then(setSettings)
      .catch(failure => setError(failure.message))
  }, [request])
  const config = settings?.Config
  const fields = [
    ['ID', '身份源 ID', 'ldap'], ['URL', 'LDAPS 地址', 'ldaps://ldap.example.com:636'],
    ['BindDN', '绑定 DN', 'cn=reader,dc=example,dc=com'], ['BaseDN', 'Base DN', 'dc=example,dc=com'],
    ['UserFilter', '用户过滤器', '(objectClass=inetOrgPerson)'],
    ['DepartmentFilter', '部门过滤器', '(objectClass=organizationalUnit)'],
    ['GroupFilter', '组过滤器', '(objectClass=groupOfNames)'],
  ]
  async function action(work: () => Promise<void>) {
    setBusy(true); setError(''); setNotice('')
    try { await work() } catch (failure) { setError(failure instanceof Error ? failure.message : '操作失败') }
    finally { setBusy(false) }
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const values = new FormData(form)
    const button = (event.nativeEvent as SubmitEvent).submitter as HTMLButtonElement | null
    const testing = button?.value === 'test'
    const body = {
      ...Object.fromEntries(fields.map(([key]) => [key, String(values.get(key) || '').trim()])),
      Password: String(values.get('Password') || ''),
      Fields: Object.fromEntries(mappings.map(([key]) => [key, String(values.get(key) || '').trim()])),
    }
    void action(async () => {
      const result = await (await request(testing ? 'directory/test' : 'directory', testing ? 'POST' : 'PUT', body, csrf)).json()
      if (testing) {
        setNotice(`连接成功，读取到 ${result.Users} 位用户、${result.Departments} 个部门、${result.Groups} 个目录组。`)
      } else {
        setSettings(result)
        const password = form.elements.namedItem('Password') as HTMLInputElement
        if (password) password.value = ''
        setNotice('LDAP 配置已保存')
      }
    })
  }
  return <section><h2>LDAP 身份源</h2>
    {error && <p role="alert" className="error">{error}</p>}
    {notice && <p role="status" className="notice">{notice}</p>}
    {!settings ? <p>正在读取 LDAP 配置…</p> : <form className="ldap-form" onSubmit={submit}>
      <div className="form-grid">{fields.map(([key, label, placeholder]) => <label key={key}>{label}
        <input name={key} defaultValue={config?.[key] || (key === 'ID' ? 'ldap' : '')} placeholder={placeholder}
          readOnly={key === 'ID' && Boolean(config?.URL)} required={['URL', 'BindDN', 'BaseDN'].includes(key)} />
      </label>)}
        <label>绑定密码<input type="password" name="Password" autoComplete="new-password" required={!settings.HasPassword}
          placeholder={settings.HasPassword ? '已设置，留空保留' : undefined} /></label>
      </div>
      <details><summary>高级字段映射</summary>
        <div className="form-grid">{mappings.map(([key, label, placeholder]) => <label key={key}>{label}
          <input name={key} placeholder={placeholder} defaultValue={config?.Fields?.[key] || ''} />
        </label>)}</div>
      </details>
      <div className="actions">
        <button disabled={busy} value="save">保存配置</button>
        <button className="quiet" disabled={busy} value="test">测试连接</button>
        <button className="quiet" type="button" disabled={busy || !config?.URL} onClick={() => void action(async () => {
          await onSync(); setNotice('目录同步完成')
        })}>立即同步</button>
      </div>
    </form>}
  </section>
}
