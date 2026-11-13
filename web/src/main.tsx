import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import './style.css'
import { LDAPSettings } from './ldap'

type User = { ID: string; Username: string; DisplayName: string; Source: string; Admin: boolean; Enabled: boolean; Eligible: boolean; NeedsReview: boolean }
type Device = { ID: string; Name: string; UserID: string; TunnelIP: string; Enabled: boolean; Revoked: boolean; Pending: boolean; DeliveryUntil: string }
type Grant = { Kind: 'user' | 'department' | 'group'; SubjectID: string; ResourceID: string }
type Config = { ListenIP: string; Port: number; TunnelNetwork: string; Routes: string[]; DNS: string[] }
type State = {
  Data: { Users: User[] | null; Devices: Device[] | null; Resources: Record<string, string> | null; ResourceNames: Record<string, string> | null; DepartmentParents: Record<string, string> | null; DepartmentNames: Record<string, string> | null; Groups: Record<string, string> | null; Grants: Grant[] | null; Instance: Config | null }
  Audit: { At: string; Actor: string; Action: string }[] | null
  Policy: { State: string; Active: { Version: number }; DesiredVersion: number; Error: string }
  DirectoryConfigured: boolean
}

const pages = ['我的 VPN', '账号', '资源与授权', '设备凭证', 'OpenVPN 配置', '身份源', '审计'] as const
type MyVPN = { User: User; Devices: Device[]; Destinations: string[] | null; VPNConfigured: boolean }
const policyLabels: Record<string, string> = { pending: '发布中', applied: '已生效', isolated: '已隔离', 'revocation-failed': '撤权未生效', failed: '发布失败', unavailable: '网关不可用' }
const subjectLabels = { user: '用户', department: '部门', group: '目录组' }

async function request(path: string, method = 'GET', body?: unknown, csrf?: string) {
  const response = await fetch('/api/' + path, {
    method,
    headers: { ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...(csrf ? { 'X-CSRF-Token': csrf } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!response.ok) {
    const result = await response.json().catch(() => null)
    throw new Error(result?.Error || '请求失败（' + response.status + '）')
  }
  return response
}

function Field({ name, label, value = '', type = 'text', required = true }: { name: string; label: string; value?: string | number; type?: string; required?: boolean }) {
  return <label>{label}<input name={name} type={type} defaultValue={value} required={required} /></label>
}

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return <section><h2>{title}</h2>{children}</section>
}

function Table({ headings, rows }: { headings: string[]; rows: ReactNode[][] }) {
  return rows.length ? <div className="table-wrap"><table><thead><tr>{headings.map(value => <th key={value}>{value}</th>)}</tr></thead>
    <tbody>{rows.map((row, i) => <tr key={i}>{row.map((value, j) => <td key={j}>{value}</td>)}</tr>)}</tbody></table></div> : <p className="empty">暂无记录</p>
}

function App() {
  const [csrf, setCSRF] = useState<string | null>(null)
  const [data, setData] = useState<State | null>(null)
  const [page, setPage] = useState<(typeof pages)[number]>('我的 VPN')
  const [me, setMe] = useState<MyVPN | null>(null)
  const [kind, setKind] = useState<Grant['Kind']>('user')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const refresh = async () => {
    const own = await (await request('me')).json() as MyVPN
    setMe(own)
    setData(own.User.Admin ? await (await request('state')).json() as State : null)
    if (!own.User.Admin) setPage('我的 VPN')
  }
  useEffect(() => {
    request('session').then(response => response.json()).then(result => {
      setCSRF(result.CSRF)
      return refresh()
    }).catch(() => {})
  }, [])

  async function act(action: () => Promise<void>, message?: string) {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await action()
      if (message) setNotice(message)
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : '操作失败')
    } finally {
      setBusy(false)
    }
  }

  async function mutate(path: string, method: string, body?: unknown) {
    try {
      const response = await request(path, method, body, csrf || undefined)
      if (response.headers.get('Content-Type')?.includes('application/x-openvpn-profile')) {
        const url = URL.createObjectURL(await response.blob())
        const link = document.createElement('a')
        link.href = url
        link.download = response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1] || 'client.ovpn'
        link.click()
        setTimeout(() => URL.revokeObjectURL(url), 1000)
      }
    } finally {
      await refresh().catch(() => {})
    }
  }

  function submit(event: FormEvent<HTMLFormElement>, action: (form: FormData) => Promise<void>, reset = true) {
    event.preventDefault()
    const form = event.currentTarget
    void act(async () => {
      await action(new FormData(form))
      if (reset) form.reset()
    }, '操作完成')
  }

  if (!csrf) return <main className="login"><Panel title="OpenVPN 管理台">
    <form onSubmit={event => submit(event, async form => {
      const response = await request('session', 'POST', { Username: form.get('username'), Password: form.get('password'), Source: form.get('source') })
      const result = await response.json()
      setCSRF(result.CSRF)
      await refresh()
    })}><Field name="username" label="账号名" />
      <Field name="password" label="密码" type="password" />
      <label>账号来源<select name="source"><option value="local">本地账号</option><option value="ldap">LDAP</option></select></label><button disabled={busy}>登录</button></form>
    {error && <p role="alert" className="error">{error}</p>}
  </Panel></main>

  const users = data?.Data.Users || []
  const devices = data?.Data.Devices || []
  const resources = Object.entries(data?.Data.Resources || {})
  const names = data?.Data.ResourceNames || {}
  const subjects: Record<Grant['Kind'], [string, string][]> = {
    user: users.map(user => [user.ID, user.DisplayName || user.Username]),
    department: Object.keys(data?.Data.DepartmentParents || {}).map(id => [id, data?.Data.DepartmentNames?.[id] || id]),
    group: Object.entries(data?.Data.Groups || {}),
  }
  const config = data?.Data.Instance
  const selected = data?.Policy

  return <div className="shell">
    <aside><strong>OpenVPN 管理台</strong><nav aria-label="主导航">{pages.filter(item => me?.User.Admin || item === '我的 VPN').map(item => <button className={item === page ? 'current' : ''} key={item} aria-current={item === page ? 'page' : undefined} onClick={() => setPage(item)}>{item}</button>)}</nav>
      <button className="quiet" disabled={busy} onClick={() => void act(async () => { await request('session', 'DELETE', undefined, csrf); setCSRF(null); setData(null); setMe(null); setPage('我的 VPN') })}>退出登录</button>
    </aside>
    <main className="content">
      <header><div><h1>{page}</h1>{selected && <p>网关策略 <b>{policyLabels[selected.State] || '待发布'}</b> · 当前版本 {selected.Active.Version} / 期望版本 {selected.DesiredVersion}</p>}</div>
        <button className="quiet" disabled={busy} onClick={() => void act(refresh)}>刷新</button></header>
      {error && <p role="alert" className="error">{error}</p>}
      {notice && <p role="status" className="notice">{notice}</p>}
      {selected?.Error && <p className="error">{selected.Error} <button disabled={busy} onClick={() => void act(() => mutate('publish', 'POST'))}>重试发布</button></p>}
      {!me && <p>正在读取账号状态…</p>}
      {page === '我的 VPN' && me && <>
        <Panel title={me.User.DisplayName}>
          <p>{me.User.Admin ? '管理员' : '普通用户'} · {me.User.Source || '本地账号'} · {me.User.Eligible ? '已获得领证资格' : '待管理员授予领证资格'}</p>
          {!me.VPNConfigured && <p className="empty">OpenVPN 实例尚未配置</p>}
        </Panel>
        <Panel title="可访问的资源">
          <Table headings={['IPv4 地址或网段']} rows={(me.Destinations || []).map(value => [value])} />
        </Panel>
        <Panel title="我的设备凭证">
          <form onSubmit={event => submit(event, form => mutate('me/devices', 'POST', { Name: form.get('name') }))}>
            <Field name="name" label="设备名称" />
            <button disabled={busy || !me.User.Eligible || !me.VPNConfigured}>签发并下载 .ovpn</button>
          </form>
          <Table headings={['设备', '隧道地址', '状态', '操作']} rows={me.Devices.map(device => [
            device.Name, device.TunnelIP, device.Revoked ? '已吊销' : device.Enabled ? '已启用' : device.Pending ? '待签发' : '待吊销',
            <div className="actions">
              <button disabled={busy || !me.User.Eligible || (!device.Enabled && !device.Pending) || Date.parse(device.DeliveryUntil) <= Date.now()} onClick={() => void act(() => mutate('me/devices/' + device.ID + '/download', 'POST'))}>下载</button>
              <button disabled={busy || device.Revoked} onClick={() => { if (confirm('吊销此设备凭证？')) void act(() => mutate('me/devices/' + device.ID, 'DELETE')) }}>吊销</button>
            </div>,
          ])} />
        </Panel>
      </>}
      {page === '身份源' && me?.User.Admin && <LDAPSettings csrf={csrf} request={request} onSync={() => mutate('directory/sync', 'POST')} />}
      {page === '账号' && <><Panel title="创建本地账号"><form onSubmit={event => submit(event, form => mutate('users', 'POST', { Username: form.get('username'), DisplayName: form.get('name'), Password: form.get('password') }))}>
        <Field name="username" label="账号名" /><Field name="name" label="显示名" /><Field name="password" label="初始密码（至少 12 字节）" type="password" /><button disabled={busy}>创建账号</button>
      </form></Panel><Panel title="VPN 用户">
        {data?.DirectoryConfigured && <button className="quiet" disabled={busy} onClick={() => void act(() => mutate('directory/sync', 'POST'), '同步完成')}>同步企业目录</button>}
        <Table headings={['用户', '来源', '角色', '状态', '领证资格', '操作']} rows={users.map(user => [
          user.DisplayName || user.Username, user.Source || '本地', user.Admin ? '管理员' : '普通用户', user.NeedsReview ? '待核查' : user.Enabled ? '已启用' : '已停用', user.Eligible ? '已授权' : '未授权',
          <div className="actions">
            <button disabled={busy || !user.Enabled} onClick={() => void act(() => mutate('users/' + encodeURIComponent(user.ID), 'PATCH', { Admin: !user.Admin }))}>{user.Admin ? '设为普通用户' : '提升为管理员'}</button>
            {!user.Source && <details><summary>重置密码</summary><form onSubmit={event => submit(event, form => mutate('users/' + encodeURIComponent(user.ID) + '/password', 'PUT', { Password: form.get('password') }))}>
              <Field name="password" label="新密码" type="password" /><button disabled={busy}>保存密码</button>
            </form></details>}
            <button disabled={busy || !user.Enabled} onClick={() => void act(() => mutate('users/' + encodeURIComponent(user.ID), 'PATCH', { Enabled: true, Eligible: !user.Eligible }))}>{user.Eligible ? '取消领证资格' : '授予领证资格'}</button>
            <button disabled={busy} onClick={() => void act(() => mutate('users/' + encodeURIComponent(user.ID), 'PATCH', { Enabled: !user.Enabled, Eligible: false }))}>{user.Enabled ? '停用' : '启用'}</button></div>,
        ])} /></Panel></>}
      {page === '资源与授权' && <><Panel title="IPv4 资源"><form onSubmit={event => submit(event, form => mutate('resources', 'POST', { Name: form.get('name'), Address: form.get('address') }))}>
        <Field name="name" label="资源名称" /><Field name="address" label="IPv4 地址或 CIDR" /><button disabled={busy}>添加资源</button></form>
        <Table headings={['资源', '地址', '操作']} rows={resources.map(([id, address]) => [names[id] || id, address, <button disabled={busy} onClick={() => { if (confirm('删除此资源及其授权？')) void act(() => mutate('resources/' + id, 'DELETE')) }}>删除</button>])} />
      </Panel><Panel title="资源授权"><form onSubmit={event => submit(event, form => mutate('grants', 'POST', { Kind: kind, SubjectID: form.get('subject'), ResourceID: form.get('resource') }), false)}>
        <label>授权对象类型<select value={kind} onChange={event => setKind(event.target.value as Grant['Kind'])}>{Object.entries(subjectLabels).map(([id, label]) => <option value={id} key={id}>{label}</option>)}</select></label>
        <label>授权对象<select name="subject" required>{subjects[kind].map(([id, name]) => <option key={id} value={id}>{name}</option>)}</select></label>
        <label>资源<select name="resource" required>{resources.map(([id, address]) => <option key={id} value={id}>{names[id] || address}</option>)}</select></label>
        <button disabled={busy || !resources.length || !subjects[kind].length}>授予访问</button>
      </form><Table headings={['类型', '对象', '资源', '操作']} rows={(data?.Data.Grants || []).map(grant => [
        subjectLabels[grant.Kind], subjects[grant.Kind].find(([id]) => id === grant.SubjectID)?.[1] || grant.SubjectID, names[grant.ResourceID] || grant.ResourceID,
        <button disabled={busy} onClick={() => void act(() => mutate('grants', 'DELETE', grant))}>撤销访问</button>,
      ])} /></Panel></>}
      {page === '设备凭证' && <Panel title="签发设备凭证"><form onSubmit={event => submit(event, form => mutate('devices', 'POST', { UserID: form.get('user'), Name: form.get('name') }))}>
        <label>用户<select name="user" required>{users.filter(user => user.Enabled && user.Eligible).map(user => <option key={user.ID} value={user.ID}>{user.DisplayName}</option>)}</select></label>
        <Field name="name" label="设备名称" /><button disabled={busy || !users.some(user => user.Enabled && user.Eligible)}>签发并下载</button>
      </form><Table headings={['设备', '用户', '隧道地址', '状态', '操作']} rows={devices.map(device => [
        device.Name, users.find(user => user.ID === device.UserID)?.DisplayName || device.UserID, device.TunnelIP,
        device.Revoked ? '已吊销' : device.Enabled ? '已启用' : device.Pending ? '待签发' : '待吊销',
        <div className="actions"><button disabled={busy || (!device.Enabled && !device.Pending) || Date.parse(device.DeliveryUntil) <= Date.now() || !users.find(user => user.ID === device.UserID)?.Eligible} onClick={() => void act(() => mutate('devices/' + device.ID + '/download', 'POST'))}>下载</button>
          <button disabled={busy || device.Revoked} onClick={() => { if (confirm('吊销此设备凭证并断开 VPN 会话？')) void act(() => mutate('devices/' + device.ID, 'DELETE')) }}>吊销</button></div>,
      ])} /></Panel>}
      {page === 'OpenVPN 配置' && <Panel title="实例配置"><form key={JSON.stringify(config)} onSubmit={event => submit(event, form => {
        const list = (name: string) => String(form.get(name) || '').split(/[\s,]+/).filter(Boolean)
        return mutate('config', 'PUT', { ListenIP: form.get('ip'), Port: Number(form.get('port')), TunnelNetwork: form.get('network'), Routes: list('routes'), DNS: list('dns') })
      }, false)}><Field name="ip" label="监听 IPv4" value={config?.ListenIP || '0.0.0.0'} /><Field name="port" label="UDP 端口" type="number" value={config?.Port || 1194} />
        <Field name="network" label="隧道网段" value={config?.TunnelNetwork || '10.8.0.0/24'} />
        <Field name="routes" label="业务路由（逗号分隔）" value={config?.Routes?.join(', ')} required={false} /><Field name="dns" label="DNS（逗号分隔）" value={config?.DNS?.join(', ')} required={false} />
        <button disabled={busy}>发布配置</button></form></Panel>}
      {page === '审计' && <Panel title="管理操作"><Table headings={['时间', '操作者', '操作']} rows={[...(data?.Audit || [])].reverse().map(event => [new Date(event.At).toLocaleString(), event.Actor, event.Action])} /></Panel>}
    </main>
  </div>
}

createRoot(document.getElementById('root')!).render(<App />)
