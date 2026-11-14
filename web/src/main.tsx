import { useEffect, useState, useRef, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { Alert, Avatar, Breadcrumb, Button, Card, ConfigProvider, Dropdown, Empty, Form, Input, Layout, Modal, Popconfirm, Radio, Select, Space, Spin, Statistic, Table, Tabs, Tag, Typography, type MenuProps } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import 'antd/dist/reset.css'
import './style.css'
import { WireGuardSettings, WireGuardDownload, WireGuardPeers } from './wireguard'
import { Sites } from './sites'
import { LDAPSettings } from './ldap'
import { VPNSettings, type Config } from './vpn'
import { can, roleName } from './access'
import { Icon, Status, UserIdentity, bytes } from './ui'
import { Navigation, pageInfo, visiblePages, type Page } from './navigation'
import { UserDetails, type User, type Resource } from './users'
import { PersonalPortal, type MyVPN } from './portal'
import { AuditLog, type AuditEvent } from './audit'

type Grant = { Kind: 'user' | 'department' | 'group'; SubjectID: string; ResourceID: string }
type State = {
  Data: { ResourceAccessAddresses?:Record<string,string[]>; SiteOptions?:{ID:string;Name:string;AccessMode:'lan'|'tunnel';TunnelAddress:string;Enabled:boolean}[]; SiteNames?:Record<string,string>; ResourceSites?:Record<string,string>; Users: User[] | null; Resources: Record<string, string[]> | null; ResourceNames: Record<string, string> | null; DepartmentParents: Record<string, string> | null; DepartmentNames: Record<string, string> | null; Groups: Record<string, string> | null; Grants: Grant[] | null; Instance: Config | null }
  Audit: AuditEvent[] | null
  Policy: { State: string; Active: { Version: number }; DesiredVersion: number; Error: string }
}
type Session = { ClientID: string; CommonName: string; UserID: string; Username: string; DisplayName: string; RemoteAddress: string; TunnelIP: string; ConnectedAt: string; BytesReceived: number; BytesSent: number }
type Sessions = { Available: boolean; ObservedAt: string; Sessions?: Session[]; OnlineUsers?: number }
const policyLabels: Record<string,string> = {pending:'发布中',applied:'已生效',isolated:'已隔离','revocation-failed':'撤权未生效',failed:'发布失败',unavailable:'网关不可用','config-paused':'转发已暂停'}
const subjectLabels = {user:'用户',department:'部门',group:'目录组'}
// The entry URL chooses the portal; a user's admin role never changes the root landing page.
const adminEntry = window.location.pathname === '/admin' || window.location.pathname.startsWith('/admin/')

async function request(path: string, method = 'GET', body?: unknown, csrf?: string, headers?: Record<string,string>) {
  const response = await fetch('/api/' + path, {
    method, headers: { ...(body === undefined ? {} : {'Content-Type':'application/json'}), ...(csrf ? {'X-CSRF-Token':csrf} : {}), ...headers, 'X-Session-Realm':adminEntry?'admin':'personal' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!response.ok) {
    const result = await response.json().catch(()=>null)
    throw new Error(result?.Error || '请求失败（'+response.status+'）')
  }
  return response
}
const required = [{required:true,message:'请填写此项'}]
const passwordRules = [{validator: (_: unknown, value?: string) => [...(value || '')].length >= 8 ? Promise.resolve() : Promise.reject(new Error('密码至少需要 8 个字符'))}]
const date = (value: string) => value ? new Date(value).toLocaleString() : '—'

function GridTable({ headings, rows, empty = '暂无记录' }: { headings: string[]; rows: {id: string; cells: ReactNode[]}[]; empty?: string }) {
  return <Table rowKey="id" size="middle" scroll={{x:800}} dataSource={rows} pagination={{defaultPageSize:10,showSizeChanger:true,showTotal:total=>'共 '+total+' 条'}}
    locale={{emptyText:<Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={empty}/>}}
    columns={headings.map((title,index)=>({title,key:String(index),render:(_:unknown,row:{cells:ReactNode[]})=>row.cells[index]}))}/>
}

function App() {
  const [csrf,setCSRF] = useState('')
  const accessSignature=useRef('')
  const [me,setMe] = useState<MyVPN>()
  const [data,setData] = useState<State>()
  const [sessions,setSessions] = useState<Sessions>()
  const [page,setPage] = useState<Page>('我的连接')
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const [notice,setNotice] = useState('')
  const [search,setSearch] = useState('')
  const [modal,setModal] = useState<'account'|'resource'|'grant'|User>()
  const [detailUser,setDetailUser] = useState<User>()
  const [detailTab,setDetailTab] = useState('basic')
  const [sourceFilter,setSourceFilter] = useState<string>()
  const [roleFilter,setRoleFilter] = useState<string>()
  const [resourceTab,setResourceTab] = useState('resources')
  const [confirmation,confirmationHolder] = Modal.useModal()
  const [editingResource,setEditingResource] = useState<string>()
  const [kind,setKind] = useState<Grant['Kind']>('user')
  const [form] = Form.useForm()
  const selectedNodeID=Form.useWatch('SiteID',form)
  const selectedNode=data?.Data.SiteOptions?.find(n=>n.ID===selectedNodeID)
  const superAdmin = Boolean(me?.User.SuperAdmin)
  const sessionAccess = adminEntry && can(me?.User,'sessions')
  const resourceAccess = can(me?.User,'resources')

  async function refresh(openHome = false) {
    const own = await (await request('me')).json() as MyVPN
    const management = adminEntry && own.User.Admin ? await (await request('state')).json() : undefined
    const available: Page[]=adminEntry ? visiblePages(own.User) : ['我的连接']
    setPage(current=>openHome || !available.includes(current)?available[0]:current)
    const nextSignature=JSON.stringify([own.User.ID,own.User.Admin,own.User.SuperAdmin,own.User.Modules])
    if(accessSignature.current && accessSignature.current!==nextSignature){setDetailUser(undefined);setModal(undefined)}
    accessSignature.current=nextSignature
    setMe(own)
    if(!can(own.User,'sessions'))setSessions(undefined)
    setData(management)
  }
  useEffect(() => {
    document.title = adminEntry ? 'GoAirix OpenVPN · 管理端' : 'GoAirix OpenVPN · 个人门户'
    request('session').then(response=>response.json()).then(async result=>{
      setCSRF(result.CSRF)
      await refresh(true).catch(failure=>setError(failure instanceof Error ? failure.message : '页面加载失败'))
    }).catch(()=>{})
  },[])
  useEffect(() => {
    if (!sessionAccess || (page!=='在线会话' && page!=='用户管理')) return
    let active = true
    let pending = false
    const poll = async () => {
      if (pending) return
      pending = true
      try {
        const next = await (await request('sessions')).json() as Sessions
        if (active) setSessions(next)
      } catch {
        if (active) setSessions({Available:false,ObservedAt:''})
      } finally { pending = false }
    }
    void poll()
    const timer = setInterval(poll,10000)
    return () => { active=false; clearInterval(timer) }
  },[sessionAccess,page])

  useEffect(()=>{
    if(!csrf)return
    const update=()=>void refresh().catch(()=>{})
    const timer=setInterval(update,10000)
    window.addEventListener('focus',update)
    return()=>{clearInterval(timer);window.removeEventListener('focus',update)}
  },[csrf])

  async function act(work: () => Promise<unknown>, message?: string) {
    setBusy(true); setError(''); setNotice('')
    try { await work(); if (message) setNotice(message) }
    catch(failure) { setError(failure instanceof Error ? failure.message : '操作失败') }
    finally { setBusy(false) }
  }
  const send = (path:string,method:string,body?:unknown,headers?:Record<string,string>) => request(path,method,body,csrf,headers)
  const logout = () => void act(async()=>{
    await send('session','DELETE')
    setCSRF('');setMe(undefined);setData(undefined);setSessions(undefined);setDetailUser(undefined);setModal(undefined);changePage('我的连接')
  })
  function disconnectSession(session:Session) {
    confirmation.confirm({title:'断开此连接？',content:`${session.DisplayName||session.Username||'未识别凭证'} · ${session.RemoteAddress}。仅断开这条会话，账号与授权保留，客户端可能自动重连。`,okText:'断开连接',cancelText:'取消',okButtonProps:{danger:true},onOk:()=>act(async()=>{
      const {ClientID,CommonName,RemoteAddress,ConnectedAt}=session
      try { await send('sessions/disconnect','POST',{ClientID,CommonName,RemoteAddress,ConnectedAt}) }
      finally {
        const latest=await request('sessions').then(r=>r.json()).catch(()=>({Available:false,ObservedAt:''}))
        setSessions(latest)
      }
    },'已断开选中会话，客户端可能自动重连。')})
  }
  async function mutate(path:string,method:string,body?:unknown) {
    try {
      const response = await send(path,method,body)
      if (response.headers.get('Content-Type')?.includes('application/x-openvpn-profile') || response.headers.get('Content-Disposition')?.includes('.conf')) {
        const url = URL.createObjectURL(await response.blob())
        const link = document.createElement('a')
        link.href=url; link.download=path==='me/wireguard/profile'?'home.conf':path.startsWith('sites/')?'site.ovpn':'client.ovpn'; link.click()
        setTimeout(()=>URL.revokeObjectURL(url),1000)
      }
    } finally { await refresh().catch(()=>{}) }
  }
  function changePage(next:Page) { setPage(next); setSearch(''); setSourceFilter(undefined);setRoleFilter(undefined); setError(''); setNotice('') }
  function showUser(user:User,tab='basic'){setDetailTab(tab);setDetailUser(user)}
  function showModal(next:'account'|'resource'|'grant'|User) {
    form.resetFields(); setKind('user'); setEditingResource(undefined); setModal(next); setError('')
  }
  async function submitModal() {
    const values = await form.validateFields().catch(()=>null)
    if (!values || !modal) return
    await act(async()=>{
      if (modal==='account') await mutate('users','POST',values)
      else if (modal==='resource') await mutate(editingResource?'resources/'+editingResource:'resources',editingResource?'PUT':'POST',{Name:values.Name,SiteID:values.SiteID||'',Addresses:(values.Addresses||'').split(/[\n,，]+/).map((v:string)=>v.trim()).filter(Boolean)})
      else if (modal==='grant') await mutate('grants','POST', {...values,Kind:kind})
      else await mutate('users/'+encodeURIComponent(modal.ID)+'/password','PUT',values)
      setModal(undefined)
    },'已保存')
  }
  if (!csrf) return <main className="login"><section className="login-intro"><div className="brand"><span className="brand-mark"><Icon name="shield"/></span><div><strong>GoAirix</strong><small>{adminEntry?'OPENVPN CONSOLE':'MY VPN'}</small></div></div><div className="login-copy"><span className="login-symbol"><Icon name="shield"/></span><h1>安全连接，<br/>从这里开始。</h1><p>{adminEntry?<>统一管理用户身份与网络资源访问，<br/>让每一次远程连接都有明确的权限边界。</>:<>下载你的专属 VPN 配置，<br/>安全访问工作所需的网络资源。</>}</p></div><span className="login-footer">GoAirix OpenVPN · {adminEntry?'访问管理控制台':'个人连接门户'}</span></section><section className="login-panel"><Card className="login-card">
    <Typography.Title level={2}>{adminEntry?'登录管理端':'登录我的 VPN'}</Typography.Title><Typography.Paragraph type="secondary">使用本地账号或企业 LDAP 账号登录</Typography.Paragraph>
    {error && <Alert className="login-error" type="error" showIcon title={error}/>}
    <Form layout="vertical" initialValues={{Source:'local'}} onFinish={values=>void act(async()=>{
      const result=await (await request('session','POST',values)).json()
      setCSRF(result.CSRF)
      await refresh(true)
    })}>
      <Form.Item name="Username" label="账号名" rules={required}><Input autoComplete="username"/></Form.Item>
      <Form.Item name="Password" label="密码" rules={required}><Input.Password autoComplete="current-password"/></Form.Item>
      <Form.Item name="Source" label="账号来源"><Radio.Group options={[{value:'local',label:'本地账号'},{value:'ldap',label:'LDAP 账号'}]}/></Form.Item>
      <Button type="primary" htmlType="submit" block loading={busy}>登录</Button>
    </Form>
  </Card><p className="login-note">{adminEntry?'仅限具备管理权限的账号访问':'登录后下载个人配置，查看可访问资源'}</p></section></main>

  if (!me) return <main className="portal"><div className="portal-container"><Card>{error?<Alert type="error" showIcon title={error}/>:<div className="loading-panel"><Spin/></div>}<Button onClick={logout} disabled={busy}>退出登录</Button></Card></div></main>
  if (!adminEntry) return <PersonalPortal me={me} busy={busy} error={error} onDownload={()=>void act(()=>mutate('me/profile','POST'))} onLogout={logout} onDownloadWireGuard={()=>void act(()=>mutate('me/wireguard/profile','POST'))} onRevokeWireGuard={()=>void act(()=>mutate('me/wireguard/profile','DELETE'))}/>
  if (!me.User.Admin) return <main className="portal"><div className="portal-container"><Card>
    <Typography.Title level={2}>当前账号没有管理权限</Typography.Title><Typography.Paragraph type="secondary">你可以前往个人页面下载 VPN 配置。如需管理权限，请联系超级管理员。</Typography.Paragraph>
    {error&&<Alert type="error" showIcon title={error}/>}
    <Space><Button type="primary" href="/">前往我的 VPN</Button><Button onClick={logout} disabled={busy}>退出登录</Button></Space>
  </Card></div></main>

  const users = data?.Data.Users || []
  const resources = Object.entries(data?.Data.Resources || {})
  const names = data?.Data.ResourceNames || {}
  const subjects: Record<Grant['Kind'],[string,string][]> = {
    user:users.map(user=>[user.ID,user.DisplayName || user.Username]),
    department:Object.keys(data?.Data.DepartmentParents || {}).map(id=>[id,data?.Data.DepartmentNames?.[id] || id]),
    group:Object.entries(data?.Data.Groups || {}),
  }
  const matches = (...values: string[]) => values.some(value=>value.toLowerCase().includes(search.toLowerCase().trim()))
  const policy = data?.Policy
  const online = new Set(sessions?.Sessions?.map(item=>item.UserID))
  const toolbar = (placeholder: string, action?: ReactNode) => <div className="table-toolbar"><Input.Search aria-label={placeholder} placeholder={placeholder} allowClear value={search} onChange={event=>setSearch(event.target.value)}/>{action}</div>
  function userActions(user:User): MenuProps['items'] {
    const items: MenuProps['items']=[{key:'detail',label:'查看详情',onClick:()=>showUser(user)}]
    const confirm=(title:string,work:()=>Promise<unknown>,danger=false,content?:string)=>confirmation.confirm({title,content,okText:'确认',cancelText:'取消',okButtonProps:{danger},onOk:()=>act(work)})
    if(superAdmin&&user.Admin&&!user.SuperAdmin)items.push({key:'modules',label:'模块权限',onClick:()=>showUser(user,'modules')})
    if(superAdmin&&!user.SuperAdmin)items.push({key:'role',label:user.Admin?'设为普通用户':'提升为普通管理员',disabled:!user.Enabled,onClick:()=>confirm(user.Admin?'设为普通用户？':'提升为普通管理员？',()=>mutate('users/'+encodeURIComponent(user.ID),'PATCH',{Admin:!user.Admin}))})
    if(superAdmin||!user.Admin){
      if(!user.Source)items.push({key:'password',label:'重置密码',onClick:()=>showModal(user)})
      items.push({type:'divider'},{key:'status',label:user.Enabled?'停用账号':'启用账号',danger:user.Enabled,onClick:()=>confirm(user.Enabled?'停用账号？':'启用账号？',()=>mutate('users/'+encodeURIComponent(user.ID),'PATCH',{Enabled:!user.Enabled}),user.Enabled)},
        {key:'delete',label:'删除用户',danger:true,onClick:()=>confirm('删除用户？',async()=>{await mutate('users/'+encodeURIComponent(user.ID),'DELETE');if(user.ID===me?.User.ID){setCSRF('');setMe(undefined);setData(undefined);setSessions(undefined);setDetailUser(undefined);changePage('我的连接')}},true,'删除后登录会话失效、VPN 凭证吊销。目录用户后续同步也不会恢复。')})
    }
    return items
  }
  return <Layout className="shell">
    {confirmationHolder}
    <Layout.Sider width={222} breakpoint="lg" collapsedWidth={0} theme="dark" className="sidebar">
      <div className="brand"><span className="brand-mark"><Icon name="shield"/></span><div><strong>GoAirix</strong><small>OPENVPN CONSOLE</small></div></div>
      <Navigation user={me?.User} page={page} onChange={changePage}/>
    </Layout.Sider>
    <Layout className="workspace">
      <Layout.Header className="topbar">
        <Breadcrumb items={[{title:<Icon name="home"/>},{title:pageInfo[page].group},{title:page}]}/>
        <Space size="middle">
          {policy&&<Tag className="policy-tag" color={policy.State==='applied'?'success':'warning'} title={'策略版本 '+policy.Active.Version+' / '+policy.DesiredVersion}>{policyLabels[policy.State]||'待发布'}</Tag>}
          <Dropdown trigger={['click']} menu={{items:[{key:'logout',label:'退出登录',onClick:logout}]}}>
            <button className="account-menu" aria-label="账号菜单"><Avatar shape="square">{(me?.User.DisplayName||'A').slice(0,1)}</Avatar><span><strong>{me?.User.DisplayName||'OpenVPN'}</strong><small>{me?roleName(me.User):''}</small></span></button>
          </Dropdown>
        </Space>
      </Layout.Header>
      <Layout.Content className="content">
        <div className="page-header"><div><Typography.Title level={1}>{page}</Typography.Title><p>{pageInfo[page].description}</p></div>
          <Space>{page!=='接入节点'&&<Button icon={<Icon name="refresh"/>} loading={busy} onClick={()=>void act(async()=>{await refresh();if(sessionAccess)setSessions(await(await request('sessions')).json())})}>刷新</Button>}
            {page==='用户管理'&&can(me?.User,'accounts')&&<Button type="primary" icon={<Icon name="plus"/>} onClick={()=>showModal('account')}>创建用户</Button>}
            {page==='资源授权'&&can(me?.User,'resources')&&<Button type="primary" icon={<Icon name="plus"/>} onClick={()=>showModal(resourceTab==='resources'?'resource':'grant')}>{resourceTab==='resources'?'添加资源':'授予访问'}</Button>}
          </Space>
        </div>
        <div className="page-stack">
          {error && !modal && <Alert type="error" showIcon title={error}/>}
          {notice && <Alert type="success" showIcon title={notice}/>}
          {policy?.Error && <Alert type="warning" showIcon title={policy.Error} action={policy.State !== 'config-paused' && <Button size="small" disabled={busy} onClick={()=>void act(()=>mutate('publish','POST'))}>重试发布</Button>}/>}
          {!me && !error && <Spin/>}
          {can(me?.User,'wireguard') && page==='WireGuard配置' && <WireGuardSettings send={send} refresh={refresh}/>}
          {page==='我的连接' && me && <>
            <WireGuardDownload me={me} busy={busy} onDownload={()=>void act(()=>mutate('me/wireguard/profile','POST'))} onRevoke={()=>void act(()=>mutate('me/wireguard/profile','DELETE'))}/>
            <Card className="connection-card" title={<Space><span className="connection-icon"><Icon name="shield"/></span>VPN 连接配置</Space>} extra={<Button type="primary" icon={<Icon name="download"/>} loading={busy} disabled={!me.VPNConfigured || !me.Resources?.length}
              onClick={()=>void act(()=>mutate('me/profile','POST'))}>下载 .ovpn</Button>}>
              {!me.VPNConfigured ? <Alert type="info" title="OpenVPN 实例尚未配置"/> :
                <Typography.Text type="secondary">{me.Resources?.length ? '将下载的配置导入 OpenVPN 客户端即可连接。' : '尚未获得资源授权'}</Typography.Text>}
            </Card>
            <Card className="table-card" title="可访问的资源" extra={<span className="count">{me.Resources?.length||0}</span>}>
              <Table rowKey="ID" dataSource={me.Resources || []} pagination={false} columns={[{title:'资源名称',dataIndex:'Name'},{title:'地址数量',width:130,render:(_,r:Resource)=>r.Addresses.length}]}
                expandable={{expandedRowRender: resource=><Typography.Text code>{resource.Addresses.join('、')}</Typography.Text>}}/>
            </Card>
          </>}
          {can(me?.User,'sessions') && page==='在线会话' && <>
            <WireGuardPeers send={send}/>
            <div className="metric-grid">
              <Card><Statistic title="在线用户" value={sessions?.Available ? sessions.OnlineUsers ?? 0 : '—'}/></Card>
              <Card><Statistic title="活跃会话" value={sessions?.Available ? sessions.Sessions?.length ?? 0 : '—'}/></Card>
              <Card><Statistic title="会话状态" value={sessions?.Available?'可查询':sessions?'未知':'读取中'}/></Card>
            </div>
            {sessions && !sessions.Available && <Alert type="warning" showIcon title="无法查询网关，在线状态未知"/>}
            <Card className="table-card" title="OpenVPN 当前连接" extra={<span className="muted">每 10 秒更新</span>}>{toolbar('搜索用户或地址')}
              <GridTable headings={['用户','来源地址','隧道 IPv4','连接时间','接收','发送','操作']} empty={sessions?.Available ? '暂无匹配会话' : '会话状态未知'}
                rows={(sessions?.Sessions || []).filter(item=>matches(item.Username,item.DisplayName,item.RemoteAddress,item.TunnelIP)).map(item=>({
                  id:item.ClientID+item.CommonName+item.RemoteAddress+item.ConnectedAt, cells:[item.UserID ? <UserIdentity name={item.DisplayName} username={item.Username}/> : <Tag>未识别凭证</Tag>,
                    item.RemoteAddress,item.TunnelIP || '—',date(item.ConnectedAt),bytes(item.BytesReceived),bytes(item.BytesSent),
                    <Button type="link" danger disabled={busy||!item.ClientID} title={!item.ClientID?'网关未提供可操作的会话标识':undefined} onClick={()=>disconnectSession(item)}>断开连接</Button>]
                }))}/>
              {sessions?.Available && <Typography.Text type="secondary">更新时间 {date(sessions.ObservedAt)}</Typography.Text>}
            </Card>
          </>}
          {can(me?.User,'accounts') && page==='用户管理' && <Card className="table-card" title={<Space>用户列表 <span className="count">{users.length}</span></Space>} extra={<span className="list-summary">已启用 <b>{users.filter(u=>u.Enabled&&!u.SourceDisabled).length}</b>{sessionAccess&&<> <span className="summary-divider"/>当前在线 <b>{sessions?.Available?online.size:'—'}</b></>}</span>}>
            <div className="table-toolbar"><Input.Search aria-label="搜索账号或姓名" placeholder="搜索账号或姓名" allowClear value={search} onChange={event=>setSearch(event.target.value)}/>
              <Select aria-label="账号来源筛选" placeholder="全部来源" allowClear value={sourceFilter} onChange={setSourceFilter} options={[{value:'',label:'本地账号'},...Array.from(new Set(users.map(u=>u.Source).filter(Boolean))).map(value=>({value,label:value}))]}/>
              <Select aria-label="角色筛选" placeholder="全部角色" allowClear value={roleFilter} onChange={setRoleFilter} options={['超级管理员','普通管理员','普通用户'].map(value=>({value,label:value}))}/>
            </div>
            <GridTable headings={['用户','账号来源','角色','账号状态',...(sessionAccess?['连接状态']:[]),'操作']} rows={users.filter(user=>matches(user.Username,user.DisplayName,user.Source)&&(sourceFilter===undefined||user.Source===sourceFilter)&&(!roleFilter||roleName(user)===roleFilter)).map(user=>({
              id:user.ID,cells:[
                <UserIdentity name={user.DisplayName} username={user.Username} onClick={()=>showUser(user)}/>,
                <Tag color={user.Source?'blue':undefined}>{user.Source || '本地账号'}</Tag>,<Tag color={user.SuperAdmin?'purple':user.Admin?'blue':undefined}>{roleName(user)}</Tag>,
                <Status tone={user.NeedsReview?'warning':user.Enabled&&!user.SourceDisabled?'success':'neutral'}>{user.NeedsReview?'待核查':user.Enabled&&!user.SourceDisabled?'已启用':'已停用'}</Status>,
                ...(sessionAccess?[<Status tone={sessions?.Available&&online.has(user.ID)?'success':'neutral'}>{sessions?.Available?online.has(user.ID)?'在线':'离线':'未知'}</Status>]:[]),
                <Space size={2}>
                  {resourceAccess&&<Button type="link" onClick={()=>showUser(user,'resources')}>资源授权</Button>}
                  <Dropdown trigger={['click']} menu={{items:userActions(user)}}><Button type="text" icon={<Icon name="more"/>} aria-label={user.Username+'的更多操作'} disabled={busy}/></Dropdown>
                </Space>,
              ],
            }))}/>
          </Card>}
          {can(me?.User,'resources') && page==='资源授权' && <Card className="table-card resource-card">
            <Tabs activeKey={resourceTab} onChange={key=>{setResourceTab(key);setSearch('')}} items={[
              {key:'resources',label:'资源管理',children:<>
                {toolbar('搜索资源名称或地址')}
                <GridTable headings={['资源名称','关联节点','IPv4 地址 / CIDR','操作']} rows={resources.filter(([id,address])=>matches(names[id]||id,...address)).map(([id,address])=>({
                  id,cells:[<strong>{names[id]||id}</strong>,data?.Data.SiteNames?.[data?.Data.ResourceSites?.[id]||'']||'公网网关',<div className="address-list">{address.map(value=><Typography.Text code key={value}>{value}</Typography.Text>)}{data?.Data.ResourceAccessAddresses?.[id]?.map(value=><Typography.Text key={value}>VPN 访问：{value}</Typography.Text>)}</div>,<Space size={2}><Button type="link" onClick={()=>{showModal('resource');setEditingResource(id);form.setFieldsValue({Name:names[id],SiteID:data?.Data.ResourceSites?.[id]||'',Addresses:address.join('\n')})}}>编辑</Button><Popconfirm title="删除资源及其授权？" onConfirm={()=>act(()=>mutate('resources/'+id,'DELETE'))}><Button type="text" danger disabled={busy}>删除</Button></Popconfirm></Space>]
                }))}/>
              </>},
              {key:'grants',label:'授权关系',children:<>
                {toolbar('搜索授权对象或资源')}
                <GridTable headings={['授权类型','授权对象','资源名称','操作']} rows={(data?.Data.Grants||[]).filter(grant=>matches(subjects[grant.Kind].find(([id])=>id===grant.SubjectID)?.[1]||grant.SubjectID,names[grant.ResourceID]||grant.ResourceID)).map(grant=>({
                  id:grant.Kind+':'+grant.SubjectID+':'+grant.ResourceID,cells:[<Tag>{subjectLabels[grant.Kind]}</Tag>,subjects[grant.Kind].find(([id])=>id===grant.SubjectID)?.[1]||grant.SubjectID,names[grant.ResourceID]||grant.ResourceID,
                    <Popconfirm title="撤销此授权？" onConfirm={()=>act(()=>mutate('grants','DELETE',grant))}><Button type="link" danger disabled={busy}>撤销访问</Button></Popconfirm>]
                }))}/>
              </>},
            ]}/>
          </Card>}
          {can(me?.User,'sites') && page==='接入节点' && <Sites send={send} refresh={refresh}/>}
          {can(me?.User,'vpn') && data && page==='VPN配置' && <VPNSettings config={data.Data.Instance} paused={policy?.State==='config-paused'} send={send} onStatusChange={async()=>{await refresh()}}/>}
          {can(me?.User,'directory') && page==='身份集成' && <LDAPSettings csrf={csrf} request={request} onSync={()=>mutate('directory/sync','POST')}/>}
          {can(me?.User,'audit') && page==='操作审计' && <AuditLog events={data?.Audit||[]}/>}
        </div>
      </Layout.Content>
    </Layout>
    {detailUser&&me&&can(me.User,'accounts')&&<UserDetails currentUser={me.User} key={detailUser.ID} initialTab={detailTab} user={detailUser} close={()=>setDetailUser(undefined)} request={request} save={mutate}
      resources={resources.map(([value,address])=>({value,label:names[value]||address.join("、")}))}
      departments={data?.Data.DepartmentNames||{}} groups={data?.Data.Groups||{}} sessions={sessions}/> }
    <Modal open={Boolean(modal)} title={modal==='account'?'创建本地账号':modal==='resource'?(editingResource?'编辑资源':'添加资源'):modal==='grant'?'授予访问':'重置密码'}
      okText="保存" cancelText="取消" onCancel={()=>{setModal(undefined);setError('')}} onOk={()=>void submitModal()} confirmLoading={busy}>
      {error && <Alert type="error" showIcon title={error} style={{marginBottom:16}}/>}
      <Form form={form} layout="vertical" onFinish={()=>void submitModal()}>
        {modal==='account' && <>
          <Form.Item name="Username" label="账号名" rules={required}><Input/></Form.Item>
          <Form.Item name="DisplayName" label="显示名" rules={required}><Input/></Form.Item>
        </>}
        {(modal==='account'||(modal && typeof modal==='object')) && <Form.Item name="Password" label="密码（至少 8 个字符）" rules={passwordRules}><Input.Password autoComplete="new-password"/></Form.Item>}
        {modal==='resource' && <>
          <Form.Item name="Name" label="资源名称" rules={required}><Input/></Form.Item>
          <Form.Item name="SiteID" label="关联节点" initialValue=""><Select onChange={id=>{const node=data?.Data.SiteOptions?.find(n=>n.ID===id);if(node?.AccessMode==='tunnel')form.setFieldValue('Addresses',node.TunnelAddress+'/32');else if(selectedNode?.AccessMode==='tunnel')form.setFieldValue('Addresses','')}} options={[{value:'',label:'公网网关（直接可达）'},...Object.entries(data?.Data.SiteNames||{}).map(([value,label])=>({value,label}))]}/></Form.Item>
          <Form.Item name="Addresses" label="IPv4 地址或 CIDR" rules={required} extra="每行一个地址或网段，也可使用逗号分隔"><Input.TextArea readOnly={selectedNode?.AccessMode==='tunnel'} rows={5} placeholder={"10.20.0.0/24\n10.30.0.8"}/></Form.Item>
        </>}
        {modal==='grant' && <>
          <Form.Item label="对象类型"><Select value={kind} onChange={value=>{setKind(value);form.setFieldValue('SubjectID',undefined)}}
            options={Object.entries(subjectLabels).map(([value,label])=>({value,label}))}/></Form.Item>
          <Form.Item name="SubjectID" label="授权对象" rules={required}><Select showSearch optionFilterProp="label" options={subjects[kind].map(([value,label])=>({value,label}))}/></Form.Item>
          <Form.Item name="ResourceID" label="资源" rules={required}><Select showSearch optionFilterProp="label" options={resources.map(([value,address])=>({value,label:names[value] || address.join('、')}))}/></Form.Item>
        </>}
      </Form>
    </Modal>
  </Layout>
}

createRoot(document.getElementById('root')!).render(<ConfigProvider locale={zhCN} theme={{token:{
  colorPrimary:'#3268e7', colorBgLayout:'#f5f7fa', colorText:'#263449', colorTextSecondary:'#78869a', colorBorderSecondary:'#e6eaf0', borderRadius:7, fontSize:13, controlHeight:35,
  fontFamily:'Inter, system-ui, -apple-system, sans-serif',
},components:{Layout:{siderBg:'#17202f',headerBg:'#ffffff'},Menu:{darkItemBg:'#17202f',darkSubMenuItemBg:'#17202f',darkItemSelectedBg:'#2b4265',darkItemColor:'#aeb9c9',itemHeight:42},Table:{headerBg:'#f8f9fc',headerColor:'#7c899c',cellPaddingBlock:15,cellPaddingInline:20},Card:{headerFontSize:14},Tabs:{titleFontSize:13}}}}><App/></ConfigProvider>)
