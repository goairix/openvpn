import { useEffect, useState, useRef, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { Alert, Button, Card, ConfigProvider, Empty, Form, Input, Layout, Menu, Modal, Popconfirm, Select, Space, Spin, Statistic, Table, Tag, Typography } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import 'antd/dist/reset.css'
import './style.css'
import { LDAPSettings } from './ldap'
import { VPNSettings, type Config } from './vpn'
import { can, roleName, type Module } from './access'
import { UserDetails, type User, type Resource } from './users'

type Grant = { Kind: 'user' | 'department' | 'group'; SubjectID: string; ResourceID: string }
type State = {
  Data: { Users: User[] | null; Resources: Record<string, string[]> | null; ResourceNames: Record<string, string> | null; DepartmentParents: Record<string, string> | null; DepartmentNames: Record<string, string> | null; Groups: Record<string, string> | null; Grants: Grant[] | null; Instance: Config | null }
  Audit: { At: string; Actor: string; Action: string }[] | null
  Policy: { State: string; Active: { Version: number }; DesiredVersion: number; Error: string }
}
type MyVPN = { User: User; Resources: Resource[]; VPNConfigured: boolean }
type Session = { CommonName: string; UserID: string; Username: string; DisplayName: string; RemoteAddress: string; TunnelIP: string; ConnectedAt: string; BytesReceived: number; BytesSent: number }
type Sessions = { Available: boolean; ObservedAt: string; Sessions?: Session[]; OnlineUsers?: number }
const pages = ['在线会话','账号','资源与授权','OpenVPN 配置','身份源','审计','我的 VPN'] as const
type Page = typeof pages[number]
const pageModules: Partial<Record<Page,Module>> = {'在线会话':'sessions','账号':'accounts','资源与授权':'resources','OpenVPN 配置':'vpn','身份源':'directory','审计':'audit'}
const visiblePages = (user?: User) => pages.filter(page=>page==='我的 VPN'||can(user,pageModules[page]!))
const policyLabels: Record<string,string> = {pending:'发布中',applied:'已生效',isolated:'已隔离','revocation-failed':'撤权未生效',failed:'发布失败',unavailable:'网关不可用','config-paused':'转发已暂停'}
const subjectLabels = {user:'用户',department:'部门',group:'目录组'}

async function request(path: string, method = 'GET', body?: unknown, csrf?: string, headers?: Record<string,string>) {
  const response = await fetch('/api/' + path, {
    method, headers: { ...(body === undefined ? {} : {'Content-Type':'application/json'}), ...(csrf ? {'X-CSRF-Token':csrf} : {}), ...headers },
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
const bytes = (value: number) => value < 1024 ? value + ' B' : value < 1024**2 ? (value/1024).toFixed(1)+' KiB' : (value/1024**2).toFixed(1)+' MiB'

function GridTable({ headings, rows, empty = '暂无记录' }: { headings: string[]; rows: {id: string; cells: ReactNode[]}[]; empty?: string }) {
  return <Table rowKey="id" size="middle" scroll={{x:'max-content'}} dataSource={rows} pagination={{pageSize:10,hideOnSinglePage:true}}
    locale={{emptyText:<Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={empty}/>}}
    columns={headings.map((title,index)=>({title,key:String(index),render:(_:unknown,row:{cells:ReactNode[]})=>row.cells[index]}))}/>
}

function App() {
  const [csrf,setCSRF] = useState('')
  const accessSignature=useRef('')
  const [me,setMe] = useState<MyVPN>()
  const [data,setData] = useState<State>()
  const [sessions,setSessions] = useState<Sessions>()
  const [page,setPage] = useState<Page>('我的 VPN')
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const [notice,setNotice] = useState('')
  const [search,setSearch] = useState('')
  const [modal,setModal] = useState<'account'|'resource'|'grant'|User>()
  const [detailUser,setDetailUser] = useState<User>()
  const [editingResource,setEditingResource] = useState<string>()
  const [kind,setKind] = useState<Grant['Kind']>('user')
  const [form] = Form.useForm()
  const admin = Boolean(me?.User.Admin)
  const superAdmin = Boolean(me?.User.SuperAdmin)
  const sessionAccess = can(me?.User,'sessions')
  const resourceAccess = can(me?.User,'resources')

  async function refresh(openHome = false) {
    const own = await (await request('me')).json() as MyVPN
    const management = own.User.Admin ? await (await request('state')).json() : undefined
    const available=visiblePages(own.User)
    setPage(current=>openHome || !available.includes(current)?available[0]:current)
    const nextSignature=JSON.stringify([own.User.ID,own.User.Admin,own.User.SuperAdmin,own.User.Modules])
    if(accessSignature.current && accessSignature.current!==nextSignature){setDetailUser(undefined);setModal(undefined)}
    accessSignature.current=nextSignature
    setMe(own)
    if(!can(own.User,'sessions'))setSessions(undefined)
    setData(management)
  }
  useEffect(() => {
    request('session').then(response=>response.json()).then(async result=>{
      setCSRF(result.CSRF)
      await refresh(true)
    }).catch(()=>{})
  },[])
  useEffect(() => {
    if (!sessionAccess || (page!=='在线会话' && page!=='账号')) return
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
  async function mutate(path:string,method:string,body?:unknown) {
    try {
      const response = await send(path,method,body)
      if (response.headers.get('Content-Type')?.includes('application/x-openvpn-profile')) {
        const url = URL.createObjectURL(await response.blob())
        const link = document.createElement('a')
        link.href=url; link.download='client.ovpn'; link.click()
        setTimeout(()=>URL.revokeObjectURL(url),1000)
      }
    } finally { await refresh().catch(()=>{}) }
  }
  function changePage(next:Page) { setPage(next); setSearch(''); setError(''); setNotice('') }
  function showModal(next:'account'|'resource'|'grant'|User) {
    form.resetFields(); setKind('user'); setEditingResource(undefined); setModal(next); setError('')
  }
  async function submitModal() {
    const values = await form.validateFields().catch(()=>null)
    if (!values || !modal) return
    await act(async()=>{
      if (modal==='account') await mutate('users','POST',values)
      else if (modal==='resource') await mutate(editingResource?'resources/'+editingResource:'resources',editingResource?'PUT':'POST',{Name:values.Name,Addresses:values.Addresses.split(/[\n,，]+/).map((v:string)=>v.trim()).filter(Boolean)})
      else if (modal==='grant') await mutate('grants','POST', {...values,Kind:kind})
      else await mutate('users/'+encodeURIComponent(modal.ID)+'/password','PUT',values)
      setModal(undefined)
    },'已保存')
  }
  if (!csrf) return <main className="login"><Card className="login-card">
    <div className="product-mark" aria-hidden="true">VPN</div>
    <Typography.Title level={1}>OpenVPN 管理台</Typography.Title>
    {error && <Alert className="login-error" type="error" showIcon title={error}/>}
    <Form layout="vertical" initialValues={{Source:'local'}} onFinish={values=>void act(async()=>{
      const result=await (await request('session','POST',values)).json()
      setCSRF(result.CSRF)
      await refresh(true)
    })}>
      <Form.Item name="Username" label="账号名" rules={required}><Input autoComplete="username"/></Form.Item>
      <Form.Item name="Password" label="密码" rules={required}><Input.Password autoComplete="current-password"/></Form.Item>
      <Form.Item name="Source" label="账号来源"><Select options={[{value:'local',label:'本地账号'},{value:'ldap',label:'LDAP'}]}/></Form.Item>
      <Button type="primary" htmlType="submit" block loading={busy}>登录</Button>
    </Form>
  </Card></main>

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
  const toolbar = (placeholder: string, action?: ReactNode) => <Space wrap><Input.Search aria-label={placeholder} placeholder={placeholder} allowClear value={search} onChange={event=>setSearch(event.target.value)}/>{action}</Space>
  return <Layout className="shell">
    <Layout.Sider width={230} breakpoint="lg" collapsedWidth={0} theme="dark" className="sidebar">
      <div className="brand">OpenVPN <span>管理台</span></div>
      <Menu theme="dark" mode="inline" selectedKeys={[page]} onClick={({key})=>changePage(key as Page)}
        items={visiblePages(me?.User).map(item=>({key:item,label:item}))}/>
    </Layout.Sider>
    <Layout>
      <Layout.Header className="topbar">
        <Space wrap>
          <Typography.Text strong>{me?.User.DisplayName || 'OpenVPN'}</Typography.Text>
          {me && <Tag color={admin?'geekblue':'default'}>{roleName(me.User)}</Tag>}
        </Space>
        <Space>
          <Button loading={busy} onClick={()=>void act(async()=>{await refresh();if(sessionAccess)setSessions(await (await request('sessions')).json())})}>刷新</Button>
          <Button type="text" onClick={()=>void act(async()=>{await send('session','DELETE');setCSRF('');setMe(undefined);setData(undefined);setSessions(undefined);changePage('我的 VPN')})}>退出登录</Button>
        </Space>
      </Layout.Header>
      <Layout.Content className="content">
        <div className="page-header"><Typography.Title level={1}>{page}</Typography.Title>
          {policy && <Space wrap><Tag color={policy.State==='applied'?'success':'warning'}>{policyLabels[policy.State] || '待发布'}</Tag>
            <Typography.Text type="secondary">策略版本 {policy.Active.Version} / {policy.DesiredVersion}</Typography.Text></Space>}
        </div>
        <div className="page-stack">
          {error && !modal && <Alert type="error" showIcon title={error}/>}
          {notice && <Alert type="success" showIcon title={notice}/>}
          {policy?.Error && <Alert type="warning" showIcon title={policy.Error} action={policy.State !== 'config-paused' && <Button size="small" disabled={busy} onClick={()=>void act(()=>mutate('publish','POST'))}>重试发布</Button>}/>}
          {!me && !error && <Spin/>}
          {page==='我的 VPN' && me && <>
            <Card title="VPN 凭证" extra={<Button type="primary" loading={busy} disabled={!me.VPNConfigured || !me.Resources?.length}
              onClick={()=>void act(()=>mutate('me/profile','POST'))}>下载 .ovpn</Button>}>
              {!me.VPNConfigured ? <Alert type="info" title="OpenVPN 实例尚未配置"/> :
                <Typography.Text type="secondary">{me.Resources?.length ? '将下载的配置导入 OpenVPN 客户端即可连接。' : '尚未获得资源授权'}</Typography.Text>}
            </Card>
            <Card title="可访问的资源">
              <Table rowKey="ID" dataSource={me.Resources || []} pagination={false} columns={[{title:'资源名称',dataIndex:'Name'}]}
                expandable={{expandedRowRender: resource=><Typography.Text code>{resource.Addresses.join('、')}</Typography.Text>}}/>
            </Card>
          </>}
          {can(me?.User,'sessions') && page==='在线会话' && <>
            <div className="metric-grid">
              <Card><Statistic title="在线用户" value={sessions?.Available ? sessions.OnlineUsers ?? 0 : '—'}/></Card>
              <Card><Statistic title="活跃会话" value={sessions?.Available ? sessions.Sessions?.length ?? 0 : '—'}/></Card>
              <Card><Statistic title="会话状态" value={sessions?.Available?'可查询':sessions?'未知':'读取中'}/></Card>
            </div>
            {sessions && !sessions.Available && <Alert type="warning" showIcon title="无法查询网关，在线状态未知"/>}
            <Card title="当前连接" extra={toolbar('搜索用户或地址')}>
              <GridTable headings={['用户','来源地址','隧道 IPv4','连接时间','接收','发送']} empty={sessions?.Available ? '暂无匹配会话' : '会话状态未知'}
                rows={(sessions?.Sessions || []).filter(item=>matches(item.Username,item.DisplayName,item.RemoteAddress,item.TunnelIP)).map(item=>({
                  id:item.CommonName+item.RemoteAddress, cells:[item.UserID ? <Space orientation="vertical" size={0}><Typography.Text strong>{item.DisplayName || item.Username}</Typography.Text><Typography.Text type="secondary">{item.Username}</Typography.Text></Space> : <Tag>未识别凭证</Tag>,
                    item.RemoteAddress,item.TunnelIP || '—',date(item.ConnectedAt),bytes(item.BytesReceived),bytes(item.BytesSent)]
                }))}/>
              {sessions?.Available && <Typography.Text type="secondary">更新时间 {date(sessions.ObservedAt)}</Typography.Text>}
            </Card>
          </>}
          {can(me?.User,'accounts') && page==='账号' && <Card title="VPN 用户" extra={toolbar('搜索账号或姓名',<Button type="primary" onClick={()=>showModal('account')}>创建账号</Button>)}>
            <GridTable headings={['用户','来源','角色','状态','在线','操作']} rows={users.filter(user=>matches(user.Username,user.DisplayName,user.Source)).map(user=>({
              id:user.ID,cells:[
                <Space orientation="vertical" size={0}><Button type="link" onClick={()=>setDetailUser(user)}>{user.DisplayName || user.Username}</Button><Typography.Text type="secondary">{user.Username}</Typography.Text></Space>,
                user.Source || '本地',<Tag color={user.Admin?'geekblue':'default'}>{roleName(user)}</Tag>,
                <Tag color={user.NeedsReview?'warning':user.Enabled?'success':'default'}>{user.NeedsReview?'待核查':user.Enabled?'已启用':'已停用'}</Tag>,
                <Tag color={sessions?.Available && online.has(user.ID)?'success':'default'}>{!sessionAccess?'未授权':sessions?.Available ? online.has(user.ID)?'在线':'离线':'未知'}</Tag>,
                <Space wrap>
                  {resourceAccess && <Button type="link" onClick={()=>setDetailUser(user)}>资源授权</Button>}
                  {superAdmin && user.Admin && !user.SuperAdmin && <Button type="link" onClick={()=>setDetailUser(user)}>模块权限</Button>}
                  {(superAdmin || !user.Admin) && <Popconfirm title="删除用户？" description="删除后登录会话失效、VPN 凭证吊销。目录用户后续同步也不会恢复。" onConfirm={()=>act(async()=>{await mutate("users/"+encodeURIComponent(user.ID),"DELETE");if(user.ID===me?.User.ID){setCSRF('');setMe(undefined);setData(undefined);setSessions(undefined);setDetailUser(undefined);changePage('我的 VPN')}},"用户已删除")}><Button type="link" danger disabled={busy}>删除用户</Button></Popconfirm>}
                  {superAdmin && !user.SuperAdmin && <Popconfirm key={user.Admin?'demote':'promote'} title={user.Admin?'设为普通用户？':'提升为普通管理员？'} onConfirm={()=>act(()=>mutate('users/'+encodeURIComponent(user.ID),'PATCH',{Admin:!user.Admin}))}><Button type="link" disabled={busy || !user.Enabled}>{user.Admin?'设为普通用户':'提升为普通管理员'}</Button></Popconfirm>}
                  {!user.Source && (superAdmin || !user.Admin) && <Button type="link" onClick={()=>showModal(user)}>重置密码</Button>}
                  {(superAdmin || !user.Admin) && <Popconfirm key={user.Enabled?'disable':'enable'} title={user.Enabled?'停用账号？':'启用账号？'} onConfirm={()=>act(()=>mutate('users/'+encodeURIComponent(user.ID),'PATCH',{Enabled:!user.Enabled}))}><Button type="link" danger={user.Enabled} disabled={busy}>{user.Enabled?'停用':'启用'}</Button></Popconfirm>}
                </Space>,
              ],
            }))}/>
          </Card>}
          {can(me?.User,'resources') && page==='资源与授权' && <>
            <Card title="IPv4 资源" extra={toolbar('搜索资源名称或地址',<Button type="primary" onClick={()=>showModal('resource')}>添加资源</Button>)}>
              <GridTable headings={['资源名称','地址','操作']} rows={resources.filter(([id,address])=>matches(names[id] || id,...address)).map(([id,address])=>({
                id,cells:[names[id] || id,<Typography.Text code>{address.join("、")}</Typography.Text>,<Space><Button type="link" onClick={()=>{showModal("resource");setEditingResource(id);form.setFieldsValue({Name:names[id],Addresses:address.join("\n")})}}>编辑</Button><Popconfirm title="删除资源及其授权？" onConfirm={()=>act(()=>mutate('resources/'+id,'DELETE'))}><Button type="link" danger disabled={busy}>删除</Button></Popconfirm></Space>]
              }))}/>
            </Card>
            <Card title="资源授权" extra={<Button type="primary" onClick={()=>showModal('grant')}>授予访问</Button>}>
              <GridTable headings={['类型','授权对象','资源','操作']} rows={(data?.Data.Grants || []).map(grant=>({
                id:grant.Kind+':'+grant.SubjectID+':'+grant.ResourceID,cells:[subjectLabels[grant.Kind],subjects[grant.Kind].find(([id])=>id===grant.SubjectID)?.[1] || grant.SubjectID,
                  names[grant.ResourceID] || grant.ResourceID,<Popconfirm title="撤销此授权？" onConfirm={()=>act(()=>mutate('grants','DELETE',grant))}><Button type="link" danger disabled={busy}>撤销访问</Button></Popconfirm>]
              }))}/>
            </Card>
          </>}
          {can(me?.User,'vpn') && data && page==='OpenVPN 配置' && <VPNSettings config={data.Data.Instance} paused={policy?.State==='config-paused'} send={send} onStatusChange={async()=>{await refresh()}}/>}
          {can(me?.User,'directory') && page==='身份源' && <LDAPSettings csrf={csrf} request={request} onSync={()=>mutate('directory/sync','POST')}/>}
          {can(me?.User,'audit') && page==='审计' && <Card title="管理操作" extra={toolbar('搜索操作者或操作')}>
            <GridTable headings={['时间','操作者','操作']} rows={[...(data?.Audit || [])].reverse().filter(event=>matches(event.Actor,event.Action)).map((event,index)=>({id:event.At+index,cells:[date(event.At),event.Actor,event.Action]}))}/>
          </Card>}
        </div>
      </Layout.Content>
    </Layout>
    {detailUser&&me&&can(me.User,'accounts')&&<UserDetails currentUser={me.User} key={detailUser.ID} user={detailUser} close={()=>setDetailUser(undefined)} request={request} save={mutate}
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
          <Form.Item name="Addresses" label="IPv4 地址或 CIDR" rules={required} extra="每行一个地址或网段，也可使用逗号分隔"><Input.TextArea rows={5} placeholder={"10.20.0.0/24\n10.30.0.8"}/></Form.Item>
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
  colorPrimary:'#146c60', colorBgLayout:'#f3f6f8', colorText:'#183039', borderRadius:8,
  fontFamily:'Inter, system-ui, -apple-system, sans-serif',
},components:{Layout:{siderBg:'#112830',headerBg:'#ffffff'},Menu:{darkItemBg:'#112830',darkItemSelectedBg:'#1b584f'}}}}><App/></ConfigProvider>)
