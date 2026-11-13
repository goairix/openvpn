import { useEffect, useState } from 'react'
import { can, moduleLabels, roleName, type Module } from './access'
import { Alert, Button, Descriptions, Drawer, Select, Space, Spin, Table, Tag, Typography } from 'antd'

export type User = { ID: string; Username: string; DisplayName: string; Source: string; Admin: boolean; SuperAdmin: boolean; Modules?: Module[] | null; Enabled: boolean; NeedsReview: boolean; SourceDisabled: boolean }
export type Resource = { ID: string; Name: string; Addresses: string[] }
type Detail = {
  User: User; Membership: { Departments: string[] | null; Groups: string[] | null }
  Resources: Resource[]; DirectResourceIDs: string[]; InheritedResources: Resource[]
}
export function UserDetails({ user, close, request, save, resources, departments, groups, sessions, currentUser }: {
  currentUser: User; user: User; close: () => void
  request: (path: string) => Promise<Response>
  save: (path: string, method: string, body: unknown) => Promise<void>
  resources: { value: string; label: string }[]
  departments: Record<string,string>; groups: Record<string,string>
  sessions?: { Available: boolean; Sessions?: { UserID: string; RemoteAddress: string; TunnelIP: string; ConnectedAt: string }[] }
}) {
  const [detail,setDetail]=useState<Detail>()
  const [selected,setSelected]=useState<string[]>([])
  const [modules,setModules]=useState<Module[]>([])
  const resourceAccess=can(currentUser,'resources')
  const sessionAccess=can(currentUser,'sessions')
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const [notice,setNotice]=useState('')
  const path='users/'+encodeURIComponent(user.ID)
  useEffect(()=>{
    let active=true
    request(path).then(r=>r.json()).then((value:Detail)=>{
      if(active){setDetail(value);setSelected(value.DirectResourceIDs||[]);setModules(value.User.Modules||[])}
    }).catch(e=>{if(active)setError(e.message)})
    return()=>{active=false}
  },[path,request])
  async function submit(management=false){
    setBusy(true);setError('');setNotice('')
    try{
      await save(path+(management?'/modules':'/resources'),'PUT',management?{Modules:modules}:{ResourceIDs:selected})
      const next=await(await request(path)).json() as Detail
      setDetail(next);setSelected(next.DirectResourceIDs||[]);setModules(next.User.Modules||[]);setNotice(management?'模块权限已保存':'资源授权已生效')
    }catch(e){setError(e instanceof Error?e.message:'保存失败')}
    finally{setBusy(false)}
  }
  return <Drawer title={'用户详情 · '+user.Username} open onClose={close} size={640}>
    <Space orientation="vertical" size="large" style={{width:'100%'}}>
      {error&&<Alert type="error" showIcon title={error}/>}
      {notice&&<Alert type="success" showIcon title={notice}/>}
      {!detail?<Spin/>:<>
        <Descriptions column={2} items={[
          {key:'name',label:'显示名',children:detail.User.DisplayName},
          {key:'source',label:'账号来源',children:detail.User.Source||'本地'},
          {key:'role',label:'角色',children:roleName(detail.User)},
          {key:'status',label:'状态',children:detail.User.Enabled?'已启用':'已停用'},
          {key:'departments',label:'部门',children:(detail.Membership.Departments||[]).map(id=>departments[id]||id).join('、')||'—'},
          {key:'groups',label:'目录组',children:(detail.Membership.Groups||[]).map(id=>groups[id]||id).join('、')||'—'},
        ]}/>
        {currentUser.SuperAdmin && detail.User.Admin && !detail.User.SuperAdmin && <div>
          <Typography.Title level={5}>管理模块权限</Typography.Title>
          <Typography.Paragraph type="secondary">授权包含模块的访问和操作，不包含管理员升降级及模块授权。</Typography.Paragraph>
          <Select aria-label="管理模块权限" mode="multiple" showSearch optionFilterProp="label" style={{width:'100%'}} value={modules} onChange={setModules}
            options={Object.entries(moduleLabels).map(([value,label])=>({value,label}))} disabled={busy} placeholder="选择允许管理的模块"/>
          <Button type="primary" loading={busy} style={{marginTop:12}} onClick={()=>void submit(true)}>保存模块权限</Button>
        </div>}
        {resourceAccess && <><div>
          <Typography.Title level={5}>直接授权</Typography.Title>
          <Select aria-label="用户直接授权资源" mode="multiple" showSearch optionFilterProp="label" style={{width:'100%'}}
            value={selected} onChange={setSelected} options={resources} disabled={busy} placeholder="选择资源"/>
          <Button type="primary" loading={busy} style={{marginTop:12}} onClick={()=>void submit()}>保存资源授权</Button>
        </div>
        <div>
          <Typography.Title level={5}>有效资源</Typography.Title>
          <Typography.Paragraph type="secondary">部门和目录组继承的授权由对应组织管理。停用账号没有有效访问权限。</Typography.Paragraph>
          <Table rowKey="ID" pagination={false} dataSource={detail.Resources} columns={[
            {title:'资源',dataIndex:'Name'},
            {title:'地址',render:(_,r:Resource)=>r.Addresses.join('、')},
            {title:'来源',render:(_,r:Resource)=><Space wrap>
              {detail.DirectResourceIDs.includes(r.ID)&&<Tag>直接授权</Tag>}
              {detail.InheritedResources.some(item=>item.ID===r.ID)&&<Tag color="blue">组织继承</Tag>}
            </Space>},
          ]}/>
        </div>
        </>}
        {sessionAccess && <div>
          <Typography.Title level={5}>在线会话</Typography.Title>
          {!sessions?.Available?<Alert type="warning" title="会话状态未知"/>:
            <Table rowKey={r=>r.TunnelIP+r.RemoteAddress} pagination={false}
              dataSource={(sessions.Sessions||[]).filter(s=>s.UserID===user.ID)}
              columns={[{title:'来源地址',dataIndex:'RemoteAddress'},{title:'隧道地址',dataIndex:'TunnelIP'},
                {title:'连接时间',render:(_,r)=>new Date(r.ConnectedAt).toLocaleString()}]}/>}
        </div>}
      </>}
    </Space>
  </Drawer>
}
