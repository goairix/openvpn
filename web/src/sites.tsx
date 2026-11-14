import {useEffect,useState} from 'react'
import {Alert,Button,Card,Dropdown,Form,Input,InputNumber,Modal,Popconfirm,Space,Select,Switch,Table,Tag,Typography} from 'antd'

import {handshake} from './wireguard'
import type {UDPPortRange} from './wireguard'
import {bytes,Icon} from './ui'

type Site={Mappings?:{Real:string;Access:string}[];MappingPort?:number;Deleted?:boolean;AccessMode?:'lan'|'tunnel';TunnelAddress?:string;DeploymentID?:string;Protocol?:'openvpn'|'wireguard';Available?:boolean;LastHandshake?:string;ReceiveBytes?:number;TransmitBytes?:number;ID:string;Name:string;Prefixes:string[];Enabled:boolean;TunnelIP:string;CredentialState:string;Online:boolean}
export function Sites({send,refresh}:{send:(path:string,method:string,body?:unknown)=>Promise<Response>;refresh:()=>Promise<void>}){
 const [data,setData]=useState<{Sites:Site[];Available:boolean;MappingPorts?:UDPPortRange}>({Sites:[],Available:false})
 const [editing,setEditing]=useState<Partial<Site>>()
 const [error,setError]=useState(''),[busy,setBusy]=useState(false)
 const [form]=Form.useForm()
 const protocol=Form.useWatch('Protocol',form),mode=Form.useWatch('AccessMode',form),mapped=Form.useWatch('Mapped',form)
 const portRange=data.MappingPorts
 const [windowsSite,setWindowsSite]=useState<Site>()
 const [windowsForm]=Form.useForm()
 const [confirmation,confirmationHolder]=Modal.useModal()
 const load=async()=>setData(await(await send('sites','GET')).json())
 useEffect(()=>{let active=true;const poll=async()=>{try{const next=await(await send('sites','GET')).json();if(active)setData(next)}catch{if(active)setData(d=>({...d,Available:false}))}};void poll();const timer=setInterval(poll,10000);return()=>{active=false;clearInterval(timer)}},[])
 const act=async(work:()=>Promise<void>)=>{setBusy(true);setError('');try{await work()}catch(e){const message=e instanceof Error?e.message:'操作失败';setError(message);if(editing&&mapped&&/UDP|端口/.test(message))form.setFields([{name:'MappingPort',errors:[message]}])}finally{await load().catch(()=>{});await refresh();setBusy(false)}}
 const edit=(site:Partial<Site>)=>{setEditing(site);form.resetFields();form.setFieldsValue({...site,Mapped:!!site.Mappings?.length,MappingText:site.Mappings?.map(m=>m.Access).join('\n')||'',Protocol:site.Protocol||'openvpn',AccessMode:site.AccessMode||'lan',Prefixes:site.Prefixes?.join('\n')})}
 const download=async(site:Site,windows=false,lanAddress?:string)=>{const response=await send('sites/'+site.ID+'/profile'+(windows?'?format=windows':''),'POST',windows?{LanAddress:lanAddress||''}:undefined);const url=URL.createObjectURL(await response.blob());const a=document.createElement('a');a.href=url;a.download=response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1]||'node-config';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}

 return <Space orientation="vertical" size="large" style={{width:'100%'}}>
  {confirmationHolder}
  {error&&<Alert type="error" showIcon title={error}/>}
  <Card className="table-card node-card" title={<Space>节点列表<span className="count">{data.Sites.length}</span></Space>} extra={<Space><Button icon={<Icon name="refresh"/>} onClick={()=>void act(load)} loading={busy}>刷新</Button><Button type="primary" onClick={()=>edit({Enabled:true,Prefixes:[]})}>添加节点</Button></Space>}>
   <Typography.Text type="secondary">仅专用节点可作为授权目标；普通用户电脑只用于发起访问。</Typography.Text>
   <Table rowKey="ID" tableLayout="fixed" scroll={{x:1080}} pagination={{hideOnSinglePage:true}} dataSource={data.Sites} columns={[
    {title:'节点',width:210,render:(_,s:Site)=><div className="node-cell"><strong className="node-name" title={s.Name}>{s.Name}</strong><Space size={8}><Tag>{s.Protocol==='wireguard'?'WireGuard':'OpenVPN'}</Tag><Typography.Text type="secondary" className="node-address">{s.TunnelAddress||s.TunnelIP||'尚未分配地址'}</Typography.Text></Space></div>},
    {title:'访问范围',width:230,render:(_,s:Site)=><div className="node-cell"><Typography.Text type="secondary">{s.Mappings?.length?'映射内网访问':s.AccessMode==='tunnel'?'隧道地址访问':'内网资源访问'}</Typography.Text><div className="node-prefixes">{(s.AccessMode==='tunnel'?[s.TunnelAddress||s.TunnelIP]:s.Mappings?.length?s.Mappings.map(m=>m.Access):(s.Prefixes||[])).filter(Boolean).map(p=><Typography.Text code key={p}>{p}</Typography.Text>)}</div>{!!s.Mappings?.length&&<Typography.Text type="secondary">UDP {s.MappingPort} · 原网段 {s.Prefixes.join("、")}</Typography.Text>}</div>},
    {title:'状态',width:140,render:(_,s:Site)=><div className="node-cell"><Tag color={s.Deleted?'orange':s.Enabled?'green':undefined}>{s.Deleted?'删除待清理':s.Enabled?'启用':'停用'}</Tag><Typography.Text type="secondary">凭证：{s.CredentialState}</Typography.Text></div>},
    {title:'连接情况',width:270,render:(_,s:Site)=><div className="node-cell">{s.Protocol==='wireguard'?<><Typography.Text type="secondary">最近握手</Typography.Text><span>{s.Available?handshake(s.LastHandshake):'未知'}</span>{s.Available&&<Typography.Text type="secondary">接收 {bytes(s.ReceiveBytes||0)} · 发送 {bytes(s.TransmitBytes||0)}</Typography.Text>}</>:<Tag color={(s.Available??data.Available)&&s.Online?'green':undefined}>{!(s.Available??data.Available)?'未知':s.Online?'在线':'离线'}</Tag>}</div>},
    {title:'操作',width:230,render:(_,s:Site)=>s.Deleted?<Button type="link" danger disabled={busy} onClick={()=>void act(async()=>{await send('sites/'+s.ID,'DELETE')})}>重试删除</Button>:<Space size={0} className="node-actions">
     <Button type="link" disabled={busy} onClick={()=>edit(s)}>编辑</Button>
     <Popconfirm title="下载节点专用配置？" description="仅安装到此专用节点。隧道地址方式访问节点本机；内网方式需配置转发和回程。" onConfirm={()=>act(()=>download(s))}><Button type="link" disabled={!s.Enabled||busy}>下载配置</Button></Popconfirm>
     <Dropdown trigger={['click']} menu={{items:[
      ...(s.Protocol==='wireguard'?[{key:'windows',label:'Windows 部署包',disabled:!s.Enabled,onClick:()=>{windowsForm.resetFields();setWindowsSite(s)}}]:[]),
      {key:'revoke',label:'吊销凭证',danger:true,onClick:()=>confirmation.confirm({title:'吊销该节点凭证？',content:'该节点资源将立即不可用。再次下载会签发新凭证，需要重新安装到节点。',okText:'吊销凭证',okButtonProps:{danger:true},onOk:()=>act(async()=>{await send('sites/'+s.ID+'/profile','DELETE')})})},
      {key:'delete',label:'删除节点',danger:true,onClick:()=>confirmation.confirm({title:'删除节点？',content:'请先删除或迁移引用此节点的资源。',okText:'删除节点',okButtonProps:{danger:true},onOk:()=>act(async()=>{await send('sites/'+s.ID,'DELETE')})})}
     ]}}><Button type="text" disabled={busy}>更多</Button></Dropdown>
    </Space>}
   ]}/>
  </Card>
  <Modal open={!!windowsSite} title="下载 Windows 节点部署包" okText="下载部署包" cancelText="取消" confirmLoading={busy} onCancel={()=>setWindowsSite(undefined)} onOk={async()=>{const values=await windowsForm.validateFields().catch(()=>null);if(values&&windowsSite)await act(async()=>{await download(windowsSite,true,values.LanAddress);setWindowsSite(undefined)})}}>
   <Alert type="info" showIcon title="安装到专用 Windows 接入节点" description={"安装官方 WireGuard 后，解压部署包，以管理员身份运行 install.ps1。"+(windowsSite?.AccessMode==='tunnel'?'仅安装隧道服务，无需内网地址或转发设置。':'按指定内网地址配置接口转发、开机服务和重连恢复。')}/>
   {error&&<Alert type="error" showIcon title={error}/>}
   <Form form={windowsForm} layout="vertical" name="windows-site">
    {windowsSite?.AccessMode==='tunnel'?<Alert type="info" showIcon title="只安装节点隧道服务，不配置内网转发；也可直接下载配置导入官方客户端。"/>:<Form.Item name="LanAddress" label="Windows 内网 IPv4" rules={[{required:true,message:'填写 Windows 的内网 IPv4 地址'}]} extra={'应位于本节点承载网段：'+(windowsSite?.Prefixes?.join('、')||'')}><Input placeholder="填写此节点实际内网地址"/></Form.Item>}
   </Form>
   <Typography.Paragraph type="secondary">部署包含节点私钥，请仅交给本节点管理员。内网方式需配置回程路由；业务服务的本机防火墙规则由节点管理员设置，本包不会自动开放 RDP 或其他端口。</Typography.Paragraph>
  </Modal>
  <Modal open={!!editing} title={editing?.ID?'编辑节点':'添加节点'} okText="保存并发布" cancelText="取消" confirmLoading={busy} onCancel={()=>setEditing(undefined)} onOk={async()=>{const v=await form.validateFields().catch(()=>null);if(v)await act(async()=>{await send(editing?.ID?'sites/'+editing.ID:'sites',editing?.ID?'PUT':'POST',{Protocol:v.Protocol,Name:v.Name,Enabled:v.Enabled,AccessMode:v.Protocol==='wireguard'?v.AccessMode:'lan',...(v.Protocol==='wireguard'&&v.AccessMode==='lan'&&v.Mapped?{MappingPort:v.MappingPort,Mappings:(v.Prefixes||'').split(/[\n,，]+/).map((x:string)=>x.trim()).filter(Boolean).map((Real:string,i:number)=>({Real,Access:(v.MappingText||'').split(/[\n,，]+/).map((x:string)=>x.trim()).filter(Boolean)[i]}))}:{}),Prefixes:v.Protocol==='wireguard'&&v.AccessMode==='tunnel'?[]:(v.Prefixes||'').split(/[\n,，]+/).map((x:string)=>x.trim()).filter(Boolean)});setEditing(undefined)})}}>
   {error&&<Alert type="error" title={error} showIcon/>}
   <Form name="site" form={form} layout="vertical">
    <Form.Item name="Name" label="节点名称" rules={[{required:true,message:'填写节点名称'}]}><Input placeholder="例如：运维服务器"/></Form.Item>
    <Form.Item name="Protocol" label="接入协议" extra="更换协议前须先停用并确认旧凭证已吊销。"><Select onChange={value=>form.setFieldValue('AccessMode',value==='wireguard'?'tunnel':'lan')} options={[{value:'openvpn',label:'OpenVPN'},{value:'wireguard',label:'WireGuard'}]}/></Form.Item>
    {protocol==='wireguard'&&<Form.Item name="AccessMode" label="访问方式"><Select options={[{value:'tunnel',label:'隧道地址访问'},{value:'lan',label:'内网资源访问'}]}/></Form.Item>}
    {protocol==='wireguard'&&mode==='tunnel'?<Alert type="info" showIcon title="通过固定 WireGuard 地址访问节点本机，无需内网地址或转发设置。"/>:<Form.Item name="Prefixes" label="承载 IPv4 网段" rules={[{required:true,message:'填写 CIDR 网段'}]} extra="每行一个 CIDR，不得与 VPN 地址池重叠；重复内网需启用地址映射。"><Input.TextArea rows={4} placeholder="例如：192.168.20.0/24"/></Form.Item>}
    {protocol==='wireguard'&&mode==='lan'&&<>
     <Form.Item name="Mapped" label="地址映射" valuePropName="checked" extra="多个节点使用相同内网时开启。用户通过独立访问地址连接；已有节点需先停用并吊销旧凭证。"><Switch/></Form.Item>
     {mapped&&<>
      <Form.Item name="MappingText" label="VPN 访问网段" extra="与上面的承载网段逐行对应，前缀长度相同；访问网段须在平台内唯一。" rules={[{required:true,message:'填写映射访问网段'},({getFieldValue})=>({validator:(_,v)=>{const count=(s:string)=>(s||'').split(/[\n,，]+/).filter(x=>x.trim()).length;return count(v)===count(getFieldValue('Prefixes'))?Promise.resolve():Promise.reject(new Error('访问网段数量须与承载网段一致'))}})]}><Input.TextArea rows={3} placeholder="例如：172.22.102.0/24"/></Form.Item>
      <Form.Item name="MappingPort" label="节点 UDP 端口" extra={portRange?`允许范围：${portRange.Start}–${portRange.End}；停用或删除待清理节点仍占用端口。`:'端口范围加载失败，请刷新后重试。'} rules={[{required:true,message:'填写节点 UDP 端口'},()=>({validator:(_,v)=>{if(!portRange||!Number.isInteger(v)||v<portRange.Start||v>portRange.End)return Promise.reject(new Error('端口必须是允许范围内的整数'));if(data.Sites.some(s=>s.ID!==editing?.ID&&s.MappingPort===v))return Promise.reject(new Error('UDP 端口已被其他节点占用'));return Promise.resolve()}})]}><InputNumber min={portRange?.Start} max={portRange?.End} disabled={!portRange}/></Form.Item>
     </>}
    </>}
    {protocol==='wireguard'&&mode==='lan'&&<Form.Item><Alert type="info" showIcon title="内网资源访问需要配置转发" description={<>
     <ol style={{paddingLeft:18,margin:'8px 0'}}>
      <li>在接入节点启用 IPv4 转发，允许流量在 WireGuard 隧道网卡与内网网卡之间转发。</li>
      <li>在内网网关或目标设备添加回程静态路由：目的网段填本平台 VPN 客户端地址池，下一跳填接入节点的内网 IP，让响应流量经节点返回隧道。</li>
      <li>节点与目标设备的防火墙需放行相应业务流量及回包。</li>
     </ol>
     <span>保存节点不会自动完成内网侧配置；仅建立隧道连接还不能保证资源可达。</span>
    </>}/></Form.Item>}
    <Form.Item name="Enabled" label="启用节点" valuePropName="checked" extra="停用会撤销访问并吊销旧凭证；重新启用后需下载新配置。"><Switch/></Form.Item>
   </Form>
  </Modal>
 </Space>
}
