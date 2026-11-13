import {useEffect,useState} from 'react'
import {Alert,Button,Card,Form,Input,Modal,Popconfirm,Space,Select,Switch,Table,Tag,Typography} from 'antd'

import {handshake} from './wireguard'

type Site={Deleted?:boolean;AccessMode?:'lan'|'tunnel';TunnelAddress?:string;DeploymentID?:string;Protocol?:'openvpn'|'wireguard';Available?:boolean;LastHandshake?:string;ReceiveBytes?:number;TransmitBytes?:number;ID:string;Name:string;Prefixes:string[];Enabled:boolean;TunnelIP:string;CredentialState:string;Online:boolean}
export function Sites({send,refresh}:{send:(path:string,method:string,body?:unknown)=>Promise<Response>;refresh:()=>Promise<void>}){
 const [data,setData]=useState<{Sites:Site[];Available:boolean}>({Sites:[],Available:false})
 const [editing,setEditing]=useState<Partial<Site>>()
 const [error,setError]=useState(''),[busy,setBusy]=useState(false)
 const [form]=Form.useForm()
 const protocol=Form.useWatch('Protocol',form),mode=Form.useWatch('AccessMode',form)
 const [windowsSite,setWindowsSite]=useState<Site>()
 const [windowsForm]=Form.useForm()
 const load=async()=>setData(await(await send('sites','GET')).json())
 useEffect(()=>{let active=true;const poll=async()=>{try{const next=await(await send('sites','GET')).json();if(active)setData(next)}catch{if(active)setData(d=>({...d,Available:false}))}};void poll();const timer=setInterval(poll,10000);return()=>{active=false;clearInterval(timer)}},[])
 const act=async(work:()=>Promise<void>)=>{setBusy(true);setError('');try{await work()}catch(e){setError(e instanceof Error?e.message:'操作失败')}finally{await load().catch(()=>{});await refresh();setBusy(false)}}
 const edit=(site:Partial<Site>)=>{setEditing(site);form.setFieldsValue({...site,Protocol:site.Protocol||'openvpn',AccessMode:site.AccessMode||'lan',Prefixes:site.Prefixes?.join('\n')})}
 const download=async(site:Site,windows=false,lanAddress?:string)=>{const response=await send('sites/'+site.ID+'/profile'+(windows?'?format=windows':''),'POST',windows?{LanAddress:lanAddress||''}:undefined);const url=URL.createObjectURL(await response.blob());const a=document.createElement('a');a.href=url;a.download=response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1]||'node-config';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}

 return <Space orientation="vertical" size="large" style={{width:'100%'}}>
  <Alert type="info" showIcon title="专用接入节点" description="通过隧道地址访问节点本机，或通过节点访问指定内网资源。普通用户电脑仅作为访问端，不能作为被授权目标。"/>
  {error&&<Alert type="error" showIcon title={error}/>}
  <Card className="table-card" title="接入节点" extra={<Space><Button onClick={()=>void act(load)} loading={busy}>刷新</Button><Button type="primary" onClick={()=>edit({Enabled:true,Prefixes:[]})}>添加节点</Button></Space>}>
   <Table rowKey="ID" scroll={{x:1000}} dataSource={data.Sites} columns={[
    {title:'节点名称',dataIndex:'Name',render:name=><strong>{name}</strong>},
    {title:'协议',render:(_,s:Site)=><Tag>{s.Protocol==='wireguard'?'WireGuard':'OpenVPN'}</Tag>},
    {title:'访问方式',render:(_,s:Site)=>s.AccessMode==='tunnel'?'隧道地址访问':'内网资源访问'},
    {title:'访问地址 / 承载网段',render:(_,s:Site)=><Space orientation="vertical">{(s.AccessMode==='tunnel'?[s.TunnelAddress||s.TunnelIP]:(s.Prefixes||[])).map(p=><Typography.Text code key={p}>{p}</Typography.Text>)}</Space>},
    {title:'节点状态',render:(_,s:Site)=><Tag color={s.Deleted?'orange':s.Enabled?'green':undefined}>{s.Deleted?'删除待清理':s.Enabled?'启用':'停用'}</Tag>},
    {title:'节点连接',render:(_,s:Site)=><Space orientation="vertical">{s.Protocol==='wireguard'?<Typography.Text>{s.Available?'最近握手：'+handshake(s.LastHandshake):'未知'}</Typography.Text>:<Tag color={(s.Available??data.Available)&&s.Online?'green':undefined}>{!(s.Available??data.Available)?'未知':s.Online?'在线':'离线'}</Tag>}{s.Protocol==='wireguard'&&s.Available&&<Typography.Text type='secondary'>接收 {s.ReceiveBytes||0} / 发送 {s.TransmitBytes||0} 字节</Typography.Text>}<Typography.Text type="secondary">{s.TunnelIP||'尚未分配'}</Typography.Text></Space>},
    {title:'凭证',dataIndex:'CredentialState'},
    {title:'操作',render:(_,s:Site)=>s.Deleted?<Button type="link" danger disabled={busy} onClick={()=>void act(async()=>{await send('sites/'+s.ID,'DELETE')})}>重试删除</Button>:<Space wrap size={0}>
     <Button type="link" onClick={()=>edit(s)}>编辑</Button>
     <Popconfirm title="下载节点专用配置？" description="仅安装到此专用节点。隧道地址方式访问节点本机；内网方式需配置转发和回程。" onConfirm={()=>act(()=>download(s))}><Button type="link" disabled={!s.Enabled||busy}>下载配置</Button></Popconfirm>
     {s.Protocol==='wireguard'&&<Button type="link" disabled={!s.Enabled||busy} onClick={()=>{windowsForm.resetFields();setWindowsSite(s)}}>Windows 部署包</Button>}
     <Popconfirm title="吊销该节点凭证？" description="该节点资源将立即不可用。再次下载会签发新凭证，需要重新安装到节点。" onConfirm={()=>act(async()=>{await send('sites/'+s.ID+'/profile','DELETE')})}><Button type="link" danger disabled={busy}>吊销凭证</Button></Popconfirm>
     <Popconfirm title="删除节点？" description="请先删除或迁移引用此节点的资源。" onConfirm={()=>act(async()=>{await send('sites/'+s.ID,'DELETE')})}><Button type="text" danger disabled={busy}>删除</Button></Popconfirm>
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
  <Modal open={!!editing} title={editing?.ID?'编辑节点':'添加节点'} okText="保存并发布" cancelText="取消" confirmLoading={busy} onCancel={()=>setEditing(undefined)} onOk={async()=>{const v=await form.validateFields().catch(()=>null);if(v)await act(async()=>{await send(editing?.ID?'sites/'+editing.ID:'sites',editing?.ID?'PUT':'POST',{Protocol:v.Protocol,Name:v.Name,Enabled:v.Enabled,AccessMode:v.Protocol==='wireguard'?v.AccessMode:'lan',Prefixes:v.Protocol==='wireguard'&&v.AccessMode==='tunnel'?[]:(v.Prefixes||'').split(/[\n,，]+/).map((x:string)=>x.trim()).filter(Boolean)});setEditing(undefined)})}}>
   {error&&<Alert type="error" title={error} showIcon/>}
   <Form name="site" form={form} layout="vertical">
    <Form.Item name="Name" label="节点名称" rules={[{required:true,message:'填写节点名称'}]}><Input placeholder="例如：运维服务器"/></Form.Item>
    <Form.Item name="Protocol" label="接入协议" extra="更换协议前须先停用并确认旧凭证已吊销。"><Select onChange={value=>form.setFieldValue('AccessMode',value==='wireguard'?'tunnel':'lan')} options={[{value:'openvpn',label:'OpenVPN'},{value:'wireguard',label:'WireGuard'}]}/></Form.Item>
    {protocol==='wireguard'&&<Form.Item name="AccessMode" label="访问方式"><Select options={[{value:'tunnel',label:'隧道地址访问'},{value:'lan',label:'内网资源访问'}]}/></Form.Item>}
    {protocol==='wireguard'&&mode==='tunnel'?<Alert type="info" showIcon title="通过固定 WireGuard 地址访问节点本机，无需内网地址或转发设置。"/>:<Form.Item name="Prefixes" label="承载 IPv4 网段" rules={[{required:true,message:'填写 CIDR 网段'}]} extra="每行一个 CIDR，不得与 VPN 地址池或其他节点重叠。"><Input.TextArea rows={4} placeholder="例如：192.168.20.0/24"/></Form.Item>}
    <Form.Item name="Enabled" label="启用节点" valuePropName="checked" extra="停用会撤销访问并吊销旧凭证；重新启用后需下载新配置。"><Switch/></Form.Item>
   </Form>
  </Modal>
 </Space>
}
