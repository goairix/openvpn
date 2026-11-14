import {useEffect,useState} from 'react'
import {Alert,Button,Card,Form,Input,InputNumber,Popconfirm,Space,Switch,Table,Typography} from 'antd'
import type {MyVPN} from './portal'

type Send=(path:string,method:string,body?:unknown)=>Promise<Response>
export type UDPPortRange={Start:number;End:number}
type Config={MappingPorts?:UDPPortRange;Enabled:boolean;Port:number;PublicHost:string;TunnelNetwork:string;MTU:number}
const defaults:Config={Enabled:true,Port:51820,PublicHost:'',TunnelNetwork:'',MTU:1420,MappingPorts:{Start:52000,End:52199}}
export function WireGuardSettings({send,refresh}:{send:Send;refresh:()=>Promise<void>}){
 const [form]=Form.useForm<Config>(),[busy,setBusy]=useState(false),[ready,setReady]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('')
 useEffect(()=>{let active=true;void send('wireguard','GET').then(r=>r.json()).then(c=>{if(active){form.setFieldsValue(c||defaults);setReady(true)}}).catch(e=>{if(active)setError(e.message)});return()=>{active=false}},[])
 return <Card title="WireGuard 网关"><Space orientation="vertical" size="large" style={{width:'100%'}}>
  <Alert type="info" showIcon title="独立隧道，共用账号与资源授权" description="仅分流已授权的 IPv4 资源，不设置默认路由或 DNS。地址池须与 OpenVPN、节点及实际本地网络错开。"/>
  {error&&<Alert type="error" showIcon title={error}/>}{notice&&<Alert type="success" showIcon title={notice}/>}
  <Form form={form} layout="vertical" disabled={!ready||busy} onFinish={async values=>{setBusy(true);setError('');setNotice('');try{await send('wireguard','PUT',values);setNotice('配置已保存，发布结果以网关状态为准。')}catch(e){setError(e instanceof Error?e.message:'保存失败')}finally{await refresh();setBusy(false)}}}>
   <Form.Item name="Enabled" label="启用 WireGuard" valuePropName="checked" extra="关闭将阻断所有 WireGuard 用户和节点；重新启用沿用已有密钥。"><Switch/></Form.Item>
   <Form.Item name="PublicHost" label="公网端点" rules={[{required:true,message:'填写公网域名或 IPv4 地址'}]} extra="仅填写域名或 IPv4，不含协议和端口；修改后需要重新下载客户端配置。"><Input placeholder="vpn.example.com"/></Form.Item>
   <Form.Item name="Port" label="UDP 监听端口" rules={[{required:true,message:'填写 UDP 端口'}]}><InputNumber min={1} max={65535}/></Form.Item>
   <Form.Item name="TunnelNetwork" label="隧道 IPv4 地址池" rules={[{required:true,message:'填写独立 IPv4 CIDR'}]} extra="部署前核对网络占用；已有未吊销凭证时不能更换地址池。"><Input placeholder="选择未占用的 IPv4 CIDR"/></Form.Item>
   <Form.Item label="映射节点 UDP 端口范围" extra="推荐 52000–52199。请在安全组和主机防火墙放行相同范围；普通节点和个人客户端仍使用主监听端口。">
    <Space align="baseline"><Form.Item name={['MappingPorts','Start']} noStyle rules={[{required:true,type:'integer',min:1024,max:65535,message:'起始端口须为 1024–65535 的整数'}]}><InputNumber aria-label="映射起始端口" min={1024} max={65535}/></Form.Item><span>至</span><Form.Item name={['MappingPorts','End']} noStyle rules={[{required:true,type:'integer',min:1024,max:65535,message:'结束端口须为 1024–65535 的整数'},({getFieldValue})=>({validator:(_,value)=>value>=getFieldValue(['MappingPorts','Start'])?Promise.resolve():Promise.reject(new Error('结束端口不能小于起始端口'))})]}><InputNumber aria-label="映射结束端口" min={1024} max={65535}/></Form.Item></Space>
   </Form.Item>
   <Form.Item name="MTU" label="隧道 MTU" rules={[{required:true,message:'填写 MTU'}]} extra="默认 1420；允许 1280–1500 字节。"><InputNumber min={1280} max={1500}/></Form.Item>
   <Button type="primary" htmlType="submit" loading={busy} disabled={!ready}>保存并发布</Button>
  </Form>
 </Space></Card>
}
export function WireGuardDownload({me,busy,onDownload,onRevoke}:{me:MyVPN;busy:boolean;onDownload:()=>void;onRevoke:()=>void}){
 const wg=me.WireGuard
 if(!wg?.Configured&&!wg?.CredentialState)return null
 const disabled=!wg.Configured||!me.Resources?.length
 return <Card className="portal-card" title="WireGuard 家庭连接"><Space orientation="vertical" size="middle" style={{width:'100%'}}>
  <Typography.Text strong>公司 OpenVPN Connect 保持连接</Typography.Text>
  <Typography.Text type="secondary">家庭资源使用独立的 WireGuard 客户端。配置仅路由已授权资源，不接管默认网络或 DNS；相同目标网段的冲突需要管理员处理。</Typography.Text>
  <Button href="https://www.wireguard.com/install/" target="_blank" rel="noopener noreferrer">下载 WireGuard 客户端</Button>
  {!wg.Configured?<Alert type="info" showIcon title="WireGuard 尚未启用"/>:!me.Resources?.length?<Alert type="info" showIcon title="尚未获得资源授权"/>:null}
  {wg.RoutesNeedUpdate&&<Alert type="warning" showIcon title="资源范围已扩大，请重新下载并导入 WireGuard 配置。"/>}
  <Typography.Text>凭证：{wg.CredentialState}。配置含个人私钥，请勿转发；下载后需自行导入客户端。</Typography.Text>
  <Space wrap><Button type="primary" loading={busy} disabled={disabled} onClick={onDownload}>下载 WireGuard 配置</Button>
   <Popconfirm title="吊销 WireGuard 凭证？" description="当前家庭连接将失效。再次下载会生成新凭证，需要重新导入；OpenVPN 凭证不受影响。" onConfirm={onRevoke}><Button danger disabled={busy||wg.CredentialState==='待签发'||wg.CredentialState==='已吊销'}>吊销 WireGuard 凭证</Button></Popconfirm></Space>
 </Space></Card>
}
type Peer={DeviceID:string;Name:string;Username:string;SiteID:string;TunnelIP:string;LastHandshake:string;ReceiveBytes:number;TransmitBytes:number}
export const handshake=(value?:string)=>!value||value.startsWith('0001-')?'尚无握手记录':new Date(value).toLocaleString()
export function WireGuardPeers({send}:{send:Send}){
 const [data,setData]=useState<{Available:boolean;Peers:Peer[]}>({Available:false,Peers:[]})
 useEffect(()=>{let active=true,pending=false;const poll=async()=>{if(pending)return;pending=true;try{const d=await(await send('wireguard/peers','GET')).json();if(active)setData(d)}catch{if(active)setData({Available:false,Peers:[]})}finally{pending=false}};void poll();const timer=setInterval(poll,10000);return()=>{active=false;clearInterval(timer)}},[])
 return <Card className="table-card" title="WireGuard 观测" extra="每 10 秒更新">
  {!data.Available&&<Alert type="warning" showIcon title="WireGuard 状态未知"/>}
  <Typography.Paragraph type="secondary">最近握手和累计流量仅代表观测记录，不等同于持续在线。WireGuard 凭证可在个人页吊销，账号停用会撤销全部协议访问。</Typography.Paragraph>
  <Table rowKey="DeviceID" dataSource={data.Peers} scroll={{x:800}} columns={[
   {title:'用户 / 节点',dataIndex:'Name'},{title:'类型',render:(_,p:Peer)=>p.SiteID?'节点':'用户'},
   {title:'隧道 IPv4',dataIndex:'TunnelIP'},{title:'最近握手',dataIndex:'LastHandshake',render:handshake},
   {title:'网关接收（字节）',dataIndex:'ReceiveBytes'},{title:'网关发送（字节）',dataIndex:'TransmitBytes'},
  ]}/>
 </Card>
}
