import { Menu, type MenuProps } from 'antd'
import { can, type ManagementUser, type Module } from './access'
import { Icon } from './ui'

export const pageInfo = {
  '在线会话': { module:'sessions', group:'运行监控', description:'查看 VPN 用户的实时连接状态与会话流量。', icon:'activity' },
  '操作审计': { module:'audit', group:'运行监控', description:'追溯账号、资源权限与网关配置的管理操作。', icon:'audit' },
  '用户管理': { module:'accounts', group:'访问管理', description:'管理平台账号、角色权限及用户可访问的网络资源。', icon:'users' },
  '资源授权': { module:'resources', group:'访问管理', description:'维护 IPv4 网络资源，按用户、部门或目录组授予访问权限。', icon:'resources' },
  'VPN配置': { module:'vpn', group:'网络配置', description:'配置 OpenVPN 网关的连接方式、业务网络与安全策略。', icon:'settings' },
  'WireGuard配置': { module:'wireguard', group:'网络配置', description:'配置独立的 WireGuard 家庭隧道，共用平台账号和资源授权。', icon:'settings' },
  '站点接入': { module:'sites', group:'网络配置', description:'连接家庭与分支内网，通过独立节点承载资源访问。', icon:'resources' },
  '身份集成': { module:'directory', group:'系统配置', description:'连接企业 LDAP 目录，配置身份认证与组织同步。', icon:'directory' },
  '我的连接': { module:undefined, group:'个人服务', description:'获取个人 VPN 配置，查看已获授权的网络资源。', icon:'shield' },
} as const
export type Page = keyof typeof pageInfo
export const visiblePages = (user?: ManagementUser): Page[] => (Object.keys(pageInfo) as Page[]).filter(page=>page==='我的连接'||can(user,pageInfo[page].module as Module))

export function Navigation({ user, page, onChange }: { user?: ManagementUser; page: Page; onChange: (page:Page)=>void }) {
  const available=visiblePages(user)
  // Hide empty groups together with pages the current user cannot access.
  const items: MenuProps['items']=['运行监控','访问管理','网络配置','系统配置'].flatMap(group=>{
    const children=available.filter(p=>pageInfo[p].group===group).map(p=>({key:p,label:p,icon:<Icon name={pageInfo[p].icon}/>}))
    return children.length?[{type:'group' as const,key:group,label:group,children}]:[]
  })
  return <>
    <Menu className="main-menu" theme="dark" mode="inline" selectedKeys={[page]} items={items} onClick={({key})=>onChange(key as Page)}/>
    <div className="sidebar-bottom"><Menu theme="dark" mode="inline" selectedKeys={[page]} items={[{key:'我的连接',label:'我的连接',icon:<Icon name="shield"/>}]} onClick={()=>onChange('我的连接')}/><div className="sidebar-foot">单网关管理控制台</div></div>
  </>
}
