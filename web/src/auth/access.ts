export const moduleLabels = {
  sessions: '在线会话',
  accounts: '用户管理',
  resources: '资源授权',
  wireguard: 'WireGuard配置',
  sites: '接入节点',
  vpn: 'VPN配置',
  directory: '身份集成',
  audit: '操作审计',
} as const
export type Module = keyof typeof moduleLabels
export type ManagementUser = { Admin: boolean; SuperAdmin: boolean; Modules?: Module[] | null }
export const can = (user: ManagementUser | undefined, module: Module) =>
  Boolean(user?.Admin && (user.SuperAdmin || user.Modules?.includes(module)))
export const roleName = (user: ManagementUser) =>
  user.SuperAdmin ? '超级管理员' : user.Admin ? '普通管理员' : '普通用户'
