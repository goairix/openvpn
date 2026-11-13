export const moduleLabels = {
  sessions: '在线会话', accounts: '账号', resources: '资源与授权',
  vpn: 'OpenVPN 配置', directory: '身份源', audit: '审计',
} as const
export type Module = keyof typeof moduleLabels
export type ManagementUser = { Admin: boolean; SuperAdmin: boolean; Modules?: Module[] | null }
export const can = (user: ManagementUser | undefined, module: Module) => Boolean(user?.Admin && (user.SuperAdmin || user.Modules?.includes(module)))
export const roleName = (user: ManagementUser) => user.SuperAdmin ? '超级管理员' : user.Admin ? '普通管理员' : '普通用户'
