import { lazy, type ComponentType } from 'react'
import { can, type ManagementUser, type Module } from '@/auth/access'
import type { Icon } from '@/components/ui'
import type { PageInfo } from '@/layout/AdminPage'

const OverviewPage = lazy(() =>
  import('@/pages/overview/OverviewPage').then((m) => ({ default: m.OverviewPage })),
)
const AccountsPage = lazy(() =>
  import('@/pages/accounts/AccountsPage').then((m) => ({ default: m.AccountsPage })),
)
const AdminConnectionPage = lazy(() =>
  import('@/pages/connection/AdminConnectionPage').then((m) => ({
    default: m.AdminConnectionPage,
  })),
)
const ResourcesPage = lazy(() =>
  import('@/pages/resources/ResourcesPage').then((m) => ({ default: m.ResourcesPage })),
)
const GovernancePage = lazy(() =>
  import('@/pages/governance/GovernancePage').then((m) => ({ default: m.GovernancePage })),
)
const SessionsPage = lazy(() =>
  import('@/pages/sessions/SessionsPage').then((m) => ({ default: m.SessionsPage })),
)
const AuditPage = lazy(() =>
  import('@/pages/audit/AuditPage').then((m) => ({ default: m.AuditPage })),
)
const ServiceLogsPage = lazy(() =>
  import('@/pages/logs/ServiceLogsPage').then((m) => ({ default: m.ServiceLogsPage })),
)
const DirectoryPage = lazy(() =>
  import('@/pages/ldap/DirectoryPage').then((m) => ({ default: m.DirectoryPage })),
)
const OpenVPNPage = lazy(() =>
  import('@/pages/openvpn/OpenVPNPage').then((m) => ({ default: m.OpenVPNPage })),
)
const WireGuardPage = lazy(() =>
  import('@/pages/wireguard/WireGuardPage').then((m) => ({ default: m.WireGuardPage })),
)
const AccessNodesPage = lazy(() =>
  import('@/pages/accessNodes/AccessNodesPage').then((m) => ({ default: m.AccessNodesPage })),
)
const EdgePage = lazy(() => import('@/pages/edge/EdgePage').then((m) => ({ default: m.EdgePage })))
const SDWANPage = lazy(() =>
  import('@/pages/sdwan/SDWANPage').then((m) => ({ default: m.SDWANPage })),
)
const SecurityPage = lazy(() =>
  import('@/pages/security/SecurityPage').then((m) => ({ default: m.SecurityPage })),
)
const GatewaysPage = lazy(() =>
  import('@/pages/gateways/GatewaysPage').then((m) => ({ default: m.GatewaysPage })),
)

export type AdminRoute = PageInfo & {
  path: string
  legacyPath?: string
  externalHref?: string
  module?: Module
  anyModules?: Module[]
  superAdminOnly?: boolean
  requiresAnyModule?: boolean
  placement?: 'top' | 'group' | 'bottom'
  group: string
  icon: Parameters<typeof Icon>[0]['name']
  Page?: ComponentType<{ page: PageInfo }>
}

export const adminRoutes: AdminRoute[] = [
  {
    path: 'overview',
    title: '概览',
    group: '概览',
    requiresAnyModule: true,
    placement: 'top',
    description: '查看网关主机资源、网络接口、服务进程与各模块实时运行状态。',
    icon: 'overview',
    Page: OverviewPage,
  },
  {
    path: 'sessions',
    module: 'sessions',
    title: '在线会话',
    group: '运行监控',
    description: '查看 VPN 用户的实时连接状态与会话流量。',
    icon: 'activity',
    Page: SessionsPage,
  },
  {
    path: 'audit',
    module: 'audit',
    title: '操作审计',
    group: '运行监控',
    description: '追溯账号、资源权限与网关配置的管理操作。',
    icon: 'audit',
    Page: AuditPage,
  },
  {
    path: 'service-logs',
    superAdminOnly: true,
    title: '服务日志',
    group: '运行监控',
    description:
      '查看 openvpn-admin、openvpn-gateway、openvpn-managed 与 strongswan 运行日志，支持按时间、级别与关键词过滤及导出（仅超级管理员可见）。',
    icon: 'terminal',
    Page: ServiceLogsPage,
  },
  {
    path: 'users',
    module: 'accounts',
    title: '用户管理',
    group: '访问管理',
    description: '管理平台账号、角色权限及用户可访问的网络资源。',
    icon: 'users',
    Page: AccountsPage,
  },
  {
    path: 'resources',
    module: 'resources',
    title: '资源授权',
    group: '访问管理',
    description: '维护 IPv4 网络资源、资源组，按用户、部门或目录组授予访问权限。',
    icon: 'resources',
    Page: ResourcesPage,
  },
  {
    path: 'governance',
    module: 'resources',
    title: '访问治理',
    group: '访问管理',
    description: '管理访问模板、JIT 临时权限审批与定期权限复核活动。',
    icon: 'shield',
    Page: GovernancePage,
  },
  {
    path: 'openvpn',
    module: 'vpn',
    title: 'VPN配置',
    group: '网络配置',
    description: '配置 OpenVPN 网关的连接方式、业务网络与安全策略。',
    icon: 'globe',
    Page: OpenVPNPage,
  },
  {
    path: 'wireguard',
    module: 'wireguard',
    title: 'WireGuard配置',
    group: '网络配置',
    description: '配置独立的 WireGuard 家庭隧道，共用平台账号和资源授权。',
    icon: 'route',
    Page: WireGuardPage,
  },
  {
    path: 'access-nodes',
    legacyPath: 'sites',
    module: 'sites',
    title: '接入节点',
    group: '网络配置',
    description: '管理用于穿透远端隔离内网或专用目标主机的接入节点（网关直连内网无需添加）。',
    icon: 'resources',
    Page: AccessNodesPage,
  },
  {
    path: 'edge',
    anyModules: ['vpn', 'sites'],
    title: '边缘入口与穿透',
    group: '网络配置',
    description:
      '统一管理 443 TLS SNI 多路复用、纯出站反向穿透连接器（L7/L4）与零信任 HTTP/SOCKS5 托管代理。',
    icon: 'route',
    Page: EdgePage,
  },
  {
    path: 'sdwan',
    module: 'vpn',
    title: '出口与智能路由',
    group: '网络配置',
    description:
      '管理多网关加密骨干网（wg-mesh）、命名多出口与域名/GeoIP 策略路由，以及链路 SLA 防抖智能切路。',
    icon: 'globe',
    Page: SDWANPage,
  },
  {
    path: 'directory',
    module: 'directory',
    title: '身份集成',
    group: '系统配置',
    description: '连接企业 LDAP 目录，配置身份认证与组织同步。',
    icon: 'directory',
    Page: DirectoryPage,
  },
  {
    path: 'security',
    superAdminOnly: true,
    title: '安全与告警',
    group: '系统配置',
    description: '配置管理员强制 2FA、OIDC 单点登录与关键事件 Webhook 告警（仅超级管理员可见）。',
    icon: 'shield',
    Page: SecurityPage,
  },
  {
    path: 'gateways',
    superAdminOnly: true,
    title: '集群与灾备',
    group: '系统配置',
    description: '管理多网关 mTLS 集群、并发策略分发与端到端加密备份灾备（仅超级管理员可见）。',
    icon: 'globe',
    Page: GatewaysPage,
  },
  {
    path: 'connection',
    title: '我的连接',
    group: '个人服务',
    placement: 'bottom',
    description: '获取个人 VPN 配置，查看已获授权的网络资源。',
    icon: 'shield',
    Page: AdminConnectionPage,
  },
  {
    path: 'guide',
    externalHref: '/docs',
    title: '使用文档',
    group: '管理指南',
    placement: 'bottom',
    description: '在新窗口打开公开技术与运维 Wiki 文档（无需登录鉴权）。',
    icon: 'book',
  },
]

export function visibleRoutes(user: ManagementUser) {
  return adminRoutes.filter((route) => {
    if (route.superAdminOnly) return user.SuperAdmin
    if (route.requiresAnyModule) return user.SuperAdmin || Boolean(user.Modules?.length)
    if (route.anyModules?.length) return route.anyModules.some((m) => can(user, m))
    return !route.module || can(user, route.module)
  })
}
