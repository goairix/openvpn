import type { ComponentType } from 'react'
import { can, type ManagementUser, type Module } from '../auth/access'
import { AccountsPage } from '../pages/accounts/AccountsPage'
import { AdminConnectionPage } from '../pages/connection/AdminConnectionPage'
import { ResourcesPage } from '../pages/resources/ResourcesPage'
import { SessionsPage } from '../pages/sessions/SessionsPage'
import type { Icon } from '../components/ui'
import type { PageInfo } from '../layout/AdminPage'
import { AuditPage } from '../pages/audit/AuditPage'
import { DirectoryPage } from '../pages/ldap/DirectoryPage'
import { OpenVPNPage } from '../pages/openvpn/OpenVPNPage'
import { WireGuardPage } from '../pages/wireguard/WireGuardPage'
import { AccessNodesPage } from '../pages/accessNodes/AccessNodesPage'

export type AdminRoute = PageInfo & {
  path: string
  legacyPath?: string
  module?: Module
  group: string
  icon: Parameters<typeof Icon>[0]['name']
  Page: ComponentType<{ page: PageInfo }>
}

export const adminRoutes: AdminRoute[] = [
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
    description: '维护 IPv4 网络资源，按用户、部门或目录组授予访问权限。',
    icon: 'resources',
    Page: ResourcesPage,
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
    description: '管理专用接入节点，通过隧道地址或内网地址访问授权资源。',
    icon: 'resources',
    Page: AccessNodesPage,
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
    path: 'connection',
    title: '我的连接',
    group: '个人服务',
    description: '获取个人 VPN 配置，查看已获授权的网络资源。',
    icon: 'shield',
    Page: AdminConnectionPage,
  },
]

export function visibleRoutes(user: ManagementUser) {
  return adminRoutes.filter((route) => !route.module || can(user, route.module))
}
