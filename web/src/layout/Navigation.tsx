import { Menu, type MenuProps } from 'antd'
import { useNavigate } from 'react-router'
import { Icon } from '@/components/ui'
import type { AdminRoute } from '@/app/adminRoutes'

const groups = ['运行监控', '访问管理', '网络配置', '系统配置']

export function Navigation({
  routes,
  current,
  onNavigate,
}: {
  routes: AdminRoute[]
  current: AdminRoute
  onNavigate?: () => void
}) {
  const navigate = useNavigate()
  const items: MenuProps['items'] = groups.flatMap((group) => {
    const children = routes
      .filter((route) => route.group === group)
      .map((route) => ({
        key: route.path,
        label: route.title,
        icon: <Icon name={route.icon} />,
      }))
    return children.length ? [{ type: 'group' as const, key: group, label: group, children }] : []
  })
  const onClick: MenuProps['onClick'] = ({ key }) => {
    if (key !== current.path) void navigate('/admin/' + key)
    onNavigate?.()
  }
  const personal = routes
    .filter((route) => !route.module && !route.superAdminOnly)
    .map((route) => ({
      key: route.path,
      label: route.title,
      icon: <Icon name={route.icon} />,
    }))

  return (
    <>
      <Menu
        className="main-menu"
        theme="dark"
        mode="inline"
        selectedKeys={[current.path]}
        items={items}
        onClick={onClick}
      />
      <div className="sidebar-bottom">
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[current.path]}
          items={personal}
          onClick={onClick}
        />
        <div className="sidebar-foot">VPN 管理控制台</div>
      </div>
    </>
  )
}
