import { useState } from 'react'
import {
  Alert,
  Avatar,
  Breadcrumb,
  Button,
  Card,
  Dropdown,
  Layout,
  Space,
  Tag,
  Typography,
} from 'antd'
import { Navigate, Outlet, useMatch } from 'react-router'
import { roleName } from '@/auth/access'
import { useSession } from '@/auth/sessionContext'
import { Icon } from '@/components/ui'
import { useAction } from '@/shared/useAction'
import { visibleRoutes } from '@/app/adminRoutes'
import { Navigation } from '@/layout/Navigation'
import { useAdminState } from '@/layout/useAdminState'

const policyLabels: Record<string, string> = {
  pending: '发布中',
  applied: '已生效',
  isolated: '已隔离',
  'revocation-failed': '撤权未生效',
  failed: '发布失败',
  unavailable: '网关不可用',
  'config-paused': '转发已暂停',
}

export function AdminLayout() {
  const { me, logout, error } = useSession()
  const user = me.User
  if (!user.Admin)
    return (
      <main className="portal">
        <div className="portal-container">
          <Card>
            <Typography.Title level={2}>当前账号没有管理权限</Typography.Title>
            <Typography.Paragraph type="secondary">
              你可以前往个人页面下载 VPN 配置。如需管理权限，请联系超级管理员。
            </Typography.Paragraph>
            {error && <Alert type="error" showIcon title={error} />}
            <Space>
              <Button type="primary" href="/">
                前往我的 VPN
              </Button>
              <Button onClick={logout}>退出登录</Button>
            </Space>
          </Card>
        </div>
      </main>
    )

  const permissions = JSON.stringify([user.ID, user.SuperAdmin, [...(user.Modules || [])].sort()])
  return <AdminWorkspace key={permissions} />
}

function AdminWorkspace() {
  const { me, logout, error: sessionError } = useSession()
  const match = useMatch('/admin/:page')
  const routes = visibleRoutes(me.User)
  const path = match?.params.page?.toLowerCase()
  const current = routes.find(
    (route) =>
      !route.externalHref &&
      (route.path === path || (route.legacyPath === path && path !== undefined)),
  )
  const fallbackRoute = routes.find((route) => !route.externalHref) || routes[0]
  const context = useAdminState()
  const policy = context.data?.Policy
  const { busy, act, error } = useAction()
  const [broken, setBroken] = useState(false)
  const [collapsed, setCollapsed] = useState(false)
  if (!current || current.path !== path) {
    return <Navigate to={'/admin/' + (current || fallbackRoute).path} replace />
  }

  return (
    <Layout hasSider className="shell">
      <Layout.Sider
        width={222}
        breakpoint="lg"
        collapsedWidth={0}
        collapsed={collapsed}
        onBreakpoint={(isBroken) => {
          setBroken(isBroken)
          setCollapsed(isBroken)
        }}
        onCollapse={(next) => setCollapsed(next)}
        theme="dark"
        className="sidebar"
      >
        <div className="brand">
          <span className="brand-mark">
            <Icon name="shield" />
          </span>
          <div>
            <strong>GoAirix</strong>
            <small>OPENVPN CONSOLE</small>
          </div>
        </div>
        <Navigation
          routes={routes}
          current={current}
          onNavigate={() => {
            if (broken) setCollapsed(true)
          }}
        />
      </Layout.Sider>
      {broken && !collapsed && (
        <div className="sidebar-backdrop" onClick={() => setCollapsed(true)} aria-hidden="true" />
      )}
      <Layout className="workspace">
        <Layout.Header className="topbar">
          <Breadcrumb
            items={
              current.group === current.title
                ? [{ title: <Icon name="home" /> }, { title: current.title }]
                : [
                    { title: <Icon name="home" /> },
                    { title: current.group },
                    { title: current.title },
                  ]
            }
          />
          <Space size="middle">
            {policy && (
              <Tag
                className="policy-tag"
                color={policy.State === 'applied' ? 'success' : 'warning'}
                title={'策略版本 ' + policy.Active.Version + ' / ' + policy.DesiredVersion}
              >
                {policyLabels[policy.State] || '待发布'}
              </Tag>
            )}
            <Dropdown
              trigger={['click']}
              menu={{ items: [{ key: 'logout', label: '退出登录', onClick: logout }] }}
            >
              <button className="account-menu" aria-label="账号菜单">
                <Avatar shape="square">{(me.User.DisplayName || 'A').slice(0, 1)}</Avatar>
                <span>
                  <strong>{me.User.DisplayName || 'OpenVPN'}</strong>
                  <small>{roleName(me.User)}</small>
                </span>
              </button>
            </Dropdown>
          </Space>
        </Layout.Header>
        <Layout.Content className="content">
          {sessionError && <Alert type="error" showIcon title={sessionError} />}
          {context.error && <Alert type="error" showIcon title={context.error} />}
          {error && <Alert type="error" showIcon title={error} />}
          {policy?.Error && (
            <Alert
              type="warning"
              showIcon
              title={policy.Error}
              action={
                policy.State !== 'config-paused' && (
                  <Button
                    size="small"
                    disabled={busy}
                    onClick={() => void act(() => context.mutate('publish', 'POST'))}
                  >
                    重试发布
                  </Button>
                )
              }
            />
          )}
          <Outlet key={current.path} context={context} />
        </Layout.Content>
      </Layout>
    </Layout>
  )
}
