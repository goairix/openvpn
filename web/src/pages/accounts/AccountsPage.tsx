import { useState } from 'react'
import { Alert, Button, Card, Dropdown, Modal, Select, Space, Tag, type MenuProps } from 'antd'
import type { User } from '@/api/types'
import { can, roleName } from '@/auth/access'
import { useSession } from '@/auth/sessionContext'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { GridTable } from '@/components/GridTable'
import { SearchField, matchesSearch } from '@/components/SearchField'
import { Icon, Status, UserIdentity } from '@/components/ui'
import { useAction } from '@/shared/useAction'
import { resourceOptions } from '@/pages/resources/resourceOptions'
import { useSessions } from '@/pages/sessions/useSessions'
import { AccountForm } from '@/pages/accounts/AccountForm'
import { UserDetails } from '@/pages/accounts/UserDetails'

export function AccountsPage({ page }: { page: PageInfo }) {
  const { me, request } = useSession()
  const { data, mutate, refresh } = useAdminData()
  const [search, setSearch] = useState('')
  const [sourceFilter, setSourceFilter] = useState<string>()
  const [roleFilter, setRoleFilter] = useState<string>()
  const [account, setAccount] = useState<'new' | User>()
  const [detail, setDetail] = useState<{ user: User; tab: string }>()
  const [saved, setSaved] = useState(false)
  const [confirmation, confirmationHolder] = Modal.useModal()
  const { act, error, busy, clear } = useAction()
  const superAdmin = me.User.SuperAdmin
  const sessionAccess = can(me.User, 'sessions')
  const resourceAccess = can(me.User, 'resources')
  const { sessions, refresh: refreshSessions } = useSessions(sessionAccess)
  // Resource-only snapshots include account labels without administrative fields.
  const users = (data?.Data.Users || []).filter((user): user is User => 'Enabled' in user)
  const online = new Set(sessions?.Sessions?.map((item) => item.UserID))
  const detailUser = detail && users.find((user) => user.ID === detail.user.ID)
  const detailTab = detail?.tab

  function showUser(user: User, tab = 'basic') {
    setDetail({ user, tab })
  }

  function userActions(user: User): MenuProps['items'] {
    const items: MenuProps['items'] = [
      { key: 'detail', label: '查看详情', onClick: () => showUser(user) },
    ]
    const confirm = (
      title: string,
      work: () => Promise<unknown>,
      danger = false,
      content?: string,
    ) =>
      confirmation.confirm({
        title,
        content,
        okText: '确认',
        cancelText: '取消',
        okButtonProps: { danger },
        onOk: () => act(work),
      })
    if (superAdmin && user.Admin && !user.SuperAdmin)
      items.push({ key: 'modules', label: '模块权限', onClick: () => showUser(user, 'modules') })
    if (superAdmin && !user.SuperAdmin)
      items.push({
        key: 'role',
        label: user.Admin ? '设为普通用户' : '提升为普通管理员',
        disabled: !user.Enabled,
        onClick: () =>
          confirm(user.Admin ? '设为普通用户？' : '提升为普通管理员？', () =>
            mutate('users/' + encodeURIComponent(user.ID), 'PATCH', { Admin: !user.Admin }),
          ),
      })
    if (superAdmin || !user.Admin) {
      if (!user.Source)
        items.push({ key: 'password', label: '重置密码', onClick: () => setAccount(user) })
      items.push(
        { type: 'divider' },
        {
          key: 'status',
          label: user.Enabled ? '停用账号' : '启用账号',
          danger: user.Enabled,
          onClick: () =>
            confirm(
              user.Enabled ? '停用账号？' : '启用账号？',
              async () => {
                await mutate('users/' + encodeURIComponent(user.ID), 'PATCH', {
                  Enabled: !user.Enabled,
                })
                if (sessionAccess) await refreshSessions(true)
              },
              user.Enabled,
            ),
        },
        {
          key: 'delete',
          label: '删除用户',
          danger: true,
          onClick: () =>
            confirm(
              '删除用户？',
              async () => {
                await mutate('users/' + encodeURIComponent(user.ID), 'DELETE')
                if (sessionAccess) await refreshSessions(true)
              },
              true,
              '删除后登录会话失效、VPN 凭证吊销。目录用户后续同步也不会恢复。',
            ),
        },
      )
    }
    return items
  }

  return (
    <AdminPage
      page={page}
      refresh={async () => {
        await refresh()
        await refreshSessions(true)
      }}
      actions={
        <Button
          type="primary"
          icon={<Icon name="plus" />}
          onClick={() => {
            clear()
            setSaved(false)
            setAccount('new')
          }}
        >
          创建用户
        </Button>
      }
    >
      {confirmationHolder}
      {error && <Alert type="error" showIcon title={error} />}
      {saved && <Alert type="success" showIcon title="已保存" />}
      <Card
        className="table-card"
        title={
          <Space>
            用户列表 <span className="count">{users.length}</span>
          </Space>
        }
        extra={
          <span className="list-summary">
            已启用 <b>{users.filter((u) => u.Enabled && !u.SourceDisabled).length}</b>
            {sessionAccess && (
              <>
                {' '}
                <span className="summary-divider" />
                当前在线 <b>{sessions?.Available ? online.size : '—'}</b>
              </>
            )}
          </span>
        }
      >
        <div className="table-toolbar">
          <SearchField label="搜索账号或姓名" value={search} onChange={setSearch} />
          <Select
            aria-label="账号来源筛选"
            placeholder="全部来源"
            allowClear
            value={sourceFilter}
            onChange={setSourceFilter}
            options={[
              { value: '', label: '本地账号' },
              ...Array.from(new Set(users.map((u) => u.Source).filter(Boolean))).map((value) => ({
                value,
                label: value,
              })),
            ]}
          />
          <Select
            aria-label="角色筛选"
            placeholder="全部角色"
            allowClear
            value={roleFilter}
            onChange={setRoleFilter}
            options={['超级管理员', '普通管理员', '普通用户'].map((value) => ({
              value,
              label: value,
            }))}
          />
        </div>
        <GridTable
          headings={[
            '用户',
            '账号来源',
            '角色',
            '账号状态',
            ...(sessionAccess ? ['连接状态'] : []),
            '操作',
          ]}
          rows={users
            .filter(
              (user) =>
                matchesSearch(search, user.Username, user.DisplayName, user.Source) &&
                (sourceFilter === undefined || user.Source === sourceFilter) &&
                (!roleFilter || roleName(user) === roleFilter),
            )
            .map((user) => ({
              id: user.ID,
              cells: [
                <UserIdentity
                  name={user.DisplayName}
                  username={user.Username}
                  onClick={() => showUser(user)}
                />,
                <Tag color={user.Source ? 'blue' : undefined}>{user.Source || '本地账号'}</Tag>,
                <Tag color={user.SuperAdmin ? 'purple' : user.Admin ? 'blue' : undefined}>
                  {roleName(user)}
                </Tag>,
                <Status
                  tone={
                    user.NeedsReview
                      ? 'warning'
                      : user.Enabled && !user.SourceDisabled
                        ? 'success'
                        : 'neutral'
                  }
                >
                  {user.NeedsReview
                    ? '待核查'
                    : user.Enabled && !user.SourceDisabled
                      ? '已启用'
                      : '已停用'}
                </Status>,
                ...(sessionAccess
                  ? [
                      <Status
                        tone={sessions?.Available && online.has(user.ID) ? 'success' : 'neutral'}
                      >
                        {sessions?.Available ? (online.has(user.ID) ? '在线' : '离线') : '未知'}
                      </Status>,
                    ]
                  : []),
                <Space size={2}>
                  {resourceAccess && (
                    <Button type="link" onClick={() => showUser(user, 'resources')}>
                      资源授权
                    </Button>
                  )}
                  <Dropdown trigger={['click']} menu={{ items: userActions(user) }}>
                    <Button
                      type="text"
                      icon={<Icon name="more" />}
                      aria-label={user.Username + '的更多操作'}
                      disabled={busy}
                    />
                  </Dropdown>
                </Space>,
              ],
            }))}
        />
      </Card>
      {detailUser && (
        <UserDetails
          currentUser={me.User}
          key={detailUser.ID}
          initialTab={detailTab}
          user={detailUser}
          close={() => setDetail(undefined)}
          request={request}
          save={async (path, method, body) => {
            await mutate(path, method, body)
            if (sessionAccess) await refreshSessions(true)
          }}
          resources={resourceOptions(data?.Data)}
          departments={data?.Data.DepartmentNames || {}}
          groups={data?.Data.Groups || {}}
          sessions={sessions}
        />
      )}

      {account && (
        <AccountForm
          account={account}
          save={mutate}
          close={() => setAccount(undefined)}
          onSaved={() => {
            setAccount(undefined)
            setSaved(true)
          }}
        />
      )}
    </AdminPage>
  )
}
