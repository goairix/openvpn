import { useEffect, useState } from 'react'
import {
  Alert,
  Avatar,
  Button,
  Checkbox,
  Descriptions,
  Drawer,
  Popconfirm,
  Select,
  Space,
  Spin,
  Table,
  Tabs,
  Tag,
  Typography,
} from 'antd'
import { can, moduleLabels, roleName, type Module } from '@/auth/access'
import { Status } from '@/components/ui'

import type { DeviceView, User, Resource } from '@/api/types'
type Detail = {
  User: User
  Membership: { Departments: string[] | null; Groups: string[] | null }
  Devices?: DeviceView[]
  Resources: Resource[]
  DirectResourceIDs: string[]
  InheritedResources: Resource[]
}
export function UserDetails({
  user,
  close,
  request,
  save,
  resources,
  departments,
  groups,
  sessions,
  currentUser,
  initialTab = 'basic',
}: {
  currentUser: User
  user: User
  close: () => void
  initialTab?: string
  request: (path: string) => Promise<Response>
  save: (path: string, method: string, body: unknown) => Promise<void>
  resources: { value: string; label: string }[]
  departments: Record<string, string>
  groups: Record<string, string>
  sessions?: {
    Available: boolean
    Sessions?: { UserID: string; RemoteAddress: string; TunnelIP: string; ConnectedAt: string }[]
  }
}) {
  const [detail, setDetail] = useState<Detail>()
  const [tab, setTab] = useState(initialTab)
  const [selected, setSelected] = useState<string[]>([])
  const [modules, setModules] = useState<Module[]>([])
  const resourceAccess = can(currentUser, 'resources')
  const sessionAccess = can(currentUser, 'sessions')
  const moduleAccess = currentUser.SuperAdmin && user.Admin && !user.SuperAdmin
  const canManageTarget = currentUser.SuperAdmin || !user.Admin
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const path = 'users/' + encodeURIComponent(user.ID)
  useEffect(() => {
    let active = true
    request(path)
      .then((r) => r.json())
      .then((value: Detail) => {
        if (active) {
          setDetail(value)
          setSelected(value.DirectResourceIDs || [])
          setModules(value.User.Modules || [])
        }
      })
      .catch((e) => {
        if (active) setError(e.message)
      })
    return () => {
      active = false
    }
  }, [path, request])
  async function submit() {
    const management = tab === 'modules'
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await save(
        path + (management ? '/modules' : '/resources'),
        'PUT',
        management ? { Modules: modules } : { ResourceIDs: selected },
      )
      const next = (await (await request(path)).json()) as Detail
      setDetail(next)
      setSelected(next.DirectResourceIDs || [])
      setModules(next.User.Modules || [])
      setNotice(management ? '模块权限已保存' : '资源授权已生效')
    } catch (e) {
      setError(e instanceof Error ? e.message : '保存失败')
    } finally {
      setBusy(false)
    }
  }
  const editable =
    Boolean(detail) &&
    ((tab === 'resources' && resourceAccess) || (tab === 'modules' && moduleAccess))
  return (
    <Drawer
      className="user-drawer"
      title="用户详情"
      open
      onClose={close}
      size={600}
      footer={
        <div className="drawer-footer">
          <Space>
            <Typography.Text type="secondary">管理权限与个人 VPN 授权独立</Typography.Text>
            {currentUser.SuperAdmin && (
              <Popconfirm
                title="重置该用户的两步验证（2FA）？"
                description="将清除该用户的 TOTP 绑定并强制下线其所有 Web 会话。"
                onConfirm={() => {
                  setBusy(true)
                  setError('')
                  setNotice('')
                  void save(path + '/mfa', 'DELETE', undefined)
                    .then(() => setNotice('已重置该用户的 2FA 绑定并清除其登录会话'))
                    .catch((e) => setError(e instanceof Error ? e.message : '重置失败'))
                    .finally(() => setBusy(false))
                }}
              >
                <Button size="small" danger disabled={busy}>
                  重置 2FA
                </Button>
              </Popconfirm>
            )}
          </Space>
          {editable && (
            <Button type="primary" loading={busy} onClick={() => void submit()}>
              {tab === 'modules' ? '保存模块权限' : '保存资源授权'}
            </Button>
          )}
        </div>
      }
    >
      <div className="user-profile">
        <Avatar size={46} shape="square">
          {(user.DisplayName || user.Username).slice(0, 1)}
        </Avatar>
        <div>
          <h2>{user.DisplayName || user.Username}</h2>
          <p>
            {user.Username}
            <span> / </span>
            {user.Source || '本地账号'}
          </p>
        </div>
        <Tag color={user.SuperAdmin ? 'purple' : user.Admin ? 'blue' : undefined}>
          {roleName(detail?.User || user)}
        </Tag>
      </div>
      {error && <Alert type="error" showIcon title={error} />}
      {notice && <Alert type="success" showIcon title={notice} />}
      {!detail ? (
        !error && <Spin />
      ) : (
        <Tabs
          activeKey={tab}
          onChange={(key) => {
            setTab(key)
            setNotice('')
          }}
          items={[
            {
              key: 'basic',
              label: '基本信息',
              children: (
                <>
                  <Descriptions
                    layout="vertical"
                    column={2}
                    items={[
                      { key: 'name', label: '账号名称', children: detail.User.Username },
                      {
                        key: 'source',
                        label: '账号来源',
                        children: detail.User.Source || '本地账号',
                      },
                      { key: 'role', label: '管理角色', children: roleName(detail.User) },
                      {
                        key: 'status',
                        label: '账号状态',
                        children: (
                          <Status
                            tone={
                              detail.User.Enabled && !detail.User.SourceDisabled
                                ? 'success'
                                : 'neutral'
                            }
                          >
                            {detail.User.Enabled && !detail.User.SourceDisabled
                              ? '已启用'
                              : '已停用'}
                          </Status>
                        ),
                      },
                      {
                        key: 'departments',
                        label: '所属部门',
                        children:
                          (detail.Membership.Departments || [])
                            .map((id) => departments[id] || id)
                            .join('、') || '—',
                      },
                      {
                        key: 'groups',
                        label: '所属目录组',
                        children:
                          (detail.Membership.Groups || [])
                            .map((id) => groups[id] || id)
                            .join('、') || '—',
                      },
                    ]}
                  />
                  <Alert
                    type="info"
                    showIcon
                    title="本地账号由平台维护；目录账号的组织关系由身份源同步。"
                  />
                </>
              ),
            },
            {
              key: 'devices',
              label: `设备凭证 (${detail.Devices?.length || 0})`,
              children: (
                <div className="detail-section">
                  <h3>已签发设备凭证</h3>
                  <p>支持按设备单独吊销 OpenVPN 或 WireGuard 凭证；吊销会立即触发网关策略更新。</p>
                  <Table<DeviceView>
                    size="small"
                    rowKey="ID"
                    pagination={false}
                    scroll={{ x: 500 }}
                    dataSource={detail.Devices || []}
                    locale={{ emptyText: '暂无有效设备凭证' }}
                    columns={[
                      {
                        title: '设备名称',
                        dataIndex: 'Name',
                        render: (name: string) => name || '默认设备',
                      },
                      {
                        title: '协议',
                        dataIndex: 'Protocol',
                        width: 100,
                        render: (p: string) => (
                          <Tag color={p === 'wireguard' ? 'cyan' : 'blue'}>
                            {p === 'wireguard' ? 'WireGuard' : 'OpenVPN'}
                          </Tag>
                        ),
                      },
                      {
                        title: '隧道 IPv4',
                        dataIndex: 'TunnelIP',
                        render: (ip: string) => <Typography.Text code>{ip || '—'}</Typography.Text>,
                      },
                      {
                        title: '状态',
                        dataIndex: 'Status',
                        width: 80,
                        render: (st: string) => (
                          <Tag color={st === '有效' ? 'success' : 'warning'}>{st}</Tag>
                        ),
                      },
                      ...(canManageTarget
                        ? [
                            {
                              title: '操作',
                              width: 80,
                              render: (_: unknown, d: DeviceView) => (
                                <Popconfirm
                                  title={`吊销设备「${d.Name || '默认设备'}」？`}
                                  description="吊销后该设备的连接与证书/密钥将立即失效。"
                                  onConfirm={() => {
                                    setBusy(true)
                                    setError('')
                                    setNotice('')
                                    void save(
                                      path + '/devices/' + encodeURIComponent(d.ID),
                                      'DELETE',
                                      undefined,
                                    )
                                      .then(() => request(path))
                                      .then((r) => r.json())
                                      .then((next: Detail) => {
                                        setDetail(next)
                                        setNotice(`已吊销设备「${d.Name || '默认设备'}」`)
                                      })
                                      .catch((e) =>
                                        setError(e instanceof Error ? e.message : '吊销失败'),
                                      )
                                      .finally(() => setBusy(false))
                                  }}
                                >
                                  <Button type="link" size="small" danger disabled={busy}>
                                    吊销
                                  </Button>
                                </Popconfirm>
                              ),
                            },
                          ]
                        : []),
                    ]}
                  />
                </div>
              ),
            },
            ...(resourceAccess
              ? [
                  {
                    key: 'resources',
                    label: '资源授权',
                    children: (
                      <>
                        <div className="detail-section">
                          <h3>直接授权</h3>
                          <p>选择该用户可以访问的资源，保存后生效。</p>
                          <Select
                            aria-label="用户直接授权资源"
                            mode="multiple"
                            showSearch
                            optionFilterProp="label"
                            style={{ width: '100%' }}
                            value={selected}
                            onChange={setSelected}
                            options={resources}
                            disabled={busy}
                            placeholder="选择资源"
                          />
                        </div>
                        <div className="detail-section">
                          <h3>有效资源</h3>
                          <p>
                            部门和目录组继承的权限需在组织授权中调整；停用账号没有有效访问权限。
                          </p>
                          <Table
                            rowKey="ID"
                            pagination={false}
                            size="small"
                            dataSource={detail.Resources || []}
                            columns={[
                              {
                                title: '资源',
                                render: (_, r: Resource) => (
                                  <div className="resource-identity">
                                    <strong>{r.Name}</strong>
                                    <small>{r.Addresses.join('、')}</small>
                                  </div>
                                ),
                              },
                              {
                                title: '授权来源',
                                width: 150,
                                render: (_, r: Resource) => (
                                  <Space wrap size={4}>
                                    {detail.DirectResourceIDs?.includes(r.ID) && (
                                      <Tag>直接授权</Tag>
                                    )}
                                    {detail.InheritedResources?.some(
                                      (item) => item.ID === r.ID,
                                    ) && <Tag color="blue">组织继承</Tag>}
                                  </Space>
                                ),
                              },
                            ]}
                          />
                        </div>
                      </>
                    ),
                  },
                ]
              : []),
            ...(moduleAccess
              ? [
                  {
                    key: 'modules',
                    label: '管理权限',
                    children: (
                      <div className="detail-section">
                        <h3>允许管理的模块</h3>
                        <p>模块包含查看和操作权限。管理员升降级始终由超级管理员执行。</p>
                        <Checkbox.Group
                          className="module-grid"
                          aria-label="管理模块权限"
                          value={modules}
                          onChange={(values) => setModules(values as Module[])}
                          disabled={busy}
                          options={Object.entries(moduleLabels).map(([value, label]) => ({
                            value,
                            label,
                          }))}
                        />
                        <Alert
                          type="info"
                          showIcon
                          title="普通管理员不能修改管理员的角色、密码或启停状态。"
                        />
                      </div>
                    ),
                  },
                ]
              : []),
            ...(sessionAccess
              ? [
                  {
                    key: 'sessions',
                    label: '在线会话',
                    children: (
                      <div className="detail-section">
                        <h3>当前在线会话</h3>
                        {!sessions?.Available ? (
                          <Alert type="warning" showIcon title="会话状态未知" />
                        ) : (
                          <Table
                            size="small"
                            rowKey={(r) => r.TunnelIP + r.RemoteAddress}
                            pagination={false}
                            scroll={{ x: 480 }}
                            dataSource={(sessions.Sessions || []).filter(
                              (s) => s.UserID === user.ID,
                            )}
                            columns={[
                              { title: '来源地址', dataIndex: 'RemoteAddress' },
                              { title: '隧道地址', dataIndex: 'TunnelIP' },
                              {
                                title: '连接时间',
                                render: (_, r) => new Date(r.ConnectedAt).toLocaleString(),
                              },
                            ]}
                          />
                        )}
                      </div>
                    ),
                  },
                ]
              : []),
          ]}
        />
      )}
    </Drawer>
  )
}
