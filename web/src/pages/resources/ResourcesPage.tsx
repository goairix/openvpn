import { useState } from 'react'
import { Alert, Button, Card, Popconfirm, Space, Tabs, Tag, Typography } from 'antd'
import type { PortRule } from '@/api/types'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { GridTable } from '@/components/GridTable'
import { SearchField, matchesSearch } from '@/components/SearchField'
import { Icon } from '@/components/ui'
import { useAction } from '@/shared/useAction'
import { GrantForm } from '@/pages/resources/GrantForm'
import { GrantsTable } from '@/pages/resources/GrantsTable'
import { PolicySimulator } from '@/pages/resources/PolicySimulator'
import { ResourceForm, type ResourceDraft } from '@/pages/resources/ResourceForm'
import { ResourceGroupsPanel } from '@/pages/resources/ResourceGroupsPanel'

const formatPortRule = (rule: PortRule) =>
  rule.From === rule.To
    ? `${rule.Protocol}:${rule.From}`
    : `${rule.Protocol}:${rule.From}-${rule.To}`

export function ResourcesPage({ page }: { page: PageInfo }) {
  const { data, mutate } = useAdminData()
  const [tab, setTab] = useState('resources')
  const [search, setSearch] = useState('')
  const [draft, setDraft] = useState<ResourceDraft>()
  const [grantOpen, setGrantOpen] = useState(false)
  const [groupOpen, setGroupOpen] = useState(false)
  const [saved, setSaved] = useState(false)
  const { act, error, busy, clear } = useAction()
  const state = data?.Data
  const names = state?.ResourceNames || {}
  const resources = Object.entries(state?.Resources || {})
  const resourcesTab = tab === 'resources'
  const groupsTab = tab === 'groups'

  function edit(resource: ResourceDraft) {
    clear()
    setSaved(false)
    setDraft(resource)
  }

  const rows = resources
    .filter(([id, addresses]) => matchesSearch(search, names[id] || id, ...addresses))
    .map(([id, addresses]) => {
      const siteID = state?.ResourceSites?.[id] || ''
      const ports = state?.ResourcePorts?.[id] || []
      const meta = state?.ResourceMetadata?.[id]
      return {
        id,
        cells: [
          <div>
            <strong>{names[id] || id}</strong>
            {meta?.Description && (
              <div>
                <Typography.Text type="secondary">{meta.Description}</Typography.Text>
              </div>
            )}
            {meta?.Tags?.length || meta?.Requestable || meta?.RequireStepUp ? (
              <Space size={4} wrap style={{ marginTop: 4 }}>
                {(meta?.Tags || []).map((t) => (
                  <Tag color="geekblue" key={t}>
                    {t}
                  </Tag>
                ))}
                {meta?.Requestable && <Tag color="green">可申请</Tag>}
                {meta?.RequireStepUp && <Tag color="volcano">需 Step-Up</Tag>}
              </Space>
            ) : null}
          </div>,
          state?.SiteNames?.[siteID] || '公网网关',
          <div className="address-list">
            {addresses.map((value) => (
              <Typography.Text code key={value}>
                {value}
              </Typography.Text>
            ))}
            {ports.length > 0 ? (
              <Space size={4} wrap>
                {ports.map((rule) => {
                  const text = formatPortRule(rule)
                  return (
                    <Tag color="blue" key={text}>
                      {text}
                    </Tag>
                  )
                })}
              </Space>
            ) : (
              <Typography.Text type="secondary">全部协议与端口</Typography.Text>
            )}
            {state?.ResourceAccessAddresses?.[id]?.map((value) => (
              <Typography.Text key={value}>VPN 访问：{value}</Typography.Text>
            ))}
          </div>,
          <Space size={2}>
            <Button
              type="link"
              onClick={() =>
                edit({
                  id,
                  Name: names[id] || '',
                  SiteID: siteID,
                  Addresses: addresses.join('\n'),
                  Ports: ports.map(formatPortRule).join('\n'),
                  Description: meta?.Description || '',
                  Tags: meta?.Tags || [],
                  OwnerIDs: meta?.OwnerIDs || [],
                  Requestable: Boolean(meta?.Requestable),
                  MaxGrantTTLHours: meta?.MaxGrantTTLHours || 0,
                  RequireStepUp: Boolean(meta?.RequireStepUp),
                })
              }
            >
              编辑
            </Button>
            <Popconfirm
              title="删除资源及其授权？"
              onConfirm={() => act(() => mutate('resources/' + encodeURIComponent(id), 'DELETE'))}
            >
              <Button type="text" danger disabled={busy}>
                删除
              </Button>
            </Popconfirm>
          </Space>,
        ],
      }
    })

  return (
    <AdminPage
      page={page}
      actions={
        tab !== 'simulate' ? (
          <Button
            type="primary"
            icon={<Icon name="plus" />}
            onClick={() => {
              if (resourcesTab) edit({ Name: '', SiteID: '', Addresses: '', Ports: '' })
              else if (groupsTab) {
                clear()
                setSaved(false)
                setGroupOpen(true)
              } else {
                clear()
                setSaved(false)
                setGrantOpen(true)
              }
            }}
          >
            {resourcesTab ? '添加资源' : groupsTab ? '新建资源组' : '授予访问'}
          </Button>
        ) : undefined
      }
    >
      {error && <Alert type="error" showIcon title={error} />}
      {saved && <Alert type="success" showIcon title="已保存" />}
      <Alert
        type="info"
        showIcon
        title="配置步骤与节点选择说明"
        description={
          <ol style={{ paddingLeft: 18, margin: '6px 0 0' }}>
            <li>
              <strong>添加资源</strong>：目标与当前 VPN 服务器在同一内网 /
              VPC（网关可直接访问）时，关联节点选
              <strong>「公网网关（直接可达）」</strong>
              ，无需在「接入节点」重复添加；仅当目标位于远端隔离内网时，才关联已部署上线的接入节点。
            </li>
            <li>
              <strong>授予访问</strong>
              ：网关默认拒绝一切未授权流量。创建资源后，须在「授权关系」标签页或「用户管理」中授权给对应用户、部门或目录组才会放行。
            </li>
            <li>
              <strong>路由配合</strong>：OpenVPN 客户端需在「VPN配置 →
              地址路由」的业务路由中包含目标网段（Docker / 云 VPC 未配回程路由时建议开启 NAT
              模式）。
            </li>
          </ol>
        }
      />
      <Card className="table-card resource-card">
        <Tabs
          activeKey={tab}
          onChange={(key) => {
            setTab(key)
            setSearch('')
          }}
          items={[
            {
              key: 'resources',
              label: '资源管理',
              children: (
                <>
                  <div className="table-toolbar">
                    <SearchField label="搜索资源名称或地址" value={search} onChange={setSearch} />
                  </div>
                  <GridTable
                    headings={['资源名称', '关联节点', 'IPv4 地址 / CIDR', '操作']}
                    rows={rows}
                  />
                </>
              ),
            },
            {
              key: 'groups',
              label: '资源组',
              children: (
                <ResourceGroupsPanel
                  data={state}
                  mutate={mutate}
                  openCreate={groupOpen}
                  onCloseCreate={() => setGroupOpen(false)}
                />
              ),
            },
            {
              key: 'grants',
              label: '授权关系',
              children: (
                <>
                  <div className="table-toolbar">
                    <SearchField label="搜索授权对象或资源" value={search} onChange={setSearch} />
                  </div>
                  <GrantsTable
                    data={state}
                    search={search}
                    busy={busy}
                    revoke={(grant) => act(() => mutate('grants', 'DELETE', grant))}
                  />
                </>
              ),
            },
            {
              key: 'simulate',
              label: '权限模拟',
              children: <PolicySimulator data={state} />,
            },
          ]}
        />
      </Card>
      {draft && (
        <ResourceForm
          draft={draft}
          data={state}
          save={mutate}
          close={() => setDraft(undefined)}
          onSaved={() => {
            setDraft(undefined)
            setSaved(true)
          }}
        />
      )}
      {grantOpen && (
        <GrantForm
          data={state}
          save={mutate}
          close={() => setGrantOpen(false)}
          onSaved={() => {
            setGrantOpen(false)
            setSaved(true)
          }}
        />
      )}
    </AdminPage>
  )
}
