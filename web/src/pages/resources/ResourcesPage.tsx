import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Form,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Tabs,
  Tag,
  Typography,
} from 'antd'
import { useSession } from '@/auth/sessionContext'
import type { FQDNConfig, FQDNRefreshSummary, FQDNResolution, PortRule } from '@/api/types'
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
import { ZTNAAppsPanel } from '@/pages/resources/ZTNAAppsPanel'

const formatPortRule = (rule: PortRule) =>
  rule.From === rule.To
    ? `${rule.Protocol}:${rule.From}`
    : `${rule.Protocol}:${rule.From}-${rule.To}`

export function ResourcesPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { data, mutate, refresh } = useAdminData()
  const [tab, setTab] = useState('resources')
  const [refreshKey, setRefreshKey] = useState(0)
  const [search, setSearch] = useState('')
  const [draft, setDraft] = useState<ResourceDraft>()
  const [grantOpen, setGrantOpen] = useState(false)
  const [groupOpen, setGroupOpen] = useState(false)
  const [saved, setSaved] = useState(false)
  const [resolutions, setResolutions] = useState<FQDNResolution[]>([])
  const [fqdnNotice, setFqdnNotice] = useState('')
  const [fqdnDraft, setFqdnDraft] = useState<FQDNConfig>()
  const [fqdnForm] = Form.useForm<FQDNConfig>()
  const { act, error, busy, clear } = useAction()
  const state = data?.Data
  const names = state?.ResourceNames || {}
  const resourceMap = state?.Resources || {}
  const domainMap = state?.ResourceDomains || {}
  const resourceIDs = Array.from(
    new Set([...Object.keys(resourceMap), ...Object.keys(domainMap)]),
  ).sort()
  const resourcesTab = tab === 'resources'
  const groupsTab = tab === 'groups'

  const loadResolutions = useCallback(async () => {
    try {
      const list: FQDNResolution[] = await (await request('fqdn/resolutions')).json()
      setResolutions(Array.isArray(list) ? list : [])
    } catch {
      // Ignore if endpoint is not available for caller.
    }
  }, [request])

  useEffect(() => {
    void loadResolutions()
  }, [loadResolutions, state])

  const resolvedByDomain = resolutions.reduce<Record<string, string[]>>((acc, item) => {
    acc[item.Domain] = acc[item.Domain] || []
    if (!acc[item.Domain].includes(item.IP)) acc[item.Domain].push(item.IP)
    return acc
  }, {})

  function edit(resource: ResourceDraft) {
    clear()
    setSaved(false)
    setDraft(resource)
  }

  useEffect(() => {
    if (fqdnDraft) {
      fqdnForm.resetFields()
      fqdnForm.setFieldsValue(fqdnDraft)
    }
  }, [fqdnDraft, fqdnForm])

  const openFQDNSettings = () =>
    void act(async () => {
      const cfg: FQDNConfig = await (await request('fqdn/config')).json()
      setFqdnDraft({
        DNSServers: cfg.DNSServers || [],
        RefreshIntervalSeconds: cfg.RefreshIntervalSeconds || 60,
        GraceSeconds: cfg.GraceSeconds ?? 300,
        EnableIPv6: Boolean(cfg.EnableIPv6),
      })
    })

  const saveFQDNSettings = (values: FQDNConfig) =>
    void act(async () => {
      await request('fqdn/config', 'PUT', {
        DNSServers: values.DNSServers || [],
        RefreshIntervalSeconds: values.RefreshIntervalSeconds || 60,
        GraceSeconds: values.GraceSeconds ?? 300,
        EnableIPv6: Boolean(values.EnableIPv6),
      })
      setFqdnDraft(undefined)
      setFqdnNotice('域名解析策略已保存')
    })

  const refreshFQDN = () =>
    void act(async () => {
      setFqdnNotice('')
      const summary: FQDNRefreshSummary = await (await request('fqdn/refresh', 'POST', {})).json()
      await loadResolutions()
      if (summary.PolicyChanged) {
        await refresh()
      }
      const errCount = summary.Errors ? Object.keys(summary.Errors).length : 0
      setFqdnNotice(
        `域名解析完成：检查 ${summary.DomainsChecked} 个域名，有效 IP ${summary.ResolvedCount} 条，安全拦截 ${summary.RejectedCount} 条${errCount > 0 ? `，失败 ${errCount} 个` : ''}${summary.PolicyChanged ? `（策略已更新至 v${summary.PolicyVersion}）` : '（策略无变化）'}`,
      )
    })

  const rows = resourceIDs
    .filter((id) =>
      matchesSearch(search, names[id] || id, ...(resourceMap[id] || []), ...(domainMap[id] || [])),
    )
    .map((id) => {
      const addresses = resourceMap[id] || []
      const domains = domainMap[id] || []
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
            {meta?.Tags?.length || meta?.Requestable || meta?.RequireStepUp || meta?.AllowICMP ? (
              <Space size={4} wrap style={{ marginTop: 4 }}>
                {(meta?.Tags || []).map((t) => (
                  <Tag color="geekblue" key={t}>
                    {t}
                  </Tag>
                ))}
                {meta?.AllowICMP && <Tag color="cyan">允许 ICMP</Tag>}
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
            {domains.map((dom) => {
              const ips = resolvedByDomain[dom] || []
              return (
                <Space size={4} wrap key={dom}>
                  <Tag color="purple">FQDN</Tag>
                  <Typography.Text code>{dom}</Typography.Text>
                  {ips.length > 0 ? (
                    ips.map((ip) => (
                      <Tag color="cyan" key={ip}>
                        {ip}
                      </Tag>
                    ))
                  ) : (
                    <Typography.Text type="secondary">待解析</Typography.Text>
                  )}
                </Space>
              )
            })}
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
                  Domains: domains.join('\n'),
                  Ports: ports.map(formatPortRule).join('\n'),
                  Description: meta?.Description || '',
                  Tags: meta?.Tags || [],
                  OwnerIDs: meta?.OwnerIDs || [],
                  Requestable: Boolean(meta?.Requestable),
                  MaxGrantTTLHours: meta?.MaxGrantTTLHours || 0,
                  RequireStepUp: Boolean(meta?.RequireStepUp),
                  GatewayGroupID: meta?.GatewayGroupID || '',
                  AllowICMP: Boolean(meta?.AllowICMP),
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
      refresh={async () => {
        setRefreshKey((k) => k + 1)
        await Promise.all([refresh(), loadResolutions()])
      }}
      actions={
        tab !== 'simulate' && tab !== 'ztna' ? (
          <Space>
            {resourcesTab && (
              <>
                <Button onClick={openFQDNSettings} disabled={busy}>
                  域名解析设置
                </Button>
                <Button onClick={refreshFQDN} loading={busy}>
                  立即解析域名
                </Button>
              </>
            )}
            <Button
              type="primary"
              icon={<Icon name="plus" />}
              onClick={() => {
                if (resourcesTab)
                  edit({ Name: '', SiteID: '', Addresses: '', Domains: '', Ports: '' })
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
          </Space>
        ) : undefined
      }
    >
      {error && <Alert type="error" showIcon title={error} />}
      {saved && <Alert type="success" showIcon title="已保存" />}
      {fqdnNotice && (
        <Alert type="info" showIcon closable onClose={() => setFqdnNotice('')} title={fqdnNotice} />
      )}
      <Alert
        type="info"
        showIcon
        title="配置步骤与节点选择说明"
        description={
          <ol style={{ paddingLeft: 18, margin: '6px 0 0' }}>
            <li>
              <strong>添加资源</strong>：支持静态 IPv4/IPv6 CIDR 与内网域名（FQDN）。目标与当前 VPN
              服务器在同一内网 / VPC 时关联<strong>「公网网关（直接可达）」</strong>
              ；仅当目标位于远端隔离内网时关联接入节点。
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
                    <SearchField
                      label="搜索资源名称、地址或域名"
                      value={search}
                      onChange={setSearch}
                    />
                  </div>
                  <GridTable
                    headings={['资源名称', '关联节点', 'IP 地址 / 域名', '操作']}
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
            {
              key: 'ztna',
              label: '无客户端 ZTNA 应用',
              children: <ZTNAAppsPanel data={state} refreshKey={refreshKey} />,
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
            void loadResolutions()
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
      <Modal
        open={Boolean(fqdnDraft)}
        title="FQDN 域名资源解析设置"
        okText="保存"
        cancelText="取消"
        onOk={fqdnForm.submit}
        onCancel={() => setFqdnDraft(undefined)}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={fqdnForm} layout="vertical" onFinish={saveFQDNSettings}>
          <Form.Item
            name="DNSServers"
            label="自定义内网 DNS 服务器（最多 3 个，留空使用宿主机 DNS）"
          >
            <Select
              mode="tags"
              tokenSeparators={[',', ' ']}
              open={false}
              placeholder="例如 10.0.0.53，输入后按 Enter"
            />
          </Form.Item>
          <Form.Item
            name="RefreshIntervalSeconds"
            label="后台刷新周期（秒）"
            extra="允许范围 30–3600 秒，默认 60 秒。"
          >
            <InputNumber min={30} max={3600} precision={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item
            name="GraceSeconds"
            label="旧解析 IP 优雅保留时间（秒）"
            extra="DNS 轮换后保留旧 IP 的时间窗口，避免已有长连接闪断（默认 300 秒，0 表示立即淘汰）。"
          >
            <InputNumber min={0} max={3600} precision={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item
            name="EnableIPv6"
            label="启用 IPv6（AAAA）记录解析"
            valuePropName="checked"
            extra="开启后同时解析 A 与 AAAA 记录，并自动拒绝 ::1、fe80::/10、ff00::/8 及已配置 IPv6 隧道地址池（需同时启用 VPN IPv6 隧道地址池才会下发 IPv6 规则）。"
          >
            <Switch checkedChildren="开启" unCheckedChildren="关闭" />
          </Form.Item>
        </Form>
      </Modal>
    </AdminPage>
  )
}
