import { useCallback, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Dropdown,
  Modal,
  Popconfirm,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd'

import { handshake } from '@/pages/wireguard/handshake'
import type { SiteHAOverview } from '@/api/types'
import { errorMessage, type ApiRequest } from '@/api/client'
import { downloadFile } from '@/api/download'
import { useRemoteData } from '@/shared/useRemoteData'
import type { AccessNode, AccessNodesStatus } from '@/pages/accessNodes/types'
import { AccessNodeForm } from '@/pages/accessNodes/AccessNodeForm'
import { WindowsBundleDialog } from '@/pages/accessNodes/WindowsBundleDialog'
import { bytes, Icon } from '@/components/ui'

const unavailable: AccessNodesStatus = { nodes: [], Available: false }

export function AccessNodes({ send, refresh }: { send: ApiRequest; refresh: () => Promise<void> }) {
  const read = useCallback(
    async (signal: AbortSignal): Promise<AccessNodesStatus> => {
      const {
        Sites,
        Available,
        MappingPorts,
      }: {
        Sites: AccessNode[]
        Available: boolean
        MappingPorts?: AccessNodesStatus['MappingPorts']
      } = await (await send('sites', 'GET', undefined, undefined, signal)).json()
      void send('sites/ha', 'GET', undefined, undefined, signal)
        .then((r) => r.json())
        .then((ov: SiteHAOverview) => setHaOverview(ov))
        .catch(() => {})
      return { nodes: Sites, Available, MappingPorts }
    },
    [send],
  )
  const { data: status, error: readError, refresh: readNodes } = useRemoteData(read)
  const data = status || unavailable
  const [editing, setEditing] = useState<Partial<AccessNode>>()
  const [error, setError] = useState(''),
    [busy, setBusy] = useState(false)
  const [windowsNode, setWindowsNode] = useState<AccessNode>()
  const [haOverview, setHaOverview] = useState<SiteHAOverview>()
  const [confirmation, confirmationHolder] = Modal.useModal()
  const loadHA = useCallback(async () => {
    try {
      const ov: SiteHAOverview = await (await send('sites/ha')).json()
      setHaOverview(ov)
    } catch {
      // Ignore if HA endpoint not available.
    }
  }, [send])
  async function reload() {
    await readNodes(true)
    await loadHA()
    await refresh()
  }

  async function perform(work: () => Promise<unknown>) {
    try {
      await work()
    } finally {
      await reload()
    }
  }

  async function act(work: () => Promise<unknown>) {
    setBusy(true)
    setError('')
    try {
      await work()
    } catch (failure) {
      setError(errorMessage(failure))
    } finally {
      setBusy(false)
    }
  }

  function edit(node: Partial<AccessNode>) {
    setError('')
    setEditing(node)
  }

  const download = async (node: AccessNode, windows = false, lanAddress?: string) => {
    const response = await send(
      'sites/' + node.ID + '/profile' + (windows ? '?format=windows' : ''),
      'POST',
      windows ? { LanAddress: lanAddress || '' } : undefined,
    )
    await downloadFile(response, 'node-config')
  }

  return (
    <Space orientation="vertical" size="large" style={{ width: '100%' }}>
      {confirmationHolder}
      {(error || readError) && <Alert type="error" showIcon title={error || readError} />}
      <Alert
        type="info"
        showIcon
        title="什么时候需要添加接入节点？"
        description={
          <ul style={{ paddingLeft: 18, margin: '6px 0 0' }}>
            <li>
              <strong>网关同网段 / 同 VPC 内网不需要添加节点</strong>
              ：如果目标服务器与当前 VPN
              网关直接互通，请直接到「资源授权」添加资源，关联节点选择「公网网关（直接可达）」即可。不要把网关直连网段填到这里，否则会与直连资源冲突且因无远端节点在线导致无法访问。
            </li>
            <li>
              <strong>仅用于远端隔离内网或专用目标主机</strong>
              ：当目标位于办公室机房、分支机构或其他隔离网络时，在此添加节点、下载节点专用配置并安装到远端机器上，使其主动连回本网关；之后再在「资源授权」中将资源关联到该节点。
            </li>
          </ul>
        }
      />
      {haOverview && haOverview.Groups.length > 0 && (
        <Card size="small" title="接入节点高可用组（Site HA）">
          <Table
            size="small"
            rowKey="GroupID"
            pagination={false}
            dataSource={haOverview.Groups}
            columns={[
              {
                title: 'HA 组',
                render: (_, g) => (
                  <Space size={6}>
                    <strong>{g.GroupID}</strong>
                    <Tag>{g.Protocol === 'wireguard' ? 'WireGuard' : 'OpenVPN'}</Tag>
                  </Space>
                ),
              },
              {
                title: '承载网段',
                render: (_, g) => (
                  <Space size={4} wrap>
                    {(g.Prefixes || []).map((p) => (
                      <Typography.Text code key={p}>
                        {p}
                      </Typography.Text>
                    ))}
                  </Space>
                ),
              },
              {
                title: '当前活跃节点',
                render: (_, g) => <Tag color="green">{g.ActiveName || g.ActiveSiteID || '—'}</Tag>,
              },
              {
                title: '成员与手动切换',
                render: (_, g) => (
                  <Space size={6} wrap>
                    {g.Members.map((m) => (
                      <Space key={m.SiteID} size={4}>
                        <Tag color={m.Active ? 'green' : m.Healthy ? 'blue' : 'default'}>
                          {m.Name} (P{m.Priority}
                          {m.Active ? ' · 活跃' : m.Healthy ? ' · 健康' : ' · 待命'})
                        </Tag>
                        {!m.Active && m.Enabled && (
                          <Button
                            type="link"
                            size="small"
                            disabled={busy}
                            onClick={() =>
                              void act(() =>
                                perform(() =>
                                  send(
                                    'sites/ha/' + encodeURIComponent(g.GroupID) + '/switch',
                                    'POST',
                                    {
                                      TargetSiteID: m.SiteID,
                                    },
                                  ),
                                ),
                              )
                            }
                          >
                            切为主
                          </Button>
                        )}
                      </Space>
                    ))}
                  </Space>
                ),
              },
            ]}
          />
        </Card>
      )}
      <Card
        className="table-card node-card"
        title={
          <Space>
            节点列表<span className="count">{data.nodes.length}</span>
          </Space>
        }
        extra={
          <Space>
            <Button icon={<Icon name="refresh" />} onClick={() => void act(reload)} loading={busy}>
              刷新
            </Button>
            <Button type="primary" onClick={() => edit({ Enabled: true, Prefixes: [] })}>
              添加节点
            </Button>
          </Space>
        }
      >
        <Typography.Text type="secondary">
          仅专用节点可作为授权目标；普通用户电脑只用于发起访问。
        </Typography.Text>
        <Table
          rowKey="ID"
          tableLayout="fixed"
          scroll={{ x: 1080 }}
          pagination={{ hideOnSinglePage: true }}
          dataSource={data.nodes}
          columns={[
            {
              title: '节点',
              width: 210,
              render: (_, s: AccessNode) => (
                <div className="node-cell">
                  <strong className="node-name" title={s.Name}>
                    {s.Name}
                  </strong>
                  <Space size={8} wrap>
                    <Tag>{s.Protocol === 'wireguard' ? 'WireGuard' : 'OpenVPN'}</Tag>
                    {s.HAGroupID && (
                      <Tag color="purple">
                        HA: {s.HAGroupID} (P{s.HAPriority || 100})
                      </Tag>
                    )}
                    <Typography.Text type="secondary" className="node-address">
                      {s.TunnelAddress || s.TunnelIP || '尚未分配地址'}
                    </Typography.Text>
                  </Space>
                </div>
              ),
            },
            {
              title: '访问范围',
              width: 230,
              render: (_, s: AccessNode) => (
                <div className="node-cell">
                  <Typography.Text type="secondary">
                    {s.Mappings?.length
                      ? '映射内网访问'
                      : s.AccessMode === 'tunnel'
                        ? '隧道地址访问'
                        : '内网资源访问'}
                  </Typography.Text>
                  <div className="node-prefixes">
                    {(s.AccessMode === 'tunnel'
                      ? [s.TunnelAddress || s.TunnelIP]
                      : s.Mappings?.length
                        ? s.Mappings.map((m) => m.Access)
                        : s.Prefixes || []
                    )
                      .filter(Boolean)
                      .map((p) => (
                        <Typography.Text code key={p}>
                          {p}
                        </Typography.Text>
                      ))}
                  </div>
                  {!!s.Mappings?.length && (
                    <Typography.Text type="secondary">
                      UDP {s.MappingPort} · 原网段 {s.Prefixes.join('、')}
                    </Typography.Text>
                  )}
                </div>
              ),
            },
            {
              title: '状态',
              width: 140,
              render: (_, s: AccessNode) => (
                <div className="node-cell">
                  <Tag color={s.Deleted ? 'orange' : s.Enabled ? 'green' : undefined}>
                    {s.Deleted ? '删除待清理' : s.Enabled ? '启用' : '停用'}
                  </Tag>
                  <Typography.Text type="secondary">凭证：{s.CredentialState}</Typography.Text>
                </div>
              ),
            },
            {
              title: '连接情况',
              width: 270,
              render: (_, s: AccessNode) => (
                <div className="node-cell">
                  {s.Protocol === 'wireguard' ? (
                    <>
                      <Typography.Text type="secondary">最近握手</Typography.Text>
                      <span>{!readError && s.Available ? handshake(s.LastHandshake) : '未知'}</span>
                      {!readError && s.Available && (
                        <Typography.Text type="secondary">
                          接收 {bytes(s.ReceiveBytes || 0)} · 发送 {bytes(s.TransmitBytes || 0)}
                        </Typography.Text>
                      )}
                    </>
                  ) : (
                    <Tag
                      color={
                        !readError && (s.Available ?? data.Available) && s.Online
                          ? 'green'
                          : undefined
                      }
                    >
                      {readError || !(s.Available ?? data.Available)
                        ? '未知'
                        : s.Online
                          ? '在线'
                          : '离线'}
                    </Tag>
                  )}
                </div>
              ),
            },
            {
              title: '操作',
              width: 230,
              render: (_, s: AccessNode) =>
                s.Deleted ? (
                  <Button
                    type="link"
                    danger
                    disabled={busy}
                    onClick={() => void act(() => perform(() => send('sites/' + s.ID, 'DELETE')))}
                  >
                    重试删除
                  </Button>
                ) : (
                  <Space size={0} className="node-actions">
                    <Button type="link" disabled={busy} onClick={() => edit(s)}>
                      编辑
                    </Button>
                    <Popconfirm
                      title="下载节点专用配置？"
                      description="仅安装到此专用节点。隧道地址方式访问节点本机；内网方式需配置转发和回程。"
                      onConfirm={() => act(() => perform(() => download(s)))}
                    >
                      <Button type="link" disabled={!s.Enabled || busy}>
                        下载配置
                      </Button>
                    </Popconfirm>
                    <Dropdown
                      trigger={['click']}
                      menu={{
                        items: [
                          ...(s.Protocol === 'wireguard'
                            ? [
                                {
                                  key: 'windows',
                                  label: 'Windows 部署包',
                                  disabled: !s.Enabled,
                                  onClick: () => setWindowsNode(s),
                                },
                              ]
                            : []),
                          {
                            key: 'revoke',
                            label: '吊销凭证',
                            danger: true,
                            onClick: () =>
                              confirmation.confirm({
                                title: '吊销该节点凭证？',
                                content:
                                  '该节点资源将立即不可用。再次下载会签发新凭证，需要重新安装到节点。',
                                okText: '吊销凭证',
                                okButtonProps: { danger: true },
                                onOk: () =>
                                  act(() =>
                                    perform(() => send('sites/' + s.ID + '/profile', 'DELETE')),
                                  ),
                              }),
                          },
                          {
                            key: 'delete',
                            label: '删除节点',
                            danger: true,
                            onClick: () =>
                              confirmation.confirm({
                                title: '删除节点？',
                                content: '请先删除或迁移引用此节点的资源。',
                                okText: '删除节点',
                                okButtonProps: { danger: true },
                                onOk: () =>
                                  act(() => perform(() => send('sites/' + s.ID, 'DELETE'))),
                              }),
                          },
                        ],
                      }}
                    >
                      <Button type="text" disabled={busy}>
                        更多
                      </Button>
                    </Dropdown>
                  </Space>
                ),
            },
          ]}
        />
      </Card>
      {windowsNode && (
        <WindowsBundleDialog
          node={windowsNode}
          close={() => setWindowsNode(undefined)}
          download={(address) => perform(() => download(windowsNode, true, address))}
        />
      )}
      {editing && (
        <AccessNodeForm
          node={editing}
          status={data}
          close={() => setEditing(undefined)}
          save={(path, method, body) => perform(() => send(path, method, body))}
        />
      )}
    </Space>
  )
}
