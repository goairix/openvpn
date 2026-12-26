import { useState } from 'react'
import { Alert, Button, Card, Modal, Statistic, Tabs, Tag, Typography } from 'antd'
import type { Session } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { GridTable } from '@/components/GridTable'
import { SearchField, matchesSearch } from '@/components/SearchField'
import { UserIdentity, bytes } from '@/components/ui'
import { useAction } from '@/shared/useAction'
import { WireGuardPeers } from '@/pages/wireguard/WireGuardPeers'
import { GatewayDiagnosticsCard } from '@/pages/sessions/GatewayDiagnostics'
import { SessionHistoryPanel } from '@/pages/sessions/SessionHistoryPanel'
import { FlowLogsPanel } from '@/pages/sessions/FlowLogsPanel'
import { DNSLogsPanel } from '@/pages/sessions/DNSLogsPanel'
import { AnomaliesPanel } from '@/pages/sessions/AnomaliesPanel'
import { useSessions } from '@/pages/sessions/useSessions'

const date = (value: string) => (value ? new Date(value).toLocaleString() : '—')

export function SessionsPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { refresh: refreshAdmin } = useAdminData()
  const { sessions, refresh } = useSessions(true)
  const [activeTab, setActiveTab] = useState('live')
  const [refreshKey, setRefreshKey] = useState(0)
  const [search, setSearch] = useState('')
  const [confirmation, confirmationHolder] = Modal.useModal()
  const { act, busy, error, notice } = useAction()
  function disconnectSession(session: Session) {
    confirmation.confirm({
      title: '断开此连接？',
      content: `${session.DisplayName || session.Username || '未识别凭证'} · ${session.RemoteAddress}。仅断开这条会话，账号与授权保留，客户端可能自动重连。`,
      okText: '断开连接',
      cancelText: '取消',
      okButtonProps: { danger: true },
      onOk: () =>
        act(async () => {
          const { ClientID, CommonName, RemoteAddress, ConnectedAt } = session
          try {
            await request('sessions/disconnect', 'POST', {
              ClientID,
              CommonName,
              RemoteAddress,
              ConnectedAt,
            })
          } finally {
            await refresh(true)
          }
        }, '已断开选中会话，客户端可能自动重连。'),
    })
  }

  return (
    <AdminPage
      page={page}
      refresh={async () => {
        setRefreshKey((k) => k + 1)
        await refreshAdmin()
        await refresh(true)
      }}
    >
      {confirmationHolder}
      {error && <Alert type="error" showIcon title={error} />}
      {notice && <Alert type="success" showIcon title={notice} />}
      <Tabs
        className="page-tabs"
        activeKey={activeTab}
        onChange={setActiveTab}
        items={[
          {
            key: 'live',
            label: '实时在线与自检',
            children: (
              <div className="page-stack">
                <div className="metric-grid">
                  <Card>
                    <Statistic
                      title="在线用户"
                      value={sessions?.Available ? (sessions.OnlineUsers ?? 0) : '—'}
                    />
                  </Card>
                  <Card>
                    <Statistic
                      title="活跃会话"
                      value={sessions?.Available ? (sessions.Sessions?.length ?? 0) : '—'}
                    />
                  </Card>
                  <Card>
                    <Statistic
                      title="会话状态"
                      value={sessions?.Available ? '可查询' : sessions ? '未知' : '读取中'}
                    />
                  </Card>
                </div>
                {sessions && !sessions.Available && (
                  <Alert type="warning" showIcon title="无法查询网关，在线状态未知" />
                )}
                <Card
                  className="table-card"
                  title="OpenVPN 当前连接"
                  extra={<span className="muted">每 10 秒更新</span>}
                >
                  <div className="table-toolbar">
                    <SearchField label="搜索用户、设备或地址" value={search} onChange={setSearch} />
                  </div>
                  <GridTable
                    headings={[
                      '用户',
                      '设备',
                      '来源地址',
                      '隧道 IPv4',
                      '连接时间',
                      '接收',
                      '发送',
                      '操作',
                    ]}
                    empty={sessions?.Available ? '暂无匹配会话' : '会话状态未知'}
                    rows={(sessions?.Sessions || [])
                      .filter((item) =>
                        matchesSearch(
                          search,
                          item.Username,
                          item.DisplayName,
                          item.DeviceName || '',
                          item.RemoteAddress,
                          item.TunnelIP,
                        ),
                      )
                      .map((item) => ({
                        id: item.ClientID + item.CommonName + item.RemoteAddress + item.ConnectedAt,
                        cells: [
                          item.UserID ? (
                            <UserIdentity name={item.DisplayName} username={item.Username} />
                          ) : (
                            <Tag>{item.SiteID ? item.DisplayName : '未识别凭证'}</Tag>
                          ),
                          item.DeviceName || (item.SiteID ? '接入节点' : '—'),
                          item.RemoteAddress,
                          item.TunnelIP || '—',
                          date(item.ConnectedAt),
                          bytes(item.BytesReceived),
                          bytes(item.BytesSent),
                          <Button
                            type="link"
                            danger
                            disabled={busy || !item.ClientID}
                            title={!item.ClientID ? '网关未提供可操作的会话标识' : undefined}
                            onClick={() => disconnectSession(item)}
                          >
                            断开连接
                          </Button>,
                        ],
                      }))}
                  />
                  {sessions?.Available && (
                    <Typography.Text type="secondary">
                      更新时间 {date(sessions.ObservedAt)}
                    </Typography.Text>
                  )}
                </Card>
                <WireGuardPeers send={request} />
                <GatewayDiagnosticsCard send={request} refreshKey={refreshKey} />
              </div>
            ),
          },
          {
            key: 'history',
            label: '连接历史',
            children: <SessionHistoryPanel send={request} />,
          },
          {
            key: 'flows',
            label: '流量审计日志',
            children: <FlowLogsPanel send={request} />,
          },
          {
            key: 'dns-logs',
            label: 'DNS 查询日志',
            children: <DNSLogsPanel send={request} />,
          },
          {
            key: 'anomalies',
            label: '安全异常',
            children: (
              <AnomaliesPanel
                send={request}
                onPolicyChanged={refreshAdmin}
                refreshKey={refreshKey}
              />
            ),
          },
        ]}
      />
    </AdminPage>
  )
}
