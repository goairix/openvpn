import { Alert, Button, Card, Space, Table, Typography } from 'antd'
import type { Resource } from '../../api/types'
import { downloadFile } from '../../api/download'
import { useSession } from '../../auth/sessionContext'
import { AdminPage, type PageInfo } from '../../app/AdminPage'
import { useAdminData } from '../../app/useAdminState'
import { Icon } from '../../shared/ui'
import { useAction } from '../../shared/useAction'
import { WireGuardDownload } from '../wireguard/WireGuardDownload'
import { PersonalPortal } from './PersonalPortal'

function useConnectionActions(refreshAdmin?: () => Promise<void>) {
  const { me, request, refresh, logout } = useSession()
  const reload = refreshAdmin || (() => refresh(true))
  const { act, busy, error } = useAction()
  const profile = (path: string, filename: string) =>
    void act(async () => {
      try {
        await downloadFile(await request(path, 'POST'), filename)
      } finally {
        await reload().catch(() => {})
      }
    })

  return {
    me,
    busy,
    logout,
    error,
    downloadOpenVPN: () => profile('me/profile', 'client.ovpn'),
    downloadWireGuard: () => profile('me/wireguard/profile', 'home.conf'),
    revokeWireGuard: () =>
      void act(async () => {
        try {
          await request('me/wireguard/profile', 'DELETE')
        } finally {
          await reload().catch(() => {})
        }
      }),
  }
}

export function PersonalConnectionPage() {
  const { error: sessionError } = useSession()
  const { me, busy, error, logout, downloadOpenVPN, downloadWireGuard, revokeWireGuard } =
    useConnectionActions()
  return (
    <PersonalPortal
      me={me}
      busy={busy}
      error={error || sessionError}
      onDownload={downloadOpenVPN}
      onLogout={logout}
      onDownloadWireGuard={downloadWireGuard}
      onRevokeWireGuard={revokeWireGuard}
    />
  )
}

export function AdminConnectionPage({ page }: { page: PageInfo }) {
  const { refresh } = useAdminData()
  const { me, busy, error, downloadOpenVPN, downloadWireGuard, revokeWireGuard } =
    useConnectionActions(refresh)
  return (
    <AdminPage page={page}>
      {error && <Alert type="error" showIcon title={error} />}
      <WireGuardDownload
        me={me}
        busy={busy}
        onDownload={downloadWireGuard}
        onRevoke={revokeWireGuard}
      />
      <Card
        className="connection-card"
        title={
          <Space>
            <span className="connection-icon">
              <Icon name="shield" />
            </span>
            VPN 连接配置
          </Space>
        }
        extra={
          <Button
            type="primary"
            icon={<Icon name="download" />}
            loading={busy}
            disabled={!me.VPNConfigured || !me.Resources?.length}
            onClick={downloadOpenVPN}
          >
            下载 .ovpn
          </Button>
        }
      >
        {!me.VPNConfigured ? (
          <Alert type="info" title="OpenVPN 实例尚未配置" />
        ) : (
          <Typography.Text type="secondary">
            {me.Resources?.length
              ? '将下载的配置导入 OpenVPN 客户端即可连接。'
              : '尚未获得资源授权'}
          </Typography.Text>
        )}
      </Card>
      <Card
        className="table-card"
        title="可访问的资源"
        extra={<span className="count">{me.Resources?.length || 0}</span>}
      >
        <Table
          rowKey="ID"
          dataSource={me.Resources || []}
          pagination={false}
          columns={[
            { title: '资源名称', dataIndex: 'Name' },
            { title: '地址数量', width: 130, render: (_, r: Resource) => r.Addresses.length },
          ]}
          expandable={{
            expandedRowRender: (resource) => (
              <Typography.Text code>{resource.Addresses.join('、')}</Typography.Text>
            ),
          }}
        />
      </Card>
    </AdminPage>
  )
}
