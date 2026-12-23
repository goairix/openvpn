import { useState } from 'react'
import { Alert, Button, Card, Space, Table, Tag, Typography } from 'antd'
import type { Resource } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { Icon } from '@/components/ui'
import { ChangePasswordModal } from '@/pages/connection/ChangePasswordModal'
import { MFASettingsModal } from '@/pages/connection/MFASettingsModal'
import { WireGuardDownload } from '@/pages/wireguard/WireGuardDownload'
import { WireGuardQRModal } from '@/pages/wireguard/WireGuardQRModal'
import { useConnectionActions } from '@/pages/connection/useConnectionActions'

export function AdminConnectionPage({ page }: { page: PageInfo }) {
  const { refresh } = useAdminData()
  const { request } = useSession()
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [mfaOpen, setMfaOpen] = useState(false)
  const [notice, setNotice] = useState('')
  const {
    me,
    busy,
    error,
    changePassword,
    qrConfig,
    closeQR,
    downloadOpenVPN,
    downloadWireGuard,
    openWireGuardQR,
    revokeWireGuard,
  } = useConnectionActions(refresh)
  return (
    <AdminPage
      page={page}
      actions={
        <Space>
          <Button onClick={() => setMfaOpen(true)} disabled={busy}>
            两步验证 (2FA)
          </Button>
          {!me.User.Source && (
            <Button
              onClick={() => {
                setNotice('')
                setPasswordOpen(true)
              }}
              disabled={busy}
            >
              修改密码
            </Button>
          )}
        </Space>
      }
    >
      {notice && <Alert type="success" showIcon title={notice} />}
      {error && <Alert type="error" showIcon title={error} />}
      <WireGuardDownload
        me={me}
        busy={busy}
        onDownload={downloadWireGuard}
        onShowQR={openWireGuardQR}
        onRevoke={revokeWireGuard}
      />
      <WireGuardQRModal open={Boolean(qrConfig)} config={qrConfig} onClose={closeQR} />
      <MFASettingsModal open={mfaOpen} request={request} onClose={() => setMfaOpen(false)} />
      <ChangePasswordModal
        open={passwordOpen}
        onClose={() => setPasswordOpen(false)}
        onSubmit={changePassword}
        onSuccess={() => setNotice('密码已修改，其他设备的已有会话已失效。')}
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
          <Space orientation="vertical" size="small" style={{ width: '100%' }}>
            <Typography.Text type="secondary">
              {me.Resources?.length
                ? '将下载的配置导入 OpenVPN 客户端即可连接。'
                : '尚未获得资源授权'}
            </Typography.Text>
            {me.OpenVPN?.CertExpiresAt && (
              <Typography.Text type="secondary">
                个人证书有效期至：{new Date(me.OpenVPN.CertExpiresAt).toLocaleDateString()}
              </Typography.Text>
            )}
            {me.OpenVPN?.ExpiringSoon && (
              <Alert
                type="warning"
                showIcon
                title="个人 OpenVPN 证书即将到期，请重新下载 .ovpn 并导入客户端（下载时将自动续签新证书）。"
              />
            )}
          </Space>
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
              <Space orientation="vertical" size="small">
                <Typography.Text code>{resource.Addresses.join('、')}</Typography.Text>
                {resource.Ports?.length ? (
                  <Space size={4} wrap>
                    {resource.Ports.map((rule) => {
                      const label =
                        rule.From === rule.To
                          ? `${rule.Protocol}:${rule.From}`
                          : `${rule.Protocol}:${rule.From}-${rule.To}`
                      return (
                        <Tag color="blue" key={label}>
                          {label}
                        </Tag>
                      )
                    })}
                  </Space>
                ) : (
                  <Typography.Text type="secondary">全部协议与端口</Typography.Text>
                )}
              </Space>
            ),
          }}
        />
      </Card>
    </AdminPage>
  )
}
