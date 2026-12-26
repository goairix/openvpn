import { useState } from 'react'
import { Alert, Button, Card, Space, Table, Tag, Typography } from 'antd'
import type { Resource } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { Icon } from '@/components/ui'
import { AccessRequestPanel } from '@/pages/connection/AccessRequestPanel'
import { ChangePasswordModal } from '@/pages/connection/ChangePasswordModal'
import { MFASettingsModal } from '@/pages/connection/MFASettingsModal'
import { OpenVPNDeviceList } from '@/pages/connection/OpenVPNDeviceList'
import { OwnerReviewPanel } from '@/pages/connection/OwnerReviewPanel'
import { StepUpBanner } from '@/pages/connection/StepUpBanner'
import { WireGuardDownload } from '@/pages/wireguard/WireGuardDownload'
import { WireGuardQRModal } from '@/pages/wireguard/WireGuardQRModal'
import { useConnectionActions } from '@/pages/connection/useConnectionActions'

export function AdminConnectionPage({ page }: { page: PageInfo }) {
  const { refresh } = useAdminData()
  const { request } = useSession()
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [mfaOpen, setMfaOpen] = useState(false)
  const [portalVersion, setPortalVersion] = useState(0)
  const [notice, setNotice] = useState('')
  const handlePortalChanged = async () => {
    setPortalVersion((v) => v + 1)
    await refresh().catch(() => {})
  }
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
    revokeDevice,
    revokeWireGuard,
  } = useConnectionActions(refresh)
  return (
    <AdminPage
      page={page}
      refresh={async () => {
        setPortalVersion((v) => v + 1)
        await refresh()
      }}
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
      <StepUpBanner
        userSource={me.User.Source}
        onOpenMFA={() => setMfaOpen(true)}
        refreshKey={portalVersion}
        onChanged={handlePortalChanged}
      />
      <WireGuardDownload
        me={me}
        busy={busy}
        cardClassName="connection-card"
        onDownload={downloadWireGuard}
        onShowQR={openWireGuardQR}
        onRevokeDevice={revokeDevice}
        onRevokeAll={revokeWireGuard}
      />
      <WireGuardQRModal open={Boolean(qrConfig)} config={qrConfig} onClose={closeQR} />
      <MFASettingsModal
        open={mfaOpen}
        request={request}
        onClose={() => setMfaOpen(false)}
        onChanged={() => void handlePortalChanged()}
      />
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
            OpenVPN 连接与设备凭证
          </Space>
        }
      >
        {!me.VPNConfigured ? (
          <Alert type="info" showIcon title="OpenVPN 实例尚未配置" />
        ) : (
          <Space orientation="vertical" size="small" style={{ width: '100%' }}>
            {!me.Resources?.length && <Alert type="info" showIcon title="尚未获得资源授权" />}
            <OpenVPNDeviceList
              me={me}
              busy={busy}
              onDownload={downloadOpenVPN}
              onRevokeDevice={revokeDevice}
            />
          </Space>
        )}
      </Card>
      <AccessRequestPanel
        cardClassName="connection-card"
        refreshKey={portalVersion}
        onChanged={handlePortalChanged}
      />
      <OwnerReviewPanel
        cardClassName="connection-card"
        refreshKey={portalVersion}
        onChanged={handlePortalChanged}
      />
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
