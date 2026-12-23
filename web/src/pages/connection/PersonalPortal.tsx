import { Alert, Button, Card, Empty, Space, Tag } from 'antd'
import { WireGuardDownload } from '@/pages/wireguard/WireGuardDownload'
import { Icon } from '@/components/ui'

import type { MyVPN } from '@/api/types'

// Link to maintained official pages instead of pinning installer versions that become stale.
const clients = [
  {
    name: 'macOS',
    description: '适用于 Mac',
    href: 'https://openvpn.net/connect-docs/connect-for-macos/',
  },
  {
    name: 'Windows',
    description: '适用于 Windows 电脑',
    href: 'https://openvpn.net/connect-docs/connect-for-windows/',
  },
]

export function PersonalPortal({
  me,
  busy,
  error,
  notice,
  onDownload,
  onLogout,
  onChangePassword,
  onOpenMFA,
  onDownloadWireGuard,
  onShowWireGuardQR,
  onRevokeWireGuard,
}: {
  me: MyVPN
  busy: boolean
  error: string
  notice?: string
  onDownload: () => void
  onLogout: () => void
  onChangePassword?: () => void
  onOpenMFA?: () => void
  onDownloadWireGuard: () => void
  onShowWireGuardQR?: () => void
  onRevokeWireGuard: () => void
}) {
  const resources = me.Resources || []
  const unavailable = !me.VPNConfigured
    ? 'VPN 服务尚未配置，请联系管理员。'
    : !resources.length
      ? '尚未获得资源授权，请联系管理员。'
      : ''
  return (
    <main className="portal">
      <div className="portal-container">
        <header className="portal-header">
          <div className="portal-identity">
            <span className="portal-logo">
              <Icon name="shield" />
            </span>
            <div>
              <h1>{me.WireGuard?.Configured ? '我的 VPN' : '我的 OpenVPN'}</h1>
              <p>
                {me.User.DisplayName || me.User.Username}
                <span>账号：{me.User.Username}</span>
              </p>
            </div>
          </div>
          <Space wrap>
            {onOpenMFA && (
              <Button onClick={onOpenMFA} disabled={busy}>
                两步验证 (2FA)
              </Button>
            )}
            {!me.User.Source && onChangePassword && (
              <Button onClick={onChangePassword} disabled={busy}>
                修改密码
              </Button>
            )}
            <Button onClick={onLogout} disabled={busy}>
              退出登录
            </Button>
          </Space>
        </header>
        {notice && <Alert type="success" showIcon title={notice} />}
        {error && <Alert type="error" showIcon title={error} />}
        <Card className="portal-card">
          <div className="portal-section-title">
            <span className="portal-step">01</span>
            <div>
              <h2>安装客户端</h2>
              <p>选择电脑对应的版本，前往 OpenVPN 官方网站下载。</p>
            </div>
          </div>
          <div className="portal-clients">
            {clients.map((client) => (
              <div className="portal-client" key={client.name}>
                <div>
                  <h3>{client.name}</h3>
                  <p>{client.description}</p>
                </div>
                <Button
                  href={client.href}
                  target="_blank"
                  rel="noopener noreferrer"
                  aria-label={client.name + ' 官方下载'}
                  icon={<Icon name="download" />}
                >
                  官方下载
                </Button>
              </div>
            ))}
          </div>
        </Card>
        <Card className="portal-card portal-profile">
          <div className="portal-section-title">
            <span className="portal-step">02</span>
            <div>
              <h2>我的连接配置</h2>
              <p>下载个人配置，导入 OpenVPN Connect 后即可连接。</p>
            </div>
          </div>
          <div className="portal-profile-body">
            <div className="portal-profile-info">
              <span className="connection-icon">
                <Icon name="shield" />
              </span>
              <div>
                <h3>个人 VPN 配置</h3>
                <p>已包含连接所需的证书与私钥，无需手动填写。</p>
                {me.OpenVPN?.CertExpiresAt && (
                  <p>证书有效期至：{new Date(me.OpenVPN.CertExpiresAt).toLocaleDateString()}</p>
                )}
              </div>
            </div>
            {me.OpenVPN?.ExpiringSoon && (
              <Alert
                type="warning"
                showIcon
                title="个人 OpenVPN 证书即将到期，请重新下载 .ovpn 并导入客户端（下载时将自动续签新证书）。"
              />
            )}
            {unavailable && <Alert type="info" showIcon title={unavailable} />}
            <Button
              type="primary"
              size="large"
              block
              icon={<Icon name="download" />}
              loading={busy}
              disabled={Boolean(unavailable)}
              onClick={onDownload}
            >
              下载我的 .ovpn
            </Button>
          </div>
        </Card>
        <WireGuardDownload
          me={me}
          busy={busy}
          onDownload={onDownloadWireGuard}
          onShowQR={onShowWireGuardQR}
          onRevoke={onRevokeWireGuard}
        />
        <Card className="portal-card">
          <div className="portal-section-title">
            <span className="portal-resource-icon">
              <Icon name="resources" />
            </span>
            <div>
              <h2>
                可访问的资源 <span className="portal-count">{resources.length}</span>
              </h2>
              <p>连接 VPN 后，你可以访问以下已授权资源。</p>
            </div>
          </div>
          {resources.length ? (
            <div className="portal-resources">
              {resources.map((resource) => (
                <details className="portal-resource" key={resource.ID}>
                  <summary>{resource.Name}</summary>
                  {resource.NodeName && (
                    <p>
                      {resource.NodeName} ·{' '}
                      {resource.AccessMode === 'tunnel' ? '隧道地址访问' : '内网资源访问'}
                    </p>
                  )}
                  {resource.RealAddresses?.length ? <p>VPN 访问地址（已映射）</p> : null}
                  <div className="portal-addresses">
                    {resource.Addresses.map((address) => (
                      <Tag key={address}>{address}</Tag>
                    ))}
                    {resource.Ports?.map((rule) => {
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
                  </div>
                </details>
              ))}
            </div>
          ) : (
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无可访问资源" />
          )}
        </Card>
        <footer className="portal-footer">
          <Icon name="shield" />
          <p>配置文件仅供本人使用，请勿转发给他人。设备丢失或怀疑凭证泄露时，请联系管理员处理。</p>
        </footer>
      </div>
    </main>
  )
}
