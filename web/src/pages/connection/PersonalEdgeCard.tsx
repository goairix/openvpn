import { useEffect, useState } from 'react'
import { Button, Card, Space, Tag, Typography, message } from 'antd'
import type { PersonalProxyInfo, PersonalTunnelService } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { Icon } from '@/components/ui'

export function PersonalEdgeCard({ refreshKey = 0 }: { refreshKey?: number }) {
  const { request } = useSession()
  const [tunnels, setTunnels] = useState<PersonalTunnelService[]>([])
  const [proxy, setProxy] = useState<PersonalProxyInfo | null>(null)

  useEffect(() => {
    let active = true
    void request('me/tunnels')
      .then((r) => r.json())
      .then((d: { Tunnels?: PersonalTunnelService[] }) => {
        if (active) setTunnels(d.Tunnels || [])
      })
      .catch(() => {})
    void request('me/proxy')
      .then((r) => r.json())
      .then((d: PersonalProxyInfo) => {
        if (active) setProxy(d)
      })
      .catch(() => {})
    return () => {
      active = false
    }
  }, [request, refreshKey])

  const hasProxy = Boolean(
    proxy && proxy.AllowPersonalToken && (proxy.HTTPEnabled || proxy.SOCKS5Enabled),
  )
  if (tunnels.length === 0 && !hasProxy) {
    return null
  }

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://vpn.example.com'
  const copy = (text: string) => {
    void navigator.clipboard?.writeText(text)
    message.success('已复制到剪贴板')
  }

  return (
    <>
      {tunnels.length > 0 && (
        <Card className="portal-card">
          <div className="portal-section-title">
            <span className="portal-resource-icon">
              <Icon name="route" />
            </span>
            <div>
              <h2>
                零信任穿透通道（免客户端） <span className="portal-count">{tunnels.length}</span>
              </h2>
              <p>经 HTTPS 443 安全穿透至远端隔离内网服务，无需安装系统级 VPN 虚拟网卡。</p>
            </div>
          </div>
          <Space orientation="vertical" size="small" style={{ width: '100%' }}>
            {tunnels.map((t) => {
              const fullCmd = t.ForwardCommand
                ? `openvpn-sync forward -server ${origin} -listen 127.0.0.1:18080 ${t.ID}`
                : ''
              return (
                <div
                  key={t.ID}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 12,
                    padding: '10px 14px',
                    border: '1px solid var(--border, #e5e7eb)',
                    borderRadius: 10,
                    flexWrap: 'wrap',
                  }}
                >
                  <div>
                    <Space size={6} wrap>
                      <strong>{t.Name}</strong>
                      <Tag>{t.Protocol.toUpperCase()}</Tag>
                      <Tag color={t.ConnectorOnline ? 'success' : 'default'}>
                        {t.ConnectorOnline ? '连接器在线' : '连接器离线'}
                      </Tag>
                      {t.StepUpRequired && (
                        <Tag color={t.StepUpActive ? 'green' : 'volcano'}>
                          {t.StepUpActive ? 'Step-Up 已激活' : '需先完成 Step-Up'}
                        </Tag>
                      )}
                    </Space>
                    {fullCmd && (
                      <div style={{ marginTop: 4 }}>
                        <Typography.Text code>{fullCmd}</Typography.Text>
                      </div>
                    )}
                  </div>
                  {t.LaunchURL ? (
                    <Button
                      type="primary"
                      href={t.LaunchURL}
                      target="_blank"
                      rel="noopener noreferrer"
                      disabled={!t.ConnectorOnline || (t.StepUpRequired && !t.StepUpActive)}
                    >
                      打开应用
                    </Button>
                  ) : (
                    <Button disabled={!fullCmd} onClick={() => copy(fullCmd)}>
                      复制穿透命令
                    </Button>
                  )}
                </div>
              )
            })}
          </Space>
        </Card>
      )}

      {hasProxy && proxy && (
        <Card className="portal-card">
          <div className="portal-section-title">
            <span className="portal-resource-icon">
              <Icon name="globe" />
            </span>
            <div>
              <h2>托管零信任代理（HTTP / SOCKS5）</h2>
              <p>使用个人 CLI 同步令牌（gax_me_*）作为密码即可通过标准代理访问已授权目标。</p>
            </div>
          </div>
          <Space wrap>
            {proxy.HTTPEnabled && proxy.HTTPListenAddr && (
              <Tag color="blue">HTTP CONNECT: {proxy.HTTPListenAddr}</Tag>
            )}
            {proxy.SOCKS5Enabled && proxy.SOCKS5ListenAddr && (
              <Tag color="geekblue">SOCKS5: {proxy.SOCKS5ListenAddr}</Tag>
            )}
            <Tag>并发上限: {proxy.MaxConnsPerUser}</Tag>
          </Space>
        </Card>
      )}
    </>
  )
}
