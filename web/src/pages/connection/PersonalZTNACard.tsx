import { useEffect, useState } from 'react'
import { Alert, Button, Card, Space, Tag, Typography } from 'antd'
import type { PersonalZTNAApp } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { downloadFile } from '@/api/download'
import { Icon } from '@/components/ui'

export function PersonalZTNACard({
  username,
  refreshKey = 0,
}: {
  username: string
  refreshKey?: number
}) {
  const { request } = useSession()
  const [apps, setApps] = useState<PersonalZTNAApp[]>([])
  const [ipsecBusy, setIpsecBusy] = useState(false)
  const [ipsecErr, setIpsecErr] = useState('')

  useEffect(() => {
    let active = true
    void request('me/ztna/apps')
      .then((r) => r.json())
      .then((d: { Apps?: PersonalZTNAApp[] }) => {
        if (active) setApps(d.Apps || [])
      })
      .catch(() => {})
    return () => {
      active = false
    }
  }, [request, refreshKey])

  const exportIPsec = async (format: 'mobileconfig' | 'powershell') => {
    setIpsecBusy(true)
    setIpsecErr('')
    try {
      const resp = await request(`me/ipsec/profile?format=${format}`, 'POST', {})
      const ext = format === 'powershell' ? 'ps1' : 'mobileconfig'
      await downloadFile(resp, `vpn-ikev2-${username}.${ext}`)
    } catch (e) {
      setIpsecErr(e instanceof Error ? e.message : '导出 IPsec 配置失败')
    } finally {
      setIpsecBusy(false)
    }
  }

  return (
    <>
      {apps.length > 0 && (
        <Card className="portal-card">
          <div className="portal-section-title">
            <span className="portal-resource-icon">
              <Icon name="globe" />
            </span>
            <div>
              <h2>
                无客户端 Web 应用（ZTNA） <span className="portal-count">{apps.length}</span>
              </h2>
              <p>无需安装 VPN 客户端，直接通过浏览器安全访问已授权的内网应用。</p>
            </div>
          </div>
          <Space orientation="vertical" size="small" style={{ width: '100%' }}>
            {apps.map((app) => (
              <div
                key={app.ID}
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 12,
                  padding: '10px 14px',
                  border: '1px solid var(--border, #e5e7eb)',
                  borderRadius: 10,
                }}
              >
                <div>
                  <Space size={6} wrap>
                    <strong>{app.Name}</strong>
                    {app.PublicHost && <Tag color="geekblue">{app.PublicHost}</Tag>}
                    {app.AllowWebSocket && <Tag color="purple">WebSocket</Tag>}
                    {app.StepUpRequired && (
                      <Tag color={app.StepUpActive ? 'green' : 'volcano'}>
                        {app.StepUpActive ? 'Step-Up 已激活' : '需先完成 Step-Up 重认证'}
                      </Tag>
                    )}
                  </Space>
                  {app.Description && (
                    <div>
                      <Typography.Text type="secondary">{app.Description}</Typography.Text>
                    </div>
                  )}
                </div>
                <Button
                  type="primary"
                  href={app.LaunchPath}
                  target="_blank"
                  rel="noopener noreferrer"
                  disabled={app.StepUpRequired && !app.StepUpActive}
                >
                  直接打开
                </Button>
              </div>
            ))}
          </Space>
        </Card>
      )}
      <Card className="portal-card">
        <div className="portal-section-title">
          <span className="portal-step">03</span>
          <div>
            <h2>系统原生 IPsec / IKEv2（免装第三方客户端）</h2>
            <p>若管理员已启用原生 IPsec/IKEv2，可下载系统原生分流配置。</p>
          </div>
        </div>
        {ipsecErr && <Alert type="info" showIcon title={ipsecErr} style={{ marginBottom: 12 }} />}
        <Space wrap>
          <Button
            loading={ipsecBusy}
            icon={<Icon name="download" />}
            onClick={() => void exportIPsec('mobileconfig')}
          >
            Apple macOS / iOS (.mobileconfig)
          </Button>
          <Button
            loading={ipsecBusy}
            icon={<Icon name="download" />}
            onClick={() => void exportIPsec('powershell')}
          >
            Windows 10/11 PowerShell (.ps1)
          </Button>
        </Space>
      </Card>
    </>
  )
}
