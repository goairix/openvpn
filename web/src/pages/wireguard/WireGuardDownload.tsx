import { Alert, Button, Card, Popconfirm, Space, Typography } from 'antd'
import type { MyVPN } from '@/api/types'

export function WireGuardDownload({
  me,
  busy,
  onDownload,
  onShowQR,
  onRevoke,
}: {
  me: MyVPN
  busy: boolean
  onDownload: () => void
  onShowQR?: () => void
  onRevoke: () => void
}) {
  const wg = me.WireGuard
  if (!wg?.Configured && !wg?.CredentialState) return null
  const disabled = !wg.Configured || !me.Resources?.length
  return (
    <Card className="portal-card" title="WireGuard 家庭连接">
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <Typography.Text strong>公司 OpenVPN Connect 保持连接</Typography.Text>
        <Typography.Text type="secondary">
          家庭资源使用独立的 WireGuard 客户端。配置仅路由已授权资源，不接管默认网络或
          DNS；相同目标网段的冲突需要管理员处理。
        </Typography.Text>
        <Button href="https://www.wireguard.com/install/" target="_blank" rel="noopener noreferrer">
          下载 WireGuard 客户端
        </Button>
        {!wg.Configured ? (
          <Alert type="info" showIcon title="WireGuard 尚未启用" />
        ) : !me.Resources?.length ? (
          <Alert type="info" showIcon title="尚未获得资源授权" />
        ) : null}
        {wg.RoutesNeedUpdate && (
          <Alert
            type="warning"
            showIcon
            title="资源范围已扩大，请重新下载并导入 WireGuard 配置。"
          />
        )}
        <Typography.Text>
          凭证：{wg.CredentialState}。配置含个人私钥，请勿转发；下载后需自行导入客户端。
        </Typography.Text>
        <Space wrap>
          <Button type="primary" loading={busy} disabled={disabled} onClick={onDownload}>
            下载 WireGuard 配置
          </Button>
          {onShowQR && (
            <Button loading={busy} disabled={disabled} onClick={onShowQR}>
              扫码导入（手机端）
            </Button>
          )}
          <Popconfirm
            title="吊销 WireGuard 凭证？"
            description="当前家庭连接将失效。再次下载会生成新凭证，需要重新导入；OpenVPN 凭证不受影响。"
            onConfirm={onRevoke}
          >
            <Button
              danger
              disabled={busy || wg.CredentialState === '待签发' || wg.CredentialState === '已吊销'}
            >
              吊销 WireGuard 凭证
            </Button>
          </Popconfirm>
        </Space>
      </Space>
    </Card>
  )
}
