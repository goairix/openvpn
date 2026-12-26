import { useCallback, useEffect } from 'react'
import { Alert, Card, Descriptions, Space, Tag } from 'antd'
import type { ApiRequest } from '@/api/client'
import type { GatewayDiagnostics } from '@/api/types'
import { useRemoteData } from '@/shared/useRemoteData'

const boolTag = (ok: boolean, yes = '正常', no = '未就绪') => (
  <Tag color={ok ? 'green' : 'default'}>{ok ? yes : no}</Tag>
)

export function GatewayDiagnosticsCard({
  send,
  refreshKey = 0,
}: {
  send: ApiRequest
  refreshKey?: number
}) {
  const load = useCallback(
    async (signal: AbortSignal): Promise<GatewayDiagnostics> =>
      (await send('diagnostics', 'GET', undefined, undefined, signal)).json(),
    [send],
  )
  const { data, error, refresh } = useRemoteData(load)

  useEffect(() => {
    if (refreshKey > 0) void refresh(true)
  }, [refresh, refreshKey])

  return (
    <Card className="table-card" title="网关运行态自检" extra="只读诊断">
      <div style={{ padding: '16px 20px' }}>
        {error && <Alert type="warning" showIcon title="无法读取网关诊断状态" />}
        {data && (
          <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
            {data.OpenVPN.Configured && !data.OpenVPN.Ready && (
              <Alert
                type="error"
                showIcon
                title="OpenVPN 服务未就绪，请检查监听端口冲突与网关日志。"
              />
            )}
            {data.Firewall.AuthorizedDevices === 0 && (
              <Alert
                type="info"
                showIcon
                title="当前防火墙尚未生成设备放行规则：请确认已创建资源、正确选择关联节点，并授权给对应用户。"
              />
            )}
            {data.OpenVPN.ServerCertExpiry && (data.OpenVPN.ServerCertDays ?? 0) < 90 && (
              <Alert
                type="warning"
                showIcon
                title={`OpenVPN 服务端证书剩余约 ${data.OpenVPN.ServerCertDays ?? 0} 天，网关后台将自动触发续签。`}
              />
            )}
            <Descriptions
              size="small"
              bordered
              column={{ xs: 1, sm: 2, lg: 3 }}
              items={[
                {
                  key: 'ovpn',
                  label: 'OpenVPN 监听',
                  children: data.OpenVPN.Configured ? (
                    <Space size={6} wrap>
                      {boolTag(data.OpenVPN.Ready, '运行中', '未就绪')}
                      <span>
                        {(data.OpenVPN.Protocol || 'udp').toUpperCase()}{' '}
                        {data.OpenVPN.ListenIP || '0.0.0.0'}:{data.OpenVPN.Port}
                      </span>
                    </Space>
                  ) : (
                    <Tag>未配置</Tag>
                  ),
                },
                {
                  key: 'nat',
                  label: '转发 / NAT',
                  children: (
                    <Space size={6}>
                      <Tag color={data.Firewall.NAT ? 'blue' : 'default'}>
                        {data.Firewall.NAT ? 'NAT 已开启' : '路由转发'}
                      </Tag>
                      {data.OpenVPN.TunnelNetwork && <span>{data.OpenVPN.TunnelNetwork}</span>}
                    </Space>
                  ),
                },
                {
                  key: 'fw',
                  label: 'nftables 策略',
                  children: (
                    <Space size={6} wrap>
                      <span>版本 #{data.Firewall.Version}</span>
                      <Tag color={data.Firewall.AuthorizedDevices > 0 ? 'green' : 'default'}>
                        放行设备 {data.Firewall.AuthorizedDevices}
                      </Tag>
                      {data.Firewall.IsolatedCount > 0 && (
                        <Tag color="red">隔离 {data.Firewall.IsolatedCount}</Tag>
                      )}
                    </Space>
                  ),
                },
                {
                  key: 'kernel',
                  label: '内核网络能力',
                  children: (
                    <Space size={6} wrap>
                      {boolTag(data.Kernel.TUNDevice, 'TUN 可用', '缺少 TUN')}
                      {boolTag(data.Kernel.IPv4Forward, 'IPv4 转发开启', 'IPv4 转发关闭')}
                    </Space>
                  ),
                },
                {
                  key: 'wg',
                  label: 'WireGuard 内核/接口',
                  children: (
                    <Space size={6} wrap>
                      {boolTag(data.WireGuard.ModuleLoaded, '模块已加载', '模块未加载')}
                      {boolTag(data.WireGuard.InterfacePresent, 'wg-vpn 已启动', 'wg-vpn 未启动')}
                    </Space>
                  ),
                },
                {
                  key: 'cert',
                  label: 'OpenVPN 服务端证书',
                  children: data.OpenVPN.ServerCertExpiry
                    ? `${new Date(data.OpenVPN.ServerCertExpiry).toLocaleDateString()}（剩余 ${data.OpenVPN.ServerCertDays ?? 0} 天）`
                    : '—',
                },
              ]}
            />
          </Space>
        )}
      </div>
    </Card>
  )
}
