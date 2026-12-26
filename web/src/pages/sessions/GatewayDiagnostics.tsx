import { useCallback, useEffect } from 'react'
import { Alert, Card, Descriptions, Space, Spin, Tag, Typography } from 'antd'
import type { ApiRequest } from '@/api/client'
import type { GatewayDiagnostics } from '@/api/types'
import { useRemoteData } from '@/shared/useRemoteData'

const boolTag = (ok: boolean, yes = '正常', no = '未就绪') => (
  <Tag color={ok ? 'green' : 'default'} style={{ marginInlineEnd: 0 }}>
    {ok ? yes : no}
  </Tag>
)

function certRemainingColor(days: number): string {
  if (days < 30) return 'red'
  if (days < 90) return 'orange'
  return 'green'
}

export function GatewayDiagnosticsCard({
  send,
  refreshKey = 0,
  embedded = false,
}: {
  send: ApiRequest
  refreshKey?: number
  embedded?: boolean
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

  const body = (
    <Spin spinning={!data && !error}>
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
            size="middle"
            bordered
            column={embedded ? { xs: 1, sm: 2 } : { xs: 1, sm: 2, xl: 3 }}
            styles={{
              label: {
                width: embedded ? 136 : 128,
                whiteSpace: 'nowrap',
                color: '#475569',
                fontWeight: 500,
              },
              content: {
                minWidth: 180,
              },
            }}
            items={[
              {
                key: 'ovpn',
                label: 'OpenVPN 监听',
                children: data.OpenVPN.Configured ? (
                  <Space size={8} wrap align="center">
                    {boolTag(data.OpenVPN.Ready, '运行中', '未就绪')}
                    <Typography.Text code style={{ whiteSpace: 'nowrap' }}>
                      {(data.OpenVPN.Protocol || 'udp').toUpperCase()}{' '}
                      {data.OpenVPN.ListenIP || '0.0.0.0'}:{data.OpenVPN.Port}
                    </Typography.Text>
                  </Space>
                ) : (
                  <Tag style={{ marginInlineEnd: 0 }}>未配置</Tag>
                ),
              },
              {
                key: 'nat',
                label: '转发 / NAT',
                children: (
                  <Space size={8} wrap align="center">
                    <Tag
                      color={data.Firewall.NAT ? 'blue' : 'default'}
                      style={{ marginInlineEnd: 0 }}
                    >
                      {data.Firewall.NAT ? 'NAT 已开启' : '路由转发'}
                    </Tag>
                    {data.OpenVPN.TunnelNetwork && (
                      <Typography.Text code style={{ whiteSpace: 'nowrap' }}>
                        {data.OpenVPN.TunnelNetwork}
                      </Typography.Text>
                    )}
                  </Space>
                ),
              },
              {
                key: 'fw',
                label: 'nftables 策略',
                children: (
                  <Space size={8} wrap align="center">
                    <Typography.Text strong style={{ whiteSpace: 'nowrap' }}>
                      版本 #{data.Firewall.Version}
                    </Typography.Text>
                    <Tag
                      color={data.Firewall.AuthorizedDevices > 0 ? 'green' : 'default'}
                      style={{ marginInlineEnd: 0 }}
                    >
                      放行设备 {data.Firewall.AuthorizedDevices}
                    </Tag>
                    {data.Firewall.IsolatedCount > 0 && (
                      <Tag color="red" style={{ marginInlineEnd: 0 }}>
                        隔离 {data.Firewall.IsolatedCount}
                      </Tag>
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
                label: 'WireGuard 内核',
                children: (
                  <Space size={6} wrap>
                    {boolTag(data.WireGuard.ModuleLoaded, '模块已加载', '模块未加载')}
                    {boolTag(data.WireGuard.InterfacePresent, 'wg-vpn 已启动', 'wg-vpn 未启动')}
                  </Space>
                ),
              },
              {
                key: 'cert',
                label: '服务端证书',
                children: data.OpenVPN.ServerCertExpiry ? (
                  <Space size={8} wrap align="center">
                    <span style={{ whiteSpace: 'nowrap' }}>
                      {new Date(data.OpenVPN.ServerCertExpiry).toLocaleDateString()}
                    </span>
                    <Tag
                      color={certRemainingColor(data.OpenVPN.ServerCertDays ?? 0)}
                      style={{ marginInlineEnd: 0 }}
                    >
                      剩余 {data.OpenVPN.ServerCertDays ?? 0} 天
                    </Tag>
                  </Space>
                ) : (
                  '—'
                ),
              },
            ]}
          />
          {data.ObservedAt && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              诊断采集时间：{new Date(data.ObservedAt).toLocaleString()}
            </Typography.Text>
          )}
        </Space>
      )}
    </Spin>
  )

  if (embedded) {
    return <div style={{ paddingTop: 8 }}>{body}</div>
  }

  return (
    <Card className="table-card" title="网关运行态自检" extra="只读诊断">
      <div style={{ padding: '16px 20px' }}>{body}</div>
    </Card>
  )
}
