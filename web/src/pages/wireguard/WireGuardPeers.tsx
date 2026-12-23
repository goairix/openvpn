import { useCallback } from 'react'
import { Alert, Card, Table, Typography } from 'antd'
import type { ApiRequest } from '@/api/client'
import { useRemoteData } from '@/shared/useRemoteData'
import { handshake } from '@/pages/wireguard/handshake'

type Peer = {
  DeviceID: string
  Name: string
  Username: string
  DeviceName?: string
  SiteID: string
  TunnelIP: string
  LastHandshake: string
  ReceiveBytes: number
  TransmitBytes: number
}
export function WireGuardPeers({ send }: { send: ApiRequest }) {
  const load = useCallback(
    async (signal: AbortSignal): Promise<{ Available: boolean; Peers: Peer[] }> =>
      (await send('wireguard/peers', 'GET', undefined, undefined, signal)).json(),
    [send],
  )
  const { data, error } = useRemoteData(load)
  return (
    <Card
      className="table-card"
      title="WireGuard 观测"
      extra={<span className="muted">每 10 秒更新</span>}
    >
      {(error || !data?.Available) && (
        <Alert className="table-card-alert" type="warning" showIcon title="WireGuard 状态未知" />
      )}
      <Typography.Paragraph type="secondary">
        最近握手和累计流量仅代表观测记录，不等同于持续在线。WireGuard
        凭证可在个人页吊销，账号停用会撤销全部协议访问。
      </Typography.Paragraph>
      <Table
        rowKey="DeviceID"
        dataSource={error ? [] : data?.Peers || []}
        scroll={{ x: 800 }}
        columns={[
          { title: '用户 / 节点', dataIndex: 'Name' },
          {
            title: '设备',
            render: (_, p: Peer) => (p.SiteID ? '接入节点' : p.DeviceName || '默认设备'),
          },
          { title: '类型', render: (_, p: Peer) => (p.SiteID ? '节点' : '用户') },
          { title: '隧道 IPv4', dataIndex: 'TunnelIP' },
          { title: '最近握手', dataIndex: 'LastHandshake', render: handshake },
          { title: '网关接收（字节）', dataIndex: 'ReceiveBytes' },
          { title: '网关发送（字节）', dataIndex: 'TransmitBytes' },
        ]}
      />
    </Card>
  )
}
