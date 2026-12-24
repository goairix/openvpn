import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Input, Select, Space, Table, Tag, Typography } from 'antd'
import type { ApiRequest } from '@/api/client'
import type { FlowLogPage, FlowLogRecord } from '@/api/types'
import { useAction } from '@/shared/useAction'

export function FlowLogsPanel({ send }: { send: ApiRequest }) {
  const [actionFilter, setActionFilter] = useState('')
  const [protocol, setProtocol] = useState('')
  const [userID, setUserID] = useState('')
  const [dstIP, setDstIP] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(50)
  const [data, setData] = useState<FlowLogPage>({ Items: [], Total: 0, Page: 1, PageSize: 50 })
  const { act, busy, error } = useAction()

  const buildQuery = useCallback(
    (p = page, ps = pageSize) => {
      const params = new URLSearchParams()
      if (actionFilter) params.set('action', actionFilter)
      if (protocol) params.set('protocol', protocol)
      if (userID.trim()) params.set('userId', userID.trim())
      if (dstIP.trim()) params.set('dstIp', dstIP.trim())
      params.set('page', String(p))
      params.set('pageSize', String(ps))
      return params.toString()
    },
    [actionFilter, protocol, userID, dstIP, page, pageSize],
  )

  const load = useCallback(
    (p = page, ps = pageSize) =>
      void act(async () => {
        const res: FlowLogPage = await (await send('flow-logs?' + buildQuery(p, ps))).json()
        setData(res)
      }),
    [act, buildQuery, page, pageSize, send],
  )

  useEffect(() => {
    load(page, pageSize)
  }, [load, page, pageSize])

  const exportCSV = () =>
    void act(async () => {
      const resp = await send('flow-logs/export?' + buildQuery(1, 5000))
      const blob = await resp.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = 'vpn-flow-logs.csv'
      a.click()
      URL.revokeObjectURL(url)
    })

  return (
    <Card
      className="table-card"
      title="连接级流量审计日志（L3/L4 NFLOG 聚合）"
      extra={
        <Space>
          <Button onClick={() => load(page, pageSize)} loading={busy}>
            刷新
          </Button>
          <Button onClick={exportCSV} disabled={busy}>
            导出 CSV
          </Button>
        </Space>
      }
    >
      {error && <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} />}
      <Space wrap style={{ marginBottom: 12 }}>
        <Select
          style={{ width: 130 }}
          value={actionFilter}
          onChange={(v) => {
            setActionFilter(v)
            setPage(1)
          }}
          options={[
            { value: '', label: '全部动作' },
            { value: 'deny', label: '拒绝 (deny)' },
            { value: 'allow', label: '放行 (allow)' },
          ]}
        />
        <Select
          style={{ width: 120 }}
          value={protocol}
          onChange={(v) => {
            setProtocol(v)
            setPage(1)
          }}
          options={[
            { value: '', label: '全部协议' },
            { value: 'tcp', label: 'TCP' },
            { value: 'udp', label: 'UDP' },
            { value: 'icmp', label: 'ICMP' },
          ]}
        />
        <Input
          style={{ width: 180 }}
          placeholder="用户名或用户 ID"
          value={userID}
          onChange={(e) => setUserID(e.target.value)}
          onPressEnter={() => {
            setPage(1)
            load(1, pageSize)
          }}
        />
        <Input
          style={{ width: 160 }}
          placeholder="目标 IPv4"
          value={dstIP}
          onChange={(e) => setDstIP(e.target.value)}
          onPressEnter={() => {
            setPage(1)
            load(1, pageSize)
          }}
        />
        <Button
          type="primary"
          onClick={() => {
            setPage(1)
            load(1, pageSize)
          }}
          loading={busy}
        >
          查询
        </Button>
      </Space>
      <Table<FlowLogRecord>
        size="small"
        rowKey="ID"
        loading={busy}
        dataSource={data.Items || []}
        pagination={{
          current: page,
          pageSize,
          total: data.Total,
          showSizeChanger: true,
          onChange: (p, ps) => {
            setPage(p)
            setPageSize(ps)
          },
        }}
        columns={[
          {
            title: '末次时间',
            dataIndex: 'LastSeen',
            width: 170,
            render: (v: string) => (v ? new Date(v).toLocaleString() : '—'),
          },
          {
            title: '动作',
            dataIndex: 'Action',
            width: 90,
            render: (v: string) => (
              <Tag color={v === 'deny' ? 'error' : 'success'}>{v === 'deny' ? '拒绝' : '放行'}</Tag>
            ),
          },
          {
            title: '用户 / 设备',
            render: (_, r) => (
              <div>
                <strong>{r.Username || r.UserID || '未识别'}</strong>
                {r.DeviceName && (
                  <Typography.Text type="secondary" style={{ marginLeft: 6 }}>
                    {r.DeviceName}
                  </Typography.Text>
                )}
              </div>
            ),
          },
          {
            title: '源隧道 IP',
            dataIndex: 'SrcTunnelIP',
            render: (v: string) => <Typography.Text code>{v}</Typography.Text>,
          },
          {
            title: '目标地址与端口',
            render: (_, r) => (
              <Typography.Text code>
                {r.DstIP}
                {r.DstPort ? `:${r.DstPort}` : ''} ({r.Protocol})
              </Typography.Text>
            ),
          },
          {
            title: '分钟桶命中',
            dataIndex: 'Hits',
            width: 100,
          },
        ]}
      />
    </Card>
  )
}
