import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Input, Select, Space, Table, Tag, Typography } from 'antd'
import type { ApiRequest } from '@/api/client'
import type { DNSQueryLogPage, DNSQueryLogRecord } from '@/api/types'
import { useAction } from '@/shared/useAction'

const actionTag = (action: string) => {
  switch (action) {
    case 'allow':
      return <Tag color="green">放行</Tag>
    case 'nxdomain':
      return <Tag color="volcano">NXDOMAIN（鉴权拦截）</Tag>
    case 'upstream_error':
      return <Tag color="orange">上游异常</Tag>
    default:
      return <Tag>{action}</Tag>
  }
}

export function DNSLogsPanel({ send }: { send: ApiRequest }) {
  const [pageData, setPageData] = useState<DNSQueryLogPage>({
    Items: [],
    Total: 0,
    Page: 1,
    PageSize: 50,
  })
  const [action, setAction] = useState('')
  const [qname, setQname] = useState('')
  const [userId, setUserId] = useState('')
  const [page, setPage] = useState(1)
  const { act, busy, error } = useAction()

  const load = useCallback(
    (targetPage = page) =>
      void act(async () => {
        const params = new URLSearchParams()
        params.set('page', String(targetPage))
        params.set('pageSize', '50')
        if (action) params.set('action', action)
        if (qname.trim()) params.set('qname', qname.trim())
        if (userId.trim()) params.set('userId', userId.trim())
        const res: DNSQueryLogPage = await (await send(`dns-logs?${params.toString()}`)).json()
        setPageData(res)
      }),
    [act, action, page, qname, send, userId],
  )

  useEffect(() => {
    load(page)
  }, [load, page])

  return (
    <Card
      className="table-card"
      title="私有 DNS 查询审计日志"
      extra={
        <Button onClick={() => load(page)} loading={busy}>
          刷新
        </Button>
      }
    >
      <div className="table-toolbar">
        <Space wrap>
          <Select
            style={{ width: 160 }}
            value={action}
            onChange={(v) => {
              setPage(1)
              setAction(v)
            }}
            options={[
              { value: '', label: '全部动作' },
              { value: 'allow', label: '放行 (allow)' },
              { value: 'nxdomain', label: 'NXDOMAIN 拦截' },
              { value: 'upstream_error', label: '上游异常' },
            ]}
          />
          <Input
            allowClear
            placeholder="过滤域名（如 corp.internal）"
            style={{ width: 220 }}
            value={qname}
            onChange={(e) => setQname(e.target.value)}
            onPressEnter={() => {
              setPage(1)
              load(1)
            }}
          />
          <Input
            allowClear
            placeholder="过滤用户名或 UserID"
            style={{ width: 180 }}
            value={userId}
            onChange={(e) => setUserId(e.target.value)}
            onPressEnter={() => {
              setPage(1)
              load(1)
            }}
          />
          <Button
            type="primary"
            onClick={() => {
              setPage(1)
              load(1)
            }}
            loading={busy}
          >
            查询
          </Button>
        </Space>
      </div>
      {error && <Alert type="error" showIcon title={error} style={{ margin: '0 24px 16px' }} />}
      <Table<DNSQueryLogRecord>
        rowKey="ID"
        size="middle"
        loading={busy}
        dataSource={pageData.Items || []}
        scroll={{ x: 960 }}
        pagination={{
          current: pageData.Page || page,
          pageSize: pageData.PageSize || 50,
          total: pageData.Total || 0,
          showTotal: (t) => `共 ${t} 条记录`,
          onChange: (p) => setPage(p),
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
            width: 145,
            render: (v: string) => actionTag(v),
          },
          {
            title: '查询域名',
            dataIndex: 'QName',
            render: (v: string, r) => (
              <Space size={4}>
                <Tag>{r.QType}</Tag>
                <Typography.Text code>{v}</Typography.Text>
              </Space>
            ),
          },
          {
            title: '解析结果',
            dataIndex: 'Answer',
            width: 180,
            render: (v?: string) => (v ? <Typography.Text code>{v}</Typography.Text> : '—'),
          },
          {
            title: '用户 / 设备',
            width: 190,
            render: (_, r) =>
              r.Username ? (
                <Space orientation="vertical" size={0}>
                  <span>{r.Username}</span>
                  <Typography.Text type="secondary">
                    {r.DeviceName || r.SrcTunnelIP}
                  </Typography.Text>
                </Space>
              ) : (
                <Typography.Text code>{r.SrcTunnelIP}</Typography.Text>
              ),
          },
          {
            title: '命中次数',
            dataIndex: 'Hits',
            width: 95,
          },
        ]}
      />
    </Card>
  )
}
