import { useCallback, useEffect, useRef, useState } from 'react'
import { Alert, Button, Card, Input, Select, Space, Table, Tag, Typography } from 'antd'
import type { ApiRequest } from '@/api/client'
import type { SessionHistoryRecord, SessionHistoryResponse } from '@/api/types'
import { bytes } from '@/components/ui'

function formatDuration(seconds: number) {
  if (!seconds || seconds <= 0) return '< 1 秒'
  const h = Math.floor(seconds / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  const s = seconds % 60
  if (h > 0) return `${h} 小时 ${m} 分`
  if (m > 0) return `${m} 分 ${s} 秒`
  return `${s} 秒`
}

function formatDate(value?: string) {
  return value ? new Date(value).toLocaleString() : '—'
}

export function SessionHistoryPanel({ send }: { send: ApiRequest }) {
  const [protocol, setProtocol] = useState<string>('')
  const [fromInput, setFromInput] = useState('')
  const [toInput, setToInput] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const reqSeq = useRef(0)
  const abortRef = useRef<AbortController | null>(null)
  const [data, setData] = useState<SessionHistoryResponse>({
    Items: [],
    Total: 0,
    Page: 1,
    PageSize: 20,
  })

  const load = useCallback(
    async (nextPage: number, nextPageSize: number) => {
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      const seq = ++reqSeq.current
      setLoading(true)
      setError('')
      try {
        const params = new URLSearchParams()
        params.set('page', String(nextPage))
        params.set('pageSize', String(nextPageSize))
        if (protocol) params.set('protocol', protocol)
        if (fromInput) {
          const parsed = new Date(fromInput)
          if (!Number.isNaN(parsed.getTime())) params.set('from', parsed.toISOString())
        }
        if (toInput) {
          const parsed = new Date(toInput)
          if (!Number.isNaN(parsed.getTime())) {
            if (parsed.getSeconds() === 0 && parsed.getMilliseconds() === 0) {
              parsed.setSeconds(59, 999)
            }
            params.set('to', parsed.toISOString())
          }
        }
        const res = (await (
          await send(
            'sessions/history?' + params.toString(),
            'GET',
            undefined,
            undefined,
            controller.signal,
          )
        ).json()) as SessionHistoryResponse
        if (seq !== reqSeq.current) return
        setData({
          Items: res.Items || [],
          Total: res.Total || 0,
          Page: res.Page || nextPage,
          PageSize: res.PageSize || nextPageSize,
        })
      } catch (e) {
        if (seq !== reqSeq.current) return
        if (e instanceof DOMException && e.name === 'AbortError') return
        setError(e instanceof Error ? e.message : '加载连接历史失败')
      } finally {
        if (seq === reqSeq.current) setLoading(false)
      }
    },
    [fromInput, protocol, send, toInput],
  )

  useEffect(() => {
    void load(page, pageSize)
    return () => {
      abortRef.current?.abort()
    }
  }, [load, page, pageSize])

  return (
    <Card className="table-card" title="VPN 连接历史记录" extra="后台每 30 秒采样落库">
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <Typography.Text type="secondary">
          记录 OpenVPN 会话与 WireGuard
          活跃窗口的起止时间、时长与累计流量（按采样增量统计，重启不丢失；默认保留 90 天，可通过{' '}
          <Typography.Text code>-history-retention-days</Typography.Text> 调整）。
        </Typography.Text>
        <Space wrap>
          <Select
            aria-label="协议筛选"
            style={{ width: 150 }}
            value={protocol}
            onChange={(val) => {
              setProtocol(val)
              setPage(1)
            }}
            options={[
              { value: '', label: '全部协议' },
              { value: 'openvpn', label: 'OpenVPN' },
              { value: 'wireguard', label: 'WireGuard' },
            ]}
          />
          <Input
            aria-label="起始时间"
            type="datetime-local"
            style={{ width: 210 }}
            value={fromInput}
            onChange={(e) => {
              setFromInput(e.target.value)
              setPage(1)
            }}
          />
          <span>至</span>
          <Input
            aria-label="结束时间"
            type="datetime-local"
            style={{ width: 210 }}
            value={toInput}
            onChange={(e) => {
              setToInput(e.target.value)
              setPage(1)
            }}
          />
          <Button
            onClick={() => {
              setProtocol('')
              setFromInput('')
              setToInput('')
              setPage(1)
            }}
          >
            重置筛选
          </Button>
          <Button type="primary" loading={loading} onClick={() => void load(page, pageSize)}>
            刷新
          </Button>
        </Space>
        {error && <Alert type="error" showIcon title={error} />}
        <Table<SessionHistoryRecord>
          rowKey="SessionKey"
          size="small"
          loading={loading}
          scroll={{ x: 960 }}
          dataSource={data.Items}
          locale={{ emptyText: '暂无符合条件的连接历史' }}
          pagination={{
            current: page,
            pageSize,
            total: data.Total,
            showSizeChanger: true,
            pageSizeOptions: [20, 50, 100],
            showTotal: (total) => `共 ${total} 条记录`,
            onChange: (nextPage, nextSize) => {
              setPage(nextPage)
              setPageSize(nextSize)
            },
          }}
          columns={[
            {
              title: '协议',
              dataIndex: 'Protocol',
              width: 100,
              render: (p: string) => (
                <Tag color={p === 'wireguard' ? 'cyan' : 'blue'}>
                  {p === 'wireguard' ? 'WireGuard' : 'OpenVPN'}
                </Tag>
              ),
            },
            {
              title: '账号',
              dataIndex: 'Username',
              render: (u: string, rec) => u || rec.UserID || '—',
            },
            {
              title: '设备',
              dataIndex: 'DeviceName',
              render: (d: string) => d || '默认设备',
            },
            {
              title: '隧道 IPv4',
              dataIndex: 'TunnelIP',
              render: (ip: string) => <Typography.Text code>{ip || '—'}</Typography.Text>,
            },
            {
              title: '来源地址',
              dataIndex: 'RemoteAddr',
              render: (addr: string) => addr || '—',
            },
            {
              title: '连接时间',
              dataIndex: 'ConnectedAt',
              render: formatDate,
            },
            {
              title: '状态 / 结束时间',
              render: (_, rec) =>
                rec.DisconnectedAt ? (
                  formatDate(rec.DisconnectedAt)
                ) : (
                  <Tag color="processing">活跃中</Tag>
                ),
            },
            {
              title: '时长',
              dataIndex: 'DurationSeconds',
              render: formatDuration,
            },
            {
              title: '接收 / 发送',
              render: (_, rec) => `${bytes(rec.BytesRx)} / ${bytes(rec.BytesTx)}`,
            },
          ]}
        />
      </Space>
    </Card>
  )
}
