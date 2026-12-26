import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Empty,
  Input,
  Select,
  Space,
  Switch,
  Tabs,
  Tag,
  Typography,
} from 'antd'
import { errorMessage } from '@/api/client'
import { downloadFile } from '@/api/download'
import type { ServiceLogEntry, ServiceLogsResponse } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'

const defaultServices = [
  {
    ID: 'openvpn-admin',
    Name: '管理后台 (openvpn-admin)',
    Unit: 'openvpn-admin.service',
    Description: '控制面 HTTP/HTTPS API、门户、认证、目录同步与 ZTNA 代理日志',
  },
  {
    ID: 'openvpn-gateway',
    Name: '网关数据面 (openvpn-gateway)',
    Unit: 'openvpn-gateway.service',
    Description: 'nftables 防火墙策略发布、WireGuard、私有 DNS 与 WSS 隧道日志',
  },
  {
    ID: 'openvpn-managed',
    Name: 'OpenVPN 实例 (openvpn-managed)',
    Unit: 'openvpn-managed.service',
    Description: 'OpenVPN 守护进程握手、客户端连接、证书与路由日志',
  },
  {
    ID: 'strongswan',
    Name: '原生 IPsec (strongswan)',
    Unit: 'strongswan.service',
    Description: 'strongSwan charon IKEv2 协商与 XFRM 隧道日志',
  },
]

const sinceOptions = [
  { value: '15m', label: '近 15 分钟' },
  { value: '1h', label: '近 1 小时' },
  { value: '6h', label: '近 6 小时' },
  { value: '24h', label: '近 24 小时' },
  { value: '7d', label: '近 7 天' },
  { value: '', label: '不限时间' },
]

const lineOptions = [
  { value: 100, label: '100 行' },
  { value: 200, label: '200 行' },
  { value: 500, label: '500 行' },
  { value: 1000, label: '1000 行' },
]

const levelOptions = [
  { value: 'all', label: '全部级别' },
  { value: 'warn', label: '警告及以上 (WARN+)' },
  { value: 'error', label: '仅错误 (ERROR)' },
]

const sourceLabel: Record<string, { text: string; color: string }> = {
  journald: { text: 'systemd journald', color: 'green' },
  file: { text: '本地日志文件', color: 'blue' },
  memory: { text: '进程内存缓冲', color: 'gold' },
  unavailable: { text: '不可用', color: 'red' },
}

function levelBadge(level: string) {
  if (level === 'error') {
    return { text: 'ERR', bg: 'rgba(239, 68, 68, 0.22)', color: '#fca5a5' }
  }
  if (level === 'warn') {
    return { text: 'WRN', bg: 'rgba(245, 158, 11, 0.22)', color: '#fcd34d' }
  }
  return { text: 'INF', bg: 'rgba(59, 130, 246, 0.18)', color: '#93c5fd' }
}

function renderHighlighted(text: string, keyword: string) {
  const kw = keyword.trim()
  if (!kw) return text
  const lower = text.toLowerCase()
  const target = kw.toLowerCase()
  const parts: Array<string | { hit: string; key: number }> = []
  let idx = 0
  let matchIdx = lower.indexOf(target, idx)
  let seq = 0
  while (matchIdx !== -1) {
    if (matchIdx > idx) parts.push(text.slice(idx, matchIdx))
    parts.push({ hit: text.slice(matchIdx, matchIdx + kw.length), key: seq++ })
    idx = matchIdx + kw.length
    matchIdx = lower.indexOf(target, idx)
  }
  if (idx < text.length) parts.push(text.slice(idx))
  return parts.map((p) =>
    typeof p === 'string' ? (
      p
    ) : (
      <mark
        key={p.key}
        style={{
          background: '#fde047',
          color: '#111827',
          borderRadius: 2,
          padding: '0 2px',
        }}
      >
        {p.hit}
      </mark>
    ),
  )
}

export function ServiceLogsPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const [service, setService] = useState('openvpn-admin')
  const [since, setSince] = useState('1h')
  const [lines, setLines] = useState(200)
  const [level, setLevel] = useState('all')
  const [keyword, setKeyword] = useState('')
  const [autoRefresh, setAutoRefresh] = useState(false)
  const [autoScroll, setAutoScroll] = useState(true)
  const [loading, setLoading] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')
  const [data, setData] = useState<ServiceLogsResponse | null>(null)
  const abortRef = useRef<AbortController | null>(null)
  const containerRef = useRef<HTMLDivElement | null>(null)

  const buildParams = useCallback(() => {
    const params = new URLSearchParams()
    params.set('service', service)
    params.set('lines', String(lines))
    if (since) params.set('since', since)
    if (level && level !== 'all') params.set('level', level)
    if (keyword.trim()) params.set('q', keyword.trim())
    return params
  }, [keyword, level, lines, service, since])

  const load = useCallback(
    async (silent = false) => {
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      if (!silent) setLoading(true)
      setError('')
      try {
        const resp = await request(
          `service-logs?${buildParams().toString()}`,
          'GET',
          undefined,
          undefined,
          controller.signal,
        )
        const payload = (await resp.json()) as ServiceLogsResponse
        if (!controller.signal.aborted) {
          setData(payload)
        }
      } catch (failure) {
        if (controller.signal.aborted) return
        setError(errorMessage(failure, '读取服务日志失败'))
      } finally {
        if (!controller.signal.aborted && !silent) setLoading(false)
      }
    },
    [buildParams, request],
  )

  useEffect(() => {
    const timer = window.setTimeout(() => void load(), keyword ? 250 : 0)
    return () => {
      window.clearTimeout(timer)
      abortRef.current?.abort()
    }
  }, [keyword, load])

  useEffect(() => {
    if (!autoRefresh) return undefined
    const timer = window.setInterval(() => void load(true), 5000)
    return () => window.clearInterval(timer)
  }, [autoRefresh, load])

  const entries: ServiceLogEntry[] = useMemo(() => data?.Entries || [], [data?.Entries])

  useEffect(() => {
    if (!autoScroll || !containerRef.current) return
    containerRef.current.scrollTop = containerRef.current.scrollHeight
  }, [autoScroll, entries])

  const counts = useMemo(() => {
    let err = 0
    let warn = 0
    for (const e of entries) {
      if (e.Level === 'error') err++
      else if (e.Level === 'warn') warn++
    }
    return { err, warn }
  }, [entries])

  const services = data?.Services?.length ? data.Services : defaultServices
  const activeMeta = services.find((s) => s.ID === service) || services[0]
  const srcMeta = sourceLabel[data?.Source || ''] || { text: data?.Source || '—', color: 'default' }

  const handleCopy = async () => {
    const text = entries.map((e) => e.Raw || e.Message).join('\n')
    if (!text) return
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      setError('无法写入剪贴板，请直接点击下载日志')
    }
  }

  const handleDownload = async () => {
    setDownloading(true)
    setError('')
    try {
      const resp = await request(`service-logs/download?${buildParams().toString()}`, 'GET')
      await downloadFile(resp, `${service}.log`)
    } catch (failure) {
      setError(errorMessage(failure, '下载服务日志失败'))
    } finally {
      setDownloading(false)
    }
  }

  return (
    <AdminPage
      page={page}
      refresh={() => load()}
      actions={
        <Space>
          <Button onClick={() => void handleCopy()} disabled={entries.length === 0}>
            {copied ? '已复制' : '复制当前日志'}
          </Button>
          <Button loading={downloading} onClick={() => void handleDownload()}>
            下载 .log
          </Button>
        </Space>
      }
    >
      {error && <Alert type="error" showIcon title={error} />}
      <Card className="table-card">
        <Tabs
          activeKey={service}
          onChange={setService}
          items={services.map((s) => ({
            key: s.ID,
            label: s.Name,
          }))}
          style={{ padding: '0 24px' }}
        />

        <div
          className="table-toolbar"
          style={{
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 12,
            paddingTop: 4,
          }}
        >
          <Space wrap size={10}>
            <Select
              value={since}
              onChange={setSince}
              options={sinceOptions}
              style={{ width: 128 }}
              aria-label="时间范围"
            />
            <Select
              value={lines}
              onChange={setLines}
              options={lineOptions}
              style={{ width: 108 }}
              aria-label="拉取行数"
            />
            <Select
              value={level}
              onChange={setLevel}
              options={levelOptions}
              style={{ width: 168 }}
              aria-label="日志级别"
            />
            <Input
              allowClear
              placeholder="搜索关键词（忽略大小写）"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              style={{ width: 240 }}
            />
          </Space>

          <Space wrap size={14}>
            <Space size={6}>
              <Typography.Text type="secondary">5s 自动刷新</Typography.Text>
              <Switch size="small" checked={autoRefresh} onChange={setAutoRefresh} />
            </Space>
            <Space size={6}>
              <Typography.Text type="secondary">自动滚到底部</Typography.Text>
              <Switch size="small" checked={autoScroll} onChange={setAutoScroll} />
            </Space>
            <Button onClick={() => void load()} loading={loading}>
              刷新
            </Button>
          </Space>
        </div>

        <div
          style={{
            padding: '0 24px 12px',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: 8,
          }}
        >
          <Space wrap size={8}>
            <Typography.Text type="secondary">{activeMeta?.Description}</Typography.Text>
          </Space>
          <Space wrap size={6}>
            <Tag color={srcMeta.color}>{srcMeta.text}</Tag>
            <Tag>
              显示 {entries.length} / {data?.TotalLines ?? 0} 行
            </Tag>
            {counts.err > 0 && <Tag color="red">ERROR {counts.err}</Tag>}
            {counts.warn > 0 && <Tag color="orange">WARN {counts.warn}</Tag>}
            {data?.ObservedAt && (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                更新于 {new Date(data.ObservedAt).toLocaleTimeString()}
              </Typography.Text>
            )}
          </Space>
        </div>

        {data?.Note && (
          <Alert
            type={data.Available ? 'info' : 'warning'}
            showIcon
            title={data.Note}
            style={{ margin: '0 24px 14px' }}
          />
        )}

        <div style={{ padding: '0 24px 20px' }}>
          {entries.length === 0 ? (
            <div
              style={{
                border: '1px solid var(--border, #e5e7eb)',
                borderRadius: 10,
                padding: '48px 16px',
                background: '#f8fafc',
              }}
            >
              <Empty
                description={
                  loading
                    ? '正在加载日志...'
                    : data && !data.Available
                      ? '当前环境暂不可读取该服务日志'
                      : '所选时间范围与筛选条件下暂无日志记录'
                }
              />
            </div>
          ) : (
            <div
              ref={containerRef}
              style={{
                background: '#0b1120',
                color: '#e2e8f0',
                borderRadius: 10,
                padding: '12px 0',
                maxHeight: '62vh',
                overflowY: 'auto',
                overflowX: 'auto',
                fontFamily:
                  'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
                fontSize: 12.5,
                lineHeight: 1.6,
              }}
            >
              {entries.map((entry, idx) => {
                const badge = levelBadge(entry.Level)
                return (
                  <div
                    key={`${idx}-${entry.Timestamp || ''}-${entry.Raw.slice(0, 24)}`}
                    style={{
                      display: 'flex',
                      alignItems: 'flex-start',
                      gap: 10,
                      padding: '2px 14px',
                      background:
                        entry.Level === 'error'
                          ? 'rgba(239, 68, 68, 0.08)'
                          : entry.Level === 'warn'
                            ? 'rgba(245, 158, 11, 0.06)'
                            : 'transparent',
                    }}
                  >
                    <span
                      style={{
                        minWidth: 34,
                        textAlign: 'right',
                        color: '#475569',
                        userSelect: 'none',
                        flexShrink: 0,
                      }}
                    >
                      {idx + 1}
                    </span>
                    <span
                      style={{
                        display: 'inline-block',
                        minWidth: 34,
                        textAlign: 'center',
                        borderRadius: 4,
                        fontSize: 10.5,
                        fontWeight: 700,
                        background: badge.bg,
                        color: badge.color,
                        padding: '0 4px',
                        marginTop: 2,
                        flexShrink: 0,
                      }}
                    >
                      {badge.text}
                    </span>
                    {entry.Timestamp && (
                      <span
                        style={{
                          color: '#64748b',
                          whiteSpace: 'nowrap',
                          flexShrink: 0,
                        }}
                      >
                        {entry.Timestamp}
                      </span>
                    )}
                    <span
                      style={{
                        whiteSpace: 'pre-wrap',
                        wordBreak: 'break-all',
                        color:
                          entry.Level === 'error'
                            ? '#fecaca'
                            : entry.Level === 'warn'
                              ? '#fde68a'
                              : '#e2e8f0',
                      }}
                    >
                      {renderHighlighted(entry.Message || entry.Raw, keyword)}
                    </span>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </Card>
    </AdminPage>
  )
}
