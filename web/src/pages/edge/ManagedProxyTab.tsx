import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Input,
  InputNumber,
  Row,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import type { EdgeAccessLog, ManagedProxyConfig } from '@/api/types'
import { errorMessage } from '@/api/client'
import { useSession } from '@/auth/sessionContext'

function formatBytes(n: number) {
  if (!n || n <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  let v = n
  let idx = 0
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024
    idx++
  }
  return `${v.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`
}

export function ManagedProxyTab() {
  const { request } = useSession()
  const [cfg, setCfg] = useState<ManagedProxyConfig>({
    HTTPEnabled: false,
    HTTPListenAddr: '127.0.0.1:8088',
    SOCKS5Enabled: false,
    SOCKS5ListenAddr: '127.0.0.1:1080',
    AllowPersonalToken: true,
    AllowServiceToken: true,
    MaxConnsPerUser: 64,
    IdleTimeoutSec: 300,
  })
  const [logs, setLogs] = useState<EdgeAccessLog[]>([])
  const [logActionFilter, setLogActionFilter] = useState<string>('')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState('')

  const loadLogs = useCallback(
    async (actionFilter: string) => {
      try {
        const qs = new URLSearchParams({ limit: '100' })
        if (actionFilter) qs.set('action', actionFilter)
        const res = (await request(`edge/access-logs?${qs.toString()}`).then((r) => r.json())) as {
          Logs?: EdgeAccessLog[]
        }
        setLogs(res.Logs || [])
      } catch {
        // Users with only ModuleVPN may not hold ModuleSessions/ModuleAudit for logs.
      }
    },
    [request],
  )

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const cfgRes = (await request('edge/proxy/config').then((r) =>
        r.json(),
      )) as ManagedProxyConfig
      setCfg(cfgRes)
      await loadLogs(logActionFilter)
    } catch (e) {
      setErr(errorMessage(e, '加载托管代理配置失败'))
    } finally {
      setLoading(false)
    }
  }, [loadLogs, logActionFilter, request])

  useEffect(() => {
    void load()
  }, [load])

  const save = async () => {
    setSaving(true)
    setErr('')
    try {
      const saved = (await request('edge/proxy/config', 'PUT', cfg).then((r) =>
        r.json(),
      )) as ManagedProxyConfig
      setCfg(saved)
      message.success('托管零信任代理配置已保存并热重载')
    } catch (e) {
      setErr(errorMessage(e, '保存托管代理配置失败'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      {err && <Alert type="error" showIcon title={err} closable onClose={() => setErr('')} />}

      <Card
        loading={loading}
        title="托管零信任正向代理（HTTP CONNECT / SOCKS5）"
        extra={
          <Button type="primary" loading={saving} onClick={() => void save()}>
            保存并热重载
          </Button>
        }
      >
        <Typography.Paragraph type="secondary" style={{ marginBottom: 16 }}>
          供 CI/CD Runner、本地工具与免装 TUN 网卡场景按账号令牌使用。所有请求先执行单次 DNS
          解析与防重绑定校验，严禁借公网出口逃逸至未授权的 RFC 1918 / CGNAT / 云元数据地址。
        </Typography.Paragraph>

        <Row gutter={[16, 16]}>
          <Col xs={24} md={12}>
            <Card size="small" title="HTTP CONNECT 代理">
              <Space orientation="vertical" style={{ width: '100%' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span>启用 HTTP CONNECT</span>
                  <Switch
                    checked={cfg.HTTPEnabled}
                    onChange={(v) => setCfg((p) => ({ ...p, HTTPEnabled: v }))}
                  />
                </div>
                <Input
                  addonBefore="监听地址"
                  value={cfg.HTTPListenAddr}
                  onChange={(e) => setCfg((p) => ({ ...p, HTTPListenAddr: e.target.value }))}
                  placeholder="127.0.0.1:8088"
                />
              </Space>
            </Card>
          </Col>

          <Col xs={24} md={12}>
            <Card size="small" title="SOCKS5 代理（RFC 1928 / 1929）">
              <Space orientation="vertical" style={{ width: '100%' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span>启用 SOCKS5</span>
                  <Switch
                    checked={cfg.SOCKS5Enabled}
                    onChange={(v) => setCfg((p) => ({ ...p, SOCKS5Enabled: v }))}
                  />
                </div>
                <Input
                  addonBefore="监听地址"
                  value={cfg.SOCKS5ListenAddr}
                  onChange={(e) => setCfg((p) => ({ ...p, SOCKS5ListenAddr: e.target.value }))}
                  placeholder="127.0.0.1:1080"
                />
              </Space>
            </Card>
          </Col>
        </Row>

        <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
          <Col xs={24} md={10}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">允许鉴权令牌来源</Typography.Text>
            </div>
            <Space orientation="vertical">
              <Checkbox
                checked={cfg.AllowPersonalToken}
                onChange={(e) => setCfg((p) => ({ ...p, AllowPersonalToken: e.target.checked }))}
              >
                个人同步令牌（<code>gax_me_*</code>，支持内网资源、连接器与公网出口）
              </Checkbox>
              <Checkbox
                checked={cfg.AllowServiceToken}
                onChange={(e) => setCfg((p) => ({ ...p, AllowServiceToken: e.target.checked }))}
              >
                服务账号令牌（<code>gax_sa_*</code>，仅受控公网出口，严禁私网逃逸）
              </Checkbox>
            </Space>
          </Col>
          <Col xs={12} md={7}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">单用户最大并发连接</Typography.Text>
            </div>
            <InputNumber
              min={1}
              max={4096}
              style={{ width: '100%' }}
              value={cfg.MaxConnsPerUser}
              onChange={(v) => setCfg((p) => ({ ...p, MaxConnsPerUser: Number(v || 64) }))}
            />
          </Col>
          <Col xs={12} md={7}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">空闲断开超时（秒）</Typography.Text>
            </div>
            <InputNumber
              min={10}
              max={3600}
              style={{ width: '100%' }}
              value={cfg.IdleTimeoutSec}
              onChange={(v) => setCfg((p) => ({ ...p, IdleTimeoutSec: Number(v || 300) }))}
            />
          </Col>
        </Row>
      </Card>

      <Card
        title="边缘穿透与代理访问审计"
        extra={
          <Space>
            <Select
              size="small"
              style={{ width: 120 }}
              value={logActionFilter}
              onChange={(v) => {
                setLogActionFilter(v)
                void loadLogs(v)
              }}
              options={[
                { label: '全部裁决', value: '' },
                { label: '仅放行', value: 'allow' },
                { label: '仅拦截', value: 'deny' },
              ]}
            />
            <Button size="small" onClick={() => void loadLogs(logActionFilter)}>
              刷新
            </Button>
          </Space>
        }
      >
        <Table<EdgeAccessLog>
          rowKey="ID"
          dataSource={logs}
          pagination={{ pageSize: 15 }}
          columns={[
            {
              title: '时间',
              dataIndex: 'CreatedAt',
              width: 170,
              render: (v: string) => new Date(v).toLocaleString(),
            },
            { title: '类型', dataIndex: 'Kind', render: (v: string) => <Tag>{v}</Tag> },
            { title: '主体', dataIndex: 'Actor', render: (v: string) => v || '-' },
            { title: '协议', dataIndex: 'Protocol' },
            {
              title: '目标',
              dataIndex: 'Target',
              render: (v: string) => <Typography.Text code>{v}</Typography.Text>,
            },
            {
              title: '裁决',
              dataIndex: 'Action',
              render: (v: string) => (
                <Tag color={v === 'allow' ? 'success' : 'error'}>
                  {v === 'allow' ? '放行' : '拦截'}
                </Tag>
              ),
            },
            { title: '路径 / 原因', dataIndex: 'Reason' },
            {
              title: '流量',
              align: 'right',
              render: (_, r) => formatBytes((r.BytesIn || 0) + (r.BytesOut || 0)),
            },
          ]}
        />
      </Card>
    </Space>
  )
}
