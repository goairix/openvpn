import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Col,
  Empty,
  Input,
  InputNumber,
  Row,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import type { MeshBackboneConfig, MeshTopologyLink, MeshTopologyView } from '@/api/types'
import { errorMessage } from '@/api/client'
import { useSession } from '@/auth/sessionContext'

export function MeshBackboneTab({ onChanged }: { onChanged?: () => void }) {
  const { request } = useSession()
  const [cfg, setCfg] = useState<MeshBackboneConfig>({
    Enabled: false,
    CIDRV4: '100.127.0.0/16',
    CIDRV6: 'fd00:b0::/48',
    ListenPort: 51821,
    MTU: 1420,
  })
  const [topo, setTopo] = useState<MeshTopologyView | null>(null)
  const [selectedLinkId, setSelectedLinkId] = useState('')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const view = (await request('sdwan/topology').then((r) => r.json())) as MeshTopologyView
      setTopo(view)
      setCfg(view.Config)
      if (view.Links?.length) {
        setSelectedLinkId((prev) => prev || view.Links[0].ID)
      }
    } catch (e) {
      setErr(errorMessage(e, '加载多网关骨干网拓扑失败'))
    } finally {
      setLoading(false)
    }
  }, [request])

  useEffect(() => {
    void load()
  }, [load])

  const saveMesh = async (next: MeshBackboneConfig) => {
    setSaving(true)
    setErr('')
    try {
      await request('sdwan/mesh', 'PUT', next)
      setCfg(next)
      message.success('多网关 wg-mesh 骨干配置已保存并发布')
      await load()
      onChanged?.()
    } catch (e) {
      setErr(errorMessage(e, '保存骨干网配置失败'))
    } finally {
      setSaving(false)
    }
  }

  const layoutNodes = useMemo(() => {
    const nodes = topo?.Nodes || []
    const cx = 340
    const cy = 125
    const rx = 220
    const ry = 82
    return nodes.map((n, i) => {
      const angle = nodes.length === 1 ? 0 : (i / nodes.length) * Math.PI * 2 - Math.PI / 2
      return {
        ...n,
        x: nodes.length === 1 ? cx : Math.round(cx + Math.cos(angle) * rx),
        y: nodes.length === 1 ? cy : Math.round(cy + Math.sin(angle) * ry),
      }
    })
  }, [topo?.Nodes])

  const nodePos = useMemo(
    () => Object.fromEntries(layoutNodes.map((n) => [n.GatewayID, n])),
    [layoutNodes],
  )

  const selectedLink: MeshTopologyLink | undefined = useMemo(
    () => topo?.Links.find((l) => l.ID === selectedLinkId) || topo?.Links[0],
    [selectedLinkId, topo?.Links],
  )

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      {err && <Alert type="error" showIcon title={err} closable onClose={() => setErr('')} />}

      <Card
        loading={loading}
        title="多网关加密骨干网（wg-mesh）"
        extra={
          <Space>
            <Typography.Text type="secondary">{cfg.Enabled ? '已启用' : '已停用'}</Typography.Text>
            <Switch
              checked={cfg.Enabled}
              loading={saving}
              onChange={(checked) => void saveMesh({ ...cfg, Enabled: checked })}
            />
          </Space>
        }
      >
        <Typography.Paragraph type="secondary" style={{ marginBottom: 16 }}>
          在已注册的多台 <code>openvpn-gateway</code> 之间自动建立独立 <code>wg-mesh</code>{' '}
          全互联加密骨干隧道（私钥仅存网关本地
          0600），支撑跨地域多出口转发与跨网关站点互联，同时保持 <code>nftables</code>{' '}
          默认拒绝横向隔离。
        </Typography.Paragraph>

        <Row gutter={[16, 12]} align="bottom">
          <Col xs={24} sm={8} md={6}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">骨干 IPv4 网段</Typography.Text>
            </div>
            <Input
              value={cfg.CIDRV4}
              onChange={(e) => setCfg((p) => ({ ...p, CIDRV4: e.target.value }))}
              placeholder="100.127.0.0/16"
            />
          </Col>
          <Col xs={24} sm={8} md={6}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">骨干 IPv6 网段（可选）</Typography.Text>
            </div>
            <Input
              value={cfg.CIDRV6 || ''}
              onChange={(e) => setCfg((p) => ({ ...p, CIDRV6: e.target.value }))}
              placeholder="fd00:b0::/48"
            />
          </Col>
          <Col xs={12} sm={4} md={4}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">UDP 端口</Typography.Text>
            </div>
            <InputNumber
              min={1024}
              max={65535}
              style={{ width: '100%' }}
              value={cfg.ListenPort}
              onChange={(v) => setCfg((p) => ({ ...p, ListenPort: Number(v || 51821) }))}
            />
          </Col>
          <Col xs={12} sm={4} md={4}>
            <div style={{ marginBottom: 6 }}>
              <Typography.Text type="secondary">MTU</Typography.Text>
            </div>
            <InputNumber
              min={1280}
              max={9000}
              style={{ width: '100%' }}
              value={cfg.MTU}
              onChange={(v) => setCfg((p) => ({ ...p, MTU: Number(v || 1420) }))}
            />
          </Col>
          <Col xs={24} md={4} style={{ textAlign: 'right' }}>
            <Button type="primary" loading={saving} onClick={() => void saveMesh(cfg)}>
              保存并发布
            </Button>
          </Col>
        </Row>
      </Card>

      <Row gutter={[16, 16]}>
        <Col xs={24} lg={15}>
          <Card title="骨干互联拓扑（点击连线查看链路指标）">
            {layoutNodes.length === 0 ? (
              <Empty description="暂无已启用网关节点" />
            ) : (
              <div style={{ width: '100%', overflowX: 'auto' }}>
                <svg viewBox="0 0 680 250" style={{ width: '100%', minWidth: 460, height: 'auto' }}>
                  {(topo?.Links || []).map((l) => {
                    const a = nodePos[l.FromID]
                    const b = nodePos[l.ToID]
                    if (!a || !b) return null
                    const isSel = selectedLink?.ID === l.ID
                    const stroke =
                      l.Status === 'degraded' || l.Status === 'down'
                        ? '#ef4444'
                        : isSel
                          ? '#3268e7'
                          : '#10b981'
                    const mx = (a.x + b.x) / 2
                    const my = (a.y + b.y) / 2
                    return (
                      <g
                        key={l.ID}
                        style={{ cursor: 'pointer' }}
                        onClick={() => setSelectedLinkId(l.ID)}
                      >
                        <line
                          x1={a.x}
                          y1={a.y}
                          x2={b.x}
                          y2={b.y}
                          stroke={stroke}
                          strokeWidth={isSel ? 3.5 : 2}
                          strokeDasharray={l.Reachable ? undefined : '6 4'}
                        />
                        <rect
                          x={mx - 34}
                          y={my - 11}
                          width={68}
                          height={22}
                          rx={11}
                          fill="#ffffff"
                          stroke={stroke}
                          strokeWidth={1}
                        />
                        <text x={mx} y={my + 4} textAnchor="middle" fontSize={12} fill="#263449">
                          {l.RTTMs > 0 ? `${l.RTTMs}ms` : l.Status}
                        </text>
                      </g>
                    )
                  })}
                  {layoutNodes.map((n) => (
                    <g key={n.GatewayID} transform={`translate(${n.x}, ${n.y})`}>
                      <rect
                        x={-68}
                        y={-26}
                        width={136}
                        height={52}
                        rx={8}
                        fill="#ffffff"
                        stroke="#d9e0ea"
                        strokeWidth={1.5}
                      />
                      <circle
                        cx={-52}
                        cy={-8}
                        r={4}
                        fill={n.Status === 'online' ? '#10b981' : '#94a3b8'}
                      />
                      <text x={-42} y={-4} fontSize={12} fontWeight={600} fill="#263449">
                        {n.Name.slice(0, 10)}
                      </text>
                      <text x={-52} y={14} fontSize={12} fill="#64748b">
                        {n.MeshIP}
                      </text>
                    </g>
                  ))}
                </svg>
              </div>
            )}
          </Card>
        </Col>

        <Col xs={24} lg={9}>
          <Card title="骨干节点与选中链路详情">
            {selectedLink ? (
              <Space
                orientation="vertical"
                size="small"
                style={{ width: '100%', marginBottom: 12 }}
              >
                <div>
                  <strong>
                    {selectedLink.FromID} ↔ {selectedLink.ToID}
                  </strong>{' '}
                  <Tag color={selectedLink.Reachable ? 'success' : 'warning'}>
                    {selectedLink.Status}
                  </Tag>
                </div>
                <Typography.Text type="secondary">
                  RTT: {selectedLink.RTTMs}ms · 抖动: {selectedLink.JitterMs}ms · 丢包:{' '}
                  {selectedLink.LossPct}%
                </Typography.Text>
              </Space>
            ) : (
              <Typography.Paragraph type="secondary">
                注册 2 台及以上远程 mTLS 网关后将自动呈现骨干互联链路质量。
              </Typography.Paragraph>
            )}
            <Table
              size="small"
              rowKey="GatewayID"
              dataSource={topo?.Nodes || []}
              pagination={false}
              columns={[
                { title: '网关', dataIndex: 'Name' },
                { title: '骨干 IP', dataIndex: 'MeshIP', render: (v) => <Tag>{v}</Tag> },
                {
                  title: '状态',
                  dataIndex: 'Status',
                  render: (v) => <Tag color={v === 'online' ? 'success' : 'default'}>{v}</Tag>,
                },
              ]}
            />
          </Card>
        </Col>
      </Row>
    </Space>
  )
}
