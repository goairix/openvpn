import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Col,
  InputNumber,
  Progress,
  Row,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import type { LinkFailoverEvent, LinkQualitySample, SLAPolicy } from '@/api/types'
import { errorMessage } from '@/api/client'
import { useSession } from '@/auth/sessionContext'

export function LinkSLATab() {
  const { request } = useSession()
  const [policy, setPolicy] = useState<SLAPolicy>({
    Enabled: false,
    ProbeIntervalSec: 10,
    RTTThresholdMs: 300,
    LossThresholdPct: 5,
    ConsecutiveFailures: 3,
    ConsecutiveHealthy: 5,
    CooldownSec: 120,
    AutoFailback: true,
    FailbackMarginPct: 20,
    RetentionDays: 7,
  })
  const [samples, setSamples] = useState<LinkQualitySample[]>([])
  const [events, setEvents] = useState<LinkFailoverEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const [polRes, qRes, evRes] = await Promise.all([
        request('sdwan/sla/policy').then((r) => r.json() as Promise<SLAPolicy>),
        request('sdwan/sla/quality?limit=100').then(
          (r) => r.json() as Promise<{ Samples?: LinkQualitySample[] }>,
        ),
        request('sdwan/sla/events?limit=50').then(
          (r) => r.json() as Promise<{ Events?: LinkFailoverEvent[] }>,
        ),
      ])
      setPolicy(polRes)
      setSamples(qRes.Samples || [])
      setEvents(evRes.Events || [])
    } catch (e) {
      setErr(errorMessage(e, '加载链路质量与智能切路配置失败'))
    } finally {
      setLoading(false)
    }
  }, [request])

  useEffect(() => {
    void load()
  }, [load])

  const savePolicy = async (next: SLAPolicy) => {
    setSaving(true)
    setErr('')
    try {
      const saved = (await request('sdwan/sla/policy', 'PUT', next).then((r) =>
        r.json(),
      )) as SLAPolicy
      setPolicy(saved)
      message.success('链路 SLA 探针与防抖切路策略已保存')
    } catch (e) {
      setErr(errorMessage(e, '保存 SLA 策略失败'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      {err && <Alert type="error" showIcon title={err} closable onClose={() => setErr('')} />}

      <Card
        loading={loading}
        title="主动链路探针与防抖切路策略（Hysteresis & Cooldown）"
        extra={
          <Space>
            <Typography.Text type="secondary">
              {policy.Enabled ? '已启用' : '已关闭'}
            </Typography.Text>
            <Switch
              checked={policy.Enabled}
              loading={saving}
              onChange={(checked) => void savePolicy({ ...policy, Enabled: checked })}
            />
          </Space>
        }
      >
        <Row gutter={[16, 12]}>
          <Col xs={12} sm={8} md={4}>
            <div style={{ marginBottom: 4 }}>
              <Typography.Text type="secondary">探测周期（秒）</Typography.Text>
            </div>
            <InputNumber
              min={5}
              max={300}
              style={{ width: '100%' }}
              value={policy.ProbeIntervalSec}
              onChange={(v) => setPolicy((p) => ({ ...p, ProbeIntervalSec: Number(v || 10) }))}
            />
          </Col>
          <Col xs={12} sm={8} md={4}>
            <div style={{ marginBottom: 4 }}>
              <Typography.Text type="secondary">高延迟阈值（ms）</Typography.Text>
            </div>
            <InputNumber
              min={20}
              max={5000}
              style={{ width: '100%' }}
              value={policy.RTTThresholdMs}
              onChange={(v) => setPolicy((p) => ({ ...p, RTTThresholdMs: Number(v || 300) }))}
            />
          </Col>
          <Col xs={12} sm={8} md={4}>
            <div style={{ marginBottom: 4 }}>
              <Typography.Text type="secondary">丢包阈值（%）</Typography.Text>
            </div>
            <InputNumber
              min={0.5}
              max={100}
              step={0.5}
              style={{ width: '100%' }}
              value={policy.LossThresholdPct}
              onChange={(v) => setPolicy((p) => ({ ...p, LossThresholdPct: Number(v || 5) }))}
            />
          </Col>
          <Col xs={12} sm={8} md={4}>
            <div style={{ marginBottom: 4 }}>
              <Typography.Text type="secondary">连续劣化次数</Typography.Text>
            </div>
            <InputNumber
              min={1}
              max={20}
              style={{ width: '100%' }}
              value={policy.ConsecutiveFailures}
              onChange={(v) => setPolicy((p) => ({ ...p, ConsecutiveFailures: Number(v || 3) }))}
            />
          </Col>
          <Col xs={12} sm={8} md={4}>
            <div style={{ marginBottom: 4 }}>
              <Typography.Text type="secondary">防抖冷却期（秒）</Typography.Text>
            </div>
            <InputNumber
              min={10}
              max={3600}
              style={{ width: '100%' }}
              value={policy.CooldownSec}
              onChange={(v) => setPolicy((p) => ({ ...p, CooldownSec: Number(v || 120) }))}
            />
          </Col>
          <Col xs={12} sm={8} md={4}>
            <div style={{ marginBottom: 4 }}>
              <Typography.Text type="secondary">回切延迟裕量（%）</Typography.Text>
            </div>
            <InputNumber
              min={0}
              max={80}
              style={{ width: '100%' }}
              value={policy.FailbackMarginPct}
              onChange={(v) => setPolicy((p) => ({ ...p, FailbackMarginPct: Number(v ?? 20) }))}
            />
          </Col>
        </Row>

        <div
          style={{
            marginTop: 16,
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: 12,
          }}
        >
          <Space>
            <span>主链路稳定恢复后自动回切</span>
            <Switch
              checked={policy.AutoFailback}
              onChange={(v) => setPolicy((p) => ({ ...p, AutoFailback: v }))}
            />
          </Space>
          <Button type="primary" loading={saving} onClick={() => void savePolicy(policy)}>
            保存 SLA 策略
          </Button>
        </div>
      </Card>

      <Card
        title="实时链路质量监测"
        extra={
          <Button size="small" onClick={() => void load()}>
            刷新采样
          </Button>
        }
      >
        <Table<LinkQualitySample>
          rowKey="ID"
          loading={loading}
          dataSource={samples}
          pagination={{ pageSize: 10 }}
          columns={[
            {
              title: '采样时间',
              dataIndex: 'SampledAt',
              render: (v: string) => new Date(v).toLocaleString(),
            },
            { title: '源网关', dataIndex: 'GatewayID' },
            {
              title: '探测目标',
              render: (_, s) => (
                <Space>
                  <Tag>{s.TargetKind}</Tag>
                  <code>{s.TargetID}</code>
                </Space>
              ),
            },
            {
              title: 'RTT 延迟',
              render: (_, s) => (
                <Space>
                  <span style={{ minWidth: 52, display: 'inline-block' }}>{s.RTTMs}ms</span>
                  <Progress
                    percent={Math.min(
                      100,
                      Math.round((s.RTTMs / Math.max(policy.RTTThresholdMs, 100)) * 100),
                    )}
                    showInfo={false}
                    size="small"
                    style={{ width: 90 }}
                    status={s.Status === 'degraded' || s.Status === 'down' ? 'exception' : 'normal'}
                  />
                </Space>
              ),
            },
            { title: '抖动', dataIndex: 'JitterMs', render: (v: number) => `${v}ms` },
            { title: '丢包率', dataIndex: 'LossPct', render: (v: number) => `${v}%` },
            {
              title: '状态',
              dataIndex: 'Status',
              render: (v: string) => (
                <Tag color={v === 'healthy' ? 'success' : v === 'degraded' ? 'warning' : 'error'}>
                  {v}
                </Tag>
              ),
            },
          ]}
        />
      </Card>

      <Card title="智能切路与回切审计事件">
        <Table<LinkFailoverEvent>
          rowKey="ID"
          loading={loading}
          dataSource={events}
          pagination={{ pageSize: 10 }}
          columns={[
            {
              title: '时间',
              dataIndex: 'CreatedAt',
              render: (v: string) => new Date(v).toLocaleString(),
            },
            { title: '切路范围', dataIndex: 'Scope', render: (v: string) => <code>{v}</code> },
            {
              title: '链路切换',
              render: (_, ev) => (
                <code>
                  {ev.FromID} → {ev.ToID}
                </code>
              ),
            },
            {
              title: '类型',
              dataIndex: 'Kind',
              render: (v: string) => (
                <Tag color={v === 'failover' ? 'warning' : v === 'failback' ? 'success' : 'blue'}>
                  {v}
                </Tag>
              ),
            },
            { title: '原因', dataIndex: 'Reason' },
            { title: '触发方', dataIndex: 'Actor' },
          ]}
        />
      </Card>
    </Space>
  )
}
