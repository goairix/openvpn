import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Divider, Form, Input, InputNumber, Select, Space, Switch } from 'antd'
import type { AnomalyPolicy, FlowAuditConfig } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { useAdminData } from '@/layout/useAdminState'
import { useAction } from '@/shared/useAction'

export function FlowAnomalyTab() {
  const { request } = useSession()
  const { refresh: refreshAdmin } = useAdminData()
  const [flowForm] = Form.useForm<FlowAuditConfig>()
  const [anmForm] = Form.useForm<AnomalyPolicy>()
  const { act, busy, error } = useAction()
  const [notice, setNotice] = useState('')

  const load = useCallback(async () => {
    try {
      const [flowCfg, anmPol]: [FlowAuditConfig, AnomalyPolicy] = await Promise.all([
        request('flow-audit/config').then((r) => r.json()),
        request('anomalies/policy').then((r) => r.json()),
      ])
      flowForm.setFieldsValue(flowCfg)
      anmForm.setFieldsValue(anmPol)
    } catch {
      // Ignored on initial error.
    }
  }, [anmForm, flowForm, request])

  useEffect(() => {
    void load()
  }, [load])

  const saveFlow = (values: FlowAuditConfig) =>
    void act(async () => {
      setNotice('')
      await request('flow-audit/config', 'PUT', values)
      await load()
      await refreshAdmin().catch(() => {})
      setNotice('流量审计配置已保存并发布至网关防火墙')
    })

  const saveAnomaly = (values: AnomalyPolicy) =>
    void act(async () => {
      setNotice('')
      await request('anomalies/policy', 'PUT', values)
      await load()
      setNotice('行为异常检测与自动隔离策略已保存')
    })

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      <div className="settings-section-heading">
        <h2>连接级流量审计与行为异常检测</h2>
        <p>
          基于 Linux nftables NFLOG 仅记录 IPv4+L4 连接头（最多 64 字节，绝不捕获业务载荷），
          并结合规则引擎检测内网扫描、异地不可能旅行与非工作时段异常大流量。
        </p>
      </div>
      {error && <Alert type="error" showIcon title={error} />}
      {notice && <Alert type="success" showIcon title={notice} />}

      <Card size="small" title="NFLOG 连接级流量审计配置">
        <Form
          form={flowForm}
          layout="vertical"
          initialValues={{ Mode: 'off', RetentionDays: 30 }}
          onFinish={saveFlow}
        >
          <div className="settings-grid">
            <Form.Item
              name="Mode"
              label="采集模式"
              extra="推荐生产环境先开启「仅拒绝流量 (deny)」，需要合规留痕时再开启「全量新建连接 (all)」。"
            >
              <Select
                options={[
                  { value: 'off', label: '关闭 (off)' },
                  { value: 'deny', label: '仅记录被拒绝流量 (deny，推荐)' },
                  { value: 'all', label: '记录全部新建放行与拒绝连接 (all)' },
                ]}
              />
            </Form.Item>
            <Form.Item
              name="RetentionDays"
              label="流量日志保留天数（1–365 天）"
              extra="超出保留期的分钟聚合记录将由后台自动清理。"
            >
              <InputNumber min={1} max={365} precision={0} style={{ width: '100%' }} />
            </Form.Item>
          </div>
          <Button type="primary" htmlType="submit" loading={busy}>
            保存并发布流量审计策略
          </Button>
        </Form>
      </Card>

      <Card size="small" title="异常行为检测与自动熔断隔离">
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          title="安全边界说明"
          description="同一 (规则, 用户, 设备) 15 分钟内只告警一次防止风暴；自动隔离仅作用于用户个人设备隧道 IP，绝不会隔离专用接入节点。可在「安全与告警 → Webhook 告警」中订阅「检测到安全异常行为」事件。"
        />
        <Form
          form={anmForm}
          layout="vertical"
          initialValues={{
            Enabled: false,
            ScanDenyThreshold: 30,
            ScanWindowMinutes: 5,
            TravelWindowMinutes: 60,
            OffHoursEnabled: false,
            OffHoursTimezone: 'Asia/Shanghai',
            WorkStartHour: 8,
            WorkEndHour: 21,
            OffHoursMBThreshold: 500,
            AutoIsolateOnScan: false,
            AutoIsolateOnTravel: false,
          }}
          onFinish={saveAnomaly}
        >
          <Form.Item name="Enabled" label="启用异常行为检测引擎" valuePropName="checked">
            <Switch checkedChildren="开启" unCheckedChildren="关闭" />
          </Form.Item>
          <Divider plain>规则 1：内网横向 / 端口扫描（需开启 deny 或 all 流量审计）</Divider>
          <div className="settings-grid">
            <Form.Item name="ScanDenyThreshold" label="窗口内不同目标 IP:端口 拒绝阈值">
              <InputNumber min={5} max={10000} precision={0} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="ScanWindowMinutes" label="滑动检测窗口（分钟）">
              <InputNumber min={1} max={60} precision={0} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              name="AutoIsolateOnScan"
              label="触发扫描规则时自动隔离设备"
              valuePropName="checked"
            >
              <Switch checkedChildren="自动隔离" unCheckedChildren="仅告警" />
            </Form.Item>
          </div>

          <Divider plain>规则 2：不可能旅行（需在「离线地域 IP 库」导入 GeoIP 数据）</Divider>
          <div className="settings-grid">
            <Form.Item name="TravelWindowMinutes" label="跨国切换检测窗口（分钟）">
              <InputNumber min={5} max={1440} precision={0} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              name="AutoIsolateOnTravel"
              label="触发异地跨国接入时自动隔离最新设备"
              valuePropName="checked"
            >
              <Switch checkedChildren="自动隔离" unCheckedChildren="仅告警" />
            </Form.Item>
          </div>

          <Divider plain>规则 3：非工作时段异常大流量（仅告警，不自动隔离）</Divider>
          <div className="settings-grid">
            <Form.Item
              name="OffHoursEnabled"
              label="启用非工作时段流量告警"
              valuePropName="checked"
            >
              <Switch checkedChildren="开启" unCheckedChildren="关闭" />
            </Form.Item>
            <Form.Item name="OffHoursTimezone" label="参考时区（IANA）">
              <Input placeholder="Asia/Shanghai" />
            </Form.Item>
            <Form.Item name="WorkStartHour" label="工作开始小时（0–23）">
              <InputNumber min={0} max={23} precision={0} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="WorkEndHour" label="工作结束小时（0–23）">
              <InputNumber min={0} max={23} precision={0} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="OffHoursMBThreshold" label="单会话累计流量告警阈值（MB）">
              <InputNumber
                min={10}
                max={100000}
                precision={0}
                suffix="MB"
                style={{ width: '100%' }}
              />
            </Form.Item>
          </div>

          <Button type="primary" htmlType="submit" loading={busy}>
            保存异常检测策略
          </Button>
        </Form>
      </Card>
    </Space>
  )
}
