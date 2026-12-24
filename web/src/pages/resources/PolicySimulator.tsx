import { useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd'
import type { AdminState, PortRule, SimulationRequest, SimulationResult } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'
import { subjectLabels, subjectOptions } from '@/pages/resources/resourceOptions'

const formatPort = (r: PortRule) =>
  r.From === r.To ? `${r.Protocol}:${r.From}` : `${r.Protocol}:${r.From}-${r.To}`

export function PolicySimulator({ data }: { data?: AdminState['Data'] }) {
  const { me, request } = useSession()
  const [form] = Form.useForm<SimulationRequest>()
  const protocol = Form.useWatch<SimulationRequest['Protocol']>('Protocol', form) || ''
  const [result, setResult] = useState<SimulationResult>()
  const { act, busy, error } = useAction()

  const userOptions = subjectOptions(data).user

  const run = (values: SimulationRequest) =>
    void act(async () => {
      let atISO: string | undefined
      if (values.At) {
        const parsed = new Date(values.At)
        if (Number.isNaN(parsed.getTime())) throw new Error('模拟时间格式无效')
        atISO = parsed.toISOString()
      }
      const payload: SimulationRequest = {
        UserID: values.UserID,
        TargetIP: values.TargetIP.trim(),
        Protocol: values.Protocol || '',
        Port: values.Protocol === 'tcp' || values.Protocol === 'udp' ? values.Port || 0 : 0,
        ...(atISO ? { At: atISO } : {}),
        ...(values.SourceIP?.trim() ? { SourceIP: values.SourceIP.trim() } : {}),
      }
      const next: SimulationResult = await (
        await request('policy/simulate', 'POST', payload)
      ).json()
      setResult(next)
    })

  return (
    <div className="simulator-panel">
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <Typography.Text type="secondary">
          输入目标用户、目标 IPv4 或 IPv6
          地址以及可选的协议与端口，即时模拟网关防火墙的放行结论与命中授权路径。
        </Typography.Text>
        {error && <Alert type="error" showIcon title={error} />}
        <Form
          form={form}
          layout="inline"
          initialValues={{ Protocol: '' }}
          onFinish={run}
          style={{ rowGap: 12 }}
        >
          <Form.Item name="UserID" label="目标用户" rules={required} style={{ minWidth: 220 }}>
            <Select
              showSearch={{ optionFilterProp: 'label' }}
              placeholder="选择用户"
              options={userOptions}
            />
          </Form.Item>
          <Form.Item name="TargetIP" label="目标 IP（v4/v6）" rules={required}>
            <Input placeholder="10.0.0.13 或 fd10:20::1" style={{ width: 200 }} />
          </Form.Item>
          <Form.Item name="Protocol" label="协议">
            <Select
              style={{ width: 110 }}
              options={[
                { value: '', label: '不限' },
                { value: 'tcp', label: 'TCP' },
                { value: 'udp', label: 'UDP' },
                { value: 'icmp', label: 'ICMP' },
              ]}
              onChange={(val) => {
                if (val !== 'tcp' && val !== 'udp') form.setFieldValue('Port', undefined)
              }}
            />
          </Form.Item>
          {(protocol === 'tcp' || protocol === 'udp') && (
            <Form.Item name="Port" label="端口" rules={required}>
              <InputNumber
                min={1}
                max={65535}
                precision={0}
                placeholder="5432"
                style={{ width: 110 }}
              />
            </Form.Item>
          )}
          <Form.Item name="At" label="模拟时间（可选）">
            <Input type="datetime-local" style={{ width: 200 }} />
          </Form.Item>
          <Form.Item name="SourceIP" label="来源公网 IP（可选）">
            <Input placeholder="例如 203.0.113.8" style={{ width: 160 }} />
          </Form.Item>
          <Form.Item>
            <Button type="primary" htmlType="submit" loading={busy}>
              开始模拟
            </Button>
          </Form.Item>
        </Form>

        {result && (
          <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
            <Alert
              type={result.Allowed ? (result.PortRestricted ? 'warning' : 'success') : 'error'}
              showIcon
              title={
                result.Allowed ? (result.PortRestricted ? '受限放行' : '允许访问') : '拒绝访问'
              }
              description={result.Reason}
            />

            <Card className="security-subcard" size="small" title="路径与就绪状态">
              <Descriptions size="small" column={2} bordered>
                <Descriptions.Item label="出口方式">
                  {result.RoutePath.Kind === 'direct' && <Tag color="green">公网网关直接可达</Tag>}
                  {result.RoutePath.Kind === 'site' && (
                    <Space size={4} wrap>
                      <Tag color={result.RoutePath.SiteReady ? 'blue' : 'red'}>
                        接入节点：{result.RoutePath.SiteName || result.RoutePath.SiteID}
                      </Tag>
                      {result.RoutePath.Mapped && <Tag color="purple">地址映射</Tag>}
                      {!result.RoutePath.SiteReady && <Tag color="red">节点未就绪</Tag>}
                    </Space>
                  )}
                  {result.RoutePath.Kind === 'tunnel_blocked' && (
                    <Tag color="red">隧道地址池互访禁止</Tag>
                  )}
                  {result.RoutePath.Kind === 'none' && <Tag>无命中路径</Tag>}
                </Descriptions.Item>
                <Descriptions.Item label="账号状态">
                  {result.AccountBlocked ? (
                    <Tag color="red">已停用或被目录锁定</Tag>
                  ) : (
                    <Tag color="green">正常启用</Tag>
                  )}
                  {result.UserStatus?.NeedsReview && <Tag color="orange">待人工核查</Tag>}
                </Descriptions.Item>
                <Descriptions.Item label="客户端凭证就绪">
                  <Space size={4} wrap>
                    <Tag color={result.DeviceSummary.HasOpenVPN ? 'green' : 'default'}>
                      OpenVPN：{result.DeviceSummary.HasOpenVPN ? '已签发启用' : '未签发'}
                    </Tag>
                    <Tag
                      color={
                        result.DeviceSummary.HasWireGuard
                          ? result.DeviceSummary.WireGuardRoutesCovered
                            ? 'green'
                            : 'orange'
                          : 'default'
                      }
                    >
                      WireGuard：
                      {!result.DeviceSummary.HasWireGuard
                        ? '未签发'
                        : result.DeviceSummary.WireGuardRoutesCovered
                          ? '路由已覆盖'
                          : '需重新下载配置'}
                    </Tag>
                    {result.DeviceSummary.AnyIsolated && <Tag color="red">存在已隔离设备</Tag>}
                  </Space>
                </Descriptions.Item>
                {me.User.SuperAdmin && (
                  <Descriptions.Item label="网关状态核验">
                    {result.GatewayStatusAvailable ? (
                      <Tag color="green">已同步实时隔离名单</Tag>
                    ) : (
                      <Tag color="orange">网关不可达（未含隔离信息）</Tag>
                    )}
                  </Descriptions.Item>
                )}
                {result.AllowedPorts && result.AllowedPorts.length > 0 && (
                  <Descriptions.Item label="资源允许端口" span={2}>
                    <Space size={4} wrap>
                      {result.AllowedPorts.map((r) => (
                        <Tag color="blue" key={formatPort(r)}>
                          {formatPort(r)}
                        </Tag>
                      ))}
                    </Space>
                  </Descriptions.Item>
                )}
              </Descriptions>
            </Card>

            {result.MatchedGrants.length > 0 && (
              <Card
                className="security-subcard"
                size="small"
                title={`命中的有效授权（${result.MatchedGrants.length}）`}
              >
                <Table
                  size="small"
                  pagination={false}
                  rowKey={(row) =>
                    `${row.ResourceID}:${row.SubjectKind}:${row.SubjectID}:${row.AccessPrefix}`
                  }
                  dataSource={result.MatchedGrants}
                  columns={[
                    {
                      title: '资源',
                      render: (_, g) => (
                        <Space size={4} wrap>
                          <span>{g.ResourceName}</span>
                          {g.GroupName && <Tag color="purple">组：{g.GroupName}</Tag>}
                        </Space>
                      ),
                    },
                    {
                      title: '授权来源',
                      render: (_, g) => (
                        <Space size={4} wrap>
                          <Tag>{subjectLabels[g.SubjectKind]}</Tag>
                          <span>
                            {g.DepartmentChain?.length
                              ? g.DepartmentChain.join(' / ')
                              : g.SubjectLabel}
                          </span>
                        </Space>
                      ),
                    },
                    {
                      title: '命中网段',
                      render: (_, g) => (
                        <Space orientation="vertical" size={0}>
                          <Typography.Text code>{g.AccessPrefix}</Typography.Text>
                          {g.RealPrefix && (
                            <Typography.Text type="secondary">
                              真实内网：{g.RealPrefix}
                            </Typography.Text>
                          )}
                        </Space>
                      ),
                    },
                    {
                      title: '端口规则',
                      render: (_, g) =>
                        g.Ports?.length ? (
                          <Space size={4} wrap>
                            {g.Ports.map((p) => (
                              <Tag color="blue" key={formatPort(p)}>
                                {formatPort(p)}
                              </Tag>
                            ))}
                          </Space>
                        ) : (
                          <Typography.Text type="secondary">全部协议端口</Typography.Text>
                        ),
                    },
                    {
                      title: '有效期与条件',
                      render: (_, g) => (
                        <Space orientation="vertical" size={2}>
                          <span>
                            {g.ExpiresAt ? new Date(g.ExpiresAt).toLocaleString() : '永久'}
                          </span>
                          {g.ConditionMatched === false ? (
                            <Tag color="red">条件未满足：{g.ConditionReason}</Tag>
                          ) : (
                            <Tag color="green">条件满足</Tag>
                          )}
                          {g.StepUpRequired && (
                            <Tag color={g.StepUpActive ? 'green' : 'volcano'}>
                              {g.StepUpActive ? 'Step-Up 已激活' : '缺少 Step-Up 重认证'}
                            </Tag>
                          )}
                        </Space>
                      ),
                    },
                  ]}
                />
              </Card>
            )}

            {result.Devices && result.Devices.length > 0 && (
              <Card
                className="security-subcard"
                size="small"
                title="用户凭证详情（仅超级管理员可见）"
              >
                <Table
                  size="small"
                  pagination={false}
                  rowKey="DeviceID"
                  dataSource={result.Devices}
                  columns={[
                    {
                      title: '设备名称',
                      dataIndex: 'Name',
                      render: (name: string) => name || '默认设备',
                    },
                    {
                      title: '协议',
                      render: (_, d) => (
                        <Tag>{d.Protocol === 'wireguard' ? 'WireGuard' : 'OpenVPN'}</Tag>
                      ),
                    },
                    { title: '隧道 IP', dataIndex: 'TunnelIP' },
                    {
                      title: '状态',
                      render: (_, d) => (
                        <Space size={4}>
                          <Tag color={d.Enabled ? 'green' : 'default'}>
                            {d.Enabled ? '已启用' : '未激活'}
                          </Tag>
                          {d.Isolated && <Tag color="red">已被网关隔离</Tag>}
                          {d.Protocol === 'wireguard' && !d.RoutesCovered && (
                            <Tag color="orange">配置路由未覆盖目标</Tag>
                          )}
                        </Space>
                      ),
                    },
                  ]}
                />
              </Card>
            )}
          </Space>
        )}
      </Space>
    </div>
  )
}
