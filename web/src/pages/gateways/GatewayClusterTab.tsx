import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd'
import type {
  ClusterOverview,
  GatewayBundle,
  GatewayGroup,
  GatewayNode,
  GatewayProbeResult,
  GatewayPublishState,
} from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { useAdminData } from '@/layout/useAdminState'
import { useAction } from '@/shared/useAction'
import { required } from '@/shared/formRules'

const statusColor: Record<string, string> = {
  online: 'green',
  applied: 'green',
  degraded: 'orange',
  pending: 'blue',
  isolated: 'magenta',
  offline: 'red',
  failed: 'red',
  unavailable: 'red',
}

export function GatewayClusterTab({ refreshKey = 0 }: { refreshKey?: number }) {
  const { request } = useSession()
  const { refresh: refreshAdmin } = useAdminData()
  const { act, busy, error, clear } = useAction()
  const [loading, setLoading] = useState(false)
  const [notice, setNotice] = useState('')
  const [overview, setOverview] = useState<ClusterOverview>()
  const [groupDraft, setGroupDraft] = useState<Partial<GatewayGroup>>()
  const [gwDraft, setGwDraft] = useState<Partial<GatewayNode>>()
  const [bundle, setBundle] = useState<GatewayBundle>()
  const [groupForm] = Form.useForm<GatewayGroup>()
  const [gwForm] = Form.useForm<GatewayNode>()

  const fetchOverview = useCallback(async () => {
    setLoading(true)
    try {
      const res: ClusterOverview = await (await request('gateways')).json()
      setOverview(res)
    } finally {
      setLoading(false)
    }
  }, [request])

  const load = useCallback(() => void act(fetchOverview), [act, fetchOverview])

  useEffect(() => {
    load()
  }, [load, refreshKey])

  useEffect(() => {
    if (groupDraft) {
      groupForm.resetFields()
      groupForm.setFieldsValue(groupDraft as GatewayGroup)
    }
  }, [groupDraft, groupForm])

  useEffect(() => {
    if (gwDraft) {
      gwForm.resetFields()
      gwForm.setFieldsValue(gwDraft as GatewayNode)
    }
  }, [gwDraft, gwForm])

  const publishByID = (overview?.PublishStates || []).reduce<Record<string, GatewayPublishState>>(
    (acc, st) => {
      acc[st.GatewayID] = st
      return acc
    },
    {},
  )

  const openGroup = (g?: GatewayGroup) => {
    clear()
    const d: Partial<GatewayGroup> = g || {
      ID: '',
      Name: '',
      Region: '',
      Mode: 'active_standby',
      Description: '',
    }
    setGroupDraft(d)
  }

  const saveGroup = (values: GatewayGroup) =>
    void act(async () => {
      const path = groupDraft?.ID
        ? 'gateway-groups/' + encodeURIComponent(groupDraft.ID)
        : 'gateway-groups'
      await request(path, groupDraft?.ID ? 'PUT' : 'POST', values)
      setGroupDraft(undefined)
      setNotice('网关组已保存')
      await fetchOverview()
      await refreshAdmin().catch(() => {})
    })

  const openGateway = (gw?: GatewayNode) => {
    clear()
    const d: Partial<GatewayNode> = gw || {
      ID: '',
      GroupID: 'default',
      Name: '',
      Transport: 'mtls',
      Endpoint: 'https://',
      PublicHost: '',
      Role: 'standby',
      Priority: 100,
      Enabled: true,
    }
    setGwDraft(d)
  }

  const saveGateway = (values: GatewayNode) =>
    void act(async () => {
      const path = gwDraft?.ID ? 'gateways/' + encodeURIComponent(gwDraft.ID) : 'gateways'
      await request(path, gwDraft?.ID ? 'PUT' : 'POST', values)
      setGwDraft(undefined)
      setNotice('网关节点已保存')
      await fetchOverview()
      await refreshAdmin().catch(() => {})
    })

  const issueBundle = (gwID: string) =>
    void act(async () => {
      setNotice('')
      const res: GatewayBundle = await (
        await request('gateways/' + encodeURIComponent(gwID) + '/bundle', 'POST', {})
      ).json()
      setBundle(res)
      await fetchOverview()
    })

  const testGateway = (gwID: string) =>
    void act(async () => {
      setNotice('')
      const res: GatewayProbeResult = await (
        await request('gateways/' + encodeURIComponent(gwID) + '/test', 'POST', {})
      ).json()
      setNotice(
        res.Reachable
          ? `网关 ${gwID} 连通正常（延迟 ${res.LatencyMs} ms，策略版本 v${res.Version}，隔离数 ${res.Isolated}）`
          : `网关 ${gwID} 探测失败：${res.Error || '无法连接'}`,
      )
      await fetchOverview()
    })

  const retryPublish = (gwID: string) =>
    void act(async () => {
      setNotice('')
      const res: { State: string; AppliedVersion: number; Error?: string } = await (
        await request('gateways/' + encodeURIComponent(gwID) + '/publish', 'POST', {})
      ).json()
      setNotice(
        res.State === 'applied'
          ? `网关 ${gwID} 策略发布成功（已确认 v${res.AppliedVersion}）`
          : `网关 ${gwID} 发布状态：${res.State}${res.Error ? ' — ' + res.Error : ''}`,
      )
      await fetchOverview()
      await refreshAdmin().catch(() => {})
    })

  return (
    <div className="page-stack">
      <Alert
        type="info"
        showIcon
        title="什么是网关集群？"
        description="网关集群用于通过当前单一管理后台，统一管控多台拥有公网 IP 的 openvpn-gateway 服务器（如多地域就近接入、双机高可用或多云 VPC 直连；远端机器无需装后台和数据库）。单台服务器部署默认已启用本机 unix 网关，无需额外配置；若需接入无公网 IP 的家庭/机房内网，请使用「接入节点」。"
      />
      {error && <Alert type="error" showIcon title={error} />}
      {notice && (
        <Alert type="info" showIcon closable onClose={() => setNotice('')} title={notice} />
      )}
      {overview && !overview.EncryptionConfigured && (
        <Alert
          type="warning"
          showIcon
          title="未配置静态加密主密钥（-encryption-key-file），无法初始化远程网关管理平面 mTLS CA 证书。"
        />
      )}

      <Card
        className="table-card"
        title="网关组（多地域 / 主备分组）"
        extra={
          <Button type="primary" onClick={() => openGroup()}>
            新建网关组
          </Button>
        }
      >
        <Table<GatewayGroup>
          size="middle"
          rowKey="ID"
          loading={loading}
          pagination={false}
          scroll={{ x: 'max-content' }}
          dataSource={overview?.Groups || []}
          columns={[
            {
              title: 'ID / 名称',
              render: (_, g) => (
                <div>
                  <strong>{g.Name}</strong> <Typography.Text code>{g.ID}</Typography.Text>
                </div>
              ),
            },
            { title: '区域标识', dataIndex: 'Region', render: (v: string) => v || '—' },
            {
              title: '模式',
              dataIndex: 'Mode',
              render: (v: string) => (
                <Tag color="blue">
                  {v === 'active_active' ? '多活 (Active-Active)' : '主备 (Active-Standby)'}
                </Tag>
              ),
            },
            { title: '说明', dataIndex: 'Description', render: (v: string) => v || '—' },
            {
              title: '操作',
              width: 150,
              render: (_, g) => (
                <Space size={4}>
                  <Button type="link" size="small" onClick={() => openGroup(g)}>
                    编辑
                  </Button>
                  {g.ID !== 'default' && (
                    <Popconfirm
                      title="删除此网关组？"
                      onConfirm={() =>
                        void act(async () => {
                          await request('gateway-groups/' + encodeURIComponent(g.ID), 'DELETE')
                          setNotice('网关组已删除')
                          await fetchOverview()
                          await refreshAdmin().catch(() => {})
                        })
                      }
                    >
                      <Button type="link" size="small" danger>
                        删除
                      </Button>
                    </Popconfirm>
                  )}
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Card
        className="table-card"
        title="已注册 VPN 网关节点（本机 Unix Socket & 远程 TLS 1.3 mTLS）"
        extra={
          <Space>
            <Button onClick={load} loading={busy}>
              刷新
            </Button>
            <Button type="primary" onClick={() => openGateway()}>
              注册远程网关
            </Button>
          </Space>
        }
      >
        <Table<GatewayNode>
          size="middle"
          rowKey="ID"
          loading={loading}
          pagination={false}
          scroll={{ x: 'max-content' }}
          dataSource={overview?.Gateways || []}
          columns={[
            {
              title: '网关节点',
              render: (_, gw) => (
                <div>
                  <strong>{gw.Name}</strong> <Typography.Text code>{gw.ID}</Typography.Text>
                  <div>
                    <Tag>{gw.GroupID}</Tag>
                    <Tag color={gw.Role === 'primary' ? 'geekblue' : 'cyan'}>
                      {gw.Role === 'primary' ? '主节点' : '备节点'} (P{gw.Priority})
                    </Tag>
                    {!gw.Enabled && <Tag>已停用</Tag>}
                  </div>
                </div>
              ),
            },
            {
              title: '管理通道 / 公网入口',
              render: (_, gw) => (
                <div>
                  <Tag color={gw.Transport === 'mtls' ? 'purple' : 'default'}>
                    {gw.Transport === 'mtls' ? 'mTLS HTTPS' : 'Unix Socket'}
                  </Tag>
                  <Typography.Text code>{gw.Endpoint}</Typography.Text>
                  {gw.PublicHost && (
                    <div>
                      <Typography.Text type="secondary">
                        客户端入口：{gw.PublicHost}
                      </Typography.Text>
                    </div>
                  )}
                </div>
              ),
            },
            {
              title: '节点状态 / 策略版本',
              render: (_, gw) => {
                const st = publishByID[gw.ID]
                return (
                  <Space orientation="vertical" size={2}>
                    <Tag color={statusColor[gw.Status] || 'default'}>{gw.Status}</Tag>
                    {st && (
                      <Typography.Text type="secondary">
                        策略 v{st.AppliedVersion}/{st.DesiredVersion} ({st.State}
                        {st.IsolatedCount > 0 ? `，隔离 ${st.IsolatedCount}` : ''})
                      </Typography.Text>
                    )}
                    {gw.CertExpiresAt && (
                      <Typography.Text type="secondary">
                        证书到期：{new Date(gw.CertExpiresAt).toLocaleDateString()}
                      </Typography.Text>
                    )}
                  </Space>
                )
              },
            },
            {
              title: '操作',
              width: 280,
              render: (_, gw) => (
                <Space size={2} wrap>
                  <Button
                    type="link"
                    size="small"
                    onClick={() => testGateway(gw.ID)}
                    disabled={busy}
                  >
                    探测
                  </Button>
                  <Button
                    type="link"
                    size="small"
                    onClick={() => retryPublish(gw.ID)}
                    disabled={busy}
                  >
                    重发策略
                  </Button>
                  {gw.Transport === 'mtls' && (
                    <Button
                      type="link"
                      size="small"
                      disabled={busy || !overview?.EncryptionConfigured}
                      onClick={() => issueBundle(gw.ID)}
                    >
                      签发 mTLS 证书
                    </Button>
                  )}
                  <Button type="link" size="small" onClick={() => openGateway(gw)}>
                    编辑
                  </Button>
                  {gw.ID !== 'default' && (
                    <Popconfirm
                      title="删除此远程网关？"
                      onConfirm={() =>
                        void act(async () => {
                          await request('gateways/' + encodeURIComponent(gw.ID), 'DELETE')
                          setNotice('远程网关已删除')
                          await fetchOverview()
                          await refreshAdmin().catch(() => {})
                        })
                      }
                    >
                      <Button type="link" size="small" danger>
                        删除
                      </Button>
                    </Popconfirm>
                  )}
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        open={Boolean(groupDraft)}
        title={groupDraft?.ID ? '编辑网关组' : '新建网关组'}
        okText="保存"
        cancelText="取消"
        onCancel={() => setGroupDraft(undefined)}
        onOk={groupForm.submit}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={groupForm} layout="vertical" onFinish={saveGroup}>
          <Form.Item name="Name" label="网关组名称" rules={required}>
            <Input placeholder="例如：华东高可用组" />
          </Form.Item>
          <Form.Item name="Region" label="区域标识（可选）">
            <Input placeholder="例如：ap-east / cn-shanghai" />
          </Form.Item>
          <Form.Item name="Mode" label="运行模式">
            <Select
              options={[
                { value: 'active_standby', label: '主备高可用 (Active-Standby)' },
                { value: 'active_active', label: '多活分流 (Active-Active)' },
              ]}
            />
          </Form.Item>
          <Form.Item name="Description" label="说明">
            <Input maxLength={256} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={Boolean(gwDraft)}
        title={gwDraft?.ID ? '编辑网关节点' : '注册远程 mTLS 网关节点'}
        okText="保存"
        cancelText="取消"
        onCancel={() => setGwDraft(undefined)}
        onOk={gwForm.submit}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={gwForm} layout="vertical" onFinish={saveGateway}>
          <Form.Item name="Name" label="节点名称" rules={required}>
            <Input placeholder="例如：华东备网关 #2" />
          </Form.Item>
          <Form.Item name="GroupID" label="所属网关组" rules={required}>
            <Select
              options={(overview?.Groups || []).map((g) => ({
                value: g.ID,
                label: `${g.Name} (${g.ID})`,
              }))}
            />
          </Form.Item>
          <Form.Item name="Transport" label="管理通道">
            <Select
              disabled={gwDraft?.ID === 'default'}
              options={[
                { value: 'mtls', label: '远程 TLS 1.3 mTLS HTTPS' },
                { value: 'unix_socket', label: '本机 Unix Socket' },
              ]}
            />
          </Form.Item>
          <Form.Item
            name="Endpoint"
            label="管理端点地址"
            rules={required}
            extra="远程网关填写 https://IP_OR_HOST:9443，本机网关填写 Unix Socket 路径。"
          >
            <Input placeholder="https://10.0.0.20:9443" />
          </Form.Item>
          <Form.Item name="PublicHost" label="VPN 客户端连接域名/IP（可选）">
            <Input placeholder="backup-vpn.example.com" />
          </Form.Item>
          <Form.Item name="Role" label="节点角色">
            <Select
              options={[
                { value: 'primary', label: '主节点 (primary)' },
                { value: 'standby', label: '备节点 (standby)' },
              ]}
            />
          </Form.Item>
          <Form.Item name="Priority" label="优先级（1–1000，越小越优先）">
            <InputNumber min={1} max={1000} precision={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="Enabled" label="启用节点" valuePropName="checked">
            <Switch disabled={gwDraft?.ID === 'default'} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={Boolean(bundle)}
        width={720}
        title="一次性远程网关 mTLS 证书包（私钥仅展示一次）"
        footer={
          <Button type="primary" onClick={() => setBundle(undefined)}>
            我已妥善保存，关闭窗口
          </Button>
        }
        onCancel={() => setBundle(undefined)}
      >
        {bundle && (
          <Space orientation="vertical" style={{ width: '100%' }}>
            <Alert
              type="warning"
              showIcon
              title="安全提示：服务端私钥不会保存在数据库中，关闭本窗口后如需重新获取只能重新签发轮换证书。"
            />
            <Typography.Paragraph copyable={{ text: bundle.CACertPEM }}>
              <strong>1. 管理平面 CA 证书（保存为 /etc/openvpn-gateway/mtls-ca.crt，0600）</strong>
            </Typography.Paragraph>
            <Input.TextArea readOnly rows={4} value={bundle.CACertPEM} />
            <Typography.Paragraph copyable={{ text: bundle.ServerCertPEM }}>
              <strong>
                2. 网关服务端证书（保存为 /etc/openvpn-gateway/mtls-server.crt，0600）
              </strong>
            </Typography.Paragraph>
            <Input.TextArea readOnly rows={4} value={bundle.ServerCertPEM} />
            <Typography.Paragraph copyable={{ text: bundle.ServerKeyPEM }}>
              <strong>
                3. 网关服务端私钥（保存为 /etc/openvpn-gateway/mtls-server.key，0600）
              </strong>
            </Typography.Paragraph>
            <Input.TextArea readOnly rows={4} value={bundle.ServerKeyPEM} />
            <Alert
              type="info"
              title="远程网关启动命令示例"
              description={
                <Typography.Text code copyable>
                  {`openvpn-gateway serve --mtls-listen 0.0.0.0:9443 --mtls-ca /etc/openvpn-gateway/mtls-ca.crt --mtls-cert /etc/openvpn-gateway/mtls-server.crt --mtls-key /etc/openvpn-gateway/mtls-server.key --mtls-client-cn ${bundle.AllowedClientCN} tun-vpn /run/openvpn-management/gateway.sock /var/lib/openvpn-management <PUBLIC_HOST>`}
                </Typography.Text>
              }
            />
          </Space>
        )}
      </Modal>
    </div>
  )
}
