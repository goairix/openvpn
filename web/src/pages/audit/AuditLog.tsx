import type { AuditEvent } from '@/api/types'
import { useState } from 'react'
import { Button, Card, Descriptions, Drawer, Empty, Input, Select, Space, Table, Tag } from 'antd'

const actionFilterOptions = [
  { value: '', label: '全部动作' },
  { value: 'grant.', label: '授权变更 (grant.*)' },
  { value: 'resource.', label: '资源变更 (resource.*)' },
  { value: 'ztna.', label: 'ZTNA 应用 (ztna.*)' },
  { value: 'local-user.', label: '本地账号 (local-user.*)' },
  { value: 'user.', label: '用户与角色 (user.*)' },
  { value: 'mfa.', label: '两步验证 (mfa.*)' },
  { value: 'webauthn.', label: '通行密钥 (webauthn.*)' },
  { value: 'oidc.', label: 'OIDC 登录 (oidc.*)' },
  { value: 'api_token.', label: 'API 令牌 (api_token.*)' },
  { value: 'directory.', label: '目录同步 (directory.*)' },
  { value: 'scim.', label: 'SCIM 供号 (scim.*)' },
  { value: 'openvpn.', label: 'OpenVPN 配置 (openvpn.*)' },
  { value: 'wireguard.', label: 'WireGuard 配置 (wireguard.*)' },
  { value: 'ipsec.', label: 'IPsec 配置 (ipsec.*)' },
  { value: 'dns_proxy.', label: '私有 DNS 代理 (dns_proxy.*)' },
  { value: 'exit_node.', label: '出口节点 (exit_node.*)' },
  { value: 'site_route.', label: '站点互联路由 (site_route.*)' },
  { value: 'alerts.', label: '告警配置 (alerts.*)' },
  { value: 'syslog.', label: 'Syslog 外发 (syslog.*)' },
  { value: 'session.', label: '会话断开 (session.*)' },
]

const outcomes: Record<string, { label: string; color?: string }> = {
  recorded: { label: '已记录' },
  requested: { label: '已记录请求', color: 'processing' },
  succeeded: { label: '已确认断开', color: 'success' },
  unconfirmed: { label: '结果未确认', color: 'warning' },
  unknown: { label: '待识别' },
}
const resultTag = (event: AuditEvent) => {
  const outcome = outcomes[event.Result || 'unknown'] || outcomes.unknown
  return <Tag color={outcome.color}>{outcome.label}</Tag>
}
const date = (at: string) => new Date(at).toLocaleString()

export function AuditLog({
  events,
  total,
  page,
  pageSize,
  loading,
  search,
  actionFilter = '',
  fromTime = '',
  toTime = '',
  onSearchChange,
  onActionFilterChange,
  onFromTimeChange,
  onToTimeChange,
  onPageChange,
}: {
  events: AuditEvent[]
  total: number
  page: number
  pageSize: number
  loading: boolean
  search: string
  actionFilter?: string
  fromTime?: string
  toTime?: string
  onSearchChange: (value: string) => void
  onActionFilterChange?: (value: string) => void
  onFromTimeChange?: (value: string) => void
  onToTimeChange?: (value: string) => void
  onPageChange: (page: number, pageSize: number) => void
}) {
  const [selected, setSelected] = useState<AuditEvent>()
  const rows = events.map((event, index) => ({
    ...event,
    key: `${page}-${index}-${event.At}-${event.Action}`,
  }))
  return (
    <>
      <Card className="table-card audit-card" title="操作记录">
        <div className="table-toolbar">
          <Space wrap style={{ width: '100%' }}>
            <Input.Search
              aria-label="搜索操作者、操作或对象"
              placeholder="搜索操作者、操作或对象"
              allowClear
              style={{ width: 240 }}
              value={search}
              onChange={(event) => onSearchChange(event.target.value)}
            />
            {onActionFilterChange && (
              <Select
                style={{ width: 200 }}
                value={actionFilter}
                options={actionFilterOptions}
                onChange={onActionFilterChange}
              />
            )}
            {onFromTimeChange && (
              <Input
                type="datetime-local"
                aria-label="起始时间"
                style={{ width: 190 }}
                value={fromTime}
                onChange={(e) => onFromTimeChange(e.target.value)}
              />
            )}
            {onFromTimeChange && onToTimeChange && <span className="muted">至</span>}
            {onToTimeChange && (
              <Input
                type="datetime-local"
                aria-label="结束时间"
                style={{ width: 190 }}
                value={toTime}
                onChange={(e) => onToTimeChange(e.target.value)}
              />
            )}
          </Space>
        </div>
        <Table
          rowKey="key"
          size="middle"
          loading={loading}
          scroll={{ x: 1080 }}
          dataSource={rows}
          pagination={{
            current: page,
            pageSize,
            total,
            showSizeChanger: true,
            showTotal: (count) => '共 ' + count + ' 条',
            onChange: onPageChange,
          }}
          locale={{
            emptyText: (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无匹配的操作记录" />
            ),
          }}
          columns={[
            { title: '时间', dataIndex: 'At', width: 180, render: date },
            {
              title: '操作者',
              width: 170,
              render: (_, event) => (
                <span className="audit-person">{event.ActorName || '用户（名称未留存）'}</span>
              ),
            },
            {
              title: '操作内容',
              width: 330,
              render: (_, event) => (
                <div className="audit-operation">
                  <strong>{event.Operation || '待识别的操作'}</strong>
                  {event.Detail && <p>{event.Detail}</p>}
                </div>
              ),
            },
            {
              title: '操作对象',
              width: 200,
              render: (_, event) => <span className="audit-person">{event.Target || '—'}</span>,
            },
            { title: '记录状态', width: 120, render: (_, event) => resultTag(event) },
            {
              title: '详情',
              width: 80,
              render: (_, event) => (
                <Button type="link" aria-label="查看记录详情" onClick={() => setSelected(event)}>
                  查看
                </Button>
              ),
            },
          ]}
        />
      </Card>
      <Drawer
        title="操作详情"
        open={Boolean(selected)}
        onClose={() => setSelected(undefined)}
        size={560}
        styles={{ wrapper: { maxWidth: '100vw' } }}
      >
        {selected && (
          <div className="audit-details">
            <Descriptions
              column={1}
              items={[
                { key: 'time', label: '时间', children: date(selected.At) },
                { key: 'actor', label: '操作者', children: selected.ActorName || '名称未留存' },
                {
                  key: 'action',
                  label: '操作内容',
                  children: selected.Operation || '待识别的操作',
                },
                { key: 'target', label: '操作对象', children: selected.Target || '—' },
                {
                  key: 'detail',
                  label: '变更说明',
                  children: selected.Detail || '原记录未包含更多变更信息',
                },
                { key: 'result', label: '记录状态', children: resultTag(selected) },
              ]}
            />
            <p className="audit-explanation">
              “已记录”表示操作已写入审计，不代表网络权限已最终生效。名称优先使用日志记录；旧记录只能匹配当前对象名称，缺失信息不会推测补全。
            </p>
            <h3>原始记录</h3>
            <p className="audit-explanation">保留内部标识，供排查问题和核对记录。</p>
            <pre className="audit-raw">
              操作者：{selected.Actor}
              {'\n'}操作：{selected.Action}
            </pre>
          </div>
        )}
      </Drawer>
    </>
  )
}
