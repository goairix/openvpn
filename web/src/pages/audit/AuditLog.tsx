import type { AuditEvent } from '@/api/types'
import { useState } from 'react'
import { Button, Card, Descriptions, Drawer, Empty, Input, Table, Tag } from 'antd'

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
  onSearchChange,
  onPageChange,
}: {
  events: AuditEvent[]
  total: number
  page: number
  pageSize: number
  loading: boolean
  search: string
  onSearchChange: (value: string) => void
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
          <Input.Search
            aria-label="搜索操作者、操作或对象"
            placeholder="搜索操作者、操作或对象"
            allowClear
            value={search}
            onChange={(event) => onSearchChange(event.target.value)}
          />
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
