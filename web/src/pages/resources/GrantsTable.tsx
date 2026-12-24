import { Button, Popconfirm, Space, Tag, Typography } from 'antd'
import type { AdminState, Grant } from '@/api/types'
import { GridTable } from '@/components/GridTable'
import { matchesSearch } from '@/components/SearchField'
import { subjectLabels, subjectOptions } from '@/pages/resources/resourceOptions'

function formatExpiry(expiresAt?: string) {
  if (!expiresAt) return <Tag>永久</Tag>
  const target = new Date(expiresAt)
  if (Number.isNaN(target.getTime())) return <Tag>{expiresAt}</Tag>
  const diffMs = target.getTime() - Date.now()
  if (diffMs <= 0) return <Tag color="red">已到期（待清理）</Tag>
  const hours = Math.ceil(diffMs / 3600000)
  const expiringSoon = diffMs < 24 * 3600 * 1000
  return (
    <Space size={4} wrap>
      <Tag color={expiringSoon ? 'orange' : 'blue'}>
        {hours < 24 ? `剩余约 ${hours} 小时` : `剩余约 ${Math.ceil(hours / 24)} 天`}
      </Tag>
      <Typography.Text type="secondary">{target.toLocaleString()}</Typography.Text>
    </Space>
  )
}

export function GrantsTable({
  data,
  search,
  busy,
  revoke,
}: {
  data?: AdminState['Data']
  search: string
  busy: boolean
  revoke: (grant: Grant) => Promise<void>
}) {
  const subjects = subjectOptions(data)
  const rows = (data?.Grants || []).flatMap((grant) => {
    const subject =
      subjects[grant.Kind].find((item) => item.value === grant.SubjectID)?.label || grant.SubjectID
    const isGroup = grant.TargetKind === 'group'
    const targetName = isGroup
      ? data?.ResourceGroups?.[grant.ResourceID]?.Name || grant.ResourceID
      : data?.ResourceNames?.[grant.ResourceID] || grant.ResourceID
    if (!matchesSearch(search, subject, targetName)) return []
    return [
      {
        id:
          grant.Kind +
          ':' +
          grant.SubjectID +
          ':' +
          (grant.TargetKind || 'resource') +
          ':' +
          grant.ResourceID,
        cells: [
          <Tag>{subjectLabels[grant.Kind]}</Tag>,
          subject,
          <Space size={6} wrap>
            {isGroup && <Tag color="purple">资源组</Tag>}
            <span>{targetName}</span>
          </Space>,
          formatExpiry(grant.ExpiresAt),
          <Popconfirm title="撤销此授权？" onConfirm={() => revoke(grant)}>
            <Button type="link" danger disabled={busy}>
              撤销访问
            </Button>
          </Popconfirm>,
        ],
      },
    ]
  })
  return (
    <GridTable headings={['授权类型', '授权对象', '目标资源 / 组', '有效期', '操作']} rows={rows} />
  )
}
