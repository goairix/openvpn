import { Button, Popconfirm, Tag } from 'antd'
import type { AdminState, Grant } from '@/api/types'
import { GridTable } from '@/components/GridTable'
import { matchesSearch } from '@/components/SearchField'
import { subjectLabels, subjectOptions } from '@/pages/resources/resourceOptions'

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
    const resource = data?.ResourceNames?.[grant.ResourceID] || grant.ResourceID
    if (!matchesSearch(search, subject, resource)) return []
    return [
      {
        id: grant.Kind + ':' + grant.SubjectID + ':' + grant.ResourceID,
        cells: [
          <Tag>{subjectLabels[grant.Kind]}</Tag>,
          subject,
          resource,
          <Popconfirm title="撤销此授权？" onConfirm={() => revoke(grant)}>
            <Button type="link" danger disabled={busy}>
              撤销访问
            </Button>
          </Popconfirm>,
        ],
      },
    ]
  })
  return <GridTable headings={['授权类型', '授权对象', '资源名称', '操作']} rows={rows} />
}
