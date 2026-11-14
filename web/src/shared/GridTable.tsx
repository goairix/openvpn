import type { ReactNode } from 'react'
import { Empty, Table } from 'antd'

export function GridTable({
  headings,
  rows,
  empty = '暂无记录',
}: {
  headings: string[]
  rows: { id: string; cells: ReactNode[] }[]
  empty?: string
}) {
  return (
    <Table
      rowKey="id"
      size="middle"
      scroll={{ x: 800 }}
      dataSource={rows}
      pagination={{
        defaultPageSize: 10,
        showSizeChanger: true,
        showTotal: (total) => '共 ' + total + ' 条',
      }}
      locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={empty} /> }}
      columns={headings.map((title, index) => ({
        title,
        key: String(index),
        render: (_: unknown, row: { cells: ReactNode[] }) => row.cells[index],
      }))}
    />
  )
}
