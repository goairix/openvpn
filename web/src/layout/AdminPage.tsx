import { Alert, Button, Space, Typography } from 'antd'
import type { ReactNode } from 'react'
import { Icon } from '@/components/ui'
import { useAction } from '@/shared/useAction'
import { useAdminData } from '@/layout/useAdminState'

export type PageInfo = { title: string; description: string }

export function AdminPage({
  page,
  children,
  actions,
  refresh,
}: {
  page: PageInfo
  children: ReactNode
  actions?: ReactNode
  refresh?: (() => Promise<void>) | false
}) {
  const { refresh: refreshAdmin } = useAdminData()
  const { busy, act, error } = useAction()

  return (
    <>
      <div className="page-header">
        <div>
          <Typography.Title level={1}>{page.title}</Typography.Title>
          <p>{page.description}</p>
        </div>
        <Space>
          {refresh !== false && (
            <Button
              icon={<Icon name="refresh" />}
              loading={busy}
              onClick={() => void act(refresh || refreshAdmin)}
            >
              刷新
            </Button>
          )}
          {actions}
        </Space>
      </div>
      <div className="page-stack">
        {error && <Alert type="error" showIcon title={error} />}
        {children}
      </div>
    </>
  )
}
