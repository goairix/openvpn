import { useState } from 'react'
import { Button, Card, Tabs } from 'antd'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { Icon } from '@/components/ui'
import { AccessTemplatesPanel } from '@/pages/governance/AccessTemplatesPanel'
import { ApprovalQueuePanel } from '@/pages/governance/ApprovalQueuePanel'
import { ReviewCampaignsPanel } from '@/pages/governance/ReviewCampaignsPanel'

export function GovernancePage({ page }: { page: PageInfo }) {
  const { data, mutate, refresh } = useAdminData()
  const [tab, setTab] = useState('approvals')
  const [refreshKey, setRefreshKey] = useState(0)
  const [createTemplateOpen, setCreateTemplateOpen] = useState(false)
  const [createReviewOpen, setCreateReviewOpen] = useState(false)

  return (
    <AdminPage
      page={page}
      refresh={async () => {
        setRefreshKey((k) => k + 1)
        await refresh()
      }}
      actions={
        tab === 'templates' ? (
          <Button
            type="primary"
            icon={<Icon name="plus" />}
            onClick={() => setCreateTemplateOpen(true)}
          >
            新建访问模板
          </Button>
        ) : tab === 'reviews' ? (
          <Button
            type="primary"
            icon={<Icon name="plus" />}
            onClick={() => setCreateReviewOpen(true)}
          >
            发起权限复核
          </Button>
        ) : undefined
      }
    >
      <Card className="table-card">
        <Tabs
          activeKey={tab}
          onChange={setTab}
          items={[
            {
              key: 'approvals',
              label: 'JIT 审批队列',
              children: <ApprovalQueuePanel onDecided={refresh} refreshKey={refreshKey} />,
            },
            {
              key: 'reviews',
              label: '定期权限复核',
              children: (
                <ReviewCampaignsPanel
                  data={data?.Data}
                  openCreate={createReviewOpen}
                  onCloseCreate={() => setCreateReviewOpen(false)}
                  onPolicyChanged={refresh}
                  refreshKey={refreshKey}
                />
              ),
            },
            {
              key: 'templates',
              label: '访问模板',
              children: (
                <AccessTemplatesPanel
                  data={data?.Data}
                  mutate={mutate}
                  openCreate={createTemplateOpen}
                  onCloseCreate={() => setCreateTemplateOpen(false)}
                />
              ),
            },
          ]}
        />
      </Card>
    </AdminPage>
  )
}
