import { useState } from 'react'
import { Tabs } from 'antd'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { GatewayClusterTab } from '@/pages/gateways/GatewayClusterTab'
import { BackupsTab } from '@/pages/gateways/BackupsTab'

export function GatewaysPage({ page }: { page: PageInfo }) {
  const { refresh } = useAdminData()
  const [tab, setTab] = useState('cluster')
  const [refreshKey, setRefreshKey] = useState(0)
  return (
    <AdminPage
      page={page}
      refresh={async () => {
        setRefreshKey((k) => k + 1)
        await refresh()
      }}
    >
      <Tabs
        className="page-tabs"
        activeKey={tab}
        onChange={setTab}
        items={[
          {
            key: 'cluster',
            label: '多网关集群与 mTLS',
            children: <GatewayClusterTab refreshKey={refreshKey} />,
          },
          {
            key: 'backups',
            label: '加密备份与灾备',
            children: <BackupsTab refreshKey={refreshKey} />,
          },
        ]}
      />
    </AdminPage>
  )
}
