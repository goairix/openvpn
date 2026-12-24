import { useState } from 'react'
import { Card, Tabs } from 'antd'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { GatewayClusterTab } from '@/pages/gateways/GatewayClusterTab'
import { BackupsTab } from '@/pages/gateways/BackupsTab'

export function GatewaysPage({ page }: { page: PageInfo }) {
  const [tab, setTab] = useState('cluster')
  return (
    <AdminPage page={page}>
      <Card className="settings-card">
        <Tabs
          activeKey={tab}
          onChange={setTab}
          items={[
            {
              key: 'cluster',
              label: '多网关集群与 mTLS',
              children: <GatewayClusterTab />,
            },
            {
              key: 'backups',
              label: '加密备份与灾备',
              children: <BackupsTab />,
            },
          ]}
        />
      </Card>
    </AdminPage>
  )
}
