import { useState } from 'react'
import { Tabs } from 'antd'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { useSession } from '@/auth/sessionContext'
import { AccessNodes } from '@/pages/accessNodes/AccessNodes'
import { SiteRoutesPanel } from '@/pages/accessNodes/SiteRoutesPanel'

export function AccessNodesPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { refresh } = useAdminData()
  const [tab, setTab] = useState('nodes')
  return (
    <AdminPage page={page} refresh={false}>
      <Tabs
        className="page-tabs"
        activeKey={tab}
        onChange={setTab}
        items={[
          {
            key: 'nodes',
            label: '专用接入节点',
            children: <AccessNodes send={request} refresh={refresh} />,
          },
          {
            key: 'site-routes',
            label: '站点互联策略 (Site-to-Site)',
            children: <SiteRoutesPanel send={request} />,
          },
        ]}
      />
    </AdminPage>
  )
}
