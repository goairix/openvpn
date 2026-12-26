import { useState } from 'react'
import { Tabs } from 'antd'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { MeshBackboneTab } from '@/pages/sdwan/MeshBackboneTab'
import { ExitPBRTab } from '@/pages/sdwan/ExitPBRTab'
import { LinkSLATab } from '@/pages/sdwan/LinkSLATab'

export function SDWANPage({ page }: { page: PageInfo }) {
  const { refresh } = useAdminData()
  const [tab, setTab] = useState('mesh')

  return (
    <AdminPage page={page}>
      <Tabs
        className="page-tabs"
        activeKey={tab}
        onChange={setTab}
        items={[
          {
            key: 'mesh',
            label: '多网关骨干网 (wg-mesh)',
            children: <MeshBackboneTab onChanged={refresh} />,
          },
          {
            key: 'pbr',
            label: '多出口与策略路由 (PBR)',
            children: <ExitPBRTab onChanged={refresh} />,
          },
          {
            key: 'sla',
            label: '链路质量与智能切路 (SLA)',
            children: <LinkSLATab />,
          },
        ]}
      />
    </AdminPage>
  )
}
