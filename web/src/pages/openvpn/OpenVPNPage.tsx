import { useState } from 'react'
import { Tabs } from 'antd'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { useSession } from '@/auth/sessionContext'
import { VPNSettings } from '@/pages/openvpn/OpenVPNSettings'
import { QoSSettings } from '@/pages/openvpn/QoSSettings'
import { IPsecSettings } from '@/pages/openvpn/IPsecSettings'

export function OpenVPNPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { data, refresh } = useAdminData()
  const [tab, setTab] = useState('openvpn')

  return (
    <AdminPage page={page}>
      {data && (
        <Tabs
          className="page-tabs"
          activeKey={tab}
          onChange={setTab}
          items={[
            {
              key: 'openvpn',
              label: 'OpenVPN 配置',
              children: (
                <VPNSettings
                  config={data.Data.Instance}
                  paused={data.Policy?.State === 'config-paused'}
                  send={request}
                  onStatusChange={refresh}
                />
              ),
            },
            {
              key: 'qos',
              label: '带宽限速 (QoS)',
              children: <QoSSettings users={data.Data.Users} onSaved={refresh} />,
            },
            {
              key: 'ipsec',
              label: '原生 IPsec / IKEv2',
              children: <IPsecSettings send={request} onSaved={refresh} />,
            },
          ]}
        />
      )}
    </AdminPage>
  )
}
