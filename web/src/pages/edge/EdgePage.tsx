import { useMemo, useState } from 'react'
import { Tabs, type TabsProps } from 'antd'
import { can } from '@/auth/access'
import { useSession } from '@/auth/sessionContext'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { SNIMuxTab } from '@/pages/edge/SNIMuxTab'
import { ConnectorsTab } from '@/pages/edge/ConnectorsTab'
import { ManagedProxyTab } from '@/pages/edge/ManagedProxyTab'

export function EdgePage({ page }: { page: PageInfo }) {
  const { me } = useSession()
  const { refresh } = useAdminData()
  const canVPN = can(me.User, 'vpn')
  const canSites = can(me.User, 'sites')

  const items = useMemo<TabsProps['items']>(() => {
    const list: NonNullable<TabsProps['items']> = []
    if (canVPN) {
      list.push({
        key: 'sni',
        label: '443 SNI 多路复用',
        children: <SNIMuxTab onChanged={refresh} />,
      })
    }
    if (canSites) {
      list.push({
        key: 'connectors',
        label: '反向穿透连接器',
        children: <ConnectorsTab />,
      })
    }
    if (canVPN) {
      list.push({
        key: 'proxy',
        label: '托管代理 (HTTP / SOCKS5)',
        children: <ManagedProxyTab />,
      })
    }
    return list
  }, [canSites, canVPN, refresh])

  const defaultKey = items?.[0]?.key || 'sni'
  const [tab, setTab] = useState(defaultKey)
  const activeKey = items?.some((i) => i.key === tab) ? tab : defaultKey

  return (
    <AdminPage page={page}>
      <Tabs className="page-tabs" activeKey={activeKey} onChange={setTab} items={items} />
    </AdminPage>
  )
}
