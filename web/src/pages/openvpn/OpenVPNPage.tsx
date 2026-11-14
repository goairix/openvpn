import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { useSession } from '@/auth/sessionContext'
import { VPNSettings } from '@/pages/openvpn/OpenVPNSettings'

export function OpenVPNPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { data, refresh } = useAdminData()
  return (
    <AdminPage page={page}>
      {data && (
        <VPNSettings
          config={data.Data.Instance}
          paused={data.Policy?.State === 'config-paused'}
          send={request}
          onStatusChange={refresh}
        />
      )}
    </AdminPage>
  )
}
