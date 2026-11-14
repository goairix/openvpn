import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { useSession } from '@/auth/sessionContext'
import { WireGuardSettings } from '@/pages/wireguard/WireGuardSettings'

export function WireGuardPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { refresh } = useAdminData()
  return (
    <AdminPage page={page}>
      <WireGuardSettings send={request} refresh={refresh} />
    </AdminPage>
  )
}
