import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { useSession } from '@/auth/sessionContext'
import { AccessNodes } from '@/pages/accessNodes/AccessNodes'

export function AccessNodesPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { refresh } = useAdminData()
  return (
    <AdminPage page={page} refresh={false}>
      <AccessNodes send={request} refresh={refresh} />
    </AdminPage>
  )
}
