import { AdminPage, type PageInfo } from '../../layout/AdminPage'
import { useAdminData } from '../../layout/useAdminState'
import { useSession } from '../../auth/sessionContext'
import { Sites } from './Sites'

export function SitesPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { refresh } = useAdminData()
  return (
    <AdminPage page={page} refresh={false}>
      <Sites send={request} refresh={refresh} />
    </AdminPage>
  )
}
