import { AdminPage, type PageInfo } from '../../layout/AdminPage'
import { useAdminData } from '../../layout/useAdminState'
import { useSession } from '../../auth/sessionContext'
import { LDAPSettings } from './LDAPSettings'

export function DirectoryPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { mutate } = useAdminData()
  return (
    <AdminPage page={page}>
      <LDAPSettings request={request} onSync={() => mutate('directory/sync', 'POST')} />
    </AdminPage>
  )
}
