import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { AuditLog } from '@/pages/audit/AuditLog'

export function AuditPage({ page }: { page: PageInfo }) {
  const { data } = useAdminData()
  return (
    <AdminPage page={page}>
      <AuditLog events={data?.Audit || []} />
    </AdminPage>
  )
}
