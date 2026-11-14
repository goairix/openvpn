import { AdminPage, type PageInfo } from './AdminPage'
import { useAdminData } from './useAdminState'
import { useSession } from '../auth/sessionContext'
import { AuditLog } from '../features/audit/AuditLog'
import { LDAPSettings } from '../features/ldap/LDAPSettings'
import { VPNSettings } from '../features/openvpn/OpenVPNSettings'
import { Sites } from '../features/sites/SitesPage'
import { WireGuardSettings } from '../features/wireguard/WireGuardSettings'

type Props = { page: PageInfo }

export function AuditPage({ page }: Props) {
  const { data } = useAdminData()
  return (
    <AdminPage page={page}>
      <AuditLog events={data?.Audit || []} />
    </AdminPage>
  )
}

export function DirectoryPage({ page }: Props) {
  const { request } = useSession()
  const { mutate } = useAdminData()
  return (
    <AdminPage page={page}>
      <LDAPSettings request={request} onSync={() => mutate('directory/sync', 'POST')} />
    </AdminPage>
  )
}

export function OpenVPNPage({ page }: Props) {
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

export function WireGuardPage({ page }: Props) {
  const { request } = useSession()
  const { refresh } = useAdminData()
  return (
    <AdminPage page={page}>
      <WireGuardSettings send={request} refresh={refresh} />
    </AdminPage>
  )
}

export function SitesRoute({ page }: Props) {
  const { request } = useSession()
  const { refresh } = useAdminData()
  return (
    <AdminPage page={page} refresh={false}>
      <Sites send={request} refresh={refresh} />
    </AdminPage>
  )
}
