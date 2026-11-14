import { useSession } from '../../auth/sessionContext'
import { PersonalPortal } from './PersonalPortal'
import { useConnectionActions } from './useConnectionActions'

export function PersonalConnectionPage() {
  const { error: sessionError } = useSession()
  const { me, busy, error, logout, downloadOpenVPN, downloadWireGuard, revokeWireGuard } =
    useConnectionActions()
  return (
    <PersonalPortal
      me={me}
      busy={busy}
      error={error || sessionError}
      onDownload={downloadOpenVPN}
      onLogout={logout}
      onDownloadWireGuard={downloadWireGuard}
      onRevokeWireGuard={revokeWireGuard}
    />
  )
}
