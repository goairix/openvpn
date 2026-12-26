import { useState } from 'react'
import { useSession } from '@/auth/sessionContext'
import { ChangePasswordModal } from '@/pages/connection/ChangePasswordModal'
import { MFASettingsModal } from '@/pages/connection/MFASettingsModal'
import { PersonalPortal } from '@/pages/connection/PersonalPortal'
import { useConnectionActions } from '@/pages/connection/useConnectionActions'
import { WireGuardQRModal } from '@/pages/wireguard/WireGuardQRModal'

export function PersonalConnectionPage() {
  const { error: sessionError, request } = useSession()
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [mfaOpen, setMfaOpen] = useState(false)
  const [portalVersion, setPortalVersion] = useState(0)
  const [notice, setNotice] = useState('')
  const {
    me,
    busy,
    error,
    logout,
    changePassword,
    qrConfig,
    closeQR,
    downloadOpenVPN,
    downloadWireGuard,
    openWireGuardQR,
    revokeDevice,
    revokeWireGuard,
  } = useConnectionActions()
  return (
    <>
      <PersonalPortal
        me={me}
        busy={busy}
        error={error || sessionError}
        notice={notice}
        refreshKey={portalVersion}
        onPortalChanged={() => setPortalVersion((v) => v + 1)}
        onDownload={downloadOpenVPN}
        onRevokeDevice={revokeDevice}
        onLogout={logout}
        onOpenMFA={() => setMfaOpen(true)}
        onChangePassword={() => {
          setNotice('')
          setPasswordOpen(true)
        }}
        onDownloadWireGuard={downloadWireGuard}
        onShowWireGuardQR={openWireGuardQR}
        onRevokeWireGuard={revokeWireGuard}
      />
      <WireGuardQRModal open={Boolean(qrConfig)} config={qrConfig} onClose={closeQR} />
      <MFASettingsModal
        open={mfaOpen}
        request={request}
        onClose={() => setMfaOpen(false)}
        onChanged={() => setPortalVersion((v) => v + 1)}
      />
      <ChangePasswordModal
        open={passwordOpen}
        onClose={() => setPasswordOpen(false)}
        onSubmit={changePassword}
        onSuccess={() => setNotice('密码已修改，其他设备的已有会话已失效。')}
      />
    </>
  )
}
