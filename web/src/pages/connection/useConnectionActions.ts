import { downloadFile } from '../../api/download'
import { useSession } from '../../auth/sessionContext'
import { useAction } from '../../shared/useAction'

export function useConnectionActions(refreshAdmin?: () => Promise<void>) {
  const { me, request, refresh, logout } = useSession()
  const reload = refreshAdmin || (() => refresh(true))
  const { act, busy, error } = useAction()
  const profile = (path: string, filename: string) =>
    void act(async () => {
      try {
        await downloadFile(await request(path, 'POST'), filename)
      } finally {
        await reload().catch(() => {})
      }
    })

  return {
    me,
    busy,
    logout,
    error,
    downloadOpenVPN: () => profile('me/profile', 'client.ovpn'),
    downloadWireGuard: () => profile('me/wireguard/profile', 'home.conf'),
    revokeWireGuard: () =>
      void act(async () => {
        try {
          await request('me/wireguard/profile', 'DELETE')
        } finally {
          await reload().catch(() => {})
        }
      }),
  }
}
