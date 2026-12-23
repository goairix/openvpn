import { useEffect, useState } from 'react'
import { downloadFile } from '@/api/download'
import { useSession } from '@/auth/sessionContext'
import { useAction } from '@/shared/useAction'

export function useConnectionActions(refreshAdmin?: () => Promise<void>) {
  const { me, request, refresh, changePassword, logout } = useSession()
  const reload = refreshAdmin || (() => refresh(true))
  const { act, busy, error } = useAction()
  const [qrConfig, setQrConfig] = useState('')

  // Wipe private WireGuard profile text from memory when leaving the page.
  useEffect(() => () => setQrConfig(''), [])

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
    changePassword,
    error,
    qrConfig,
    closeQR: () => setQrConfig(''),
    downloadOpenVPN: () => profile('me/profile', 'client.ovpn'),
    downloadWireGuard: () => profile('me/wireguard/profile', 'home.conf'),
    openWireGuardQR: () =>
      void act(async () => {
        try {
          const text = await (await request('me/wireguard/profile', 'POST')).text()
          setQrConfig(text)
        } finally {
          await reload().catch(() => {})
        }
      }),
    revokeWireGuard: () =>
      void act(async () => {
        try {
          await request('me/wireguard/profile', 'DELETE')
        } finally {
          setQrConfig('')
          await reload().catch(() => {})
        }
      }),
  }
}
