import { useEffect, useState } from 'react'
import { downloadFile } from '@/api/download'
import { useSession } from '@/auth/sessionContext'
import { useAction } from '@/shared/useAction'

export type DeviceDownloadOptions = {
  deviceId?: string
  name?: string
  includeDNS?: boolean
}

export function useConnectionActions(refreshAdmin?: () => Promise<void>) {
  const { me, request, refresh, changePassword, logout } = useSession()
  const reload = refreshAdmin || (() => refresh(true))
  const { act, busy, error } = useAction()
  const [qrConfig, setQrConfig] = useState('')

  // Wipe private WireGuard profile text from memory when leaving the page.
  useEffect(() => () => setQrConfig(''), [])

  const downloadDevice = (protocol: 'openvpn' | 'wireguard', opts: DeviceDownloadOptions = {}) =>
    act(async () => {
      try {
        const filename = protocol === 'wireguard' ? 'home.conf' : 'client.ovpn'
        const payload = {
          Protocol: protocol,
          DeviceID: opts.deviceId || '',
          Name: opts.name || '',
          IncludeDNS: Boolean(opts.includeDNS),
        }
        await downloadFile(await request('me/devices', 'POST', payload), filename)
      } finally {
        await reload().catch(() => {})
      }
    })

  const openWireGuardQR = (opts: DeviceDownloadOptions = {}) =>
    act(async () => {
      try {
        const payload = {
          Protocol: 'wireguard',
          DeviceID: opts.deviceId || '',
          Name: opts.name || '',
          IncludeDNS: Boolean(opts.includeDNS),
        }
        const text = await (await request('me/devices', 'POST', payload)).text()
        setQrConfig(text)
      } finally {
        await reload().catch(() => {})
      }
    })

  const revokeDevice = (deviceId: string) =>
    act(async () => {
      try {
        await request('me/devices/' + encodeURIComponent(deviceId), 'DELETE')
      } finally {
        setQrConfig('')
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
    downloadOpenVPN: (opts?: DeviceDownloadOptions) => void downloadDevice('openvpn', opts),
    downloadWireGuard: (opts?: DeviceDownloadOptions) => void downloadDevice('wireguard', opts),
    openWireGuardQR: (opts?: DeviceDownloadOptions) => void openWireGuardQR(opts),
    revokeDevice: (deviceId: string) => void revokeDevice(deviceId),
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
