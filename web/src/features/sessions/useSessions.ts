import { useCallback } from 'react'
import type { Sessions } from '../../api/types'
import { useSession } from '../../auth/sessionContext'
import { useRemoteData } from '../../shared/useRemoteData'

const unavailable: Sessions = { Available: false, ObservedAt: '' }

export function useSessions(enabled: boolean) {
  const { request } = useSession()
  const load = useCallback(
    async (signal: AbortSignal): Promise<Sessions> => {
      return (await request('sessions', 'GET', undefined, undefined, signal)).json()
    },
    [request],
  )
  const { data, error, refresh } = useRemoteData(load, { enabled })
  return { sessions: enabled ? (error ? unavailable : data) : undefined, refresh }
}
