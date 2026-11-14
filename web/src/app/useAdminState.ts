import { useCallback } from 'react'
import { useOutletContext } from 'react-router'
import type { AdminState } from '../api/types'
import { useSession } from '../auth/sessionContext'
import { useRemoteData } from '../shared/useRemoteData'

export function useAdminState() {
  const { request, refresh: refreshSession } = useSession()
  const load = useCallback(
    async (signal: AbortSignal): Promise<AdminState> => {
      return (await request('state', 'GET', undefined, undefined, signal)).json()
    },
    [request],
  )
  const { data, error, refresh } = useRemoteData(load, { onFocus: true })

  async function reload() {
    await refreshSession(true).catch(() => {})
    await refresh(true)
  }

  async function mutate(path: string, method: string, body?: unknown) {
    try {
      await request(path, method, body)
    } finally {
      await reload()
    }
  }

  return { data, error, refresh: reload, mutate }
}

export function useAdminData() {
  return useOutletContext<ReturnType<typeof useAdminState>>()
}
