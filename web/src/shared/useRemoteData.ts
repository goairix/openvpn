import { useCallback, useEffect, useRef, useState } from 'react'
import { errorMessage } from '@/api/client'
import { usePolling } from '@/shared/usePolling'

export function useRemoteData<T>(
  load: (signal: AbortSignal) => Promise<T>,
  { enabled = true, onFocus = false } = {},
) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState('')
  const mounted = useRef(false)
  const pending = useRef<{ controller: AbortController; work: Promise<void> } | null>(null)

  const refresh = useCallback(
    async (restart = false) => {
      if (!enabled || !mounted.current) return
      if (pending.current && !restart) return pending.current.work
      pending.current?.controller.abort()
      const controller = new AbortController()
      const work = load(controller.signal)
        .then((result) => {
          if (controller.signal.aborted) return
          setData(result)
          setError('')
        })
        .catch((failure: unknown) => {
          if (!controller.signal.aborted) setError(errorMessage(failure, '页面加载失败'))
        })
        .finally(() => {
          if (pending.current?.controller === controller) pending.current = null
        })
      pending.current = { controller, work }
      return work
    },
    [enabled, load],
  )

  useEffect(() => {
    mounted.current = true
    void refresh()
    return () => {
      mounted.current = false
      pending.current?.controller.abort()
      pending.current = null
    }
  }, [refresh])

  usePolling(refresh, enabled, onFocus)
  return { data, error, refresh }
}
