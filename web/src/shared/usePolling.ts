import { useEffect } from 'react'

export const refreshInterval = 10_000

export function usePolling(refresh: () => Promise<void>, enabled: boolean, onFocus = false) {
  useEffect(() => {
    if (!enabled) return
    const update = () => void refresh().catch(() => {})
    const timer = window.setInterval(update, refreshInterval)
    if (onFocus) window.addEventListener('focus', update)

    return () => {
      window.clearInterval(timer)
      if (onFocus) window.removeEventListener('focus', update)
    }
  }, [enabled, onFocus, refresh])
}
