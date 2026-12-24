import { useCallback, useRef, useState } from 'react'
import { errorMessage } from '@/api/client'

export function useAction() {
  const running = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const clear = useCallback(() => {
    setError('')
    setNotice('')
  }, [])

  const act = useCallback(
    async (work: () => Promise<unknown>, message = '') => {
      if (running.current) return
      running.current = true
      setBusy(true)
      clear()
      try {
        await work()
        setNotice(message)
      } catch (failure) {
        setError(errorMessage(failure))
      } finally {
        running.current = false
        setBusy(false)
      }
    },
    [clear],
  )

  return { act, busy, error, notice, clear }
}
