import { createContext, useContext } from 'react'
import type { ApiRequest } from '@/api/client'
import type { MyVPN } from '@/api/types'

export const SessionContext = createContext<{
  me: MyVPN
  request: ApiRequest
  refresh: (restart?: boolean) => Promise<void>
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>
  logout: () => void
  error: string
} | null>(null)

export function useSession() {
  const session = useContext(SessionContext)
  if (!session) throw new Error('SessionProvider is required')
  return session
}
