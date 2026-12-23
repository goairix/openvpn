import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { Alert, Button, Card, Space, Spin } from 'antd'
import {
  ApiError,
  apiRequest,
  errorMessage,
  type ApiRequest,
  type SessionRealm,
} from '@/api/client'
import type { MyVPN, User } from '@/api/types'
import { useAction } from '@/shared/useAction'
import { usePolling } from '@/shared/usePolling'
import { LoginPage } from '@/pages/login/LoginPage'
import { ForcePasswordChangeCard } from '@/pages/connection/ChangePasswordModal'
import type { LoginValues } from '@/auth/types'
import { SessionContext } from '@/auth/sessionContext'

type SessionState = {
  token: string
  controller: AbortController
  mustChangePassword: boolean
  username?: string
}

export function SessionProvider({ realm, children }: { realm: SessionRealm; children: ReactNode }) {
  const [session, setSession] = useState<SessionState>()
  const [me, setMe] = useState<MyVPN>()
  const [booting, setBooting] = useState(true)
  const [error, setError] = useState('')
  const activeSession = useRef<AbortController | null>(null)
  const pending = useRef<{ controller: AbortController; work: Promise<void> } | null>(null)
  const rotating = useRef(false)
  const { act, busy, error: actionError, clear } = useAction()

  const reset = useCallback(() => {
    activeSession.current?.abort()
    activeSession.current = null
    pending.current = null
    setSession(undefined)
    setMe(undefined)
    setError('')
  }, [])

  const begin = useCallback((token: string, mustChangePassword = false, username?: string) => {
    activeSession.current?.abort()
    const controller = new AbortController()
    activeSession.current = controller
    pending.current = null
    setSession({ token, controller, mustChangePassword, username })
  }, [])

  const bootstrap = useCallback(
    async (signal: AbortSignal) => {
      setBooting(true)
      setError('')
      try {
        const response = await apiRequest(
          realm,
          undefined,
          'session',
          'GET',
          undefined,
          undefined,
          signal,
        )
        const result: { CSRF: string; MustChangePassword?: boolean; User?: User } =
          await response.json()
        if (!signal.aborted) {
          begin(
            result.CSRF,
            Boolean(result.MustChangePassword || result.User?.MustChangePassword),
            result.User?.Username,
          )
        }
      } catch (failure) {
        if (!signal.aborted && !(failure instanceof ApiError && failure.status === 401)) {
          setError(errorMessage(failure, '无法读取登录状态'))
        }
      } finally {
        if (!signal.aborted) setBooting(false)
      }
    },
    [begin, realm],
  )

  useEffect(() => {
    document.title = realm === 'admin' ? 'GoAirix OpenVPN · 管理端' : 'GoAirix OpenVPN · 个人门户'
    const controller = new AbortController()
    void bootstrap(controller.signal)
    return () => {
      controller.abort()
      activeSession.current?.abort()
    }
  }, [bootstrap, realm])

  const sessionController = session?.controller
  const csrf = session?.token
  const mustChangePassword = Boolean(session?.mustChangePassword)
  const readyForProfile = Boolean(csrf) && !mustChangePassword

  const request = useCallback<ApiRequest>(
    async (path, method, body, headers, signal) => {
      if (!csrf || !sessionController || sessionController.signal.aborted)
        throw new DOMException('会话已结束', 'AbortError')
      const requestSignal = signal
        ? AbortSignal.any([signal, sessionController.signal])
        : sessionController.signal
      try {
        return await apiRequest(realm, csrf, path, method, body, headers, requestSignal)
      } catch (failure) {
        if (
          !rotating.current &&
          activeSession.current === sessionController &&
          failure instanceof ApiError &&
          failure.status === 401
        )
          reset()
        throw failure
      }
    },
    [csrf, realm, reset, sessionController],
  )

  const refresh = useCallback(
    (restart = false) => {
      if (
        rotating.current ||
        !sessionController ||
        activeSession.current !== sessionController ||
        mustChangePassword
      )
        return Promise.resolve()
      if (pending.current && !restart) return pending.current.work
      pending.current?.controller.abort()
      const controller = new AbortController()
      const currentSession = sessionController
      const work = async () => {
        try {
          const next: MyVPN = await (
            await request('me', 'GET', undefined, undefined, controller.signal)
          ).json()
          if (!controller.signal.aborted && activeSession.current === currentSession) {
            setMe(next)
            setError('')
          }
        } catch (failure) {
          if (!controller.signal.aborted && activeSession.current === currentSession)
            setError(errorMessage(failure, '页面加载失败'))
          throw failure
        }
      }
      const result = work().finally(() => {
        if (pending.current?.controller === controller) pending.current = null
      })
      pending.current = { controller, work: result }
      return result
    },
    [mustChangePassword, request, sessionController],
  )

  useEffect(() => {
    if (readyForProfile) void refresh().catch(() => {})
  }, [readyForProfile, refresh])
  usePolling(refresh, readyForProfile, true)

  const login = (values: LoginValues) =>
    void act(async () => {
      const result: { CSRF: string; MustChangePassword?: boolean; User?: User } = await (
        await apiRequest(realm, undefined, 'session', 'POST', values)
      ).json()
      begin(
        result.CSRF,
        Boolean(result.MustChangePassword || result.User?.MustChangePassword),
        result.User?.Username,
      )
    })

  const changePassword = useCallback(
    async (currentPassword: string, newPassword: string) => {
      if (!csrf) throw new Error('登录状态已失效，请重新登录')
      // Abort in-flight polls (/api/me, /api/state) and block 401 resets while rotating the session.
      rotating.current = true
      pending.current?.controller.abort()
      pending.current = null
      activeSession.current?.abort()
      try {
        const result: { CSRF: string; User?: User } = await (
          await apiRequest(realm, csrf, 'me/password', 'PUT', {
            CurrentPassword: currentPassword,
            NewPassword: newPassword,
          })
        ).json()
        begin(result.CSRF, false, result.User?.Username ?? session?.username)
      } catch (failure) {
        if (failure instanceof ApiError && failure.status === 401) {
          reset()
        } else {
          // Restore a fresh controller for the still-valid existing session after a 400/429 error.
          begin(csrf, mustChangePassword, session?.username)
        }
        throw failure
      } finally {
        rotating.current = false
      }
    },
    [begin, csrf, mustChangePassword, realm, reset, session?.username],
  )

  const logout = () =>
    void act(async () => {
      await request('session', 'DELETE')
      reset()
    })

  if (csrf && mustChangePassword) {
    return (
      <ForcePasswordChangeCard
        username={session?.username}
        onSubmit={changePassword}
        onLogout={logout}
        logoutBusy={busy}
        logoutError={actionError}
      />
    )
  }

  if (booting || (!csrf && error) || (csrf && !me)) {
    return (
      <main className="portal">
        <div className="portal-container">
          <Card>
            {error ? (
              <Alert type="error" showIcon title={error} />
            ) : (
              <div className="loading-panel">
                <Spin />
              </div>
            )}
            <Space>
              {error && (
                <Button
                  onClick={() => {
                    clear()
                    if (csrf) void refresh().catch(() => {})
                    else void bootstrap(new AbortController().signal)
                  }}
                >
                  重试
                </Button>
              )}
              {csrf && (
                <Button onClick={logout} disabled={busy}>
                  退出登录
                </Button>
              )}
            </Space>
            {actionError && <Alert type="error" showIcon title={actionError} />}
          </Card>
        </div>
      </main>
    )
  }

  if (!csrf || !me)
    return <LoginPage realm={realm} busy={busy} error={actionError} onLogin={login} />

  return (
    <SessionContext.Provider
      value={{ me, request, refresh, changePassword, logout, error: actionError || error }}
    >
      {children}
    </SessionContext.Provider>
  )
}
