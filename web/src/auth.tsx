import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { api, ApiError } from './api'
import type { Session } from './types'

// The session (including the CSRF token) lives only in React state. It is
// re-fetched from GET /api/session on every page load; nothing is persisted.
interface AuthValue {
  loading: boolean
  session: Session | null
  login: (token: string) => Promise<void>
  logout: () => Promise<void>
  /** Call when any API request answers 401. */
  expire: () => void
}

const AuthContext = createContext<AuthValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [loading, setLoading] = useState(true)
  const [session, setSession] = useState<Session | null>(null)

  useEffect(() => {
    let live = true
    api
      .session()
      .then((s) => live && setSession(s))
      .catch(() => live && setSession(null))
      .finally(() => live && setLoading(false))
    return () => {
      live = false
    }
  }, [])

  const login = useCallback(async (token: string) => {
    setSession(await api.login(token))
  }, [])

  const logout = useCallback(async () => {
    const csrf = session?.csrf_token ?? ''
    try {
      await api.logout(csrf)
    } catch (e) {
      // A 401 means the session is already gone; anything else still ends
      // the local session so the UI never looks logged in when it is not.
      if (!(e instanceof ApiError)) throw e
    }
    setSession(null)
  }, [session])

  const expire = useCallback(() => setSession(null), [])

  const value = useMemo(
    () => ({ loading, session, login, logout, expire }),
    [loading, session, login, logout, expire],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthValue {
  const v = useContext(AuthContext)
  if (!v) throw new Error('useAuth outside AuthProvider')
  return v
}
