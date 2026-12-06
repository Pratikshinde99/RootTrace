/**
 * frontend/src/context/AuthContext.tsx
 * Authentication state provider for RootTrace (Local JWT + Google/GitHub OAuth).
 */

import React, { useState, useEffect, useCallback, useMemo } from 'react'
import {
  api,
  getStoredAuthToken,
  setStoredAuthToken,
  clearStoredAuthToken,
} from '../api/client'
import type { ApiAuthUser, ApiOAuthProviders } from '../api/types'
import { AuthContext, type AuthContextValue } from './authContextDef'

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [token, setToken] = useState<string | null>(() => getStoredAuthToken())
  const [user, setUser] = useState<ApiAuthUser | null>(null)
  const [isInitializing, setIsInitializing] = useState<boolean>(() => Boolean(getStoredAuthToken()))
  const [providers, setProviders] = useState<ApiOAuthProviders>({ google: false, github: false })

  useEffect(() => {
    let active = true
    api
      .getAuthProviders()
      .then((res) => {
        if (active) setProviders(res)
      })
      .catch(() => {
        // leave default false flags if backend unreachable
      })
    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    const initialToken = getStoredAuthToken()
    if (!initialToken) return

    let active = true
    api
      .getMe()
      .then((me) => {
        if (active) setUser(me)
      })
      .catch(() => {
        if (active) {
          clearStoredAuthToken()
          setToken(null)
          setUser(null)
        }
      })
      .finally(() => {
        if (active) setIsInitializing(false)
      })

    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    const handleUnauthorized = () => {
      setToken(null)
      setUser(null)
    }
    window.addEventListener('roottrace:unauthorized', handleUnauthorized)
    return () => window.removeEventListener('roottrace:unauthorized', handleUnauthorized)
  }, [])

  const applySession = useCallback((nextToken: string, nextUser: ApiAuthUser) => {
    setStoredAuthToken(nextToken)
    setToken(nextToken)
    setUser(nextUser)
    window.dispatchEvent(new Event('roottrace:authenticated'))
  }, [])

  const loginLocal = useCallback(
    async (email: string, password: string) => {
      const res = await api.login(email, password)
      applySession(res.access_token, res.user)
    },
    [applySession]
  )

  const registerLocal = useCallback(
    async (email: string, password: string, fullName?: string) => {
      const res = await api.register(email, password, fullName)
      applySession(res.access_token, res.user)
    },
    [applySession]
  )

  const completeOAuthToken = useCallback(async (oauthToken: string) => {
    setStoredAuthToken(oauthToken)
    setToken(oauthToken)
    const me = await api.getMe()
    setUser(me)
    window.dispatchEvent(new Event('roottrace:authenticated'))
  }, [])

  const logout = useCallback(() => {
    clearStoredAuthToken()
    setToken(null)
    setUser(null)
    window.dispatchEvent(new Event('roottrace:unauthorized'))
  }, [])

  const startGoogleOAuth = useCallback(() => {
    window.location.assign(api.getGoogleOAuthUrl())
  }, [])

  const startGitHubOAuth = useCallback(() => {
    window.location.assign(api.getGitHubOAuthUrl())
  }, [])

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      token,
      isAuthenticated: Boolean(token && user),
      isInitializing,
      providers,
      loginLocal,
      registerLocal,
      completeOAuthToken,
      logout,
      startGoogleOAuth,
      startGitHubOAuth,
    }),
    [
      user,
      token,
      isInitializing,
      providers,
      loginLocal,
      registerLocal,
      completeOAuthToken,
      logout,
      startGoogleOAuth,
      startGitHubOAuth,
    ]
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}
