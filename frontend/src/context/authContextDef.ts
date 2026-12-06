import { createContext } from 'react'
import type { ApiAuthUser, ApiOAuthProviders } from '../api/types'

export interface AuthContextValue {
  user: ApiAuthUser | null
  token: string | null
  isAuthenticated: boolean
  isInitializing: boolean
  providers: ApiOAuthProviders
  loginLocal: (email: string, password: string) => Promise<void>
  registerLocal: (email: string, password: string, fullName?: string) => Promise<void>
  completeOAuthToken: (token: string) => Promise<void>
  logout: () => void
  startGoogleOAuth: () => void
  startGitHubOAuth: () => void
}

export const AuthContext = createContext<AuthContextValue | undefined>(undefined)
