/**
 * frontend/src/pages/OAuthCallbackPage.tsx
 * Handles Google/GitHub OAuth2 callback fragment (#token=<jwt>) and establishes session.
 */

import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Loader2, ShieldAlert } from 'lucide-react'
import { useAuth } from '../context/useAuth'

export default function OAuthCallbackPage() {
  const navigate = useNavigate()
  const { completeOAuthToken } = useAuth()
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const hash = window.location.hash.startsWith('#')
      ? window.location.hash.slice(1)
      : window.location.hash
    const params = new URLSearchParams(hash)
    const token = params.get('token')

    if (!token) {
      navigate('/login?oauth_error=Missing+authentication+token+from+OAuth+provider.', {
        replace: true,
      })
      return
    }

    let active = true
    completeOAuthToken(token)
      .then(() => {
        if (active) {
          navigate('/overview', { replace: true })
        }
      })
      .catch((err: unknown) => {
        if (active) {
          const message =
            err instanceof Error ? err.message : 'Unable to verify your OAuth session.'
          setError(message)
        }
      })

    return () => {
      active = false
    }
  }, [completeOAuthToken, navigate])

  return (
    <div className="min-h-screen bg-[#F8FAFC] flex items-center justify-center p-6">
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-8 shadow-sm text-center">
        {error ? (
          <div className="space-y-4">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-red-50 text-red-600">
              <ShieldAlert className="h-6 w-6" />
            </div>
            <h1 className="text-lg font-semibold text-slate-900">Sign-in Failed</h1>
            <p className="text-sm text-slate-600">{error}</p>
            <button
              type="button"
              onClick={() => navigate('/login', { replace: true })}
              className="mt-2 inline-flex items-center justify-center rounded-lg bg-[#2563EB] px-4 py-2 text-sm font-medium text-white hover:bg-[#1D4ED8] transition-colors"
            >
              Return to Sign In
            </button>
          </div>
        ) : (
          <div className="space-y-3">
            <Loader2 className="mx-auto h-7 w-7 animate-spin text-[#2563EB]" />
            <h1 className="text-base font-semibold text-slate-900">Completing sign-in</h1>
            <p className="text-sm text-slate-500">
              Verifying your RootTrace workspace credentials...
            </p>
          </div>
        )}
      </div>
    </div>
  )
}
