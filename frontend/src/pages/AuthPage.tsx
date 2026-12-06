/**
 * frontend/src/pages/AuthPage.tsx
 * Clean Enterprise Authentication Screen supporting Email/Password, Google OAuth 2.0, and GitHub OAuth 2.0.
 */

import React, { useState } from 'react'
import { Navigate, useNavigate, useSearchParams } from 'react-router-dom'
import {
  ShieldCheck,
  GitBranch,
  Layers,
  Sparkles,
  Mail,
  Lock,
  User,
  Eye,
  EyeOff,
  AlertCircle,
  Loader2,
  ArrowRight,
  X,
} from 'lucide-react'
import { useAuth } from '../context/useAuth'

type AuthMode = 'login' | 'register'

function GoogleIcon() {
  return (
    <svg viewBox="0 0 24 24" className="h-4 w-4 shrink-0" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z"
      />
      <path
        fill="#34A853"
        d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
      />
      <path
        fill="#FBBC05"
        d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
      />
      <path
        fill="#EA4335"
        d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
      />
    </svg>
  )
}

function GitHubIcon() {
  return (
    <svg viewBox="0 0 24 24" className="h-4 w-4 shrink-0 fill-current" aria-hidden="true">
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0 0 24 12c0-6.63-5.37-12-12-12Z"
      />
    </svg>
  )
}

export default function AuthPage() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const {
    isAuthenticated,
    providers,
    loginLocal,
    registerLocal,
    startGoogleOAuth,
    startGitHubOAuth,
  } = useAuth()

  const [mode, setMode] = useState<AuthMode>('login')
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [dismissedOAuthError, setDismissedOAuthError] = useState(false)
  const [isSubmitting, setIsSubmitting] = useState(false)

  if (isAuthenticated) {
    return <Navigate to="/overview" replace />
  }

  const oauthErrorParam = searchParams.get('oauth_error')
  const activeError = formError || (!dismissedOAuthError ? oauthErrorParam : null)
  const isRegister = mode === 'register'

  const switchMode = (nextMode: AuthMode) => {
    setMode(nextMode)
    setFormError(null)
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setFormError(null)

    const trimmedEmail = email.trim()
    if (!trimmedEmail || !trimmedEmail.includes('@')) {
      setFormError('Please enter a valid work email address.')
      return
    }
    if (isRegister && password.length < 8) {
      setFormError('Password must be at least 8 characters long.')
      return
    }
    if (!isRegister && password.length === 0) {
      setFormError('Please enter your password.')
      return
    }

    setIsSubmitting(true)
    try {
      if (isRegister) {
        await registerLocal(trimmedEmail, password, fullName.trim() || undefined)
      } else {
        await loginLocal(trimmedEmail, password)
      }
      navigate('/overview', { replace: true })
    } catch (err: unknown) {
      setFormError(err instanceof Error ? err.message : 'Authentication failed. Please try again.')
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <div className="min-h-screen bg-[#F8FAFC] flex items-center justify-center p-4 sm:p-6 lg:p-10">
      <div className="w-full max-w-5xl rounded-2xl border border-slate-200 bg-white shadow-sm overflow-hidden grid grid-cols-1 lg:grid-cols-12">
        {/* Left Architectural Identity Panel */}
        <aside className="lg:col-span-5 bg-[#0F172A] text-white p-8 sm:p-10 flex flex-col justify-between relative overflow-hidden">
          <div
            className="pointer-events-none absolute inset-0 opacity-15"
            style={{
              backgroundImage:
                'radial-gradient(circle at 1px 1px, rgba(148, 163, 184, 0.5) 1px, transparent 0)',
              backgroundSize: '22px 22px',
            }}
          />

          <div className="relative z-10 space-y-8">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#2563EB] shadow-sm">
                <ShieldCheck className="h-5 w-5 text-white" />
              </div>
              <div>
                <div className="text-base font-bold tracking-tight text-white">RootTrace</div>
                <div className="text-xs text-slate-400">Supply Chain Security</div>
              </div>
            </div>

            <div className="space-y-3">
              <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-white leading-tight">
                Trace every dependency to its root fix.
              </h1>
              <p className="text-sm text-slate-300 leading-relaxed">
                Correlate lockfile dependencies with authoritative advisories and inspect exact
                remediation paths in one clean workspace.
              </p>
            </div>

            <div className="space-y-5 pt-2">
              <div className="flex items-start gap-3.5">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-slate-800 border border-slate-700 text-blue-400">
                  <Layers className="h-4 w-4" />
                </div>
                <div>
                  <h2 className="text-sm font-semibold text-white">Multi-Source Threat Feeds</h2>
                  <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">
                    Cross-references OSV.dev, NVD 2.0, FIRST EPSS, and CISA KEV in real time.
                  </p>
                </div>
              </div>

              <div className="flex items-start gap-3.5">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-slate-800 border border-slate-700 text-blue-400">
                  <GitBranch className="h-4 w-4" />
                </div>
                <div>
                  <h2 className="text-sm font-semibold text-white">Transitive Root Attribution</h2>
                  <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">
                    Visualizes shortest dependency chains from direct imports to vulnerable packages.
                  </p>
                </div>
              </div>

              <div className="flex items-start gap-3.5">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-slate-800 border border-slate-700 text-blue-400">
                  <Sparkles className="h-4 w-4" />
                </div>
                <div>
                  <h2 className="text-sm font-semibold text-white">Evidence-Grounded Guidance</h2>
                  <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">
                    Generates deterministic upgrade steps backed strictly by persisted scan records.
                  </p>
                </div>
              </div>
            </div>
          </div>

          <div className="relative z-10 mt-10 pt-6 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span>OAuth 2.0 + JWT Protected</span>
            <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              v2 Workspace
            </span>
          </div>
        </aside>

        {/* Right Authentication Form Panel */}
        <section className="lg:col-span-7 p-8 sm:p-10 lg:p-12 flex flex-col justify-center bg-white">
          <div className="w-full max-w-md mx-auto space-y-6">
            {/* Mode Toggle */}
            <div
              className="grid grid-cols-2 rounded-xl bg-slate-100 p-1 border border-slate-200"
              role="tablist"
              aria-label="Authentication mode"
            >
              <button
                type="button"
                role="tab"
                aria-selected={!isRegister}
                onClick={() => switchMode('login')}
                className={`rounded-lg py-2 text-sm font-semibold transition-all ${
                  !isRegister
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={isRegister}
                onClick={() => switchMode('register')}
                className={`rounded-lg py-2 text-sm font-semibold transition-all ${
                  isRegister
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Create Account
              </button>
            </div>

            {/* Heading */}
            <div>
              <h2 className="text-xl font-bold tracking-tight text-slate-900">
                {isRegister ? 'Create your RootTrace account' : 'Sign in to RootTrace'}
              </h2>
              <p className="text-sm text-slate-500 mt-1">
                {isRegister
                  ? 'Sign up instantly with Google, GitHub, or your work email.'
                  : 'Use Google, GitHub, or your email credentials to access scans.'}
              </p>
            </div>

            {/* Error Alert */}
            {activeError && (
              <div
                role="alert"
                className="flex items-start gap-2.5 rounded-xl border border-red-200 bg-red-50 px-3.5 py-3 text-xs text-red-700"
              >
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5 text-red-600" />
                <span className="flex-1 leading-relaxed">{activeError}</span>
                <button
                  type="button"
                  onClick={() => {
                    setFormError(null)
                    setDismissedOAuthError(true)
                  }}
                  aria-label="Dismiss error"
                  className="text-red-500 hover:text-red-700"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            )}

            {/* Compulsory Google & GitHub OAuth Actions */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={startGoogleOAuth}
                className="flex items-center justify-center gap-2.5 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-sm font-semibold text-slate-700 hover:bg-slate-50 hover:border-slate-300 transition-colors cursor-pointer shadow-2xs"
              >
                <GoogleIcon />
                <span>{isRegister ? 'Sign up with Google' : 'Sign in with Google'}</span>
              </button>

              <button
                type="button"
                onClick={startGitHubOAuth}
                className="flex items-center justify-center gap-2.5 rounded-xl border border-slate-900 bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 transition-colors cursor-pointer shadow-2xs"
              >
                <GitHubIcon />
                <span>{isRegister ? 'Sign up with GitHub' : 'Sign in with GitHub'}</span>
              </button>
            </div>

            {(!providers.google || !providers.github) && (
              <p className="text-[11px] text-slate-400 text-center">
                OAuth status:{' '}
                <span className="font-medium text-slate-600">
                  Google {providers.google ? 'ready' : 'awaiting client keys'}
                </span>
                {' · '}
                <span className="font-medium text-slate-600">
                  GitHub {providers.github ? 'ready' : 'awaiting client keys'}
                </span>
              </p>
            )}

            {/* Divider */}
            <div className="relative">
              <div className="absolute inset-0 flex items-center">
                <div className="w-full border-t border-slate-200" />
              </div>
              <div className="relative flex justify-center text-xs uppercase tracking-wider">
                <span className="bg-white px-3 text-slate-400 font-medium">
                  or continue with email
                </span>
              </div>
            </div>

            {/* Email / Password Form */}
            <form onSubmit={handleSubmit} className="space-y-4">
              {isRegister && (
                <div>
                  <label
                    htmlFor="auth-full-name"
                    className="block text-xs font-semibold text-slate-700 mb-1.5"
                  >
                    Full Name
                  </label>
                  <div className="relative">
                    <User className="h-4 w-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      id="auth-full-name"
                      type="text"
                      autoComplete="name"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Pratik Kulkarni"
                      className="w-full rounded-xl border border-slate-200 bg-slate-50 pl-10 pr-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none focus:ring-2 focus:ring-blue-500/15 transition-all"
                    />
                  </div>
                </div>
              )}

              <div>
                <label
                  htmlFor="auth-email"
                  className="block text-xs font-semibold text-slate-700 mb-1.5"
                >
                  Work Email
                </label>
                <div className="relative">
                  <Mail className="h-4 w-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-email"
                    type="email"
                    required
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@company.com"
                    className="w-full rounded-xl border border-slate-200 bg-slate-50 pl-10 pr-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none focus:ring-2 focus:ring-blue-500/15 transition-all"
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label
                    htmlFor="auth-password"
                    className="block text-xs font-semibold text-slate-700"
                  >
                    Password
                  </label>
                  {isRegister && (
                    <span className="text-[11px] text-slate-400">Minimum 8 characters</span>
                  )}
                </div>
                <div className="relative">
                  <Lock className="h-4 w-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={isRegister ? 8 : 1}
                    autoComplete={isRegister ? 'new-password' : 'current-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    className="w-full rounded-xl border border-slate-200 bg-slate-50 pl-10 pr-10 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none focus:ring-2 focus:ring-blue-500/15 transition-all"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={isSubmitting}
                className="w-full flex items-center justify-center gap-2 rounded-xl bg-[#2563EB] px-4 py-2.5 text-sm font-semibold text-white hover:bg-[#1D4ED8] disabled:opacity-60 transition-colors cursor-pointer shadow-xs"
              >
                {isSubmitting ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    <span>{isRegister ? 'Creating account...' : 'Signing in...'}</span>
                  </>
                ) : (
                  <>
                    <span>{isRegister ? 'Create Account' : 'Sign In with Email'}</span>
                    <ArrowRight className="h-4 w-4" />
                  </>
                )}
              </button>
            </form>

            {/* Footer Toggle */}
            <p className="text-center text-xs text-slate-500">
              {isRegister ? 'Already have an account? ' : 'New to RootTrace? '}
              <button
                type="button"
                onClick={() => switchMode(isRegister ? 'login' : 'register')}
                className="font-semibold text-[#2563EB] hover:text-[#1D4ED8] cursor-pointer"
              >
                {isRegister ? 'Sign in' : 'Create an account'}
              </button>
            </p>
          </div>
        </section>
      </div>
    </div>
  )
}
