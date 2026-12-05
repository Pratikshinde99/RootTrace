import React, { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { Lock, AlertCircle } from 'lucide-react'
import Input from '../components/common/Input'
import Button from '../components/common/Button'

export default function AuthPage() {
  const navigate = useNavigate()
  const [tab, setTab] = useState<'signin' | 'signup'>('signin')
  const [awakened, setAwakened] = useState(false)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [fullName, setFullName] = useState('')
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    // Sequence the SVG awaken animation
    const timer = setTimeout(() => {
      setAwakened(true)
    }, 150)
    return () => clearTimeout(timer)
  }, [])

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!email || !password) {
      setError('Please provide valid credentials.')
      return
    }
    setError(null)
    // Seamless transition into the dashboard
    navigate('/overview')
  }

  const handleGitHubAuth = () => {
    // Navigate into the workspace
    navigate('/overview')
  }

  return (
    <div className="bg-background text-on-surface min-h-screen flex flex-col justify-between selection:bg-primary-fixed selection:text-on-primary-fixed font-[var(--font-family-body)]">
      {/* Header */}
      <header className="w-full py-[var(--spacing-space-lg)] px-[var(--spacing-margin)] md:px-[var(--spacing-margin-desktop)] flex items-center justify-between">
        <div className="flex items-center gap-[var(--spacing-space-sm)]">
          <div className="w-2.5 h-2.5 rounded-full bg-primary-container ring-4 ring-primary-fixed/40" />
          <span className="font-[var(--font-family-headline)] text-[24px] leading-[32px] tracking-tight text-on-surface font-medium">
            RootTrace
          </span>
          <span className="font-[var(--font-family-mono)] text-[11px] leading-[14px] uppercase px-[var(--spacing-space-xs)] py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200 tracking-widest font-medium">
            SECURITY CONSOLE
          </span>
        </div>
      </header>

      {/* Main Container */}
      <main className="w-full flex-1 flex flex-col items-center justify-center px-[var(--spacing-margin)] md:px-[var(--spacing-margin-desktop)] py-[var(--spacing-space-xl)]">
        <div className="w-full max-w-7xl mx-auto flex flex-col lg:flex-row items-stretch justify-between gap-[var(--spacing-gutter-desktop)]">
          
          {/* LEFT: 54% Brand & Lineage Composition */}
          <section className="w-full lg:w-[54%] flex flex-col justify-between py-[var(--spacing-space-md)] lg:py-[var(--spacing-space-xl)] pr-0 lg:pr-[var(--spacing-space-lg)]">
            <div className="flex flex-col">
              {/* Eyebrow */}
              <div className="flex items-center gap-[var(--spacing-space-xs)] font-[var(--font-family-mono)] text-[11px] leading-[14px] uppercase tracking-widest text-on-surface-variant mb-[var(--spacing-space-lg)] font-medium">
                <span className="inline-block w-2 h-2 rounded-full bg-primary-container animate-pulse" />
                <span>ROOTTRACE // CAUSAL PROVENANCE & SUPPLY CHAIN INTELLIGENCE</span>
              </div>

              {/* Hero Headline */}
              <h1 className="font-[var(--font-family-headline)] text-[44px] leading-[52px] lg:text-[76px] lg:leading-[1.02] tracking-tighter text-on-surface mb-[var(--spacing-space-md)] font-normal">
                TRACE.<br />
                PROVE.<br />
                FIX.
              </h1>

              {/* Subtitle */}
              <p className="text-[16px] leading-[26px] text-secondary max-w-xl leading-relaxed">
                Understand exactly how a dependency became a security finding.
              </p>
            </div>

            {/* Abstract TRACEFIELD Brand Graph */}
            <div className={`my-[var(--spacing-space-xl)] relative bg-surface-container-low rounded-[var(--radius-xl)] p-[var(--spacing-space-lg)] overflow-hidden shadow-sm hidden md:block transition-opacity duration-1000 ${
              awakened ? 'opacity-100' : 'opacity-20'
            }`}>
              <div className="flex items-center justify-between mb-[var(--spacing-space-sm)] font-[var(--font-family-mono)] text-[11px] leading-[14px] text-secondary">
                <div className="flex items-center gap-[var(--spacing-space-xs)]">
                  <span className="w-1.5 h-1.5 rounded-full bg-primary-container" />
                  <span className="uppercase tracking-wider font-medium">CANONICAL PROVENANCE LINEAGE</span>
                </div>
                <span className="text-[10px] tracking-tight">SVG AWAKEN SEQUENCE</span>
              </div>

              {/* Interactive SVG Causal Graph */}
              <div className="w-full h-56 relative flex items-center justify-center">
                <svg
                  className="w-full h-full"
                  fill="none"
                  viewBox="0 0 620 200"
                  xmlns="http://www.w3.org/2000/svg"
                >
                  <defs>
                    <linearGradient id="traceGrad" x1="0%" x2="100%" y1="0%" y2="0%">
                      <stop offset="0%" stopColor="#94A3B8" stopOpacity="0.4" />
                      <stop offset="50%" stopColor="#2563EB" stopOpacity="0.75" />
                      <stop offset="100%" stopColor="#DC2626" stopOpacity="1" />
                    </linearGradient>
                    <linearGradient id="glowGrad" x1="0%" x2="100%" y1="0%" y2="100%">
                      <stop offset="0%" stopColor="#DC2626" stopOpacity="0.25" />
                      <stop offset="100%" stopColor="#DC2626" stopOpacity="0" />
                    </linearGradient>
                  </defs>

                  {/* Grid hairlines */}
                  <line stroke="#E3E2DF" strokeDasharray="2 4" strokeWidth="1" x1="40" x2="580" y1="30" y2="30" />
                  <line stroke="#E3E2DF" strokeDasharray="2 4" strokeWidth="1" x1="40" x2="580" y1="100" y2="100" />
                  <line stroke="#E3E2DF" strokeDasharray="2 4" strokeWidth="1" x1="40" x2="580" y1="170" y2="100" />

                  {/* Primary Trace Rail: Root -> d1 -> Target */}
                  <path
                    d="M 60 100 C 130 100, 160 50, 230 50 C 310 50, 360 90, 430 90 C 490 90, 500 100, 540 100"
                    stroke="url(#traceGrad)"
                    strokeLinecap="round"
                    strokeWidth="2"
                    style={{
                      strokeDasharray: 700,
                      animation: awakened ? 'tracefield-draw 2.5s cubic-bezier(0.4, 0, 0.2, 1) forwards' : 'none',
                    }}
                  />

                  {/* Auxiliary Branch */}
                  <path
                    d="M 60 100 C 140 100, 170 150, 240 150 C 320 150, 360 120, 430 105"
                    stroke="#C5C6CC"
                    strokeDasharray="4 6"
                    strokeLinecap="round"
                    strokeWidth="1.5"
                    className="transition-opacity duration-1000"
                    style={{ opacity: awakened ? 1 : 0 }}
                  />

                  {/* Convergence corridor */}
                  <path
                    d="M 230 50 C 310 50, 320 100, 430 100 L 540 100"
                    stroke="#2563EB"
                    strokeLinecap="round"
                    strokeOpacity="0.85"
                    strokeWidth="1.75"
                  />

                  {/* Evidence Target Pulse */}
                  <circle
                    className="animate-ping"
                    cx="540"
                    cy="100"
                    fill="url(#glowGrad)"
                    r="14"
                    style={{ animationDuration: '3s' }}
                  />

                  {/* ROOT Node */}
                  <g
                    transform="translate(60, 100)"
                    style={{
                      animation: awakened ? 'node-awaken 0.6s cubic-bezier(0.16, 1, 0.3, 1) forwards 0.15s' : 'none',
                      opacity: awakened ? 1 : 0,
                    }}
                  >
                    <circle cx="0" cy="0" fill="#1B1C1A" r="7" />
                    <circle cx="0" cy="0" fill="#FFFFFF" r="3" />
                    <text
                      className="font-[var(--font-family-mono)] text-[10px] tracking-wider font-medium"
                      fill="#1B1C1A"
                      x="-4"
                      y="-14"
                    >
                      ROOT [main]
                    </text>
                  </g>

                  {/* Node d=1 */}
                  <g
                    transform="translate(230, 50)"
                    style={{
                      animation: awakened ? 'node-awaken 0.6s cubic-bezier(0.16, 1, 0.3, 1) forwards 0.9s' : 'none',
                      opacity: awakened ? 1 : 0,
                    }}
                  >
                    <circle cx="0" cy="0" fill="#FAF9F6" r="5" stroke="#5C5E63" strokeWidth="2" />
                    <circle cx="0" cy="0" fill="#5C5E63" r="1.5" />
                    <text className="font-[var(--font-family-mono)] text-[10px] font-medium" fill="#5C5E63" x="-12" y="-12">
                      d=1
                    </text>
                  </g>

                  {/* Node d=1 Sub */}
                  <g
                    transform="translate(240, 150)"
                    style={{
                      animation: awakened ? 'node-awaken 0.6s cubic-bezier(0.16, 1, 0.3, 1) forwards 1.3s' : 'none',
                      opacity: awakened ? 1 : 0,
                    }}
                  >
                    <circle cx="0" cy="0" fill="#FAF9F6" r="4.5" stroke="#C5C6CC" strokeWidth="1.5" />
                    <text className="font-[var(--font-family-mono)] text-[10px] font-medium" fill="#5C5E63" x="-10" y="18">
                      d=1
                    </text>
                  </g>

                  {/* Node d=2 Transit */}
                  <g
                    transform="translate(430, 90)"
                    style={{
                      animation: awakened ? 'node-awaken 0.6s cubic-bezier(0.16, 1, 0.3, 1) forwards 1.75s' : 'none',
                      opacity: awakened ? 1 : 0,
                    }}
                  >
                    <circle cx="0" cy="0" fill="#FFFFFF" r="5.5" stroke="#2563EB" strokeWidth="2" />
                    <circle cx="0" cy="0" fill="#2563EB" r="2" />
                    <text className="font-[var(--font-family-mono)] text-[10px] font-medium" fill="#2563EB" x="-14" y="-12">
                      d=2
                    </text>
                  </g>

                  {/* TARGET Node */}
                  <g
                    transform="translate(540, 100)"
                    style={{
                      animation: awakened ? 'node-awaken 0.6s cubic-bezier(0.16, 1, 0.3, 1) forwards 2.1s' : 'none',
                      opacity: awakened ? 1 : 0,
                    }}
                  >
                    <circle cx="0" cy="0" fill="#DC2626" r="8" />
                    <circle cx="0" cy="0" fill="#FFFFFF" r="3" />
                    <text
                      className="font-[var(--font-family-mono)] text-[11px] font-semibold tracking-wider"
                      fill="#DC2626"
                      textAnchor="middle"
                      x="0"
                      y="24"
                    >
                      TARGET
                    </text>
                  </g>
                </svg>
              </div>

              <div className="mt-[var(--spacing-space-sm)] pt-[var(--spacing-space-xs)] flex items-center justify-between text-on-surface-variant font-[var(--font-family-mono)] text-[11px]">
                <span>Abstract brand visualization · Illustrative concept representation</span>
              </div>
            </div>
          </section>

          {/* RIGHT: 44% Authentication Workspace */}
          <section className="w-full lg:w-[44%] flex flex-col justify-center py-[var(--spacing-space-sm)] lg:py-[var(--spacing-space-md)]">
            <div className="w-full bg-surface-container-lowest rounded-[var(--radius-xl)] p-[var(--spacing-space-lg)] lg:p-[var(--spacing-space-xl)] shadow-md transition-all duration-300 relative border border-surface-container-high/60">
              
              {/* Tab Switcher */}
              <div className="w-full flex items-center bg-surface-container-low p-1 rounded-[var(--radius-lg)] mb-[var(--spacing-space-lg)]">
                <button
                  type="button"
                  onClick={() => {
                    setTab('signin')
                    setError(null)
                  }}
                  className={`flex-1 py-[var(--spacing-space-xs)] rounded-[var(--radius-DEFAULT)] font-[var(--font-family-body)] text-[13px] leading-[18px] transition-all ${
                    tab === 'signin'
                      ? 'bg-surface-container-lowest text-on-surface shadow-sm font-semibold'
                      : 'text-secondary hover:text-on-surface'
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTab('signup')
                    setError(null)
                  }}
                  className={`flex-1 py-[var(--spacing-space-xs)] rounded-[var(--radius-DEFAULT)] font-[var(--font-family-body)] text-[13px] leading-[18px] transition-all ${
                    tab === 'signup'
                      ? 'bg-surface-container-lowest text-on-surface shadow-sm font-semibold'
                      : 'text-secondary hover:text-on-surface'
                  }`}
                >
                  Create Workspace
                </button>
              </div>

              {/* STATE 1: SIGN IN */}
              {tab === 'signin' ? (
                <div className="flex flex-col">
                  {/* Status Badge */}
                  <div className="inline-flex items-center gap-[var(--spacing-space-xs)] px-[var(--spacing-space-xs)] py-0.5 rounded bg-surface-container-high text-on-surface w-fit mb-[var(--spacing-space-sm)] font-[var(--font-family-mono)] text-[11px] leading-[14px] tracking-wider uppercase font-medium">
                    <span className="w-1.5 h-1.5 rounded-full bg-primary-container" />
                    <span>WORKSPACE ACCESS</span>
                  </div>

                  <h2 className="font-[var(--font-family-headline)] text-[24px] leading-[32px] text-on-surface font-normal mb-[var(--spacing-space-xs)]">
                    Welcome back.
                  </h2>
                  <p className="text-[14px] leading-[22px] text-secondary mb-[var(--spacing-space-lg)]">
                    Continue to your software supply-chain intelligence workspace.
                  </p>

                  {/* Primary OAuth CTA */}
                  <button
                    type="button"
                    onClick={handleGitHubAuth}
                    className="w-full py-2.5 px-[var(--spacing-space-md)] rounded-[var(--radius-DEFAULT)] bg-on-surface text-surface flex items-center justify-center gap-[var(--spacing-space-sm)] font-[var(--font-family-body)] text-[13px] font-semibold transition-transform hover:-translate-y-0.5 active:translate-y-0 shadow-sm"
                  >
                    <svg aria-hidden="true" className="w-4 h-4 fill-current" viewBox="0 0 24 24">
                      <path
                        fillRule="evenodd"
                        clipRule="evenodd"
                        d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"
                      />
                    </svg>
                    <span>Continue with GitHub</span>
                  </button>

                  {/* Hairline Divider */}
                  <div className="relative my-[var(--spacing-space-lg)] flex items-center justify-center">
                    <div className="w-full h-px bg-surface-container-high" />
                    <span className="absolute px-[var(--spacing-space-sm)] bg-surface-container-lowest font-[var(--font-family-mono)] text-[11px] leading-[14px] text-secondary uppercase tracking-wider">
                      or continue with email
                    </span>
                  </div>

                  {error && (
                    <div
                      role="alert"
                      className="mb-[var(--spacing-space-md)] p-[var(--spacing-space-sm)] rounded bg-error-container/40 border border-error/30 flex items-center gap-[var(--spacing-space-xs)] text-error text-[13px]"
                    >
                      <AlertCircle className="w-4 h-4 shrink-0" />
                      <span>{error}</span>
                    </div>
                  )}

                  <form onSubmit={handleSubmit} className="flex flex-col gap-[var(--spacing-space-md)]">
                    <Input
                      id="signin-email"
                      type="email"
                      label="Work Email"
                      placeholder="you@company.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                    />

                    <Input
                      id="signin-password"
                      type="password"
                      label="Password"
                      placeholder="Enter your password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      rightAction={
                        <a
                          href="#forgot"
                          onClick={(e) => e.preventDefault()}
                          className="font-[var(--font-family-mono)] text-[11px] text-primary hover:underline"
                        >
                          Forgot password?
                        </a>
                      }
                      required
                    />

                    <Button type="submit" variant="primary" size="md" className="w-full mt-1">
                      Sign In
                    </Button>
                  </form>

                  <div className="mt-[var(--spacing-space-lg)] pt-[var(--spacing-space-xs)] text-center text-[13px] leading-[20px] text-secondary">
                    Don't have an account?{' '}
                    <button
                      type="button"
                      onClick={() => setTab('signup')}
                      className="text-primary hover:underline font-semibold ml-1"
                    >
                      Create an account
                    </button>
                  </div>

                  <div className="mt-[var(--spacing-space-md)] p-[var(--spacing-space-sm)] rounded bg-surface-container-low flex items-center gap-[var(--spacing-space-xs)] text-on-surface-variant font-[var(--font-family-mono)] text-[11px] leading-[14px]">
                    <Lock className="w-4 h-4 text-secondary shrink-0" />
                    <span>Enterprise SSO — provides sign-in and workspace creation</span>
                  </div>
                </div>
              ) : (
                /* STATE 2: CREATE WORKSPACE */
                <div className="flex flex-col">
                  {/* Status Badge */}
                  <div className="inline-flex items-center gap-[var(--spacing-space-xs)] px-[var(--spacing-space-xs)] py-0.5 rounded bg-surface-container-high text-on-surface w-fit mb-[var(--spacing-space-sm)] font-[var(--font-family-mono)] text-[11px] leading-[14px] tracking-wider uppercase font-medium">
                    <span className="w-1.5 h-1.5 rounded-full bg-primary-container" />
                    <span>INITIALIZE DOSSIER</span>
                  </div>

                  <h2 className="font-[var(--font-family-headline)] text-[24px] leading-[32px] text-on-surface font-normal mb-[var(--spacing-space-xs)]">
                    Create workspace.
                  </h2>
                  <p className="text-[14px] leading-[22px] text-secondary mb-[var(--spacing-space-lg)]">
                    Provision deterministic telemetry and causal analysis for your repositories.
                  </p>

                  <button
                    type="button"
                    onClick={handleGitHubAuth}
                    className="w-full py-2.5 px-[var(--spacing-space-md)] rounded-[var(--radius-DEFAULT)] bg-on-surface text-surface flex items-center justify-center gap-[var(--spacing-space-sm)] font-[var(--font-family-body)] text-[13px] font-semibold transition-transform hover:-translate-y-0.5 active:translate-y-0 shadow-sm"
                  >
                    <svg aria-hidden="true" className="w-4 h-4 fill-current" viewBox="0 0 24 24">
                      <path
                        fillRule="evenodd"
                        clipRule="evenodd"
                        d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"
                      />
                    </svg>
                    <span>Register with GitHub</span>
                  </button>

                  <div className="relative my-[var(--spacing-space-lg)] flex items-center justify-center">
                    <div className="w-full h-px bg-surface-container-high" />
                    <span className="absolute px-[var(--spacing-space-sm)] bg-surface-container-lowest font-[var(--font-family-mono)] text-[11px] leading-[14px] text-secondary uppercase tracking-wider">
                      or enter organization details
                    </span>
                  </div>

                  <form onSubmit={handleSubmit} className="flex flex-col gap-[var(--spacing-space-md)]">
                    <Input
                      id="signup-name"
                      label="Full Name"
                      placeholder="Dr. Evelyn Vance"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      required
                    />

                    <Input
                      id="signup-email"
                      type="email"
                      label="Work Email"
                      placeholder="evelyn@defense-systems.internal"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                    />

                    <Input
                      id="signup-password"
                      type="password"
                      label="Password"
                      placeholder="At least 12 characters"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                    />

                    <Button type="submit" variant="primary" size="md" className="w-full mt-1">
                      Create Workspace
                    </Button>
                  </form>

                  <div className="mt-[var(--spacing-space-lg)] pt-[var(--spacing-space-xs)] text-center text-[13px] leading-[20px] text-secondary">
                    Already have an account?{' '}
                    <button
                      type="button"
                      onClick={() => setTab('signin')}
                      className="text-primary hover:underline font-semibold ml-1"
                    >
                      Sign in
                    </button>
                  </div>

                  <div className="mt-[var(--spacing-space-md)] text-center font-[var(--font-family-mono)] text-[11px] leading-[14px] text-on-surface-variant">
                    By creating a workspace, you accept the Terms of Service & Privacy Policy.
                  </div>
                </div>
              )}
            </div>
          </section>
        </div>
      </main>

      {/* Footer */}
      <footer className="w-full py-[var(--spacing-space-md)] px-[var(--spacing-margin)] md:px-[var(--spacing-margin-desktop)] flex flex-col sm:flex-row items-center justify-between gap-[var(--spacing-space-sm)] font-[var(--font-family-mono)] text-[11px] leading-[14px] text-on-surface-variant pb-8">
        <div className="flex items-center gap-[var(--spacing-space-sm)] text-secondary">
          <span>© RootTrace Inc.</span>
        </div>
        <div className="flex items-center gap-[var(--spacing-space-md)]">
          <span className="text-secondary hover:text-on-surface transition-colors cursor-pointer">Privacy Policy</span>
          <span className="text-outline-variant">/</span>
          <span className="text-secondary hover:text-on-surface transition-colors cursor-pointer">Terms of Service</span>
          <span className="text-outline-variant">/</span>
          <span className="text-secondary hover:text-on-surface transition-colors cursor-pointer">Documentation</span>
        </div>
      </footer>
    </div>
  )
}
