import { Link } from 'react-router-dom'
import { ShieldCheck, ArrowLeft } from 'lucide-react'

export default function PrivacyPage() {
  return (
    <div className="min-h-screen bg-[#F8FAFC] py-12 px-4 sm:px-6">
      <div className="max-w-3xl mx-auto bg-white rounded-2xl border border-slate-200 shadow-xs p-8 sm:p-10 space-y-6">
        <div className="flex items-center justify-between gap-4 border-b border-slate-100 pb-5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#2563EB] text-white">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-900">RootTrace Privacy Policy</h1>
              <p className="text-xs text-slate-500">Software Dependency Security Workspace</p>
            </div>
          </div>
          <Link
            to="/login"
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#2563EB] hover:text-[#1D4ED8]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Sign In
          </Link>
        </div>

        <div className="space-y-4 text-sm text-slate-600 leading-relaxed">
          <section className="space-y-1.5">
            <h2 className="text-base font-semibold text-slate-900">1. Information We Collect</h2>
            <p>
              When you sign in with Google, GitHub, or email, RootTrace stores only your account
              identifier, email address, display name, and optional profile avatar URL to isolate
              your security scans and authenticate API requests.
            </p>
          </section>

          <section className="space-y-1.5">
            <h2 className="text-base font-semibold text-slate-900">2. Lockfile & Scan Data</h2>
            <p>
              Uploaded lockfiles (<code className="font-mono">package-lock.json</code>,{' '}
              <code className="font-mono">poetry.lock</code>,{' '}
              <code className="font-mono">requirements.txt</code>) and public GitHub repository
              metadata are parsed solely to compute dependency graphs, check public vulnerability
              feeds (OSV.dev, NVD, FIRST EPSS, CISA KEV), and generate remediation guidance.
            </p>
          </section>

          <section className="space-y-1.5">
            <h2 className="text-base font-semibold text-slate-900">3. Data Sharing</h2>
            <p>
              RootTrace does not sell user data or share personal profile information with third
              parties. OAuth tokens are verified only during sign-in to issue your RootTrace
              session JWT.
            </p>
          </section>
        </div>
      </div>
    </div>
  )
}
