import { useNavigate } from 'react-router-dom'
import { Plus, LogOut } from 'lucide-react'
import { useScan } from '../../context/useScan'
import { useAuth } from '../../context/useAuth'

export default function Header() {
  const navigate = useNavigate()
  const { currentScan, scansList, findings, scopeMetrics, isDemoMode, setDemoMode } = useScan()
  const { user, logout } = useAuth()

  const usingSampleFallback = isDemoMode || (!currentScan && scansList.length === 0)
  const repoName = currentScan?.repository_name || (usingSampleFallback ? 'payment-api' : 'No repository scanned')
  const branchName = currentScan?.branch || (usingSampleFallback ? 'main' : '—')
  const activeFindingsCount = findings.length
  const kevCount = scopeMetrics.activeKevCount

  const handleNewScan = () => {
    navigate(`/overview?newScan=${Date.now()}`)
  }

  const handleLogout = () => {
    logout()
    navigate('/login', { replace: true })
  }

  const displayName = user?.full_name || user?.email || 'Account'
  const initials = displayName.trim().charAt(0).toUpperCase() || 'R'

  return (
    <header className="fixed top-0 left-0 md:left-[230px] right-0 h-14 bg-white/95 backdrop-blur-sm border-b border-slate-200 z-40">
      <div className="h-14 w-full px-6 flex items-center justify-between gap-4">
        {/* Left: Brand (mobile) + Active Repository Context */}
        <div className="flex items-center gap-3 min-w-0">
          <span className="md:hidden text-lg font-bold text-slate-900 tracking-tight">
            RootTrace
          </span>

          <div className="hidden sm:flex items-center gap-2 px-2.5 py-1 rounded-md bg-slate-100 border border-slate-200 font-mono text-xs text-slate-800">
            <span className="font-semibold truncate max-w-[180px]">{repoName}</span>
            <span className="text-slate-400">/</span>
            <span className="text-slate-600">{branchName}</span>
          </div>

          <div className="hidden lg:flex items-center gap-2 text-xs">
            <span className="px-2.5 py-1 rounded-md bg-slate-100 text-slate-700 font-medium">
              {activeFindingsCount} {activeFindingsCount === 1 ? 'Vulnerability' : 'Vulnerabilities'}
            </span>
            {kevCount > 0 ? (
              <span className="px-2.5 py-1 rounded-md bg-red-50 text-red-700 border border-red-200 font-semibold flex items-center gap-1.5">
                <span className="w-1.5 h-1.5 rounded-full bg-red-600" />
                {kevCount} Exploited in Wild (KEV)
              </span>
            ) : (
              <span className="px-2.5 py-1 rounded-md bg-emerald-50 text-emerald-700 border border-emerald-200 font-medium">
                0 Active KEV
              </span>
            )}
          </div>
        </div>

        {/* Right: Mode Switcher + Working New Scan Button */}
        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setDemoMode(!isDemoMode)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors cursor-pointer flex items-center gap-2 ${
              usingSampleFallback
                ? 'bg-amber-50 text-amber-800 border-amber-200 hover:bg-amber-100'
                : 'bg-emerald-50 text-emerald-800 border-emerald-200 hover:bg-emerald-100'
            }`}
            title="Switch between sample demo data and your real scanned projects"
          >
            <span
              className={`w-2 h-2 rounded-full ${
                usingSampleFallback ? 'bg-amber-500' : 'bg-emerald-600'
              }`}
            />
            <span>{usingSampleFallback ? 'Sample Mode' : 'Live Mode'}</span>
          </button>

          <button
            type="button"
            onClick={handleNewScan}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-blue-600 text-white hover:bg-blue-700 transition-colors cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>New Scan</span>
          </button>

          {user && (
            <div className="flex items-center gap-2 pl-2 border-l border-slate-200">
              <div
                className="hidden sm:flex items-center gap-2 text-xs text-slate-700"
                title={`${displayName} (${user.auth_provider})`}
              >
                {user.avatar_url ? (
                  <img
                    src={user.avatar_url}
                    alt={displayName}
                    className="w-6 h-6 rounded-full object-cover border border-slate-200"
                  />
                ) : (
                  <span className="w-6 h-6 rounded-full bg-slate-900 text-white text-[11px] font-semibold flex items-center justify-center">
                    {initials}
                  </span>
                )}
                <span className="font-medium max-w-[120px] truncate">{displayName}</span>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                title="Sign out"
                aria-label="Sign out"
                className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-colors cursor-pointer"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}
