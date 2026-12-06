import { Link, useNavigate } from 'react-router-dom'
import PageContainer from '../components/layout/PageContainer'
import ExposureRoute from '../components/trace/ExposureRoute'
import { RouteSkeletonCard } from '../components/common/Skeleton'
import { EmptyState } from '../components/common/EmptyState'
import RepositoryOnboardingCard from '../components/scan/RepositoryOnboardingCard'
import { useScan } from '../context/useScan'
import { ArrowRight, GitBranch, ShieldAlert, AlertCircle } from 'lucide-react'

export default function DashboardPage() {
  const navigate = useNavigate()
  const {
    scopeMetrics: metrics,
    exposureRoutes: routes,
    findings,
    graphNodes,
    currentScan,
    backendOffline,
    isDemoMode,
    setDemoMode,
    isLoading,
  } = useScan()

  const usingSample = isDemoMode

  // Exact counts computed directly from the active findings array
  const directFindings = findings.filter((f) => f.depth <= 1).length
  const transitiveFindings = findings.filter((f) => f.depth >= 2).length
  const blockingCount = findings.filter(
    (f) => f.isKev || f.riskScore >= 0.7 || f.riskPriority === 'Critical'
  ).length
  const kevCount = findings.filter((f) => f.isKev).length
  const highRiskOnlyCount = Math.max(0, blockingCount - kevCount)

  // Exact severity distribution from findings (guaranteed to sum to findings.length)
  const critCount = findings.filter((f) => f.riskPriority === 'Critical').length
  const highCount = findings.filter((f) => f.riskPriority === 'High').length
  const medCount = findings.filter((f) => f.riskPriority === 'Medium').length
  const lowCount = findings.filter((f) => f.riskPriority === 'Low').length

  // Exact fix readiness from findings
  const fixableCount = findings.filter(
    (f) => Boolean(f.fixedVersion) && f.fixedVersion !== 'None known' && f.fixedVersion !== 'Unfixed'
  ).length
  const unfixedCount = findings.length - fixableCount

  // Exact package breakdown from graph nodes when loaded
  const directPackages = graphNodes.filter((n) => n.depth === 1).length
  const transitivePackages = graphNodes.filter((n) => n.depth >= 2).length
  const totalPackages = currentScan ? currentScan.package_count : metrics.resolvedNodes

  return (
    <PageContainer>
      {/* 1. Crisp Page Header */}
      <header className="pt-2 pb-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
            Security Overview
          </h1>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => navigate('/findings')}
            className="px-3.5 py-2 bg-white hover:bg-slate-50 text-slate-700 text-xs font-semibold rounded-lg border border-slate-300 transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <ShieldAlert className="w-4 h-4 text-slate-500" />
            <span>Vulnerabilities ({findings.length})</span>
          </button>
          <button
            type="button"
            onClick={() => navigate('/graph')}
            className="px-3.5 py-2 bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold rounded-lg transition-colors flex items-center gap-1.5 shadow-xs cursor-pointer"
          >
            <GitBranch className="w-4 h-4" />
            <span>Dependency Graph</span>
          </button>
        </div>
      </header>

      {/* Backend connection notice (only shown when unreachable) */}
      {backendOffline && (
        <div className="mb-5 p-3.5 rounded-xl bg-amber-50 border border-amber-200 text-amber-900 text-xs flex items-center gap-2.5">
          <AlertCircle className="w-4 h-4 text-amber-600 shrink-0" />
          <span>
            Unable to reach the scan backend API right now. If the server is waking up from sleep, please wait a moment and retry.
          </span>
        </div>
      )}

      {/* 2. Scan Input */}
      <section className="mb-6">
        <RepositoryOnboardingCard />
      </section>

      {/* 3. Exact, Dynamic 4-Card KPI Summary */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-8">
        {/* Card 1: Total Packages */}
        <div className="bg-white rounded-xl p-5 border border-slate-200 shadow-xs flex flex-col justify-between">
          <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
            Total Packages
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-slate-900">
              {totalPackages.toLocaleString()}
            </span>
          </div>
          <p className="text-xs text-slate-500 mt-2 font-mono">
            {directPackages > 0 || transitivePackages > 0
              ? `${directPackages} direct · ${transitivePackages} transitive`
              : currentScan
              ? `${currentScan.dependency_count} dependency edges`
              : '0 dependencies'}
          </p>
        </div>

        {/* Card 2: Exact Vulnerabilities Breakdown */}
        <div className="bg-white rounded-xl p-5 border border-slate-200 shadow-xs flex flex-col justify-between">
          <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
            Vulnerabilities
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-slate-900">
              {findings.length}
            </span>
            <span className="text-xs text-slate-500">
              ({directFindings} direct, {transitiveFindings} transitive)
            </span>
          </div>

          <div className="mt-3 flex flex-col gap-1.5">
            <div className="h-2 w-full bg-slate-100 rounded-full overflow-hidden flex">
              <div
                className="h-full bg-red-600"
                style={{
                  width: findings.length > 0 ? `${(critCount / findings.length) * 100}%` : '0%',
                }}
                title={`Critical: ${critCount}`}
              />
              <div
                className="h-full bg-orange-500"
                style={{
                  width: findings.length > 0 ? `${(highCount / findings.length) * 100}%` : '0%',
                }}
                title={`High: ${highCount}`}
              />
              <div
                className="h-full bg-amber-400"
                style={{
                  width: findings.length > 0 ? `${(medCount / findings.length) * 100}%` : '0%',
                }}
                title={`Medium: ${medCount}`}
              />
              <div
                className="h-full bg-slate-400"
                style={{
                  width: findings.length > 0 ? `${(lowCount / findings.length) * 100}%` : '0%',
                }}
                title={`Low: ${lowCount}`}
              />
            </div>
            <div className="flex items-center justify-between text-[11px] font-mono text-slate-600">
              <span>{critCount} Crit</span>
              <span>{highCount} High</span>
              <span>{medCount} Med</span>
              <span>{lowCount} Low</span>
            </div>
          </div>
        </div>

        {/* Card 3: Policy Gate */}
        <div
          className={`rounded-xl p-5 border shadow-xs flex flex-col justify-between ${
            blockingCount > 0
              ? 'bg-red-50/50 border-red-200'
              : 'bg-emerald-50/50 border-emerald-200'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-600 uppercase tracking-wider">
              Policy Blockers
            </span>
            <span
              className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                blockingCount > 0
                  ? 'bg-red-600 text-white'
                  : 'bg-emerald-600 text-white'
              }`}
            >
              {blockingCount > 0 ? 'Blocked' : 'Passing'}
            </span>
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span
              className={`text-3xl font-bold ${
                blockingCount > 0 ? 'text-red-700' : 'text-emerald-700'
              }`}
            >
              {blockingCount}
            </span>
          </div>
          <p className="text-xs text-slate-600 mt-2 font-mono">
            {kevCount} CISA KEV · {highRiskOnlyCount} R ≥ 0.70
          </p>
        </div>

        {/* Card 4: Dynamic Fix Readiness */}
        <div className="bg-white rounded-xl p-5 border border-slate-200 shadow-xs flex flex-col justify-between">
          <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
            Fix Readiness
          </span>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-slate-900">
              {fixableCount}
              <span className="text-base font-normal text-slate-400"> / {findings.length}</span>
            </span>
          </div>
          <p className="text-xs text-slate-500 mt-2">
            {findings.length === 0
              ? 'No vulnerabilities'
              : unfixedCount === 0
              ? 'All findings have patched versions'
              : `${unfixedCount} awaiting upstream patch`}
          </p>
        </div>
      </section>

      {/* 4. Top Vulnerability Paths */}
      <section className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4">
          <h2 className="text-lg font-bold text-slate-900">
            Vulnerability Paths {usingSample && '(Sample)'}
          </h2>

          <Link
            to="/findings"
            className="text-xs font-semibold text-blue-600 hover:text-blue-700 flex items-center gap-1 shrink-0"
          >
            <span>View all ({findings.length})</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        {isLoading ? (
          <div className="flex flex-col gap-3">
            <RouteSkeletonCard />
            <RouteSkeletonCard />
          </div>
        ) : routes.length > 0 ? (
          <div className="flex flex-col gap-3">
            {routes.slice(0, 6).map((route) => (
              <ExposureRoute key={route.id} route={route} />
            ))}
          </div>
        ) : !currentScan && !usingSample ? (
          <EmptyState
            icon="search"
            title="No Scans Yet"
            description="Upload a package-lock.json, poetry.lock, or requirements.txt file—or scan a public GitHub repository above—to inspect real vulnerabilities."
            actionLabel="Load Sample Project"
            onAction={() => setDemoMode(true)}
          />
        ) : (
          <EmptyState
            icon="verified"
            title="No Vulnerabilities Found"
            description="No vulnerable packages were detected in this scan."
            actionLabel="View Findings"
            onAction={() => navigate('/findings')}
          />
        )}
      </section>
    </PageContainer>
  )
}
