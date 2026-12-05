import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import PageContainer from '../components/layout/PageContainer'
import ExposureRoute from '../components/trace/ExposureRoute'
import { RouteSkeletonCard } from '../components/common/Skeleton'
import { EmptyState } from '../components/common/EmptyState'
import Icon from '../components/common/Icon'
import RepositoryOnboardingCard from '../components/scan/RepositoryOnboardingCard'
import { useScan } from '../context/ScanContext'

type RouteViewTab = 'active' | 'skeleton' | 'empty'

export default function DashboardPage() {
  const navigate = useNavigate()
  const {
    scopeMetrics: metrics,
    monitoredRepos: repos,
    exposureRoutes: routes,
    isDemoMode,
    currentScan,
    isLoading,
  } = useScan()

  const [routeTab, setRouteTab] = useState<RouteViewTab>('active')

  return (
    <PageContainer>
      {/* 1. Editorial Header & Master Actions */}
      <header className="pt-2 md:pt-4 pb-6 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="flex flex-col gap-1.5 max-w-3xl">
          <div className="flex items-center gap-2">
            <span className="font-code-inline text-[11px] uppercase tracking-widest text-primary font-semibold">
              ROOTTRACE // INTELLIGENCE FIELD
            </span>
            {isDemoMode && (
              <span className="font-code-inline text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded bg-surface-container border border-surface-container-high text-secondary">
                STATIC DEMO FIXTURE
              </span>
            )}
            {currentScan && !isDemoMode && (
              <span className="font-code-inline text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded bg-primary/10 border border-primary/30 text-primary font-bold">
                LIVE PERSISTED SCAN
              </span>
            )}
          </div>
          <h1 className="font-headline-lg text-headline-lg text-on-surface tracking-tight font-normal">
            Security Intelligence
          </h1>
          <p className="font-body-md text-body-md text-secondary">
            Continuous supply-chain intelligence, deterministic triage, and evidence-linked remediation guidance across managed package topologies.
          </p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0 flex-wrap">
          <button
            onClick={() => navigate('/findings')}
            className="px-3.5 py-2 bg-surface-container hover:bg-surface-container-high text-on-surface font-label-lg text-label-lg rounded transition-colors flex items-center gap-1.5 shadow-sm border border-surface-container-high focus-visible:ring-2 focus-visible:ring-primary outline-none cursor-pointer"
          >
            <Icon name="gavel" size={18} className="text-secondary" aria-hidden="true" />
            <span>Evaluate Policy Gates</span>
          </button>
          <button
            onClick={() => navigate('/graph')}
            className="px-3.5 py-2 bg-primary text-on-primary hover:bg-primary-hover font-label-lg text-label-lg rounded transition-colors flex items-center gap-1.5 shadow-sm active:scale-[0.98] focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 outline-none cursor-pointer"
          >
            <Icon name="hub" size={18} aria-hidden="true" />
            <span>Explore Topology Graph</span>
          </button>
        </div>
      </header>

      {/* 2. REPOSITORY ONBOARDING & SCAN INPUT */}
      <section className="mb-6">
        <RepositoryOnboardingCard />
      </section>

      {/* 3. SECURITY PULSE (Asymmetric Exposure Canvas) */}
      <section className="bg-surface-container-lowest rounded-xl p-5 md:p-6 shadow-sm border border-surface-container-high/60">
        <div className="flex flex-col xl:flex-row items-stretch justify-between gap-6">
          {/* Scope Anchor */}
          <div className="xl:w-1/4 flex flex-col justify-between pr-0 xl:pr-4 border-b xl:border-b-0 xl:border-r border-surface-container-high/60 pb-5 xl:pb-0">
            <div className="flex flex-col gap-1">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-primary" aria-hidden="true" />
                <span className="font-code-inline text-[11px] uppercase text-secondary tracking-wider font-medium">
                  Topology Scope
                </span>
              </div>
              <div className="flex items-baseline gap-2 mt-1">
                <span className="font-headline-xl text-headline-xl text-on-surface font-normal">
                  {metrics.monitoredRepos}
                </span>
                <span className="font-headline-sm text-headline-sm text-secondary font-normal">
                  Monitored Repos
                </span>
              </div>
            </div>

            <div className="pt-4 flex flex-col gap-1">
              <div className="flex items-baseline gap-2">
                <span className="font-code-inline text-[20px] font-semibold text-on-surface">
                  {metrics.resolvedNodes.toLocaleString()}
                </span>
                <span className="font-code-inline text-[11px] text-secondary">
                  Resolved Dependencies
                </span>
              </div>
              <p className="font-body-sm text-[12px] text-secondary leading-normal">
                Resolved direct &amp; transitive packages across project lockfiles.
              </p>
            </div>
          </div>

          {/* Vulnerability Baseline & Severity Bar */}
          <div className="xl:w-1/2 flex flex-col justify-between py-1 px-0 xl:px-4">
            <div>
              <div className="flex items-center justify-between">
                <span className="font-code-inline text-[11px] uppercase text-secondary tracking-wider font-medium">
                  Active Exposure Spectrum
                </span>
                <span className="font-code-inline text-[11px] text-secondary italic">
                  Ranked by R(d,v), not CVSS alone
                </span>
              </div>

              <div className="flex items-baseline gap-3 mt-space-xs">
                <span className="font-headline-xl text-headline-xl text-on-surface font-normal">
                  {metrics.activeFindings}
                </span>
                <span className="font-headline-sm text-headline-sm text-secondary font-normal">
                  Actionable Vulnerabilities
                </span>
              </div>
              <div className="text-xs text-stone-500 font-code-inline mt-0.5">
                Deterministic risk prioritizes by exploitability and dependency depth.
              </div>
            </div>

            {/* Severity Distribution Track */}
            <div className="flex flex-col gap-2 my-space-md">
              <div className="h-2.5 w-full bg-surface-container-high rounded-full overflow-hidden flex">
                <div
                  className="h-full bg-primary transition-all duration-500"
                  style={{ width: metrics.activeFindings > 0 ? `${(metrics.distribution.critical / metrics.activeFindings) * 100}%` : '0%' }}
                  title={`Critical: ${metrics.distribution.critical}`}
                />
                <div
                  className="h-full bg-tertiary-container transition-all duration-500"
                  style={{ width: metrics.activeFindings > 0 ? `${(metrics.distribution.high / metrics.activeFindings) * 100}%` : '0%' }}
                  title={`High: ${metrics.distribution.high}`}
                />
                <div
                  className="h-full bg-secondary transition-all duration-500"
                  style={{ width: metrics.activeFindings > 0 ? `${(metrics.distribution.medium / metrics.activeFindings) * 100}%` : '0%' }}
                  title={`Medium: ${metrics.distribution.medium}`}
                />
                <div
                  className="h-full bg-surface-dim transition-all duration-500"
                  style={{ width: metrics.activeFindings > 0 ? `${(metrics.distribution.low / metrics.activeFindings) * 100}%` : '0%' }}
                  title={`Low: ${metrics.distribution.low}`}
                />
              </div>

              {/* Micro Legend Baseline */}
              <div className="grid grid-cols-4 gap-2 pt-1 font-code-inline text-label-sm">
                <div className="flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded bg-primary" />
                  <span className="text-on-surface font-medium">
                    {metrics.distribution.critical.toString().padStart(2, '0')}
                  </span>
                  <span className="text-secondary text-[10px] hidden sm:inline">CRIT</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded bg-tertiary-container" />
                  <span className="text-on-surface font-medium">
                    {metrics.distribution.high.toString().padStart(2, '0')}
                  </span>
                  <span className="text-secondary text-[10px] hidden sm:inline">HIGH</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded bg-secondary" />
                  <span className="text-on-surface font-medium">
                    {metrics.distribution.medium.toString().padStart(2, '0')}
                  </span>
                  <span className="text-secondary text-[10px] hidden sm:inline">MED</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded bg-surface-dim" />
                  <span className="text-on-surface font-medium">
                    {metrics.distribution.low.toString().padStart(2, '0')}
                  </span>
                  <span className="text-secondary text-[10px] hidden sm:inline">LOW</span>
                </div>
              </div>
            </div>

            <div className="pt-2 border-t border-surface-container-high/40 flex items-center justify-between text-secondary font-code-inline text-xs">
              <span>Policy Gate Threshold: R &ge; 0.50</span>
              <span className="text-primary font-semibold">Strict Zero-KEV</span>
            </div>
          </div>

          {/* KEV Spotlight Anchor */}
          <div className="xl:w-1/4 flex flex-col justify-between pl-0 xl:pl-4 border-t xl:border-t-0 xl:border-l border-surface-container-high/60 pt-5 xl:pt-0">
            <div className="flex flex-col gap-1">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-primary animate-pulse" />
                <span className="font-code-inline text-[11px] uppercase text-primary tracking-wider font-semibold">
                  Known Exploited (KEV)
                </span>
              </div>
              <div className="flex items-baseline gap-2 mt-1">
                <span className="font-headline-xl text-headline-xl text-primary font-bold">
                  {metrics.activeKevCount}
                </span>
                <span className="font-headline-sm text-headline-sm text-on-surface font-normal">
                  Actively Exploited
                </span>
              </div>
            </div>

            <div className="pt-4 flex flex-col gap-2">
              <div className="p-3 bg-surface-container-low rounded-lg border border-surface-container-high flex flex-col gap-1">
                <div className="flex items-center gap-1.5 text-primary text-xs font-semibold">
                  <Icon name="bolt" size={14} />
                  <span>Immediate Action Required</span>
                </div>
                <p className="font-body-sm text-[12px] text-secondary leading-normal">
                  CISA KEV active vulnerabilities override topological attenuation and immediately block CI/CD pipeline gates.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 4. HORIZONTAL EXPOSURE ROUTES */}
      <section className="mt-space-xl flex flex-col gap-space-md">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-space-md pb-space-sm border-b border-surface-container-high/60">
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2">
              <span className="font-code-inline text-[11px] uppercase tracking-widest text-primary font-semibold">
                EVIDENCE LENS // CAUSAL LINEAGE
              </span>
            </div>
            <h2 className="font-headline-lg text-headline-lg text-on-surface tracking-tight font-normal">
              Exposure Routes
            </h2>
            <p className="font-body-md text-body-md text-secondary">
              Direct horizontal pathways connecting repository root to vulnerable dependency and fix.
            </p>
          </div>

          {/* View State Switcher */}
          <div
            className="inline-flex items-center p-1 bg-surface-container rounded-lg border border-surface-container-high/50 self-start sm:self-auto"
            role="tablist"
            aria-label="Exposure route views"
          >
            <button
              role="tab"
              aria-selected={routeTab === 'active'}
              onClick={() => setRouteTab('active')}
              className={`px-3 py-1 text-xs font-label-sm rounded font-medium transition-all cursor-pointer ${
                routeTab === 'active'
                  ? 'bg-surface-container-lowest text-on-surface shadow-sm'
                  : 'text-secondary hover:text-on-surface'
              }`}
            >
              Active Routes ({routes.length})
            </button>
            <button
              role="tab"
              aria-selected={routeTab === 'skeleton'}
              onClick={() => setRouteTab('skeleton')}
              className={`px-3 py-1 text-xs font-label-sm rounded font-medium transition-all cursor-pointer ${
                routeTab === 'skeleton'
                  ? 'bg-surface-container-lowest text-on-surface shadow-sm'
                  : 'text-secondary hover:text-on-surface'
              }`}
            >
              Skeleton View
            </button>
            <button
              role="tab"
              aria-selected={routeTab === 'empty'}
              onClick={() => setRouteTab('empty')}
              className={`px-3 py-1 text-xs font-label-sm rounded font-medium transition-all cursor-pointer ${
                routeTab === 'empty'
                  ? 'bg-surface-container-lowest text-on-surface shadow-sm'
                  : 'text-secondary hover:text-on-surface'
              }`}
            >
              Empty State
            </button>
          </div>
        </div>

        {/* Tab 1: ACTIVE ROUTES */}
        {routeTab === 'active' && (
          <div className="flex flex-col gap-space-md">
            {isLoading ? (
              <div className="flex flex-col gap-space-md">
                <RouteSkeletonCard />
                <RouteSkeletonCard />
              </div>
            ) : routes.length > 0 ? (
              routes.map((route) => (
                <ExposureRoute key={route.id} route={route} />
              ))
            ) : (
              <EmptyState
                icon="verified"
                title="Zero Exposure Routes Detected"
                description="No active vulnerability pathways found in the current scanned package topology."
                actionLabel="Inspect Repository Inventory"
                onAction={() => navigate('/findings')}
              />
            )}
          </div>
        )}

        {/* Tab 2: SKELETON LOADING VIEW */}
        {routeTab === 'skeleton' && (
          <div className="flex flex-col gap-space-md">
            <RouteSkeletonCard />
            <RouteSkeletonCard />
            <RouteSkeletonCard />
          </div>
        )}

        {/* Tab 3: EMPTY STATE VIEW */}
        {routeTab === 'empty' && (
          <EmptyState
            icon="verified"
            title="All Exposure Routes Cleared"
            description="Zero critical or unmitigated transitive exposure routes detected in the current active lockfile topology."
            actionLabel="Reset to Active View"
            onAction={() => setRouteTab('active')}
          />
        )}
      </section>

      {/* 5. MONITORED REPOSITORY INVENTORY */}
      <section className="mt-space-xl flex flex-col gap-space-md">
        <div className="flex items-center justify-between">
          <div className="flex flex-col gap-0.5">
            <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold tracking-tight">
              Monitored Repositories
            </h2>
            <p className="font-body-sm text-body-sm text-secondary">
              Production codebases monitored with continuous lockfile inspection.
            </p>
          </div>

          <Link
            to="/findings"
            className="font-label-sm text-xs text-primary hover:underline flex items-center gap-1 font-medium"
          >
            <span>View All Findings in Ledger</span>
            <Icon name="arrow_forward" size={14} />
          </Link>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-space-md">
          {repos.map((repo) => {
            const isWarn = repo.status === 'warning'
            const isCrit = repo.status === 'critical'

            return (
              <div
                key={repo.id}
                onClick={() => navigate('/findings')}
                className="bg-surface-container-lowest rounded-xl p-space-md shadow-sm border border-surface-container-high/60 hover:border-surface-dim transition-all cursor-pointer flex flex-col justify-between gap-3 group"
              >
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-2">
                    <Icon
                      name="source"
                      size={18}
                      className="text-secondary group-hover:text-primary transition-colors"
                    />
                    <span className="font-code-inline text-body-sm font-semibold text-on-surface">
                      {repo.name}
                    </span>
                  </div>
                  <span
                    className={`font-label-sm text-[10px] px-2 py-0.5 rounded font-semibold uppercase ${
                      isCrit
                        ? 'bg-error-container text-on-error-container'
                        : isWarn
                        ? 'bg-tertiary-container/20 text-tertiary'
                        : 'bg-[#E8F5E9] text-[#2E7D32]'
                    }`}
                  >
                    {repo.status}
                  </span>
                </div>

                <div className="flex items-center justify-between text-secondary font-code-inline text-xs pt-2 border-t border-surface-container-high/40">
                  <span className="flex items-center gap-1">
                    <Icon name="commit" size={13} />
                    <span>{repo.commitSha} ({repo.branch})</span>
                  </span>
                  <span>{repo.dependencyCount} pkgs</span>
                </div>

                <div className="flex items-center justify-between pt-1 text-xs">
                  <span className="text-secondary font-label-sm">
                    {repo.findingsCount} active findings
                    {repo.kevCount > 0 && (
                      <span className="text-primary font-bold ml-1">({repo.kevCount} KEV)</span>
                    )}
                  </span>
                  <span className="text-secondary font-label-sm">{repo.lastScanTime}</span>
                </div>
              </div>
            )
          })}
        </div>
      </section>
    </PageContainer>
  )
}
