import { useState, useMemo } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowRight, Sparkles } from 'lucide-react'
import PageContainer from '../components/layout/PageContainer'
import PriorityBadge from '../components/badges/PriorityBadge'
import DepthBadge from '../components/badges/DepthBadge'
import RemediationPanel from '../components/intelligence/RemediationPanel'
import AiGuidanceCard from '../components/intelligence/AiGuidanceCard'
import { EmptyState } from '../components/common/EmptyState'
import { useScan } from '../context/ScanContext'

export default function RemediationPage() {
  const navigate = useNavigate()
  const { findings, currentScan, scansList, isDemoMode } = useScan()

  const usingSampleFallback = isDemoMode || (!currentScan && scansList.length === 0)

  const sortedFindings = useMemo(() => {
    return [...findings].sort((a, b) => b.riskScore - a.riskScore)
  }, [findings])

  const [selectedId, setSelectedId] = useState<string>('')

  const activeFinding = useMemo(() => {
    if (sortedFindings.length === 0) return null
    return sortedFindings.find((f) => f.id === selectedId) || sortedFindings[0]
  }, [sortedFindings, selectedId])

  const rawFinding = activeFinding
    ? currentScan?.findings.find(
        (rf) =>
          String(rf.id) === activeFinding.id ||
          rf.canonical_id.toLowerCase() === activeFinding.cveId.toLowerCase()
      )
    : undefined

  const parentPkg =
    activeFinding && activeFinding.propagationPath.length > 1
      ? activeFinding.propagationPath[1].name
      : activeFinding?.packageName || ''

  return (
    <PageContainer>
      <div className="flex flex-col gap-6 w-full pb-12">
        {/* Header */}
        <header className="pt-2 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
              AI Remediation &amp; Fix Workbench
            </h1>
            <p className="text-sm text-slate-600 mt-1">
              Select a vulnerability to view its verified upgrade command and generate evidence-grounded AI guidance.
            </p>
          </div>
          {activeFinding && (
            <Link
              to={`/findings/${activeFinding.id}`}
              className="px-3.5 py-2 rounded-lg bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-semibold flex items-center gap-1.5 self-start sm:self-auto"
            >
              <span>Open Full Evidence Dossier</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          )}
        </header>

        {!activeFinding ? (
          <EmptyState
            icon="verified"
            title="No Vulnerabilities to Remediate"
            description="Scan a repository or lockfile first to generate remediation plans and AI guidance."
            actionLabel="Go to Overview"
            onAction={() => navigate('/overview')}
          />
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            {/* Left Selector Column */}
            <aside className="lg:col-span-4 bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
              <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700 uppercase tracking-wider">
                  Prioritized Queue ({sortedFindings.length})
                </span>
                <Sparkles className="w-3.5 h-3.5 text-blue-600" />
              </div>

              <div className="divide-y divide-slate-100 max-h-[680px] overflow-y-auto">
                {sortedFindings.map((f) => {
                  const isActive = f.id === activeFinding.id
                  const hasFix =
                    Boolean(f.fixedVersion) &&
                    f.fixedVersion !== 'None known' &&
                    f.fixedVersion !== 'Unfixed'

                  return (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setSelectedId(f.id)}
                      className={`w-full text-left p-3.5 transition-colors flex flex-col gap-1.5 cursor-pointer ${
                        isActive
                          ? 'bg-blue-50/70 border-l-4 border-l-blue-600'
                          : 'hover:bg-slate-50 border-l-4 border-l-transparent'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-bold text-slate-900">
                          {f.cveId}
                        </span>
                        <PriorityBadge
                          score={f.riskScore}
                          isKev={f.isKev}
                          priority={f.riskPriority}
                        />
                      </div>

                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-mono text-slate-700 truncate">
                          {f.packageName}@{f.installedVersion}
                        </span>
                        <DepthBadge
                          depth={f.depth}
                          type={f.depth <= 1 ? 'Direct' : 'Transitive'}
                        />
                      </div>

                      <div className="text-[11px]">
                        {hasFix ? (
                          <span className="text-emerald-700 font-medium">
                            Fix available: <code className="font-mono">{f.fixedVersion}</code>
                          </span>
                        ) : (
                          <span className="text-slate-400">No upstream fix published yet</span>
                        )}
                      </div>
                    </button>
                  )
                })}
              </div>
            </aside>

            {/* Right Remediation + AI Guidance Workspace */}
            <div className="lg:col-span-8 flex flex-col gap-6">
              <RemediationPanel
                installedVersion={activeFinding.installedVersion}
                fixedVersion={activeFinding.fixedVersion}
                packageName={activeFinding.packageName}
                remediationCommand={activeFinding.remediationCommand}
                compatibilityImpact={activeFinding.compatibilityImpact}
              />

              <AiGuidanceCard
                findingId={
                  rawFinding?.id ??
                  (activeFinding.id && !isNaN(Number(activeFinding.id))
                    ? Number(activeFinding.id)
                    : null)
                }
                repository={activeFinding.repository}
                parentPackage={parentPkg}
                vulnerablePackage={activeFinding.packageName}
                fixedVersion={activeFinding.fixedVersion}
                isDemoMode={usingSampleFallback}
              />
            </div>
          </div>
        )}
      </div>
    </PageContainer>
  )
}
