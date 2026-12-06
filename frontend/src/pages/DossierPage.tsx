import { useState } from 'react'
import { useParams, Link, useNavigate } from 'react-router-dom'
import { ArrowLeft, Download, CheckCircle2, X } from 'lucide-react'
import PageContainer from '../components/layout/PageContainer'
import SeverityBadge from '../components/badges/SeverityBadge'
import PriorityBadge from '../components/badges/PriorityBadge'
import TraceRail from '../components/trace/TraceRail'
import ProvenanceStack from '../components/trace/ProvenanceStack'
import RiskCalculation from '../components/intelligence/RiskCalculation'
import RemediationPanel from '../components/intelligence/RemediationPanel'
import AiGuidanceCard from '../components/intelligence/AiGuidanceCard'
import { EmptyState } from '../components/common/EmptyState'
import { useScan } from '../context/useScan'
import { mapEvidenceOutToSourceRecords } from '../api/adapters'
import {
  DEMO_FINDINGS,
  DEMO_EVIDENCE_SOURCES_LODASH,
} from '../fixtures/demoData'

export default function DossierPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [toastMsg, setToastMsg] = useState<string | null>(null)
  const { findings, currentScan, isDemoMode } = useScan()

  const finding =
    findings.find((f) => f.id === id || f.cveId.toLowerCase() === id?.toLowerCase()) ||
    findings[0] ||
    (isDemoMode
      ? DEMO_FINDINGS.find((f) => f.id === id || f.cveId.toLowerCase() === id?.toLowerCase()) ||
        DEMO_FINDINGS[1]
      : undefined)

  if (!finding) {
    return (
      <PageContainer>
        <div className="py-12">
          <EmptyState
            icon="search"
            title="No Finding Loaded"
            description="Run a scan from Overview or open a vulnerability from the ledger to view its evidence dossier."
            actionLabel="Go to Overview"
            onAction={() => navigate('/overview')}
          />
        </div>
      </PageContainer>
    )
  }

  const rawFinding = currentScan?.findings.find(
    (rf) =>
      String(rf.id) === id ||
      rf.canonical_id.toLowerCase() === id?.toLowerCase() ||
      rf.cve_id?.toLowerCase() === id?.toLowerCase()
  )

  const sources =
    rawFinding && rawFinding.evidence_records && rawFinding.evidence_records.length > 0
      ? mapEvidenceOutToSourceRecords(rawFinding)
      : isDemoMode
      ? DEMO_EVIDENCE_SOURCES_LODASH
      : []

  const handleExportPack = () => {
    const payload = {
      finding,
      evidenceSources: sources,
      exportedAt: new Date().toISOString(),
    }
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `roottrace-evidence-pack-${finding.cveId}-${Date.now()}.json`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
    setToastMsg(`Evidence pack exported for ${finding.cveId}.`)
    setTimeout(() => setToastMsg(null), 3000)
  }

  const parentPkg =
    finding.propagationPath && finding.propagationPath.length > 1
      ? finding.propagationPath[1].name
      : finding.packageName

  return (
    <PageContainer>
      <div className="flex flex-col gap-6 w-full pb-12">
        {/* Breadcrumb */}
        <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-xs text-slate-500 pt-2 flex-wrap">
          <Link to="/findings" className="hover:text-slate-900 flex items-center gap-1 font-medium text-blue-600">
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Vulnerabilities</span>
          </Link>
          <span>/</span>
          <span className="font-mono text-slate-700">{finding.repository}</span>
          <span>/</span>
          <span className="font-mono text-slate-700">
            {finding.packageName}@{finding.installedVersion}
          </span>
          <span>/</span>
          <span className="font-mono font-semibold text-slate-900">{finding.cveId}</span>
        </nav>

        {/* Clean Header */}
        <header className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-slate-200">
          <div className="flex flex-col gap-2 max-w-4xl">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-mono text-xs font-bold px-2.5 py-0.5 rounded-md bg-slate-100 text-slate-800 border border-slate-200">
                {finding.cveId}
              </span>
              <span className="text-xs font-medium text-slate-600">{finding.cwe}</span>
              <span className="text-slate-300">•</span>
              <span className="text-xs text-slate-600 font-mono">
                {finding.packageName}@{finding.installedVersion}
              </span>
            </div>
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
              {finding.title}
            </h1>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleExportPack}
              className="px-3.5 py-2 rounded-lg bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-slate-500" />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              onClick={() => {
                document.getElementById('remediation-section')?.scrollIntoView({ behavior: 'smooth' })
              }}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold transition-colors cursor-pointer"
            >
              Jump to Fix
            </button>
          </div>
        </header>

        {/* Toast */}
        {toastMsg && (
          <div
            role="status"
            aria-live="polite"
            className="p-3 rounded-lg bg-slate-900 text-white text-xs flex items-center justify-between shadow-md"
          >
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              <span>{toastMsg}</span>
            </div>
            <button
              type="button"
              onClick={() => setToastMsg(null)}
              className="text-slate-300 hover:text-white cursor-pointer"
              aria-label="Dismiss notification"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* 4 Clean Signal KPI Cards */}
        <section aria-label="Risk Metrics" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {/* CVSS */}
          <div className="p-4 bg-white rounded-xl border border-slate-200 shadow-xs flex flex-col justify-between gap-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">CVSS Base</span>
              <SeverityBadge severity={finding.cvssSeverity} showScore={false} />
            </div>
            <div className="text-2xl font-bold text-slate-900">
              {finding.cvssScore.toFixed(1)} <span className="text-sm font-normal text-slate-500">/ 10</span>
            </div>
            <span className="font-mono text-[11px] text-slate-500 truncate">
              {finding.cvssVector || 'NVD CVSS v3.1'}
            </span>
          </div>

          {/* RootTrace Risk Score */}
          <div className="p-4 bg-white rounded-xl border border-blue-200 shadow-xs flex flex-col justify-between gap-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-blue-700 uppercase tracking-wider">RootTrace Score</span>
              <PriorityBadge
                score={finding.riskScore}
                isKev={finding.isKev}
                priority={finding.riskPriority}
                showScore={false}
              />
            </div>
            <div className="text-2xl font-bold text-slate-900 font-mono">
              {finding.riskScore.toFixed(4)}
            </div>
            <span className="text-xs text-slate-500">
              Depth d={finding.depth} ({finding.depthType})
            </span>
          </div>

          {/* EPSS */}
          <div className="p-4 bg-white rounded-xl border border-slate-200 shadow-xs flex flex-col justify-between gap-2">
            <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">Exploit Likelihood</span>
            <div className="text-2xl font-bold text-slate-900">
              {(finding.epssScore * 100).toFixed(1)}%
            </div>
            <span className="text-xs text-slate-500">
              FIRST EPSS ({finding.epssPercentile.toFixed(1)}th percentile)
            </span>
          </div>

          {/* CISA KEV */}
          <div
            className={`p-4 rounded-xl border shadow-xs flex flex-col justify-between gap-2 ${finding.isKev ? 'bg-red-50/50 border-red-200' : 'bg-white border-slate-200'
              }`}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">CISA KEV</span>
              <span
                className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${finding.isKev
                  ? 'bg-red-600 text-white'
                  : 'bg-slate-100 text-slate-600 border border-slate-200'
                  }`}
              >
                {finding.isKev ? 'Active' : 'Not Listed'}
              </span>
            </div>
            <div className={`text-lg font-bold ${finding.isKev ? 'text-red-700' : 'text-slate-900'}`}>
              {finding.isKev ? 'Actively Exploited' : 'No Known Exploit'}
            </div>
            <span className="text-xs text-slate-500">
              {finding.isKev ? 'Blocks pipeline automatically' : 'Checked against CISA catalog'}
            </span>
          </div>
        </section>

        {/* Main 2-Column Layout */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left 8 columns */}
          <div className="lg:col-span-8 flex flex-col gap-6">
            {/* How It Enters Your Project */}
            <section className="p-5 sm:p-6 rounded-xl bg-white shadow-xs border border-slate-200 flex flex-col gap-3">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <div>
                  <h2 className="text-base font-bold text-slate-900">
                    How It Enters Your Project
                  </h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Dependency chain from your application root to the vulnerable package.
                  </p>
                </div>
                <span className="font-mono text-xs px-2.5 py-1 rounded-md bg-slate-100 text-slate-700 border border-slate-200">
                  Depth d={finding.depth} ({finding.depthType})
                </span>
              </div>

              <TraceRail
                steps={finding.propagationPath}
                lockfileFootprint={`${finding.repository} > ${finding.packageName}@${finding.installedVersion}`}
              />
            </section>

            {/* AI Guidance */}
            <AiGuidanceCard
              findingId={rawFinding?.id ?? (finding.id && !isNaN(Number(finding.id)) ? Number(finding.id) : null)}
              repository={finding.repository}
              parentPackage={parentPkg}
              vulnerablePackage={finding.packageName}
              fixedVersion={finding.fixedVersion}
              isDemoMode={isDemoMode}
            />

            {/* Verified Advisory Sources (Single Clean Card) */}
            <ProvenanceStack sources={sources} />
          </div>

          {/* Right 4 columns */}
          <div className="lg:col-span-4 flex flex-col gap-6">
            <div id="remediation-section">
              <RemediationPanel
                installedVersion={finding.installedVersion}
                fixedVersion={finding.fixedVersion}
                packageName={finding.packageName}
                remediationCommand={finding.remediationCommand}
                compatibilityImpact={finding.compatibilityImpact}
              />
            </div>

            <RiskCalculation
              cvssScore={finding.cvssScore}
              epssScore={finding.epssScore}
              depth={finding.depth}
              riskScore={finding.riskScore}
              riskPriority={finding.riskPriority}
              cveId={finding.cveId}
            />
          </div>
        </div>
      </div>
    </PageContainer>
  )
}
