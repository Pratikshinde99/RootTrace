import { useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import PageContainer from '../components/layout/PageContainer'
import SeverityBadge from '../components/badges/SeverityBadge'
import PriorityBadge from '../components/badges/PriorityBadge'
import TraceRail from '../components/trace/TraceRail'
import ProvenanceStack from '../components/trace/ProvenanceStack'
import RiskCalculation from '../components/intelligence/RiskCalculation'
import RemediationPanel from '../components/intelligence/RemediationPanel'
import AiGuidanceCard from '../components/intelligence/AiGuidanceCard'
import Icon from '../components/common/Icon'
import { useScan } from '../context/ScanContext'
import { mapEvidenceOutToSourceRecords } from '../api/adapters'
import {
  DEMO_FINDINGS,
  DEMO_EVIDENCE_SOURCES_LODASH,
} from '../fixtures/demoData'

export default function DossierPage() {
  const { id } = useParams<{ id: string }>()
  const [toastMsg, setToastMsg] = useState<string | null>(null)
  const { findings, currentScan, isDemoMode } = useScan()

  // Find finding from current scan or fallback to demo
  const finding =
    findings.find((f) => f.id === id || f.cveId.toLowerCase() === id?.toLowerCase()) ||
    DEMO_FINDINGS.find((f) => f.id === id || f.cveId.toLowerCase() === id?.toLowerCase()) ||
    findings[0] ||
    DEMO_FINDINGS[1]

  const rawFinding = currentScan?.findings.find(
    (rf) =>
      String(rf.id) === id ||
      rf.canonical_id.toLowerCase() === id?.toLowerCase() ||
      rf.cve_id?.toLowerCase() === id?.toLowerCase()
  )

  const sources =
    rawFinding && rawFinding.evidence_records && rawFinding.evidence_records.length > 0
      ? mapEvidenceOutToSourceRecords(rawFinding)
      : DEMO_EVIDENCE_SOURCES_LODASH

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
    setToastMsg(`Evidence Pack exported for ${finding.cveId} (JSON-LD + raw sources)`)
    setTimeout(() => setToastMsg(null), 3000)
  }

  const parentPkg = finding.propagationPath && finding.propagationPath.length > 1
    ? finding.propagationPath[1].name
    : finding.packageName

  return (
    <PageContainer>
      <div className="flex flex-col gap-space-lg w-full pb-space-xl">
        {/* Breadcrumb Navigation */}
        <nav
          aria-label="Breadcrumb"
          className="flex items-center gap-2 font-code-inline text-xs text-secondary pt-2 md:pt-4 flex-wrap"
        >
          <Link to="/findings" className="hover:text-on-surface transition-colors flex items-center gap-1">
            <Icon name="arrow_back" size={14} />
            <span>Findings Ledger</span>
          </Link>
          <span className="text-secondary/60 select-none">/</span>
          <span className="text-on-surface font-medium">{finding.repository}</span>
          <span className="text-secondary/60 select-none">/</span>
          <span className="text-secondary">
            {finding.packageName}@{finding.installedVersion}
          </span>
          <span className="text-secondary/60 select-none">/</span>
          <span className="text-primary font-semibold px-1.5 py-0.5 rounded bg-surface-container">
            {finding.cveId}
          </span>
        </nav>

        {/* Dossier Header */}
        <header className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-2 border-b border-surface-container-high/60">
          <div className="flex flex-col gap-2 max-w-4xl">
            <h1 className="font-headline-lg text-headline-lg text-on-surface tracking-tight font-normal">
              {finding.title}
            </h1>

            <div className="flex flex-wrap items-center gap-2 font-code-inline text-xs text-secondary">
              <span className="font-semibold text-on-surface px-2 py-0.5 bg-surface-container rounded">
                {finding.cveId}
              </span>
              <span className="text-secondary/60 select-none">•</span>
              <span className="text-on-surface font-medium">{finding.cwe}</span>
              <span className="text-secondary/60 select-none">•</span>
              <span className="px-2 py-0.5 rounded bg-surface-container text-secondary">
                {finding.ecosystem} ecosystem
              </span>
              <span className="text-secondary/60 select-none">•</span>
              <span className="text-secondary">Related Advisory: {finding.advisoryId}</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0 flex-wrap">
            <button
              onClick={handleExportPack}
              className="px-3.5 py-2 rounded bg-surface-container-lowest border border-surface-container-high/60 shadow-sm hover:bg-surface-container text-on-surface font-label-md text-xs font-semibold flex items-center gap-1.5 transition-all outline-none focus-visible:ring-2 focus-visible:ring-primary cursor-pointer"
            >
              <Icon name="download" size={16} className="text-secondary" />
              <span>Export Evidence Pack</span>
            </button>
            <button
              onClick={() => {
                const el = document.getElementById('remediation-section')
                el?.scrollIntoView({ behavior: 'smooth' })
              }}
              className="px-3.5 py-2 rounded bg-primary text-on-primary hover:bg-primary-hover shadow-sm font-label-md text-xs font-semibold flex items-center gap-1.5 transition-all outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 active:scale-[0.98] cursor-pointer"
            >
              <Icon name="healing" size={16} />
              <span>Remediate</span>
            </button>
          </div>
        </header>

        {/* Toast */}
        {toastMsg && (
          <div
            role="status"
            className="p-3 rounded-lg bg-surface-container-highest border border-primary/30 text-on-surface font-body-sm text-xs flex items-center justify-between shadow-md animate-fadeIn"
          >
            <div className="flex items-center gap-2">
              <Icon name="check_circle" size={18} className="text-primary" />
              <span>{toastMsg}</span>
            </div>
            <button
              onClick={() => setToastMsg(null)}
              className="text-secondary hover:text-on-surface"
              aria-label="Dismiss toast"
            >
              <Icon name="close" size={16} />
            </button>
          </div>
        )}

        {/* 4-SIGNAL HUD STRIP */}
        <section
          aria-label="Vulnerability Signals"
          className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-space-sm"
        >
          {/* Signal 1: CVSS Base Score */}
          <div className="flex flex-col justify-between p-3.5 bg-surface-container-lowest rounded-lg border border-surface-container-high/40">
            <div className="flex items-center justify-between mb-1">
              <span className="font-code-inline text-[10px] uppercase tracking-wider text-secondary">
                CVSS Base Score
              </span>
              <SeverityBadge severity={finding.cvssSeverity} />
            </div>
            <div className="flex flex-col mt-1">
              <span className="font-headline-sm text-headline-sm font-bold text-on-surface">
                {finding.cvssScore.toFixed(1)} / 10.0
              </span>
              <span className="font-code-inline text-[11px] text-secondary truncate">
                {finding.cvssVector || 'CVSS:3.1 Base Metrics'}
              </span>
            </div>
            <div className="mt-2 text-secondary text-[11px] flex items-center gap-1.5 pt-2 border-t border-surface-container-high/30">
              <Icon name="security" size={14} className="text-secondary" />
              <span>NVD 2.0 Official</span>
            </div>
          </div>

          {/* Signal 2: RootTrace Risk Priority R(d,v) */}
          <div className="flex flex-col justify-between p-3.5 bg-surface-container-lowest rounded-lg border border-primary/40 shadow-xs">
            <div className="flex items-center justify-between mb-1">
              <span className="font-code-inline text-[10px] uppercase tracking-wider text-primary font-semibold">
                RootTrace Priority
              </span>
              <PriorityBadge
                score={finding.riskScore}
                isKev={finding.isKev}
                priority={finding.riskPriority}
              />
            </div>
            <div className="flex flex-col mt-1">
              <span className="font-headline-sm text-headline-sm font-bold text-primary">
                R = {finding.riskScore.toFixed(4)}
              </span>
              <span className="font-code-inline text-[11px] text-secondary">
                {finding.riskPriority.toUpperCase()} PRIORITY (d={finding.depth})
              </span>
            </div>
            <div className="mt-2 text-secondary text-[11px] flex items-center gap-1.5 pt-2 border-t border-surface-container-high/30">
              <Icon name="function" size={14} className="text-primary" />
              <span>Deterministic formula</span>
            </div>
          </div>

          {/* Signal 3: FIRST EPSS Exploitability */}
          <div className="flex flex-col justify-between p-3.5 bg-surface-container-lowest rounded-lg border border-surface-container-high/40">
            <div className="flex items-center justify-between mb-1">
              <span className="font-code-inline text-[10px] uppercase tracking-wider text-secondary">
                EPSS Exploitability
              </span>
              <span className="font-code-inline text-[11px] px-1.5 py-0.5 rounded bg-surface-container text-primary font-semibold">
                {(finding.epssScore * 100).toFixed(1)}%
              </span>
            </div>
            <div className="flex flex-col mt-1">
              <span className="font-headline-sm text-headline-sm font-medium text-on-surface">
                {(finding.epssScore * 100).toFixed(1)}% Probability
              </span>
              <span className="font-code-inline text-[11px] text-secondary">
                {finding.epssPercentile.toFixed(1)}th Percentile
              </span>
            </div>
            <div className="mt-2 text-secondary text-[11px] flex items-center gap-1.5 pt-2 border-t border-surface-container-high/30">
              <Icon name="timeline" size={14} className="text-secondary" />
              <span>FIRST EPSS — Retrieved</span>
            </div>
          </div>

          {/* Signal 4: CISA KEV */}
          <div className="flex flex-col justify-between p-3.5 bg-surface-container-lowest rounded-lg border border-surface-container-high/40">
            <div className="flex items-center justify-between mb-1">
              <span className="font-code-inline text-[10px] uppercase tracking-wider text-secondary">
                CISA KEV Status
              </span>
              <span
                className={`font-code-inline text-[11px] px-2 py-0.5 rounded font-semibold whitespace-nowrap shrink-0 ${
                  finding.isKev
                    ? 'bg-on-surface text-surface-container-lowest font-bold'
                    : 'bg-surface-container text-[#55534E]'
                }`}
              >
                {finding.isKev ? 'Active' : 'Not Listed'}
              </span>
            </div>
            <div className="flex flex-col mt-1">
              <span className="font-headline-sm text-headline-sm font-medium text-on-surface">
                {finding.isKev ? 'Actively Exploited' : 'Not Listed'}
              </span>
              <span className="font-code-inline text-[11px] text-secondary truncate">
                {finding.isKev ? 'Active in the wild' : 'Checked against CISA KEV'}
              </span>
            </div>
            <div className="mt-2 text-secondary text-[11px] flex items-center gap-1.5 pt-2 border-t border-surface-container-high/30">
              <Icon name="security" size={14} className="text-secondary" />
              <span>CISA KEV — Checked</span>
            </div>
          </div>
        </section>

        {/* 12-COLUMN EVIDENCE & FORENSIC GRID */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-space-lg items-start">
          {/* LEFT 8 COLUMNS: Forensics, Lineage & Provenance */}
          <div className="lg:col-span-8 flex flex-col gap-space-lg">
            {/* 1. THE TRACE RAIL */}
            <section className="p-space-lg rounded bg-surface-container-lowest shadow-sm border border-surface-container-high/60 flex flex-col gap-space-sm">
              <div className="flex items-center justify-between pb-space-sm flex-wrap gap-2">
                <div className="flex items-center gap-space-sm">
                  <span className="w-2.5 h-2.5 rounded-full bg-primary" aria-hidden="true" />
                  <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold tracking-tight">
                    The Trace Rail
                  </h2>
                  <span className="font-label-sm text-xs text-secondary px-2 py-0.5 bg-surface-container rounded">
                    Supply Chain Transit Path
                  </span>
                </div>
                <span className="font-code-inline text-xs text-secondary">
                  Direct depth: d={finding.depth} ({finding.depthType})
                </span>
              </div>

              <p className="font-body-md text-body-md text-on-surface-variant mb-space-sm">
                Continuous dependency path connecting root manifest to vulnerable package, resolved from current repository lockfile.
              </p>

              <TraceRail
                steps={finding.propagationPath}
                lockfileFootprint={`${finding.repository} > ${finding.packageName}@${finding.installedVersion}`}
              />
            </section>

            {/* 2. PROVENANCE STACK */}
            <section className="p-space-lg rounded bg-surface-container-lowest shadow-sm border border-surface-container-high/60 flex flex-col gap-space-sm">
              <div className="flex items-center justify-between pb-space-sm flex-wrap gap-2">
                <div className="flex items-center gap-space-sm">
                  <span className="w-2.5 h-2.5 rounded-full bg-secondary" aria-hidden="true" />
                  <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold tracking-tight">
                    Advisory Intelligence &amp; Multi-Source Provenance
                  </h2>
                </div>
                <span className="font-code-inline text-xs text-secondary">
                  {sources.length} authoritative sources verified
                </span>
              </div>

              <p className="font-body-md text-body-md text-on-surface-variant mb-space-sm">
                Corroborated intelligence records aggregated across OSV, NVD 2.0, FIRST EPSS, and CISA KEV feeds.
              </p>

              <ProvenanceStack sources={sources} />
            </section>

            {/* 3. AI REMEDIATION & GUIDANCE CARD */}
            <AiGuidanceCard
              findingId={rawFinding?.id ?? (finding.id && !isNaN(Number(finding.id)) ? Number(finding.id) : null)}
              repository={finding.repository}
              parentPackage={parentPkg}
              vulnerablePackage={finding.packageName}
              fixedVersion={finding.fixedVersion}
              isDemoMode={isDemoMode}
            />
          </div>

          {/* RIGHT 4 COLUMNS: Deterministic Risk Math & Remediation Action */}
          <div className="lg:col-span-4 flex flex-col gap-space-lg">
            {/* 1. DETERMINISTIC RISK CALCULATION CARD */}
            <section className="p-space-lg rounded bg-surface-container-lowest shadow-sm border border-surface-container-high/60 flex flex-col gap-space-md">
              <div className="flex items-center gap-space-sm">
                <span className="w-2.5 h-2.5 rounded-full bg-tertiary" aria-hidden="true" />
                <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold tracking-tight">
                  Risk Equation Breakdown
                </h2>
              </div>

              <p className="font-body-sm text-xs text-secondary leading-relaxed">
                RootTrace Risk Engine evaluates vulnerability severity attenuated by graph topological depth d={finding.depth}.
              </p>

              <RiskCalculation
                cvssScore={finding.cvssScore}
                epssScore={finding.epssScore}
                depth={finding.depth}
                riskScore={finding.riskScore}
                riskPriority={finding.riskPriority}
                cveId={finding.cveId}
              />
            </section>

            {/* 2. REMEDIATION ACTION PANEL */}
            <div id="remediation-section">
              <RemediationPanel
                installedVersion={finding.installedVersion}
                fixedVersion={finding.fixedVersion}
                packageName={finding.packageName}
                remediationCommand={finding.remediationCommand}
                compatibilityImpact={finding.compatibilityImpact}
              />
            </div>
          </div>
        </div>
      </div>
    </PageContainer>
  )
}
