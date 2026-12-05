import { useState, useMemo } from 'react'
import PageContainer from '../components/layout/PageContainer'
import FilterFacetBar, { type FilterState } from '../components/ledger/FilterFacetBar'
import FindingTable from '../components/ledger/FindingTable'
import { EmptyState } from '../components/common/EmptyState'
import Icon from '../components/common/Icon'
import { useScan } from '../context/ScanContext'

export default function LedgerPage() {
  const { findings: allFindings, currentScan, isDemoMode, scopeMetrics } = useScan()

  const [activeLensId, setActiveLensId] = useState<string | null>(
    allFindings[0]?.id || 'cve-2021-23337'
  )
  const [toastMessage, setToastMessage] = useState<string | null>(null)

  const [filters, setFilters] = useState<FilterState>({
    searchQuery: '',
    priority: 'ALL',
    highEpssOnly: false,
    depth: 'ALL',
    ecosystem: 'ALL',
  })

  const showToast = (msg: string) => {
    setToastMessage(msg)
    setTimeout(() => setToastMessage(null), 3000)
  }

  const handleExportSarif = () => {
    const sarif = {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'RootTrace Core Scanner',
              version: '1.0.0',
              rules: allFindings.map((f) => ({
                id: f.cveId,
                name: f.title,
                shortDescription: { text: f.title },
                defaultConfiguration: { level: f.riskPriority === 'Critical' ? 'error' : 'warning' },
              })),
            },
          },
          results: allFindings.map((f) => ({
            ruleId: f.cveId,
            message: { text: f.description },
            level: f.riskPriority === 'Critical' ? 'error' : 'warning',
          })),
        },
      ],
    }
    const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `roottrace-findings-${Date.now()}.sarif.json`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
    showToast('Exported SARIF report: roottrace-findings.sarif.json')
  }

  const handleExportCsv = () => {
    const headers = ['CVE_ID', 'Package', 'Version', 'Fixed_Version', 'Depth', 'CVSS', 'EPSS', 'KEV', 'Risk_Score', 'Priority']
    const rows = allFindings.map((f) => [
      f.cveId,
      f.packageName,
      f.installedVersion,
      f.fixedVersion,
      f.depth,
      f.cvssScore,
      f.epssScore,
      f.isKev ? 'YES' : 'NO',
      f.riskScore,
      f.riskPriority,
    ])
    const csvContent = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n')
    const blob = new Blob([csvContent], { type: 'text/csv' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `roottrace-findings-${Date.now()}.csv`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
    showToast('Exported CSV Ledger: roottrace-findings-ledger.csv')
  }

  const handleRefresh = () => {
    showToast('Telemetry refreshed: recalculated deterministic risk priorities.')
  }

  const handleResetFilters = () => {
    setFilters({
      searchQuery: '',
      priority: 'ALL',
      highEpssOnly: false,
      depth: 'ALL',
      ecosystem: 'ALL',
    })
  }

  // Filter findings based on state
  const filteredFindings = useMemo(() => {
    return allFindings.filter((f) => {
      // Search matching CVE ID, package name, CWE, title
      if (filters.searchQuery.trim() !== '') {
        const q = filters.searchQuery.toLowerCase()
        const matchCve = f.cveId.toLowerCase().includes(q)
        const matchPkg = f.packageName.toLowerCase().includes(q)
        const matchCwe = f.cwe.toLowerCase().includes(q)
        const matchTitle = f.title.toLowerCase().includes(q)
        if (!matchCve && !matchPkg && !matchCwe && !matchTitle) return false
      }

      // Priority facet
      if (filters.priority !== 'ALL' && f.riskPriority !== filters.priority) {
        return false
      }

      // High EPSS facet (>= 0.50)
      if (filters.highEpssOnly && f.epssScore < 0.5) {
        return false
      }

      // Depth facet
      if (filters.depth !== 'ALL') {
        const depthNum = parseInt(filters.depth, 10)
        if (depthNum === 3) {
          if (f.depth < 3) return false
        } else {
          if (f.depth !== depthNum) return false
        }
      }

      // Ecosystem facet
      if (filters.ecosystem !== 'ALL' && f.ecosystem !== filters.ecosystem) {
        return false
      }

      return true
    })
  }, [allFindings, filters])

  const repoName = currentScan?.repository_name || (isDemoMode ? 'payment-api' : 'root-project')
  const branchName = currentScan?.branch || (isDemoMode ? 'main' : '—')
  const directCount = allFindings.filter((f) => f.depth === 1).length

  return (
    <PageContainer>
      <div className="flex flex-col gap-space-lg w-full pb-space-xl">
        {/* Top Editorial Header & Causal Telemetry */}
        <div className="flex flex-col gap-space-md pt-space-sm">
          <div className="flex items-center gap-space-sm text-secondary">
            <span className="font-code-inline text-code-inline text-on-surface font-medium">
              {repoName}
            </span>
            <span className="font-code-inline text-code-inline text-outline-variant select-none">
              /
            </span>
            <span className="font-code-inline text-code-inline text-secondary">{branchName}</span>
          </div>

          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-space-md">
            <div className="flex flex-col gap-space-xs">
              <h1 className="font-headline-lg text-headline-lg text-on-surface tracking-tight font-normal">
                Findings Ledger
              </h1>
              <p className="font-body-md text-body-md text-secondary">
                Causal inventory of prioritized exposures across active manifest callpaths.
              </p>
            </div>

            {/* Telemetry Pill Ribbon */}
            <div className="flex flex-wrap items-center gap-space-sm bg-surface-container-low p-1.5 rounded-lg shadow-sm border border-surface-container-high/60">
              <div className="flex items-center gap-2 px-3 py-1.5 rounded bg-surface-container-lowest shadow-sm">
                <span className="font-code-inline text-code-inline font-medium text-on-surface">
                  {allFindings.length}
                </span>
                <span className="font-body-sm text-body-sm text-secondary">Total Findings</span>
              </div>
              <div className="flex items-center gap-2 px-3 py-1.5 rounded bg-surface-container-lowest shadow-sm">
                <span className={`w-2 h-2 rounded-full ${scopeMetrics.activeKevCount > 0 ? 'bg-primary animate-pulse' : 'bg-secondary'}`} />
                <span className="font-code-inline text-code-inline font-medium text-primary">
                  {scopeMetrics.activeKevCount} KEV Active
                </span>
              </div>
              <div className="flex items-center gap-2 px-3 py-1.5 rounded bg-surface-container-lowest shadow-sm">
                <span className="font-code-inline text-code-inline font-medium text-on-surface">
                  {directCount}
                </span>
                <span className="font-body-sm text-body-sm text-secondary">Direct Paths</span>
              </div>
            </div>
          </div>
        </div>

        {/* Filter Facet Bar */}
        <FilterFacetBar
          filters={filters}
          onFilterChange={setFilters}
          onReset={handleResetFilters}
          onExportSarif={handleExportSarif}
          onExportCsv={handleExportCsv}
          onRefresh={handleRefresh}
        />

        {/* Toast notification */}
        {toastMessage && (
          <div
            role="status"
            className="p-3 rounded-lg bg-surface-container-highest border border-primary/30 text-on-surface font-body-sm text-xs flex items-center justify-between shadow-md animate-fadeIn"
          >
            <div className="flex items-center gap-2">
              <Icon name="check_circle" size={18} className="text-primary" aria-hidden="true" />
              <span>{toastMessage}</span>
            </div>
            <button
              onClick={() => setToastMessage(null)}
              className="text-secondary hover:text-on-surface"
              aria-label="Dismiss toast"
            >
              <Icon name="close" size={16} aria-hidden="true" />
            </button>
          </div>
        )}

        {/* Findings Table or Empty State */}
        {allFindings.length === 0 ? (
          <EmptyState
            icon="verified"
            title="No Findings in Current Scope"
            description="The current scan found zero vulnerabilities, or no repository has been scanned yet."
            actionLabel="Go to Overview & Launch Scan"
            onAction={() => window.location.assign('/overview')}
          />
        ) : (
          <FindingTable
            findings={filteredFindings}
            activeLensId={activeLensId}
            onToggleLens={setActiveLensId}
          />
        )}
      </div>
    </PageContainer>
  )
}
