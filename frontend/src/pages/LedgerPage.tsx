import { useState, useMemo } from 'react'
import { useNavigate } from 'react-router-dom'
import PageContainer from '../components/layout/PageContainer'
import FilterFacetBar, { type FilterState } from '../components/ledger/FilterFacetBar'
import FindingTable from '../components/ledger/FindingTable'
import { EmptyState } from '../components/common/EmptyState'
import Icon from '../components/common/Icon'
import { useScan } from '../context/useScan'

export default function LedgerPage() {
  const navigate = useNavigate()
  const { findings: allFindings, currentScan, isDemoMode, scopeMetrics } = useScan()

  const [activeLensId, setActiveLensId] = useState<string | null>(null)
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
    showToast('Exported SARIF report.')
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
    showToast('Exported CSV report.')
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

  const filteredFindings = useMemo(() => {
    return allFindings.filter((f) => {
      if (filters.searchQuery.trim() !== '') {
        const q = filters.searchQuery.toLowerCase()
        const matchCve = f.cveId.toLowerCase().includes(q)
        const matchPkg = f.packageName.toLowerCase().includes(q)
        const matchCwe = f.cwe.toLowerCase().includes(q)
        const matchTitle = f.title.toLowerCase().includes(q)
        if (!matchCve && !matchPkg && !matchCwe && !matchTitle) return false
      }

      if (filters.priority !== 'ALL' && f.riskPriority !== filters.priority) {
        return false
      }

      if (filters.highEpssOnly && f.epssScore < 0.5) {
        return false
      }

      if (filters.depth !== 'ALL') {
        const depthNum = parseInt(filters.depth, 10)
        if (depthNum === 3) {
          if (f.depth < 3) return false
        } else {
          if (f.depth !== depthNum) return false
        }
      }

      if (filters.ecosystem !== 'ALL' && f.ecosystem !== filters.ecosystem) {
        return false
      }

      return true
    })
  }, [allFindings, filters])

  const repoName = currentScan?.repository_name || (isDemoMode ? 'payment-api' : 'No repository scanned')
  const branchName = currentScan?.branch || (isDemoMode ? 'main' : '—')
  const directCount = allFindings.filter((f) => f.depth <= 1).length

  return (
    <PageContainer>
      <div className="flex flex-col gap-5 w-full pb-12">
        {/* Clean Header */}
        <header className="pt-2 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div>
            <div className="flex items-center gap-1.5 text-xs font-mono text-slate-500 mb-1">
              <span className="font-semibold text-slate-800">{repoName}</span>
              <span>/</span>
              <span>{branchName}</span>
            </div>
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
              Vulnerabilities
            </h1>
            <p className="text-sm text-slate-600 mt-1">
              Click any CVE or <span className="font-medium text-slate-800">Open Dossier</span> to inspect dependency paths, evidence, and remediation fixes.
            </p>
          </div>

          {/* Summary Badges */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="px-3 py-1.5 rounded-lg bg-white border border-slate-200 text-xs font-medium text-slate-700">
              <span className="font-mono font-bold text-slate-900 mr-1">{allFindings.length}</span>
              Total
            </div>
            <div className="px-3 py-1.5 rounded-lg bg-white border border-slate-200 text-xs font-medium text-slate-700">
              <span className="font-mono font-bold text-slate-900 mr-1">{directCount}</span>
              Direct
            </div>
            <div
              className={`px-3 py-1.5 rounded-lg border text-xs font-semibold ${
                scopeMetrics.activeKevCount > 0
                  ? 'bg-red-50 border-red-200 text-red-700'
                  : 'bg-emerald-50 border-emerald-200 text-emerald-700'
              }`}
            >
              <span className="font-mono mr-1">{scopeMetrics.activeKevCount}</span>
              KEV Active
            </div>
          </div>
        </header>

        {/* Filter Bar */}
        <FilterFacetBar
          filters={filters}
          onFilterChange={setFilters}
          onReset={handleResetFilters}
          onExportSarif={handleExportSarif}
          onExportCsv={handleExportCsv}
        />

        {/* Toast */}
        {toastMessage && (
          <div
            role="status"
            aria-live="polite"
            className="p-3 rounded-lg bg-slate-900 text-white text-xs flex items-center justify-between shadow-md"
          >
            <div className="flex items-center gap-2">
              <Icon name="check_circle" size={16} className="text-emerald-400" aria-hidden="true" />
              <span>{toastMessage}</span>
            </div>
            <button
              type="button"
              onClick={() => setToastMessage(null)}
              className="text-slate-300 hover:text-white cursor-pointer"
              aria-label="Dismiss notification"
            >
              <Icon name="close" size={16} aria-hidden="true" />
            </button>
          </div>
        )}

        {/* Table or Empty State */}
        {allFindings.length === 0 ? (
          <EmptyState
            icon="verified"
            title="No Vulnerabilities Found"
            description="No vulnerabilities were detected in the current scan, or no project has been scanned yet."
            actionLabel="Go to Overview"
            onAction={() => navigate('/overview')}
          />
        ) : (
          <FindingTable
            findings={filteredFindings}
            activeLensId={activeLensId}
            onToggleLens={setActiveLensId}
            onResetFilters={handleResetFilters}
          />
        )}
      </div>
    </PageContainer>
  )
}
