import { useNavigate } from 'react-router-dom'
import { ShieldAlert, CheckCircle2, Clock, ArrowRight } from 'lucide-react'
import PageContainer from '../components/layout/PageContainer'
import PriorityBadge from '../components/badges/PriorityBadge'
import { useScan } from '../context/ScanContext'

export default function ScansPage() {
  const navigate = useNavigate()
  const {
    scansList,
    currentScan,
    selectScan,
    findings,
    isLoading,
  } = useScan()

  const blockingFindings = findings.filter(
    (f) => f.isKev || f.riskScore >= 0.7 || f.riskPriority === 'Critical'
  )
  const nonBlockingCount = Math.max(0, findings.length - blockingFindings.length)

  const handleLoadScan = async (scanId: string) => {
    await selectScan(scanId)
    navigate('/overview')
  }

  return (
    <PageContainer>
      <div className="flex flex-col gap-6 w-full pb-12">
        {/* Header */}
        <header className="pt-2 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
              Scans &amp; Policy Gates
            </h1>
            <p className="text-sm text-slate-600 mt-1">
              Review CI/CD policy decisions (CISA KEV or Risk Score ≥ 0.70) and switch between saved scans.
            </p>
          </div>
        </header>

        {/* Policy Gate Summary */}
        <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-white rounded-xl p-5 border border-slate-200 shadow-xs flex flex-col gap-1">
            <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
              Gate Status (Active Scan)
            </span>
            <div className="mt-1 flex items-center gap-2">
              {blockingFindings.length > 0 ? (
                <>
                  <ShieldAlert className="w-5 h-5 text-red-600" />
                  <span className="text-lg font-bold text-red-700">BLOCKED</span>
                </>
              ) : (
                <>
                  <CheckCircle2 className="w-5 h-5 text-emerald-600" />
                  <span className="text-lg font-bold text-emerald-700">PASSING</span>
                </>
              )}
            </div>
            <p className="text-xs text-slate-500 mt-1">
              Policy blocks builds with active KEV or R ≥ 0.70.
            </p>
          </div>

          <div className="bg-white rounded-xl p-5 border border-slate-200 shadow-xs flex flex-col gap-1">
            <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
              Blocking Findings
            </span>
            <span className="text-2xl font-bold text-red-600 mt-1">
              {blockingFindings.length}
            </span>
            <p className="text-xs text-slate-500 mt-1">
              Require upgrade or override before merge
            </p>
          </div>

          <div className="bg-white rounded-xl p-5 border border-slate-200 shadow-xs flex flex-col gap-1">
            <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
              Non-Blocking Findings
            </span>
            <span className="text-2xl font-bold text-slate-900 mt-1">
              {nonBlockingCount}
            </span>
            <p className="text-xs text-slate-500 mt-1">
              Monitored below threshold (R &lt; 0.70)
            </p>
          </div>
        </section>

        {/* Blocking Findings Quick List */}
        {blockingFindings.length > 0 && (
          <section className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
            <div className="px-5 py-3.5 bg-red-50/60 border-b border-red-100 flex items-center justify-between">
              <span className="text-xs font-bold text-red-800 uppercase tracking-wider">
                Policy Violations ({blockingFindings.length})
              </span>
              <span className="text-xs text-red-700">Action: BLOCK</span>
            </div>
            <div className="divide-y divide-slate-100">
              {blockingFindings.map((f) => (
                <div
                  key={f.id}
                  onClick={() => navigate(`/findings/${f.id}`)}
                  className="px-5 py-3.5 flex items-center justify-between gap-4 hover:bg-slate-50 cursor-pointer"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="font-mono text-xs font-bold text-blue-600 shrink-0">
                      {f.cveId}
                    </span>
                    <span className="font-mono text-xs text-slate-800 truncate">
                      {f.packageName}@{f.installedVersion}
                    </span>
                    <PriorityBadge
                      score={f.riskScore}
                      isKev={f.isKev}
                      priority={f.riskPriority}
                    />
                  </div>
                  <span className="text-xs font-semibold text-slate-600 flex items-center gap-1 shrink-0">
                    Inspect <ArrowRight className="w-3.5 h-3.5" />
                  </span>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Saved Scan History */}
        <section className="bg-white rounded-xl border border-slate-200 shadow-xs overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Clock className="w-4 h-4 text-slate-500" />
              <h2 className="text-sm font-bold text-slate-900">
                Saved Scan History ({scansList.length})
              </h2>
            </div>
            <button
              type="button"
              onClick={() => navigate(`/overview?newScan=${Date.now()}`)}
              className="text-xs font-semibold text-blue-600 hover:text-blue-700 cursor-pointer"
            >
              + Run New Scan
            </button>
          </div>

          {scansList.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              No saved scans in SQLite yet. Upload a <code className="font-mono">package-lock.json</code> or scan a GitHub URL from Overview.
            </div>
          ) : (
            <div className="divide-y divide-slate-100">
              {scansList.map((scan) => {
                const isActive = currentScan?.scan_id === scan.scan_id
                return (
                  <div
                    key={scan.scan_id}
                    className={`px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                      isActive ? 'bg-blue-50/40' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex flex-col gap-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono text-sm font-bold text-slate-900">
                          {scan.repository_name || 'uploaded-lockfile'}
                        </span>
                        {scan.branch && (
                          <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-slate-100 text-slate-600 border border-slate-200">
                            {scan.branch}
                          </span>
                        )}
                        {isActive && (
                          <span className="text-[11px] px-2 py-0.5 rounded-full bg-blue-100 text-blue-700 font-semibold">
                            Active
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-slate-500 flex items-center gap-3 flex-wrap">
                        <span>{scan.package_count} packages</span>
                        <span>•</span>
                        <span>{scan.finding_count} findings</span>
                        {scan.created_at && (
                          <>
                            <span>•</span>
                            <span>{new Date(scan.created_at).toLocaleString()}</span>
                          </>
                        )}
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={isLoading || isActive}
                      onClick={() => handleLoadScan(scan.scan_id)}
                      className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors shrink-0 cursor-pointer disabled:cursor-default ${
                        isActive
                          ? 'bg-slate-100 text-slate-400 border border-slate-200'
                          : 'bg-slate-900 text-white hover:bg-slate-800'
                      }`}
                    >
                      {isActive ? 'Loaded' : 'Load Scan'}
                    </button>
                  </div>
                )
              })}
            </div>
          )}
        </section>
      </div>
    </PageContainer>
  )
}
