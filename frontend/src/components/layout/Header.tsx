import { useScan } from '../../context/ScanContext'

export default function Header() {
  const { currentScan, findings, scopeMetrics, isDemoMode } = useScan()

  const repoName = currentScan?.repository_name || (isDemoMode ? 'payment-api' : 'No repo scanned')
  const branchName = currentScan?.branch || (isDemoMode ? 'main' : '—')
  const activeFindingsCount = isDemoMode ? 42 : findings.length
  const kevCount = isDemoMode ? 1 : scopeMetrics.activeKevCount

  return (
    <header className="fixed top-0 left-0 md:left-[220px] right-0 h-14 bg-surface/90 backdrop-blur-md border-b border-surface-container-high/60 shadow-[var(--shadow-card)] z-40">
      <div className="h-14 w-full px-[var(--spacing-space-lg)] flex items-center justify-between gap-[var(--spacing-space-md)]">
        {/* Left cluster */}
        <div className="flex items-center gap-[var(--spacing-space-md)]">
          {/* Mobile brand — visible only below md */}
          <span className="md:hidden font-[var(--font-family-headline)] text-[24px] leading-[32px] tracking-tight text-on-surface">
            RootTrace
          </span>

          {/* Context selector pill */}
          <div className="hidden md:flex items-center gap-[var(--spacing-space-xs)] px-[var(--spacing-space-sm)] py-1 rounded-[var(--radius-DEFAULT)] bg-surface-container-low font-[var(--font-family-mono)] text-[12px] leading-[18px] text-on-surface border border-surface-container-high/50">
            <span className="font-medium">{repoName}</span>
            <span className="text-secondary">/</span>
            <span className="text-secondary font-medium">{branchName}</span>
          </div>

          {/* Status pills — desktop only */}
          <div className="hidden lg:flex items-center gap-[var(--spacing-space-xs)] px-[var(--spacing-space-sm)] py-1 rounded-[var(--radius-DEFAULT)] bg-surface-container-low border border-surface-container-high/50 font-[var(--font-family-mono)] text-[11px] leading-[14px] text-on-surface">
            <span className="w-1.5 h-1.5 rounded-full bg-secondary" />
            <span className="font-medium">{activeFindingsCount} Active Findings</span>
            <span className="text-secondary">•</span>
            <span className="text-primary font-semibold flex items-center gap-1.5">
              <span className={`w-1.5 h-1.5 rounded-full ${kevCount > 0 ? 'bg-primary animate-pulse' : 'bg-secondary'}`} />
              {kevCount} KEV Active
            </span>
          </div>
        </div>

        {/* Right cluster */}
        <div className="flex items-center gap-[var(--spacing-space-md)]">
          {/* Search bar — desktop only */}
          <div className="hidden md:flex items-center gap-[var(--spacing-space-sm)] bg-surface-container-lowest border border-surface-container-high/50 px-[var(--spacing-space-md)] py-1.5 rounded-[var(--radius-DEFAULT)] w-80 shadow-[var(--shadow-card)]">
            <svg className="w-4 h-4 text-secondary" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
            </svg>
            <span className="text-[13px] leading-[20px] text-secondary flex-1 truncate select-none">
              Search origin, dependency, CVE...
            </span>
            <kbd className="min-w-[44px] h-6 px-1.5 rounded-[var(--radius-DEFAULT)] bg-surface-container text-on-surface-variant font-[var(--font-family-mono)] text-[12px] flex items-center justify-center font-medium select-none border border-surface-container-high">
              ⌘K
            </kbd>
          </div>

          {/* Actions */}
          <div className="flex items-center gap-[var(--spacing-space-sm)]">
            <button
              aria-label="Notifications"
              className="w-8 h-8 rounded-[var(--radius-DEFAULT)] flex items-center justify-center hover:bg-surface-container text-secondary transition-colors"
            >
              <svg className="w-[18px] h-[18px]" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M14.857 17.082a23.848 23.848 0 005.454-1.31A8.967 8.967 0 0118 9.75v-.7V9A6 6 0 006 9v.75a8.967 8.967 0 01-2.312 6.022c1.733.64 3.56 1.085 5.455 1.31m5.714 0a24.255 24.255 0 01-5.714 0m5.714 0a3 3 0 11-5.714 0" />
              </svg>
            </button>
            <div className="w-8 h-8 rounded-full bg-primary flex items-center justify-center text-on-primary">
              <svg className="w-[18px] h-[18px]" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M15.75 6a3.75 3.75 0 11-7.5 0 3.75 3.75 0 017.5 0zM4.501 20.118a7.5 7.5 0 0114.998 0A17.933 17.933 0 0112 21.75c-2.676 0-5.216-.584-7.499-1.632z" />
              </svg>
            </div>
          </div>
        </div>
      </div>
    </header>
  )
}
