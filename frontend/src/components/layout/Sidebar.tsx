import { NavLink } from 'react-router-dom'
import { useScan } from '../../context/ScanContext'

function NavItem({ to, label, badge }: { to: string; label: string; badge?: string }) {
  const isPlaceholder = to === '#'

  if (isPlaceholder) {
    return (
      <span className="px-[var(--spacing-space-md)] py-[var(--spacing-space-xs)] font-[var(--font-family-body)] text-[13px] leading-[20px] text-on-surface-variant hover:bg-surface-container hover:text-on-surface transition-colors flex items-center justify-between cursor-default">
        <span>{label}</span>
        {badge && (
          <span className="font-[var(--font-family-mono)] text-[11px] leading-[14px] px-1.5 py-0.5 rounded-[var(--radius-DEFAULT)] bg-surface-container text-secondary">
            {badge}
          </span>
        )}
      </span>
    )
  }

  return (
    <NavLink
      to={to}
      className={({ isActive }) =>
        `px-[var(--spacing-space-md)] py-[var(--spacing-space-xs)] text-[13px] leading-[20px] transition-colors flex items-center justify-between ${
          isActive
            ? 'bg-surface-container-high text-on-surface font-medium border-l-2 border-primary-container pl-[calc(1rem-2px)]'
            : 'text-on-surface-variant hover:bg-surface-container hover:text-on-surface'
        }`
      }
    >
      <span>{label}</span>
      {badge && (
        <span className="font-[var(--font-family-mono)] text-[11px] leading-[14px] px-1.5 py-0.5 rounded-[var(--radius-DEFAULT)] bg-surface-container text-secondary">
          {badge}
        </span>
      )}
    </NavLink>
  )
}

export default function Sidebar() {
  const { findings, currentScan, isDemoMode } = useScan()

  const findingsBadge = isDemoMode ? '42' : String(findings.length)

  const coreFlowLinks = [
    { to: '/overview', label: 'Overview' },
    { to: '#', label: 'Repositories' },
    { to: '/findings', label: 'Findings Ledger', badge: findingsBadge },
    { to: '#', label: 'Dependency Inventory' },
    { to: '/graph', label: 'Dependency Graph' },
    { to: '#', label: 'Remediation' },
    { to: '#', label: 'Scans' },
  ]

  const operationsLinks = [
    { to: '#', label: 'Policy Gates' },
    { to: '#', label: 'Advisory Provenance' },
    { to: '#', label: 'Settings' },
  ]

  const lastScanLabel = currentScan
    ? `${currentScan.repository_name || 'root'} (${currentScan.finding_count} vulns)`
    : isDemoMode
    ? 'payment-api (demo)'
    : 'No active scan'

  return (
    <aside className="fixed left-0 top-0 h-full w-[220px] bg-surface-container-low z-50 hidden md:flex flex-col justify-between py-[var(--spacing-space-md)] border-r border-surface-container-high/60">
      {/* Upper: Logo + Navigation */}
      <div className="flex flex-col gap-[var(--spacing-space-lg)]">
        {/* Brand Logo */}
        <div className="px-[var(--spacing-space-md)] flex items-center gap-[var(--spacing-space-sm)]">
          <div className="w-5 h-5 rounded-[var(--radius-DEFAULT)] bg-primary-container flex items-center justify-center">
            <div className="w-1.5 h-1.5 rounded-full bg-surface-container-lowest" />
          </div>
          <span className="font-[var(--font-family-headline)] text-[24px] leading-[32px] tracking-tight font-medium text-on-surface">
            RootTrace
          </span>
        </div>

        {/* Core Flow */}
        <div className="flex flex-col gap-[var(--spacing-space-md)]">
          <div className="px-[var(--spacing-space-md)]">
            <span className="font-[var(--font-family-mono)] text-[11px] leading-[14px] tracking-[0.02em] font-medium text-secondary uppercase">
              Core Flow
            </span>
          </div>
          <nav className="flex flex-col gap-[var(--spacing-space-xs)]">
            {coreFlowLinks.map((link) => (
              <NavItem key={link.label} {...link} />
            ))}
          </nav>
        </div>

        {/* Operations */}
        <div className="flex flex-col gap-[var(--spacing-space-md)]">
          <div className="px-[var(--spacing-space-md)]">
            <span className="font-[var(--font-family-mono)] text-[11px] leading-[14px] tracking-[0.02em] font-medium text-secondary uppercase">
              Operations
            </span>
          </div>
          <nav className="flex flex-col gap-[var(--spacing-space-xs)]">
            {operationsLinks.map((link) => (
              <NavItem key={link.label} {...link} />
            ))}
          </nav>
        </div>
      </div>

      {/* Lower: Pipeline Status */}
      <div className="px-[var(--spacing-space-md)] flex flex-col gap-[var(--spacing-space-sm)]">
        <div className="p-[var(--spacing-space-sm)] rounded-[var(--radius-DEFAULT)] bg-surface-container-lowest shadow-[var(--shadow-card)] border border-surface-container-high/40 flex flex-col gap-[var(--spacing-space-xs)]">
          <div className="flex items-center gap-[var(--spacing-space-xs)]">
            <div className="w-1.5 h-1.5 rounded-full bg-primary-container" />
            <span className="font-[var(--font-family-mono)] text-[11px] leading-[14px] tracking-[0.02em] font-medium text-on-surface">
              Trace Pipeline
            </span>
          </div>
          <span className="font-[var(--font-family-mono)] text-[12px] leading-[18px] text-secondary truncate" title={lastScanLabel}>
            {lastScanLabel}
          </span>
        </div>
      </div>
    </aside>
  )
}
