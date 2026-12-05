import { Zap } from 'lucide-react'

interface ThreatSignalBadgeProps {
  active?: boolean
  label?: string
  compact?: boolean
}

export default function ThreatSignalBadge({
  active = true,
  label = 'KEV ACTIVE',
  compact = false,
}: ThreatSignalBadgeProps) {
  if (!active) {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--radius-DEFAULT)] bg-surface-container text-secondary font-[var(--font-family-mono)] text-[10px] leading-[14px]">
        KEV: None
      </span>
    )
  }

  if (compact) {
    return (
      <span
        className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--radius-DEFAULT)] bg-on-surface text-surface-container-lowest font-[var(--font-family-mono)] text-[10px] leading-[14px] font-bold tracking-wider uppercase shadow-sm"
        title="Active in CISA Known Exploited Vulnerabilities Catalog"
      >
        <span className="w-1.5 h-1.5 rounded-full bg-primary animate-pulse" />
        <span>KEV</span>
      </span>
    )
  }

  return (
    <div
      className="inline-flex items-center gap-1.5 bg-on-surface text-surface-container-lowest px-2.5 py-1 rounded-[var(--radius-DEFAULT)] font-[var(--font-family-mono)] text-[11px] leading-[14px] shadow-sm"
      title="Confirmed active exploitation in the wild (CISA KEV)"
    >
      <Zap className="w-3.5 h-3.5 text-primary-fixed fill-primary-fixed" />
      <span className="font-bold tracking-wider uppercase">{label}</span>
      <span className="w-1.5 h-1.5 rounded-full bg-primary animate-pulse ml-0.5" />
    </div>
  )
}
