import { AlertTriangle } from 'lucide-react'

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
      <span className="inline-flex items-center px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 border border-slate-200 text-[11px] font-medium">
        Not in KEV
      </span>
    )
  }

  if (compact) {
    return (
      <span
        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-red-600 text-white text-[10px] font-bold tracking-wide uppercase"
        title="Active in CISA Known Exploited Vulnerabilities Catalog"
      >
        <span className="w-1.5 h-1.5 rounded-full bg-white" />
        <span>KEV</span>
      </span>
    )
  }

  return (
    <div
      className="inline-flex items-center gap-1.5 bg-red-50 text-red-700 border border-red-200 px-2.5 py-1 rounded-full text-[11px] font-semibold"
      title="Confirmed active exploitation in the wild (CISA KEV)"
    >
      <AlertTriangle className="w-3.5 h-3.5 text-red-600" />
      <span>{label}</span>
    </div>
  )
}
