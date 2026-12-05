interface SeverityBadgeProps {
  score?: number
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  showScore?: boolean
}

const severityConfig = {
  CRITICAL: {
    bg: 'bg-red-50',
    text: 'text-red-700',
    border: 'border-red-200',
  },
  HIGH: {
    bg: 'bg-orange-50',
    text: 'text-orange-700',
    border: 'border-orange-200',
  },
  MEDIUM: {
    bg: 'bg-amber-50',
    text: 'text-amber-800',
    border: 'border-amber-200',
  },
  LOW: {
    bg: 'bg-slate-100',
    text: 'text-slate-700',
    border: 'border-slate-200',
  },
}

export default function SeverityBadge({ score, severity, showScore = true }: SeverityBadgeProps) {
  const config = severityConfig[severity] || severityConfig.MEDIUM

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border ${config.bg} ${config.text} ${config.border} text-[11px] font-semibold tracking-wide`}
    >
      <span>{severity}</span>
      {showScore && score !== undefined && (
        <span className="font-mono font-medium opacity-90">({score.toFixed(1)})</span>
      )}
    </span>
  )
}
