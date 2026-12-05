interface SeverityBadgeProps {
  score?: number
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  showScore?: boolean
}

const severityConfig = {
  CRITICAL: {
    bg: 'bg-error-container',
    text: 'text-on-error-container',
    border: 'border-error/20',
  },
  HIGH: {
    bg: 'bg-primary-fixed',
    text: 'text-on-primary-fixed-variant',
    border: 'border-primary/20',
  },
  MEDIUM: {
    bg: 'bg-surface-container-high',
    text: 'text-on-surface-variant',
    border: 'border-outline-variant/30',
  },
  LOW: {
    bg: 'bg-surface-container-low',
    text: 'text-secondary',
    border: 'border-surface-container-high',
  },
}

export default function SeverityBadge({ score, severity, showScore = true }: SeverityBadgeProps) {
  const config = severityConfig[severity] || severityConfig.MEDIUM

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-DEFAULT)] border ${config.bg} ${config.text} ${config.border} font-[var(--font-family-mono)] text-[11px] leading-[14px] font-semibold tracking-wide`}
    >
      <span>{severity}</span>
      {showScore && score !== undefined && (
        <span className="opacity-90 font-medium">({score.toFixed(1)})</span>
      )}
    </span>
  )
}
