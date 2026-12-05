interface PriorityBadgeProps {
  score: number
  isKev?: boolean
  showScore?: boolean
  priority?: PriorityTier
}

export type PriorityTier = 'Critical' | 'High' | 'Medium' | 'Low'

export function getPriorityTier(score: number, isKev = false): PriorityTier {
  if (isKev || score >= 0.85) return 'Critical'
  if (score >= 0.60) return 'High'
  if (score >= 0.35) return 'Medium'
  return 'Low'
}

const tierConfig: Record<
  PriorityTier,
  {
    bg: string
    text: string
    border: string
    dotColor: string
  }
> = {
  Critical: {
    bg: 'bg-red-50',
    text: 'text-red-700',
    border: 'border-red-200',
    dotColor: 'bg-red-600',
  },
  High: {
    bg: 'bg-orange-50',
    text: 'text-orange-700',
    border: 'border-orange-200',
    dotColor: 'bg-orange-500',
  },
  Medium: {
    bg: 'bg-amber-50',
    text: 'text-amber-800',
    border: 'border-amber-200',
    dotColor: 'bg-amber-500',
  },
  Low: {
    bg: 'bg-slate-100',
    text: 'text-slate-700',
    border: 'border-slate-200',
    dotColor: 'bg-slate-500',
  },
}

export default function PriorityBadge({ score, isKev = false, showScore = true, priority }: PriorityBadgeProps) {
  const tier = priority || getPriorityTier(score, isKev)
  const config = tierConfig[tier]

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border ${config.bg} ${config.text} ${config.border} text-[11px] font-semibold`}
      title={`Risk Priority: ${tier} (R=${score.toFixed(4)}${isKev ? ', KEV Active' : ''})`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${config.dotColor}`} />
      <span>{tier}</span>
      {showScore && <span className="font-mono opacity-85 font-medium">{score.toFixed(2)}</span>}
    </span>
  )
}
