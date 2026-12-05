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
    glyphColor: string
  }
> = {
  Critical: {
    bg: 'bg-[#FFE4E6]',
    text: 'text-[#9F1239]',
    border: 'border-[#FDA4AF]',
    glyphColor: 'text-[#BE123C]',
  },
  High: {
    bg: 'bg-[#FFEDD5]',
    text: 'text-[#9A3412]',
    border: 'border-[#FDBA74]',
    glyphColor: 'text-[#EA580C]',
  },
  Medium: {
    bg: 'bg-[#FEF3C7]',
    text: 'text-[#92400E]',
    border: 'border-[#FDE68A]',
    glyphColor: 'text-[#D97706]',
  },
  Low: {
    bg: 'bg-[#F1F5F9]',
    text: 'text-[#334155]',
    border: 'border-[#CBD5E1]',
    glyphColor: 'text-[#475569]',
  },
}

export default function PriorityBadge({ score, isKev = false, showScore = true, priority }: PriorityBadgeProps) {
  const tier = priority || getPriorityTier(score, isKev)
  const config = tierConfig[tier]

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-DEFAULT)] border ${config.bg} ${config.text} ${config.border} font-[var(--font-family-mono)] text-[11px] leading-[14px] font-medium tracking-tight`}
      title={`Deterministic RootTrace Priority: ${tier} (R=${score.toFixed(4)}${isKev ? ', KEV Active' : ''})`}
    >
      <span className={`text-[10px] ${config.glyphColor}`}>◆</span>
      <span className="font-semibold">{tier}</span>
      {showScore && <span className="opacity-90">R={score.toFixed(4)}</span>}
    </span>
  )
}
