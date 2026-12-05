interface DepthBadgeProps {
  depth: number
  type?: 'Direct' | 'Transitive' | 'Root'
}

export default function DepthBadge({ depth, type }: DepthBadgeProps) {
  const isDirect = depth <= 1
  const isRoot = depth === 0

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-DEFAULT)] font-[var(--font-family-mono)] text-[11px] leading-[14px] border ${
        isRoot
          ? 'bg-surface-container text-on-surface border-surface-container-high'
          : isDirect
          ? 'bg-surface-container-low text-on-surface-variant border-surface-container-high'
          : 'bg-primary-fixed/30 text-tertiary border-primary-fixed-dim/50'
      }`}
    >
      <span className="font-semibold">d={depth}</span>
      {type && <span className="opacity-75 text-[10px]">({type})</span>}
    </span>
  )
}
