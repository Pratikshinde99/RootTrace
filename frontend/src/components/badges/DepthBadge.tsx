interface DepthBadgeProps {
  depth: number
  type?: 'Direct' | 'Transitive' | 'Root'
}

export default function DepthBadge({ depth, type }: DepthBadgeProps) {
  const isDirect = depth <= 1
  const isRoot = depth === 0

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium border ${
        isRoot
          ? 'bg-slate-100 text-slate-800 border-slate-300'
          : isDirect
          ? 'bg-blue-50 text-blue-700 border-blue-200'
          : 'bg-violet-50 text-violet-700 border-violet-200'
      }`}
    >
      <span className="font-mono font-semibold">d={depth}</span>
      {type && <span className="text-[11px]">{type}</span>}
    </span>
  )
}
