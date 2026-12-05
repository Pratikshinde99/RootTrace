interface StatusPipProps {
  status: 'critical' | 'primary' | 'warning' | 'success' | 'neutral'
  pulse?: boolean
  className?: string
}

const statusConfig = {
  critical: 'bg-risk-critical',
  primary: 'bg-primary-container',
  warning: 'bg-risk-medium',
  success: 'bg-emerald-600',
  neutral: 'bg-secondary',
}

export default function StatusPip({
  status,
  pulse = false,
  className = '',
}: StatusPipProps) {
  const bg = statusConfig[status] || statusConfig.neutral

  return (
    <span className={`relative inline-flex items-center justify-center ${className}`}>
      {pulse && (
        <span
          className={`absolute inline-flex h-full w-full rounded-full ${bg} opacity-75 animate-ping`}
        />
      )}
      <span className={`relative inline-flex h-2 w-2 rounded-full ${bg}`} />
    </span>
  )
}
