import React from 'react'

interface GraphPathProps {
  d: string
  isActive?: boolean
  isDashed?: boolean
}

export const GraphPath: React.FC<GraphPathProps> = ({
  d,
  isActive = false,
  isDashed = false,
}) => {
  return (
    <path
      d={d}
      fill="none"
      markerEnd={isActive ? 'url(#arrow-active)' : 'url(#arrow-idle)'}
      stroke={isActive ? '#DC2626' : '#CBD5E1'}
      strokeWidth={isActive ? 2 : 1.5}
      strokeDasharray={isDashed ? '4 4' : undefined}
      className="transition-all duration-300"
    />
  )
}

export default GraphPath
