import React from 'react'

interface SkeletonProps {
  className?: string
}

export const Skeleton: React.FC<SkeletonProps> = ({ className = '' }) => {
  return (
    <div
      className={`animate-pulse bg-surface-container-high/70 rounded ${className}`}
      aria-hidden="true"
    />
  )
}

export const RouteSkeletonCard: React.FC = () => {
  return (
    <article className="bg-surface-container-lowest rounded-lg p-space-md border border-surface-container-high/50 flex flex-col gap-3">
      <div className="flex items-center justify-between">
        <Skeleton className="h-4 w-32" />
        <Skeleton className="h-6 w-24" />
      </div>
      <div className="flex items-center gap-3">
        <Skeleton className="h-14 w-36" />
        <Skeleton className="h-0.5 flex-1" />
        <Skeleton className="h-14 w-36" />
        <Skeleton className="h-0.5 flex-1" />
        <Skeleton className="h-14 w-48" />
      </div>
    </article>
  )
}
