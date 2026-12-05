import React from 'react'
import Icon from './Icon'

interface EmptyStateProps {
  icon?: string
  title: string
  description: string
  actionLabel?: string
  onAction?: () => void
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  icon = 'inbox',
  title,
  description,
  actionLabel,
  onAction,
}) => {
  return (
    <div className="flex flex-col items-center justify-center p-8 text-center bg-surface-container-low rounded-xl border border-surface-container-high/60 my-4">
      <div className="w-12 h-12 rounded-full bg-surface-container flex items-center justify-center text-secondary mb-3">
        <Icon name={icon} size={24} aria-hidden="true" />
      </div>
      <h3 className="font-headline-sm text-headline-sm text-on-surface font-semibold mb-1">
        {title}
      </h3>
      <p className="font-body-sm text-body-sm text-secondary max-w-sm mb-4">
        {description}
      </p>
      {actionLabel && onAction && (
        <button
          onClick={onAction}
          className="px-3 py-1.5 rounded bg-surface-container hover:bg-surface-container-high text-on-surface font-label-sm text-xs font-medium transition-colors border border-surface-container-high focus-visible:ring-2 focus-visible:ring-primary outline-none"
        >
          {actionLabel}
        </button>
      )}
    </div>
  )
}
