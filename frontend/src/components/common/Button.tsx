import React from 'react'

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'outline' | 'ghost' | 'danger'
  size?: 'sm' | 'md' | 'lg'
  icon?: React.ReactNode
  children: React.ReactNode
}

export default function Button({
  variant = 'primary',
  size = 'md',
  icon,
  children,
  className = '',
  disabled,
  ...props
}: ButtonProps) {
  const baseStyles =
    'inline-flex items-center justify-center font-[var(--font-family-body)] font-medium transition-all duration-150 rounded-[var(--radius-DEFAULT)] focus:outline-none disabled:opacity-50 disabled:pointer-events-none active:scale-[0.98]'

  const sizeStyles = {
    sm: 'px-2.5 py-1 text-[12px] leading-[16px] gap-1.5',
    md: 'px-4 py-2 text-[13px] leading-[18px] gap-2',
    lg: 'px-5 py-2.5 text-[14px] leading-[20px] gap-2.5',
  }

  const variantStyles = {
    primary:
      'bg-primary-container text-on-primary hover:bg-primary-hover shadow-sm hover:shadow active:bg-primary-hover',
    secondary:
      'bg-surface-container hover:bg-surface-container-high text-on-surface shadow-sm active:bg-surface-container-high',
    outline:
      'bg-surface-container-lowest border border-surface-container-high hover:border-outline text-on-surface shadow-sm',
    ghost:
      'bg-transparent hover:bg-surface-container text-on-surface hover:text-on-surface',
    danger:
      'bg-error text-on-error hover:bg-red-700 shadow-sm active:bg-red-800',
  }

  return (
    <button
      className={`${baseStyles} ${sizeStyles[size]} ${variantStyles[variant]} ${className}`}
      disabled={disabled}
      {...props}
    >
      {icon && <span className="shrink-0">{icon}</span>}
      <span>{children}</span>
    </button>
  )
}
