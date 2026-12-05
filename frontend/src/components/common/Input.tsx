import React, { useState } from 'react'
import { Eye, EyeOff } from 'lucide-react'

interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  label?: string
  helperText?: string
  error?: string
  rightAction?: React.ReactNode
}

export default function Input({
  label,
  helperText,
  error,
  type = 'text',
  id,
  rightAction,
  className = '',
  ...props
}: InputProps) {
  const [showPassword, setShowPassword] = useState(false)
  const isPassword = type === 'password'
  const resolvedType = isPassword && showPassword ? 'text' : type

  return (
    <div className="flex flex-col gap-1.5 w-full">
      {(label || rightAction) && (
        <div className="flex items-center justify-between">
          {label && (
            <label
              htmlFor={id}
              className="font-[var(--font-family-body)] text-[13px] leading-[18px] font-semibold text-on-surface"
            >
              {label}
            </label>
          )}
          {rightAction}
        </div>
      )}

      <div className="relative flex items-center">
        <input
          id={id}
          type={resolvedType}
          className={`w-full px-3.5 py-2.5 rounded-[var(--radius-DEFAULT)] bg-surface-container-lowest text-on-surface placeholder:text-secondary-fixed-dim font-[var(--font-family-body)] text-[14px] leading-[22px] shadow-sm outline-none transition-colors border ${
            error
              ? 'border-error ring-1 ring-error/30'
              : 'border-outline-variant/60 focus:border-primary-container focus:ring-1 focus:ring-primary-container'
          } focus:bg-surface-container-low ${className} ${
            isPassword ? 'pr-10' : ''
          }`}
          {...props}
        />

        {isPassword && (
          <button
            type="button"
            onClick={() => setShowPassword(!showPassword)}
            className="absolute right-3 text-secondary hover:text-on-surface focus:outline-none flex items-center justify-center p-1"
            aria-label={showPassword ? 'Hide password' : 'Show password'}
          >
            {showPassword ? (
              <EyeOff className="w-4 h-4" />
            ) : (
              <Eye className="w-4 h-4" />
            )}
          </button>
        )}
      </div>

      {error ? (
        <span className="font-[var(--font-family-body)] text-[12px] text-error">
          {error}
        </span>
      ) : helperText ? (
        <span className="font-[var(--font-family-body)] text-[12px] text-secondary">
          {helperText}
        </span>
      ) : null}
    </div>
  )
}
