import { useState } from 'react'
import { Copy, Check } from 'lucide-react'

interface CodeSnippetProps {
  code: string
  label?: string
  className?: string
}

export default function CodeSnippet({ code, label, className = '' }: CodeSnippetProps) {
  const [copied, setCopied] = useState(false)

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      // fallback
    }
  }

  return (
    <div
      className={`relative flex items-center justify-between rounded-[var(--radius-DEFAULT)] bg-surface-container-low border border-surface-container-high/60 px-3 py-2 font-[var(--font-family-mono)] text-[12px] leading-[18px] text-on-surface ${className}`}
    >
      <div className="flex items-center gap-2 overflow-x-auto">
        {label && (
          <span className="text-[10px] uppercase text-secondary font-semibold shrink-0">
            {label}:
          </span>
        )}
        <code className="select-all text-on-surface font-medium">{code}</code>
      </div>
      <button
        onClick={handleCopy}
        className="ml-2 p-1 rounded hover:bg-surface-container text-secondary hover:text-on-surface transition-colors shrink-0"
        title="Copy to clipboard"
        aria-label="Copy to clipboard"
      >
        {copied ? (
          <Check className="w-3.5 h-3.5 text-emerald-600" />
        ) : (
          <Copy className="w-3.5 h-3.5" />
        )}
      </button>
    </div>
  )
}
