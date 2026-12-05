import React, { useState } from 'react'
import { ArrowRight, Check, Copy, Terminal } from 'lucide-react'
import type { PropagationStep } from '../../types'

interface TraceRailProps {
  steps: PropagationStep[]
  lockfileFootprint?: string
  className?: string
}

export const TraceRail: React.FC<TraceRailProps> = ({
  steps,
  lockfileFootprint,
  className = '',
}) => {
  const [copied, setCopied] = useState(false)

  const handleCopyFootprint = () => {
    if (!lockfileFootprint) return
    navigator.clipboard.writeText(lockfileFootprint)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <div className={`flex flex-col gap-3 ${className}`}>
      {/* Clean Responsive Path Chain */}
      <div className="p-4 rounded-lg bg-slate-50 border border-slate-200 flex items-center gap-2.5 flex-wrap">
        {steps.map((step, idx) => {
          const isTarget = step.isTarget || idx === steps.length - 1
          const isOrigin = idx === 0

          return (
            <React.Fragment key={idx}>
              <div
                className={`px-3 py-2 rounded-lg border flex flex-col gap-0.5 ${
                  isTarget
                    ? 'bg-red-50 border-red-200'
                    : isOrigin
                    ? 'bg-white border-slate-300'
                    : 'bg-white border-slate-200'
                }`}
              >
                <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  {step.label}
                </span>
                <span
                  className={`font-mono text-xs font-bold ${
                    isTarget ? 'text-red-700' : 'text-slate-900'
                  }`}
                >
                  {step.name}
                  {step.version ? `@${step.version}` : ''}
                </span>
              </div>

              {idx < steps.length - 1 && (
                <ArrowRight className="w-4 h-4 text-slate-400 shrink-0" aria-hidden="true" />
              )}
            </React.Fragment>
          )
        })}
      </div>

      {/* Lockfile Path Copy Bar */}
      {lockfileFootprint && (
        <div className="px-3 py-2 rounded-lg bg-slate-100 border border-slate-200 flex items-center justify-between gap-2 font-mono text-xs text-slate-700">
          <div className="flex items-center gap-2 min-w-0">
            <Terminal className="w-3.5 h-3.5 text-slate-500 shrink-0" />
            <span className="truncate">{lockfileFootprint}</span>
          </div>
          <button
            type="button"
            onClick={handleCopyFootprint}
            className="px-2 py-1 rounded bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 text-[11px] font-sans font-medium flex items-center gap-1 shrink-0 cursor-pointer"
          >
            {copied ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      )}
    </div>
  )
}

export default TraceRail
