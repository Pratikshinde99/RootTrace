import React, { useState } from 'react'
import type { PropagationStep } from '../../types'
import Icon from '../common/Icon'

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
  const [wrapPath, setWrapPath] = useState(false)

  const handleCopyFootprint = () => {
    if (!lockfileFootprint) return
    navigator.clipboard.writeText(lockfileFootprint)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <div className={`flex flex-col gap-4 ${className}`}>
      {/* Desktop Horizontal Transit Strip — internally scrollable to prevent clipping */}
      <div className="hidden md:block relative overflow-x-auto pb-4 pt-2 custom-scrollbar">
        <div className="relative min-w-[620px] max-w-full mx-auto z-10 px-4">
          {/* Continuous Rail Line behind nodes */}
          <div className="absolute left-10 right-10 top-6 h-[2px] bg-outline-variant/60 -z-0" />
          <div className="absolute left-10 w-2/3 top-6 h-[2px] bg-primary -z-0" />

          <div className="flex items-start justify-between relative z-10 gap-space-md">
            {steps.map((step, idx) => {
              const isTarget = step.isTarget || idx === steps.length - 1
              const isOrigin = idx === 0

              return (
                <React.Fragment key={idx}>
                  <div className="flex flex-col items-center text-center min-w-[140px] max-w-[200px] shrink-0 group transition-all">
                    <div
                      className={`w-8 h-8 rounded-full bg-surface-container-lowest border-2 flex items-center justify-center shadow-sm mb-2 transition-transform group-hover:scale-110 ${
                        isTarget
                          ? 'border-primary ring-2 ring-primary/20'
                          : isOrigin
                          ? 'border-on-surface'
                          : 'border-primary'
                      }`}
                    >
                      {isTarget ? (
                        <Icon name="warning" size={16} className="text-primary" aria-hidden="true" />
                      ) : isOrigin ? (
                        <Icon name="account_tree" size={16} className="text-on-surface" aria-hidden="true" />
                      ) : (
                        <div className="w-2.5 h-2.5 rounded-full bg-primary" />
                      )}
                    </div>
                    <span
                      className={`font-label-lg text-label-lg font-semibold break-words px-1 ${
                        isTarget ? 'text-primary' : 'text-on-surface'
                      }`}
                      title={step.name}
                    >
                      {step.name}
                    </span>
                    <span
                      className={`font-code-inline text-code-inline break-all ${
                        isTarget ? 'text-primary' : 'text-secondary'
                      }`}
                    >
                      {step.version || `d=${step.depth}`}
                    </span>
                    <span
                      className={`mt-1 font-label-sm text-[10px] px-1.5 py-0.5 rounded font-medium ${
                        isTarget
                          ? 'bg-error-container text-on-error-container font-semibold'
                          : isOrigin
                          ? 'bg-surface-container text-on-surface-variant'
                          : 'bg-surface-container-high text-on-surface-variant'
                      }`}
                    >
                      {step.label}
                    </span>
                  </div>

                  {idx < steps.length - 1 && (
                    <div className="pt-2 text-primary shrink-0" aria-hidden="true">
                      <Icon name="arrow_forward" size={18} />
                    </div>
                  )}
                </React.Fragment>
              )
            })}
          </div>
        </div>
      </div>

      {/* Mobile Vertical Stepper View */}
      <div className="md:hidden relative pl-6 flex flex-col gap-3.5 my-1">
        <div className="absolute left-[7px] top-2 bottom-2 w-[1.5px] bg-[#D3CEBE]" aria-hidden="true" />
        {steps.map((step, idx) => {
          const isTarget = step.isTarget || idx === steps.length - 1
          const isOrigin = idx === 0

          return (
            <div key={idx} className="relative flex items-start gap-2">
              <div className="absolute -left-6 top-1 w-3.5 h-3.5 rounded-full bg-surface-container-lowest shadow-sm flex items-center justify-center">
                <div
                  className={`rounded-full ${
                    isTarget ? 'w-2.5 h-2.5 bg-primary animate-pulse' : isOrigin ? 'w-2 h-2 bg-on-surface' : 'w-2 h-2 bg-primary'
                  }`}
                />
              </div>
              <div className="flex flex-col">
                <span className="font-label-sm text-label-sm text-secondary">{step.label}</span>
                <span
                  className={`font-code-inline text-body-sm font-medium ${
                    isTarget ? 'text-primary font-bold' : 'text-on-surface'
                  }`}
                >
                  {step.name}
                  {step.version && <span className="text-secondary ml-1">({step.version})</span>}
                </span>
              </div>
            </div>
          )
        })}
      </div>

      {/* Lockfile Footprint Snippet — with copy action and text inspection */}
      {lockfileFootprint && (
        <div className="p-space-sm rounded bg-surface-container-low flex flex-col sm:flex-row items-start sm:items-center justify-between gap-space-sm font-code-inline text-code-inline border border-surface-container-high/40">
          <div className="flex items-start gap-space-sm flex-1 min-w-0">
            <Icon name="terminal" size={16} className="text-secondary mt-0.5 select-none shrink-0" aria-hidden="true" />
            <div className="flex-1 text-on-surface-variant overflow-x-auto text-xs leading-relaxed">
              <div className="flex items-center gap-2 text-secondary text-[11px] mb-0.5">
                <span># package-lock.json causal path</span>
                <button
                  onClick={() => setWrapPath(!wrapPath)}
                  className="text-primary hover:underline font-label-sm text-[10px]"
                >
                  {wrapPath ? 'Scroll view' : 'Wrap view'}
                </button>
              </div>
              <span className={`text-on-surface select-all ${wrapPath ? 'break-all' : 'whitespace-nowrap'}`}>
                {lockfileFootprint}
              </span>
            </div>
          </div>
          <button
            onClick={handleCopyFootprint}
            className="px-2.5 py-1 rounded bg-surface-container hover:bg-surface-container-high text-on-surface font-label-sm text-xs flex items-center gap-1.5 transition-colors border border-surface-container-high shrink-0 outline-none focus-visible:ring-2 focus-visible:ring-primary"
            aria-label="Copy lockfile path"
          >
            <Icon name={copied ? 'check' : 'content_copy'} size={14} aria-hidden="true" />
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      )}
    </div>
  )
}
export default TraceRail
