import React, { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ArrowRight, Check, Copy, X } from 'lucide-react'
import type { Finding } from '../../types'

interface EvidenceLensProps {
  finding: Finding
  onClose: () => void
}

export const EvidenceLens: React.FC<EvidenceLensProps> = ({ finding, onClose }) => {
  const navigate = useNavigate()
  const lensRef = useRef<HTMLDivElement>(null)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        onClose()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [onClose])

  useEffect(() => {
    lensRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  }, [])

  const command = finding.fixedVersion
    ? finding.depth <= 1
      ? `npm install ${finding.packageName}@${finding.fixedVersion}`
      : `npm pkg set overrides.${finding.packageName}="^${finding.fixedVersion}" && npm install`
    : `No fixed version reported yet`

  const handleCopyOverride = (e: React.MouseEvent) => {
    e.stopPropagation()
    if (!finding.fixedVersion) return
    navigator.clipboard.writeText(command)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <div
      ref={lensRef}
      role="region"
      aria-label={`Quick Preview for ${finding.cveId}`}
      className="bg-white rounded-xl border border-slate-200 shadow-xs p-4 flex flex-col gap-4"
    >
      {/* Header */}
      <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-100">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="font-mono text-sm font-bold text-slate-900">{finding.cveId}</span>
          <span className="text-xs text-slate-500">•</span>
          <span className="text-xs font-medium text-slate-600">{finding.cwe}</span>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="p-1 rounded hover:bg-slate-100 text-slate-500 hover:text-slate-900 cursor-pointer"
          aria-label="Close preview"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Dependency Path */}
      <div className="flex flex-col gap-1.5">
        <span className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
          Dependency Path
        </span>
        <div className="flex items-center gap-2 flex-wrap p-3 rounded-lg bg-slate-50 border border-slate-200 font-mono text-xs">
          {finding.propagationPath.map((node, i) => {
            const isLast = i === finding.propagationPath.length - 1
            return (
              <React.Fragment key={i}>
                <span
                  className={`px-2 py-1 rounded border ${
                    isLast
                      ? 'bg-red-50 text-red-700 border-red-200 font-semibold'
                      : 'bg-white text-slate-700 border-slate-200'
                  }`}
                >
                  {node.name}
                  {node.version ? `@${node.version}` : ''}
                </span>
                {!isLast && <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />}
              </React.Fragment>
            )
          })}
        </div>
      </div>

      {/* Quick Summary & Command */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 flex flex-col gap-1">
          <span className="text-xs font-semibold text-slate-600">Risk Score Breakdown</span>
          <p className="font-mono text-xs text-slate-800">
            R({finding.depth}, {finding.cvssScore.toFixed(1)}) = {finding.riskScore.toFixed(4)} ({finding.riskPriority})
          </p>
          <p className="text-xs text-slate-600 mt-1">
            CVSS {finding.cvssScore.toFixed(1)} · EPSS {(finding.epssScore * 100).toFixed(1)}% · Depth d={finding.depth}
          </p>
        </div>

        <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-600">Quick Fix Command</span>
            {finding.fixedVersion && (
              <span className="font-mono text-xs text-emerald-700 font-semibold">
                Fixed in {finding.fixedVersion}
              </span>
            )}
          </div>
          <div className="flex items-center justify-between gap-2 bg-white px-2.5 py-1.5 rounded border border-slate-200 font-mono text-xs text-slate-800">
            <span className="truncate">{command}</span>
            {finding.fixedVersion && (
              <button
                type="button"
                onClick={handleCopyOverride}
                className="text-slate-500 hover:text-slate-900 shrink-0 cursor-pointer"
                aria-label="Copy command"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="flex justify-end">
        <button
          type="button"
          onClick={() => navigate(`/findings/${finding.id}`)}
          className="px-3.5 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
        >
          <span>Open Full Dossier &amp; AI Guidance</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  )
}

export default EvidenceLens
