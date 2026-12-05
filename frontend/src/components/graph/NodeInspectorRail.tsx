import React from 'react'
import { useNavigate } from 'react-router-dom'
import { ArrowRight, X, ShieldCheck, AlertTriangle } from 'lucide-react'
import type { GraphNodeData } from '../../types'

interface NodeInspectorRailProps {
  node: GraphNodeData | null
  className?: string
  onClose?: () => void
}

export const NodeInspectorRail: React.FC<NodeInspectorRailProps> = ({
  node,
  className = '',
  onClose,
}) => {
  const navigate = useNavigate()

  if (!node) {
    return (
      <div className={`bg-white rounded-xl p-6 shadow-xs flex flex-col items-center justify-center text-center border border-slate-200 ${className}`}>
        <h3 className="text-sm font-semibold text-slate-900">Select a Package</h3>
        <p className="text-xs text-slate-500 mt-1">
          Click any node in the graph to inspect its depth, risk score, and vulnerability status.
        </p>
      </div>
    )
  }

  const isVulnerable = node.vulnerable
  const cvss = node.cvssScore ?? 0
  const epss = node.epssScore ?? 0
  const risk = node.riskScore ?? 0
  const gDepth = 1 / (1 + Math.log(1 + node.depth))

  return (
    <aside
      aria-label="Node Details"
      className={`bg-white rounded-xl p-5 shadow-xs flex flex-col gap-5 border border-slate-200 ${className}`}
    >
      {/* Header */}
      <div className="flex flex-col gap-2 border-b border-slate-100 pb-4">
        <div className="flex items-center justify-between gap-2">
          <span
            className={`text-[11px] font-semibold px-2.5 py-0.5 rounded-full border ${
              isVulnerable
                ? 'bg-red-50 text-red-700 border-red-200'
                : 'bg-emerald-50 text-emerald-700 border-emerald-200'
            }`}
          >
            {isVulnerable ? 'Vulnerable Package' : 'Clean Package'}
          </span>

          {onClose && (
            <button
              type="button"
              onClick={onClose}
              className="text-slate-400 hover:text-slate-700 p-1 rounded hover:bg-slate-100 cursor-pointer"
              aria-label="Close inspector"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        <h2 className="text-lg font-bold text-slate-900 font-mono break-all">
          {node.name}@{node.version}
        </h2>

        <div className="flex items-center gap-2 text-xs text-slate-600">
          <span>
            {node.depth === 0
              ? 'Root Application'
              : node.depth === 1
              ? 'Direct Dependency'
              : 'Transitive Dependency'}
          </span>
          <span>•</span>
          <span className="font-mono font-semibold text-slate-800">d={node.depth}</span>
          <span>•</span>
          <span>{node.ecosystem}</span>
        </div>
      </div>

      {isVulnerable ? (
        <>
          {/* Vulnerability Card */}
          <div className="p-3.5 rounded-lg bg-red-50/50 border border-red-200 flex flex-col gap-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-sm font-bold text-red-700">
                {node.cveId || 'Vulnerability Detected'}
              </span>
              {node.isKev && (
                <span className="px-2 py-0.5 rounded bg-red-600 text-white text-[10px] font-bold uppercase flex items-center gap-1">
                  <AlertTriangle className="w-3 h-3" />
                  KEV
                </span>
              )}
            </div>
            <p className="text-xs text-slate-700">
              Flagged with priority <strong className="text-slate-900">{node.riskPriority || 'High'}</strong> (R = {risk.toFixed(4)}).
            </p>
          </div>

          {/* Metrics Grid */}
          <div className="grid grid-cols-3 gap-2">
            <div className="bg-slate-50 p-2.5 rounded-lg border border-slate-200 flex flex-col">
              <span className="text-[11px] text-slate-500">CVSS</span>
              <span className="font-mono text-sm font-bold text-slate-900">
                {cvss.toFixed(1)}
              </span>
            </div>
            <div className="bg-slate-50 p-2.5 rounded-lg border border-slate-200 flex flex-col">
              <span className="text-[11px] text-slate-500">EPSS</span>
              <span className="font-mono text-sm font-bold text-slate-900">
                {(epss * 100).toFixed(1)}%
              </span>
            </div>
            <div className="bg-slate-50 p-2.5 rounded-lg border border-slate-200 flex flex-col">
              <span className="text-[11px] text-slate-500">G(d)</span>
              <span className="font-mono text-sm font-bold text-slate-900">
                {gDepth.toFixed(2)}
              </span>
            </div>
          </div>

          {/* Open Dossier CTA */}
          {node.cveId && (
            <button
              type="button"
              onClick={() => navigate(`/findings/${node.cveId}`)}
              className="w-full bg-blue-600 hover:bg-blue-700 text-white py-2.5 px-4 rounded-lg text-xs font-semibold transition-colors flex items-center justify-center gap-1.5 cursor-pointer"
            >
              <span>Inspect Full Finding Dossier</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          )}
        </>
      ) : (
        <div className="flex flex-col gap-3">
          <div className="p-3.5 rounded-lg bg-emerald-50/50 border border-emerald-200 flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-emerald-600 shrink-0" />
            <div className="flex flex-col">
              <span className="text-xs font-semibold text-emerald-900">No Known Vulnerabilities</span>
              <span className="text-xs text-emerald-700">
                {node.depth === 0
                  ? 'Application root node.'
                  : node.depth === 1
                  ? 'Direct package declared in manifest.'
                  : 'Transitive package resolved safely.'}
              </span>
            </div>
          </div>
        </div>
      )}
    </aside>
  )
}

export default NodeInspectorRail
