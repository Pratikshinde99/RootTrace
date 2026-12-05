import React from 'react'
import { Link } from 'react-router-dom'
import { ChevronDown, ChevronRight } from 'lucide-react'
import type { Finding } from '../../types'
import PriorityBadge from '../badges/PriorityBadge'
import SeverityBadge from '../badges/SeverityBadge'
import DepthBadge from '../badges/DepthBadge'

interface FindingRowProps {
  finding: Finding
  isSelected: boolean
  isLensOpen: boolean
  onSelect: () => void
  onToggleLens: () => void
  rowIndex: number
}

export const FindingRow: React.FC<FindingRowProps> = ({
  finding,
  isSelected,
  isLensOpen,
  onSelect,
  onToggleLens,
  rowIndex,
}) => {
  return (
    <div
      role="row"
      tabIndex={0}
      aria-selected={isSelected}
      aria-rowindex={rowIndex + 1}
      onClick={onSelect}
      onKeyDown={(e) => {
        if (e.key === 'Enter') {
          e.preventDefault()
          onToggleLens()
        }
      }}
      className={`grid grid-cols-12 gap-3 px-4 py-3.5 items-center transition-colors cursor-pointer outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-inset ${isLensOpen ? 'bg-blue-50/40' : 'hover:bg-slate-50 bg-white'
        }`}
    >
      {/* Vulnerability ID & Title */}
      <div role="cell" className="col-span-3 flex flex-col min-w-0 pr-2">
        <div className="flex items-center gap-1.5 flex-wrap">
          <Link
            to={`/findings/${finding.id}`}
            onClick={(e) => e.stopPropagation()}
            className="font-mono text-xs font-bold text-blue-600 hover:text-blue-800 hover:underline whitespace-nowrap"
          >
            {finding.cveId}
          </Link>
          {finding.isKev && (
            <span className="px-1.5 py-0.5 rounded bg-red-600 text-white text-[10px] font-bold uppercase">
              KEV
            </span>
          )}
        </div>
        <span className="text-xs text-slate-600 truncate mt-0.5" title={finding.title}>
          {finding.title}
        </span>
      </div>

      {/* Package & Depth */}
      <div role="cell" className="col-span-3 flex flex-col min-w-0 gap-1 pr-2">
        <div className="font-mono text-xs text-slate-900 truncate">
          <span className="font-semibold">{finding.packageName}</span>
          <span className="text-slate-500">@{finding.installedVersion}</span>
        </div>
        <div>
          <DepthBadge
            depth={finding.depth}
            type={finding.depth <= 1 ? 'Direct' : 'Transitive'}
          />
        </div>
      </div>

      {/* CVSS & EPSS */}
      <div role="cell" className="col-span-2 flex flex-col items-start gap-1">
        <SeverityBadge score={finding.cvssScore} severity={finding.cvssSeverity} />
        <span className="font-mono text-[11px] text-slate-500">
          EPSS {(finding.epssScore * 100).toFixed(1)}%
        </span>
      </div>

      {/* RootTrace Priority */}
      <div role="cell" className="col-span-2 flex flex-col gap-1.5 pr-2">
        <div>
          <PriorityBadge
            score={finding.riskScore}
            isKev={finding.isKev}
            priority={finding.riskPriority}
          />
        </div>
        <div className="w-full max-w-[120px] bg-slate-100 rounded-full h-1.5 overflow-hidden">
          <div
            className={`h-full rounded-full ${finding.isKev || finding.riskPriority === 'Critical'
                ? 'bg-red-600'
                : finding.riskPriority === 'High'
                  ? 'bg-orange-500'
                  : 'bg-blue-600'
              }`}
            style={{ width: `${Math.min(100, finding.riskScore * 100)}%` }}
          />
        </div>
      </div>

      {/* Fixed Version & Actions */}
      <div role="cell" className="col-span-2 flex items-center justify-end gap-2">
        {finding.fixedVersion && finding.fixedVersion !== 'None known' && finding.fixedVersion !== 'Unfixed' ? (
          <span className="font-mono text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded whitespace-nowrap">
            {finding.fixedVersion}
          </span>
        ) : (
          <span className="text-xs text-slate-400 whitespace-nowrap">No fix</span>
        )}

        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation()
            onToggleLens()
          }}
          title="Quick preview"
          aria-label={`Quick preview for ${finding.cveId}`}
          className="p-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-100 text-slate-600 transition-colors cursor-pointer"
        >
          <ChevronDown
            className={`w-4 h-4 transition-transform ${isLensOpen ? 'rotate-180 text-blue-600' : ''}`}
          />
        </button>

        <Link
          to={`/findings/${finding.id}`}
          onClick={(e) => e.stopPropagation()}
          className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-xs font-semibold flex items-center gap-1 whitespace-nowrap transition-colors"
        >
          <span>Dossier</span>
          <ChevronRight className="w-3.5 h-3.5" />
        </Link>
      </div>
    </div>
  )
}

export default FindingRow
