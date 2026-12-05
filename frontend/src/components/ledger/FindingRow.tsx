import React from 'react'
import type { Finding } from '../../types'
import PriorityBadge from '../badges/PriorityBadge'
import SeverityBadge from '../badges/SeverityBadge'
import Icon from '../common/Icon'

interface FindingRowProps {
  finding: Finding
  isSelected: boolean
  onSelect: () => void
  onToggleLens: () => void
  rowIndex: number
}

export const FindingRow: React.FC<FindingRowProps> = ({
  finding,
  isSelected,
  onSelect,
  onToggleLens,
  rowIndex,
}) => {
  const isCritical = finding.riskPriority === 'Critical' || finding.isKev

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
      className={`relative grid grid-cols-12 gap-3 px-space-md py-3.5 items-center transition-colors cursor-pointer outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-inset ${
        isSelected
          ? 'bg-surface-container-low/90'
          : 'hover:bg-surface-container-low/60 bg-surface-container-lowest'
      }`}
    >
      {/* Rail & Depth Marker */}
      <div role="cell" className="col-span-1 flex items-center relative h-full">
        <div
          className={`absolute left-[17px] top-0 bottom-0 w-[2px] ${
            isSelected || isCritical ? 'bg-primary' : 'bg-surface-container-high'
          }`}
          aria-hidden="true"
        />
        <div className="relative z-10 w-6 h-6 flex items-center justify-center">
          <span
            className={`rounded-full shrink-0 inline-block ${
              isSelected
                ? 'w-3.5 h-3.5 bg-primary ring-4 ring-primary/20'
                : isCritical
                ? 'w-2.5 h-2.5 bg-error ring-4 ring-error/20'
                : 'w-2 h-2 bg-secondary'
            }`}
            title={`Depth d=${finding.depth}`}
          />
        </div>
        <span
          className={`font-code-inline text-xs font-semibold ml-1 whitespace-nowrap ${
            isCritical || isSelected ? 'text-primary' : 'text-secondary'
          }`}
        >
          d={finding.depth}
        </span>
      </div>

      {/* Canonical Finding */}
      <div role="cell" className="col-span-2 flex flex-col min-w-0 pr-1">
        <div className="flex items-center gap-1.5 flex-wrap">
          <span className="font-code-inline text-xs text-on-surface font-bold tracking-tight whitespace-nowrap">
            {finding.cveId}
          </span>
          {isSelected && (
            <span className="font-label-sm text-[10px] uppercase px-1.5 py-0.2 rounded bg-primary/10 text-primary font-semibold whitespace-nowrap">
              Focus
            </span>
          )}
        </div>
        <span
          className="font-body-sm text-xs text-[#55534E] truncate"
          title={finding.title}
        >
          {finding.title}
        </span>
      </div>

      {/* Affected Artifact */}
      <div role="cell" className="col-span-2 flex flex-col min-w-0 pr-1">
        <div className="flex items-center gap-1 font-code-inline text-xs text-on-surface whitespace-nowrap">
          <span className="font-semibold text-primary truncate">{finding.packageName}</span>
          <span className="text-[#55534E]">@{finding.installedVersion}</span>
        </div>
        <span className="font-body-sm text-xs text-[#55534E] truncate">
          {finding.ecosystem}/{finding.repository} ({finding.depthType.toLowerCase()})
        </span>
      </div>

      {/* CVSS Severity */}
      <div role="cell" className="col-span-2 flex items-center">
        <SeverityBadge score={finding.cvssScore} severity={finding.cvssSeverity} />
      </div>

      {/* RootTrace Risk Priority R(d,v) */}
      <div role="cell" className="col-span-2 flex flex-col gap-1 pr-2">
        <div className="flex items-center justify-between gap-1">
          <span className="font-code-inline text-xs font-semibold text-primary whitespace-nowrap">
            R={finding.riskScore.toFixed(4)}
          </span>
          <PriorityBadge score={finding.riskScore} priority={finding.riskPriority} />
        </div>
        <div className="w-full bg-surface-container rounded-full h-1.5 overflow-hidden">
          <div
            className={`h-full rounded-full transition-all duration-300 ${
              isCritical ? 'bg-error' : 'bg-primary'
            }`}
            style={{ width: `${Math.min(100, finding.riskScore * 100)}%` }}
          />
        </div>
      </div>

      {/* Threat Signals (EPSS + KEV) */}
      <div role="cell" className="col-span-2 flex flex-wrap items-center gap-1.5">
        <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-surface-container font-code-inline text-xs text-on-surface font-medium whitespace-nowrap">
          EPSS {(finding.epssScore * 100).toFixed(1)}%
        </span>
        {finding.isKev ? (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-on-surface text-surface-container-lowest font-code-inline text-xs font-medium tracking-wide whitespace-nowrap shadow-sm">
            <span className="w-1.5 h-1.5 rounded-full bg-primary animate-pulse" />
            KEV ACTIVE
          </span>
        ) : (
          <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-surface-container font-code-inline text-xs text-[#55534E] whitespace-nowrap">
            KEV: Not Listed
          </span>
        )}
      </div>

      {/* Fixed Version & Action */}
      <div role="cell" className="col-span-1 flex items-center justify-end gap-1.5">
        <span className="font-code-inline text-xs font-semibold text-primary whitespace-nowrap mr-1">
          {finding.fixedVersion}
        </span>
        <button
          onClick={(e) => {
            e.stopPropagation()
            onToggleLens()
          }}
          aria-label={`Inspect evidence lens for ${finding.cveId}`}
          className={`px-2.5 py-1 rounded font-label-sm text-xs shadow-sm flex items-center gap-1 transition-all focus-visible:ring-2 focus-visible:ring-primary outline-none whitespace-nowrap ${
            isSelected
              ? 'bg-primary text-on-primary'
              : 'bg-surface-container hover:bg-surface-container-high text-on-surface border border-surface-container-high/60'
          }`}
        >
          <span>{isSelected ? 'Active' : 'Inspect'}</span>
          <Icon name={isSelected ? 'south' : 'chevron_right'} size={14} aria-hidden="true" />
        </button>
      </div>
    </div>
  )
}
export default FindingRow
