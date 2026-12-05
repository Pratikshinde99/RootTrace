import React from 'react'
import type { GraphNodeData } from '../../types'

interface GraphNodeProps {
  node: GraphNodeData
  isSelected: boolean
  onSelect: () => void
}

export const GraphNode: React.FC<GraphNodeProps> = ({
  node,
  isSelected,
  onSelect,
}) => {
  const isRoot = node.type === 'root'
  const isVulnerable = node.vulnerable
  const isCarrier = node.inActiveTrail && !isVulnerable && !isRoot

  return (
    <div
      role="button"
      tabIndex={0}
      aria-pressed={isSelected}
      aria-label={`${node.name} version ${node.version}, depth ${node.depth}${
        node.vulnerable ? ', Vulnerable' : ''
      }`}
      onClick={onSelect}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onSelect()
        }
      }}
      style={{
        left: `${node.x}px`,
        top: `${node.y}px`,
      }}
      className={`absolute z-10 transition-all duration-200 outline-none select-none cursor-pointer ${
        isRoot
          ? 'w-[200px]'
          : isVulnerable
          ? 'w-[230px] z-20'
          : node.depth === 3
          ? 'w-[150px]'
          : 'w-[195px]'
      }`}
    >
      {/* Root Node Card (d=0) */}
      {isRoot && (
        <div
          className={`bg-surface-container-low p-space-md rounded-xl shadow-sm flex flex-col gap-space-xs border transition-all ${
            isSelected
              ? 'border-primary ring-2 ring-primary/20'
              : 'border-surface-container-high/60 hover:border-surface-dim'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="font-label-sm text-label-sm text-secondary uppercase">
              Root Service
            </span>
            <span className="font-code-inline text-label-sm text-primary bg-primary/10 px-1 rounded font-medium">
              d=0
            </span>
          </div>
          <div className="flex items-center gap-2 mt-1">
            <div className="w-3.5 h-3.5 rounded-full bg-[#1C1917] flex items-center justify-center shrink-0">
              <div className="w-1.5 h-1.5 rounded-full bg-white" />
            </div>
            <span
              className="font-headline-sm text-headline-sm text-on-surface font-semibold tracking-tight break-words"
              title={node.name}
            >
              {node.name}
            </span>
          </div>
          <div className="flex items-center justify-between pt-1">
            <span className="font-code-inline text-code-inline text-secondary">
              {node.version}
            </span>
            <span className="font-label-sm text-label-sm text-secondary bg-surface-container px-1 rounded">
              Manifest
            </span>
          </div>
        </div>
      )}

      {/* Vulnerable Target Card (e.g. lodash@4.17.15, d=2) */}
      {isVulnerable && (
        <div
          className={`bg-surface-container-lowest p-space-md rounded-xl shadow-md ring-2 ring-primary relative overflow-hidden transition-all ${
            isSelected ? 'shadow-lg ring-4 ring-primary/30' : ''
          }`}
        >
          <div
            className="absolute -right-6 -top-6 w-24 h-24 bg-primary/10 rounded-full blur-xl pointer-events-none"
            aria-hidden="true"
          />
          <div className="flex items-center justify-between pb-1 gap-1">
            <div className="flex items-center gap-2 min-w-0">
              <div className="relative flex items-center justify-center shrink-0" aria-hidden="true">
                <span className="absolute w-5 h-5 rounded-full bg-primary/25 animate-ping" />
                <span className="w-4 h-4 rounded-full bg-primary flex items-center justify-center text-white">
                  <span className="w-1.5 h-1.5 rounded-full bg-white" />
                </span>
              </div>
              <span
                className="font-headline-sm text-headline-sm text-on-surface font-bold tracking-tight break-words"
                title={node.name}
              >
                {node.name}
              </span>
            </div>
            <span className="font-code-inline text-label-sm text-primary font-bold bg-primary/10 px-1.5 py-0.5 rounded shrink-0">
              d={node.depth} Active
            </span>
          </div>
          <div className="flex items-baseline justify-between mt-1">
            <span className="font-code-inline text-code-inline text-on-surface font-medium">
              {node.version}
            </span>
            <span className="font-code-inline text-label-sm text-primary font-semibold" title={node.cveId}>
              {node.cveId}
            </span>
          </div>
          <div className="mt-2 pt-2 border-t border-surface-container-highest/60 flex items-center justify-between">
            <span className="font-label-sm text-label-sm text-secondary uppercase">
              Exploitability
            </span>
            <span className="font-code-inline text-label-sm text-primary font-semibold">
              CVSS {node.cvssScore?.toFixed(1)} · High
            </span>
          </div>
        </div>
      )}

      {/* Carrier Path Node (internal-router@1.4.0) */}
      {isCarrier && (
        <div
          className={`bg-primary/5 p-space-sm rounded-lg shadow-sm flex flex-col gap-1 border transition-all ${
            isSelected
              ? 'border-primary ring-2 ring-primary/20'
              : 'border-primary/20 hover:border-primary/40'
          }`}
        >
          <div className="flex items-center justify-between gap-1">
            <div className="flex items-center gap-1.5 min-w-0">
              <div className="w-3.5 h-3.5 rounded-full bg-[#1C1917] flex items-center justify-center shrink-0">
                <div className="w-1.5 h-1.5 rounded-full bg-primary" />
              </div>
              <span
                className="font-body-md text-body-md font-semibold text-on-surface break-words"
                title={node.name}
              >
                {node.name}
              </span>
            </div>
            <span className="font-code-inline text-label-sm text-primary bg-primary/10 px-1 rounded font-medium shrink-0">
              d={node.depth}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="font-code-inline text-code-inline text-secondary font-medium">
              {node.version}
            </span>
            <span className="font-label-sm text-label-sm text-primary font-medium">
              Carrier Path
            </span>
          </div>
        </div>
      )}

      {/* Normal / Idle Dependency Node */}
      {!isRoot && !isVulnerable && !isCarrier && (
        <div
          className={`bg-surface-container-lowest hover:bg-surface-container-low p-space-sm rounded-lg shadow-sm flex flex-col gap-1 transition-colors border ${
            isSelected
              ? 'border-primary ring-2 ring-primary/20'
              : 'border-surface-container-high/60'
          }`}
        >
          <div className="flex items-center justify-between gap-1">
            <div className="flex items-center gap-1.5 min-w-0">
              <div
                className={`w-3 h-3 rounded-full flex items-center justify-center shrink-0 ${
                  node.attested
                    ? 'bg-[#1C1917]'
                    : 'bg-surface-container-lowest ring-1 ring-secondary/60'
                }`}
              >
                {node.attested && <div className="w-1 h-1 rounded-full bg-white" />}
              </div>
              <span
                className="font-body-md text-body-md font-medium text-on-surface break-words"
                title={node.name}
              >
                {node.name}
              </span>
            </div>
            <span className="font-code-inline text-label-sm text-secondary bg-surface-container-high px-1 rounded shrink-0">
              d={node.depth}
            </span>
          </div>
          <div className="flex items-center justify-between text-secondary">
            <span className="font-code-inline text-code-inline">{node.version}</span>
            <span className="font-label-sm text-label-sm text-[#2E7D32]">
              Lockfile Resolved
            </span>
          </div>
        </div>
      )}
    </div>
  )
}
export default GraphNode
