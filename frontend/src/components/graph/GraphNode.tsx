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
      className={`absolute z-10 transition-all duration-150 outline-none select-none cursor-pointer ${
        isRoot
          ? 'w-[200px]'
          : isVulnerable
          ? 'w-[230px] z-20'
          : node.depth === 3
          ? 'w-[160px]'
          : 'w-[195px]'
      }`}
    >
      {/* Root Node (d=0) */}
      {isRoot && (
        <div
          className={`bg-slate-900 text-white p-3.5 rounded-xl shadow-sm flex flex-col gap-1 border transition-all ${
            isSelected ? 'ring-2 ring-blue-500 ring-offset-2' : 'border-slate-800'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-300">
              Root App
            </span>
            <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-200">
              d=0
            </span>
          </div>
          <span className="text-sm font-bold tracking-tight truncate" title={node.name}>
            {node.name}
          </span>
          <span className="font-mono text-[11px] text-slate-300">{node.version}</span>
        </div>
      )}

      {/* Vulnerable Node */}
      {isVulnerable && (
        <div
          className={`bg-white p-3.5 rounded-xl shadow-sm border-2 border-red-500 relative transition-all ${
            isSelected ? 'ring-4 ring-red-100 shadow-md' : 'hover:shadow-md'
          }`}
        >
          <div className="flex items-center justify-between gap-1 pb-1">
            <span className="text-sm font-bold text-slate-900 truncate" title={node.name}>
              {node.name}
            </span>
            <span className="font-mono text-[10px] text-red-700 font-bold bg-red-50 border border-red-200 px-1.5 py-0.5 rounded shrink-0">
              d={node.depth}
            </span>
          </div>
          <div className="flex items-center justify-between text-xs">
            <span className="font-mono text-slate-700 font-medium">{node.version}</span>
            <span className="font-mono text-[11px] text-red-700 font-semibold" title={node.cveId}>
              {node.cveId}
            </span>
          </div>
          <div className="mt-2 pt-2 border-t border-slate-100 flex items-center justify-between text-[11px]">
            <span className="text-slate-500">CVSS</span>
            <span className="font-mono font-bold text-red-700">
              {node.cvssScore?.toFixed(1) || '—'}
            </span>
          </div>
        </div>
      )}

      {/* Carrier Node */}
      {isCarrier && (
        <div
          className={`bg-red-50/40 p-3 rounded-lg shadow-xs flex flex-col gap-1 border transition-all ${
            isSelected
              ? 'border-blue-600 ring-2 ring-blue-100'
              : 'border-red-200 hover:border-red-300'
          }`}
        >
          <div className="flex items-center justify-between gap-1">
            <span className="text-xs font-semibold text-slate-900 truncate" title={node.name}>
              {node.name}
            </span>
            <span className="font-mono text-[10px] text-red-700 bg-red-100 px-1.5 py-0.5 rounded shrink-0">
              d={node.depth}
            </span>
          </div>
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-mono text-slate-600">{node.version}</span>
            <span className="text-red-700 font-medium">Exposure Path</span>
          </div>
        </div>
      )}

      {/* Normal Safe Node */}
      {!isRoot && !isVulnerable && !isCarrier && (
        <div
          className={`bg-white hover:bg-slate-50 p-3 rounded-lg shadow-xs flex flex-col gap-1 transition-all border ${
            isSelected
              ? 'border-blue-600 ring-2 ring-blue-100'
              : 'border-slate-200 hover:border-slate-300'
          }`}
        >
          <div className="flex items-center justify-between gap-1">
            <span className="text-xs font-semibold text-slate-900 truncate" title={node.name}>
              {node.name}
            </span>
            <span className="font-mono text-[10px] text-slate-600 bg-slate-100 px-1.5 py-0.5 rounded shrink-0">
              d={node.depth}
            </span>
          </div>
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-mono text-slate-500">{node.version}</span>
            <span className="text-emerald-700 font-medium">Clean</span>
          </div>
        </div>
      )}
    </div>
  )
}

export default GraphNode
