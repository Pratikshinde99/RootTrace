import React from 'react'
import type { GraphNodeData } from '../../types'

interface GraphListFallbackProps {
  nodes: GraphNodeData[]
  selectedNodeId: string
  onSelectNode: (node: GraphNodeData) => void
}

export const GraphListFallback: React.FC<GraphListFallbackProps> = ({
  nodes,
  selectedNodeId,
  onSelectNode,
}) => {
  const depthGroups = [0, 1, 2, 3].map((depth) => ({
    depth,
    label:
      depth === 0
        ? 'Root Application (d=0)'
        : depth === 1
        ? 'Direct Dependencies (d=1)'
        : depth === 2
        ? 'Transitive Dependencies (d=2)'
        : 'Deep Transitive Dependencies (d≥3)',
    nodes:
      depth === 3
        ? nodes.filter((n) => n.depth >= 3)
        : nodes.filter((n) => n.depth === depth),
  }))

  return (
    <div
      role="region"
      aria-label="Dependency Hierarchy List"
      className="flex flex-col gap-4 p-4 bg-slate-50 rounded-xl border border-slate-200"
    >
      <div className="flex items-center justify-between pb-2 border-b border-slate-200">
        <h3 className="text-sm text-slate-900 font-bold">Dependency List by Depth</h3>
        <span className="text-xs text-slate-500">{nodes.length} packages</span>
      </div>

      <div className="flex flex-col gap-4">
        {depthGroups.map((group) => {
          if (group.nodes.length === 0) return null

          return (
            <div key={group.depth} className="flex flex-col gap-2">
              <h4 className="text-xs uppercase tracking-wider text-slate-500 font-semibold">
                {group.label}
              </h4>

              <ul className="flex flex-col gap-1.5 list-none p-0 m-0">
                {group.nodes.map((node) => {
                  const isSelected = node.id === selectedNodeId
                  const isVulnerable = node.vulnerable

                  return (
                    <li key={node.id}>
                      <button
                        type="button"
                        onClick={() => onSelectNode(node)}
                        className={`w-full text-left p-3 rounded-lg border transition-all flex items-center justify-between gap-2 cursor-pointer ${
                          isSelected
                            ? 'bg-blue-50/70 border-blue-600 ring-2 ring-blue-100'
                            : 'bg-white hover:bg-slate-50 border-slate-200'
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span
                            className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                              isVulnerable
                                ? 'bg-red-600'
                                : node.depth === 0
                                ? 'bg-slate-900'
                                : 'bg-emerald-500'
                            }`}
                          />
                          <div className="flex flex-col min-w-0">
                            <span className="font-mono text-xs font-semibold text-slate-900 truncate">
                              {node.name}{' '}
                              <span className="text-slate-500 font-normal">@{node.version}</span>
                            </span>
                            <span className="text-[11px] text-slate-500">
                              {node.ecosystem} ·{' '}
                              {node.inActiveTrail ? 'Vulnerable exposure path' : 'Clean'}
                            </span>
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          {isVulnerable && (
                            <span className="px-2 py-0.5 rounded bg-red-50 text-red-700 border border-red-200 font-mono text-[11px] font-bold">
                              {node.cveId}
                            </span>
                          )}
                          <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200">
                            d={node.depth}
                          </span>
                        </div>
                      </button>
                    </li>
                  )
                })}
              </ul>
            </div>
          )
        })}
      </div>
    </div>
  )
}

export default GraphListFallback
