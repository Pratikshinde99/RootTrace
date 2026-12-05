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
  // Group nodes by depth
  const depthGroups = [0, 1, 2, 3].map((depth) => ({
    depth,
    label:
      depth === 0
        ? 'Root Repository (d=0)'
        : depth === 1
        ? 'Direct Dependencies (d=1)'
        : depth === 2
        ? 'Transitive Dependencies (d=2)'
        : 'Deep Transitive Leaves (d≥3)',
    nodes: nodes.filter((n) => n.depth === depth),
  }))

  return (
    <div
      role="region"
      aria-label="Accessible Dependency Hierarchy Tree"
      className="flex flex-col gap-space-md p-space-md bg-surface-container-low rounded-xl border border-surface-container-high/60"
    >
      <div className="flex items-center justify-between pb-2 border-b border-surface-container-high/40">
        <h3 className="font-headline-sm text-headline-sm text-on-surface font-semibold">
          Hierarchical Dependency List
        </h3>
        <span className="font-label-sm text-xs text-secondary">
          Accessible Tree View
        </span>
      </div>

      <div className="flex flex-col gap-4">
        {depthGroups.map((group) => {
          if (group.nodes.length === 0) return null

          return (
            <div key={group.depth} className="flex flex-col gap-2">
              <h4 className="font-label-sm text-xs uppercase tracking-wider text-secondary font-bold">
                {group.label}
              </h4>

              <ul className="flex flex-col gap-1.5 list-none p-0 m-0">
                {group.nodes.map((node) => {
                  const isSelected = node.id === selectedNodeId
                  const isVulnerable = node.vulnerable

                  return (
                    <li key={node.id}>
                      <button
                        onClick={() => onSelectNode(node)}
                        className={`w-full text-left p-3 rounded-lg border transition-all flex items-center justify-between gap-2 focus-visible:ring-2 focus-visible:ring-primary outline-none ${
                          isSelected
                            ? 'bg-surface-container-lowest border-primary ring-2 ring-primary/20 shadow-sm'
                            : 'bg-surface-container-lowest hover:bg-surface-container-high/40 border-surface-container-high/60'
                        }`}
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <div
                            className={`w-3 h-3 rounded-full shrink-0 ${
                              isVulnerable
                                ? 'bg-primary ring-2 ring-primary/30'
                                : node.depth === 0
                                ? 'bg-on-surface'
                                : 'bg-secondary'
                            }`}
                          />
                          <div className="flex flex-col min-w-0">
                            <span className="font-code-inline text-xs font-semibold text-on-surface truncate">
                              {node.name} <span className="text-secondary font-normal">@{node.version}</span>
                            </span>
                            <span className="font-label-sm text-[11px] text-secondary">
                              {node.ecosystem} · {node.inActiveTrail ? 'Active Carrier Trail' : 'Standard Resolution'}
                            </span>
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          {isVulnerable && (
                            <span className="px-1.5 py-0.5 rounded bg-error-container text-on-error-container font-code-inline text-[10px] font-bold">
                              {node.cveId}
                            </span>
                          )}
                          <span className="font-code-inline text-[11px] px-1.5 py-0.5 rounded bg-surface-container text-secondary">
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
