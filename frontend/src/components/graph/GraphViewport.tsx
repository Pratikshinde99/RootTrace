import React, { useState, useMemo } from 'react'
import type { GraphNodeData, GraphEdgeData } from '../../types'
import GraphNode from './GraphNode'
import GraphPath from './GraphPath'
import Icon from '../common/Icon'

interface GraphViewportProps {
  nodes: GraphNodeData[]
  edges?: GraphEdgeData[]
  selectedNodeId: string
  onSelectNode: (node: GraphNodeData) => void
  searchQuery: string
}

export const GraphViewport: React.FC<GraphViewportProps> = ({
  nodes,
  edges = [],
  selectedNodeId,
  onSelectNode,
  searchQuery,
}) => {
  const [zoomLevel, setZoomLevel] = useState<number>(1)

  const handleZoomIn = () => setZoomLevel((z) => Math.min(1.5, z + 0.1))
  const handleZoomOut = () => setZoomLevel((z) => Math.max(0.7, z - 0.1))
  const handleResetZoom = () => setZoomLevel(1)

  // Map for rapid coordinate lookup
  const nodeMap = useMemo(() => {
    const map = new Map<string, GraphNodeData>()
    nodes.forEach((n) => map.set(n.id, n))
    return map
  }, [nodes])

  // Dynamic spline paths from real edges
  const dynamicSplines = useMemo(() => {
    if (!edges || edges.length === 0) return []
    return edges
      .map((e) => {
        const fromNode = nodeMap.get(e.from)
        const toNode = nodeMap.get(e.to)
        if (!fromNode || !toNode) return null

        const x1 = fromNode.x + (fromNode.vulnerable ? 230 : 190)
        const y1 = fromNode.y + (fromNode.vulnerable ? 55 : 40)
        const x2 = toNode.x
        const y2 = toNode.y + (toNode.vulnerable ? 55 : 40)
        const mx = (x1 + x2) / 2
        const d = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`

        return {
          id: e.id,
          d,
          isActive: e.isActiveTrail,
        }
      })
      .filter(Boolean) as Array<{ id: string; d: string; isActive: boolean }>
  }, [edges, nodeMap])

  // Filter nodes based on search query
  const filteredNodeIds = new Set(
    searchQuery.trim() === ''
      ? nodes.map((n) => n.id)
      : nodes
          .filter(
            (n) =>
              n.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
              n.cveId?.toLowerCase().includes(searchQuery.toLowerCase()) ||
              n.version.toLowerCase().includes(searchQuery.toLowerCase())
          )
          .map((n) => n.id)
  )

  // Calculate container bounds dynamically for deep trees (d >= 4)
  const maxNodeY = useMemo(() => {
    const maxY = nodes.reduce((max, n) => Math.max(max, n.y), 0)
    return Math.max(620, maxY + 150)
  }, [nodes])

  const maxNodeX = useMemo(() => {
    const maxX = nodes.reduce((max, n) => Math.max(max, n.x), 0)
    return Math.max(1100, maxX + 280)
  }, [nodes])

  return (
    <div className="relative w-full flex-1 flex flex-col min-h-[660px]">
      {/* Zoom / Viewport Controls Toolbar */}
      <div className="absolute top-2 right-2 z-30 flex items-center gap-1 bg-surface-container-lowest/95 backdrop-blur-sm p-1 rounded-lg shadow-sm border border-surface-container-high/60">
        <button
          onClick={handleZoomIn}
          aria-label="Zoom In"
          title="Zoom In"
          className="w-7 h-7 flex items-center justify-center rounded hover:bg-surface-container text-secondary hover:text-on-surface transition-colors focus-visible:ring-1 focus-visible:ring-primary outline-none cursor-pointer"
        >
          <Icon name="add" size={16} aria-hidden="true" />
        </button>
        <button
          onClick={handleZoomOut}
          aria-label="Zoom Out"
          title="Zoom Out"
          className="w-7 h-7 flex items-center justify-center rounded hover:bg-surface-container text-secondary hover:text-on-surface transition-colors focus-visible:ring-1 focus-visible:ring-primary outline-none cursor-pointer"
        >
          <Icon name="remove" size={16} aria-hidden="true" />
        </button>
        <button
          onClick={handleResetZoom}
          aria-label="Reset Zoom"
          title="Reset Zoom (100%)"
          className="px-1.5 h-7 flex items-center justify-center rounded hover:bg-surface-container text-secondary hover:text-on-surface font-code-inline text-[11px] transition-colors focus-visible:ring-1 focus-visible:ring-primary outline-none cursor-pointer"
        >
          {Math.round(zoomLevel * 100)}%
        </button>
      </div>

      {/* Scrollable Container */}
      <div className="relative w-full flex-1 overflow-x-auto overflow-y-auto py-space-md custom-scrollbar">
        <div
          style={{
            transform: `scale(${zoomLevel})`,
            transformOrigin: 'top left',
            transition: 'transform 0.15s ease-out',
            height: `${maxNodeY}px`,
            width: `${maxNodeX}px`,
          }}
          className="pr-12 relative"
        >
          {/* SVG Connector Splines */}
          <svg
            className="absolute inset-0 w-full h-full pointer-events-none z-0"
            xmlns="http://www.w3.org/2000/svg"
          >
            <defs>
              <marker
                id="arrow-idle"
                markerHeight="6"
                markerWidth="6"
                orient="auto-start-reverse"
                refX="6"
                refY="5"
                viewBox="0 0 10 10"
              >
                <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="#CBD5E1" />
              </marker>
              <marker
                id="arrow-active"
                markerHeight="7"
                markerWidth="7"
                orient="auto-start-reverse"
                refX="7"
                refY="5"
                viewBox="0 0 10 10"
              >
                <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="#DC2626" />
              </marker>
            </defs>

            {dynamicSplines.length > 0 ? (
              dynamicSplines.map((s) => (
                <GraphPath key={s.id} d={s.d} isActive={s.isActive} />
              ))
            ) : (
              <>
                {/* Fallback Idle Splines */}
                <GraphPath d="M 195 285 L 240 285 L 240 95 L 285 95" />
                <GraphPath d="M 195 285 L 285 285" />
                <GraphPath d="M 195 285 L 240 285 L 240 545 L 285 545" />

                {/* From express */}
                <GraphPath d="M 470 95 L 515 95 L 515 45 L 555 45" />
                <GraphPath d="M 470 95 L 515 95 L 515 145 L 555 145" />
                <GraphPath d="M 720 45 L 755 45" isDashed />

                {/* From axios */}
                <GraphPath d="M 470 285 L 555 285" />

                {/* From pg */}
                <GraphPath d="M 470 545 L 515 545 L 515 500 L 555 500" />
                <GraphPath d="M 470 545 L 515 545 L 515 590 L 555 590" />

                {/* ACTIVE TRAIL */}
                <GraphPath d="M 195 285 L 240 285 L 240 415 L 285 415" isActive />
                <GraphPath d="M 470 415 L 555 415" isActive />
              </>
            )}
          </svg>

          {/* Interactive Graph Node Cards */}
          {nodes.map((node) => {
            const isMatch = filteredNodeIds.has(node.id)

            return (
              <div
                key={node.id}
                className={isMatch ? 'opacity-100' : 'opacity-25 transition-opacity'}
              >
                <GraphNode
                  node={node}
                  isSelected={node.id === selectedNodeId}
                  onSelect={() => onSelectNode(node)}
                />
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
export default GraphViewport
