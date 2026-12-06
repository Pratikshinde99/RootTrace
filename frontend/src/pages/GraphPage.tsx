import { useState, useMemo, useEffect, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import PageContainer from '../components/layout/PageContainer'
import GraphViewport from '../components/graph/GraphViewport'
import NodeInspectorRail from '../components/graph/NodeInspectorRail'
import GraphListFallback from '../components/graph/GraphListFallback'
import { EmptyState } from '../components/common/EmptyState'
import type { GraphNodeData } from '../types'
import { useScan } from '../context/useScan'
import { Download, Maximize2, Minimize2, Search, List, GitBranch, ChevronDown } from 'lucide-react'

export default function GraphPage() {
  const navigate = useNavigate()
  const { graphNodes, graphEdges, currentScan, isDemoMode } = useScan()
  const nodes = graphNodes

  const [selectedNodeId, setSelectedNodeId] = useState<string>('')
  const [searchQuery, setSearchQuery] = useState<string>('')
  const [depthFilter, setDepthFilter] = useState<string>('ALL')
  const [viewMode, setViewMode] = useState<'visual' | 'accessible'>('visual')
  const [isInspectorVisible, setIsInspectorVisible] = useState<boolean>(true)
  const [isFullScreen, setIsFullScreen] = useState<boolean>(false)
  const [isDownloadOpen, setIsDownloadOpen] = useState<boolean>(false)
  const downloadRef = useRef<HTMLDivElement>(null)

  const effectiveSelectedNodeId = useMemo(() => {
    if (selectedNodeId && nodes.some((n) => n.id === selectedNodeId)) {
      return selectedNodeId
    }
    const vuln = nodes.find((n) => n.vulnerable)
    return vuln ? vuln.id : nodes[0]?.id || ''
  }, [nodes, selectedNodeId])

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (downloadRef.current && !downloadRef.current.contains(e.target as Node)) {
        setIsDownloadOpen(false)
      }
    }
    document.addEventListener('mousedown', handleClickOutside)
    return () => document.removeEventListener('mousedown', handleClickOutside)
  }, [])

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isFullScreen) {
        setIsFullScreen(false)
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [isFullScreen])

  const visibleNodes = useMemo(() => {
    return nodes.filter((n) => {
      if (depthFilter === '3+') {
        return n.depth >= 3
      }
      if (depthFilter !== 'ALL' && n.depth !== parseInt(depthFilter, 10)) {
        return false
      }
      return true
    })
  }, [nodes, depthFilter])

  const selectedNode = useMemo(() => {
    return nodes.find((n) => n.id === effectiveSelectedNodeId) || nodes[0]
  }, [nodes, effectiveSelectedNodeId])

  const repoName = currentScan?.repository_name
    ? `${currentScan.repository_name}@${currentScan.branch || 'main'}`
    : isDemoMode
    ? 'payment-api@main'
    : 'No repository scanned'

  const vulnNodesCount = useMemo(() => nodes.filter((n) => n.vulnerable).length, [nodes])

  const handleDownloadJSON = () => {
    const payload = {
      format: 'RootTrace Dependency Graph',
      version: '1.0',
      timestamp: new Date().toISOString(),
      repository: repoName,
      nodes: visibleNodes,
      edges: graphEdges,
    }
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `roottrace-dependency-graph-${Date.now()}.json`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
    setIsDownloadOpen(false)
  }

  const handleDownloadSVG = () => {
    const width = 1200
    const height = 700
    const svgContent = `<?xml version="1.0" encoding="UTF-8"?>
<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg" font-family="Plus Jakarta Sans, sans-serif">
  <rect width="100%" height="100%" fill="#F8FAFC"/>
  <text x="40" y="50" font-size="20" font-weight="bold" fill="#0F172A">RootTrace — Dependency Graph</text>
  <text x="40" y="75" font-size="13" fill="#475569">Repository: ${repoName}</text>
  ${visibleNodes
    .map(
      (n) => `
  <g transform="translate(${n.x}, ${n.y})">
    <rect width="${n.vulnerable ? 220 : 185}" height="${n.vulnerable ? 110 : 80}" rx="10" fill="#FFFFFF" stroke="${
        n.vulnerable ? '#DC2626' : '#CBD5E1'
      }" stroke-width="${n.vulnerable ? '2' : '1'}"/>
    <text x="14" y="26" font-size="11" font-weight="600" fill="${n.vulnerable ? '#DC2626' : '#475569'}">d=${n.depth}</text>
    <text x="14" y="48" font-size="14" font-weight="bold" fill="#0F172A">${n.name}</text>
    <text x="14" y="68" font-size="12" fill="#475569">${n.version} · ${n.ecosystem}</text>
  </g>`
    )
    .join('')}
</svg>`

    const blob = new Blob([svgContent], { type: 'image/svg+xml;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `roottrace-dependency-graph-${Date.now()}.svg`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
    setIsDownloadOpen(false)
  }

  const renderWorkspace = (inModal = false) => (
    <div className={`flex flex-col xl:flex-row items-stretch gap-5 w-full ${inModal ? 'flex-1 min-h-0' : ''}`}>
      {/* Graph Canvas */}
      <div className="flex-1 w-full min-w-0 bg-white rounded-xl p-5 shadow-xs border border-slate-200 relative overflow-hidden min-h-[680px] flex flex-col justify-between">
        {/* Clean Legend Header */}
        <div className="flex items-center justify-between pb-3 border-b border-slate-100 flex-wrap gap-2">
          <div className="flex items-center gap-4 text-xs text-slate-600">
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-slate-900" />
              Root App
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-slate-300" />
              Clean Package
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-red-600" />
              Vulnerable ({vulnNodesCount})
            </span>
          </div>

          <span className="font-mono text-xs text-slate-500">
            {nodes.length} packages mapped
          </span>
        </div>

        {/* Viewport */}
        {nodes.length === 0 ? (
          <div className="my-auto py-12">
            <EmptyState
              icon="search"
              title="No Dependency Graph Yet"
              description="Upload a lockfile or scan a public GitHub repository from Overview to visualize package relationships."
              actionLabel="Go to Overview"
              onAction={() => navigate('/overview')}
            />
          </div>
        ) : viewMode === 'visual' ? (
          <GraphViewport
            nodes={visibleNodes}
            edges={graphEdges}
            selectedNodeId={effectiveSelectedNodeId}
            onSelectNode={(node: GraphNodeData) => setSelectedNodeId(node.id)}
            searchQuery={searchQuery}
          />
        ) : (
          <div className="my-4 flex-1">
            <GraphListFallback
              nodes={visibleNodes}
              selectedNodeId={effectiveSelectedNodeId}
              onSelectNode={(node: GraphNodeData) => setSelectedNodeId(node.id)}
            />
          </div>
        )}
      </div>

      {/* Right Inspector */}
      {isInspectorVisible && selectedNode && (
        <div className="w-full xl:w-[360px] shrink-0">
          <NodeInspectorRail
            node={selectedNode}
            onClose={() => setIsInspectorVisible(false)}
          />
        </div>
      )}
    </div>
  )

  return (
    <PageContainer>
      <div className="flex flex-col gap-5 w-full pb-12">
        {/* Clean Header */}
        <header className="pt-2 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
              Dependency Graph
            </h1>
            <p className="text-sm text-slate-600 mt-1">
              Visualizes direct and transitive package relationships for{' '}
              <span className="font-mono font-semibold text-slate-800">{repoName}</span>. Click any node to inspect.
            </p>
          </div>
        </header>

        {/* Controls Bar */}
        <div className="bg-white rounded-xl p-4 shadow-xs border border-slate-200 flex flex-col xl:flex-row items-stretch xl:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            {/* Depth Filter */}
            <div className="inline-flex items-center gap-1 bg-slate-100 p-1 rounded-lg border border-slate-200">
              {[
                { key: 'ALL', label: 'All' },
                { key: '1', label: 'Direct (d=1)' },
                { key: '2', label: 'Transitive (d=2)' },
                { key: '3+', label: 'Deep (d≥3)' },
              ].map((opt) => (
                <button
                  key={opt.key}
                  type="button"
                  onClick={() => setDepthFilter(opt.key)}
                  className={`px-2.5 py-1 text-xs rounded-md transition-colors cursor-pointer ${
                    depthFilter === opt.key
                      ? 'bg-white text-slate-900 font-semibold shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            {/* View Toggle */}
            <div className="inline-flex items-center gap-1 bg-slate-100 p-1 rounded-lg border border-slate-200">
              <button
                type="button"
                onClick={() => setViewMode('visual')}
                className={`px-3 py-1 text-xs rounded-md transition-colors flex items-center gap-1.5 cursor-pointer ${
                  viewMode === 'visual'
                    ? 'bg-white text-slate-900 font-semibold shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <GitBranch className="w-3.5 h-3.5" />
                <span>Graph</span>
              </button>
              <button
                type="button"
                onClick={() => setViewMode('accessible')}
                className={`px-3 py-1 text-xs rounded-md transition-colors flex items-center gap-1.5 cursor-pointer ${
                  viewMode === 'accessible'
                    ? 'bg-white text-slate-900 font-semibold shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <List className="w-3.5 h-3.5" />
                <span>List</span>
              </button>
            </div>

            {/* Search */}
            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-400 pointer-events-none" />
              <input
                type="text"
                placeholder="Search package..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-8 pr-3 py-1.5 text-xs rounded-lg bg-slate-50 border border-slate-200 text-slate-900 outline-none focus:bg-white focus:border-blue-600"
              />
            </div>
          </div>

          {/* Right Tools */}
          <div className="flex items-center gap-2 self-end xl:self-auto">
            <button
              type="button"
              onClick={() => setIsFullScreen(true)}
              className="px-3 py-1.5 rounded-lg bg-white hover:bg-slate-50 text-slate-700 text-xs font-semibold flex items-center gap-1.5 border border-slate-300 cursor-pointer"
            >
              <Maximize2 className="w-3.5 h-3.5" />
              <span>Fullscreen</span>
            </button>

            <div className="relative" ref={downloadRef}>
              <button
                type="button"
                onClick={() => setIsDownloadOpen(!isDownloadOpen)}
                className="px-3 py-1.5 rounded-lg bg-white hover:bg-slate-50 text-slate-700 text-xs font-semibold flex items-center gap-1.5 border border-slate-300 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export</span>
                <ChevronDown className="w-3.5 h-3.5" />
              </button>

              {isDownloadOpen && (
                <div className="absolute right-0 mt-1 w-44 bg-white rounded-lg shadow-lg border border-slate-200 py-1 z-50">
                  <button
                    type="button"
                    onClick={handleDownloadJSON}
                    className="w-full text-left px-3 py-2 text-xs text-slate-700 hover:bg-slate-50 cursor-pointer"
                  >
                    Download JSON
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadSVG}
                    className="w-full text-left px-3 py-2 text-xs text-slate-700 hover:bg-slate-50 cursor-pointer"
                  >
                    Download SVG
                  </button>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => setIsInspectorVisible(!isInspectorVisible)}
              className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-800 text-xs font-semibold border border-slate-200 cursor-pointer"
            >
              {isInspectorVisible ? 'Hide Details' : 'Show Details'}
            </button>
          </div>
        </div>

        {renderWorkspace(false)}
      </div>

      {/* Fullscreen Modal */}
      {isFullScreen && (
        <div className="fixed inset-0 z-50 bg-slate-50 flex flex-col p-4 md:p-6 overflow-hidden">
          <div className="flex items-center justify-between pb-4 border-b border-slate-200 gap-4 flex-wrap">
            <div className="flex items-center gap-3">
              <span className="text-lg font-bold text-slate-900">Dependency Graph</span>
              <span className="font-mono text-xs text-slate-600 bg-slate-200 px-2 py-0.5 rounded">
                {repoName}
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setIsInspectorVisible(!isInspectorVisible)}
                className="px-3 py-1.5 rounded-lg bg-white hover:bg-slate-100 text-slate-700 text-xs font-semibold border border-slate-300 cursor-pointer"
              >
                {isInspectorVisible ? 'Hide Details' : 'Show Details'}
              </button>
              <button
                type="button"
                onClick={() => setIsFullScreen(false)}
                className="px-3.5 py-1.5 rounded-lg bg-blue-600 text-white hover:bg-blue-700 text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
              >
                <Minimize2 className="w-3.5 h-3.5" />
                <span>Exit Fullscreen</span>
              </button>
            </div>
          </div>

          <div className="flex-1 w-full min-h-0 pt-4 overflow-hidden flex flex-col">
            {renderWorkspace(true)}
          </div>
        </div>
      )}
    </PageContainer>
  )
}
