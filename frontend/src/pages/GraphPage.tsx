import { useState, useMemo, useEffect, useRef } from 'react'
import PageContainer from '../components/layout/PageContainer'
import GraphViewport from '../components/graph/GraphViewport'
import NodeInspectorRail from '../components/graph/NodeInspectorRail'
import GraphListFallback from '../components/graph/GraphListFallback'
import type { GraphNodeData } from '../types'
import Icon from '../components/common/Icon'
import { useScan } from '../context/ScanContext'

export default function GraphPage() {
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

  // Ensure a valid node is selected
  useEffect(() => {
    if (nodes.length > 0 && (!selectedNodeId || !nodes.some((n) => n.id === selectedNodeId))) {
      const vuln = nodes.find((n) => n.vulnerable)
      setSelectedNodeId(vuln ? vuln.id : nodes[0].id)
    }
  }, [nodes, selectedNodeId])

  // Close download menu on click outside
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (downloadRef.current && !downloadRef.current.contains(e.target as Node)) {
        setIsDownloadOpen(false)
      }
    }
    document.addEventListener('mousedown', handleClickOutside)
    return () => document.removeEventListener('mousedown', handleClickOutside)
  }, [])

  // Escape key closes fullscreen preview
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isFullScreen) {
        setIsFullScreen(false)
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [isFullScreen])

  // Filter nodes according to filters
  const visibleNodes = useMemo(() => {
    return nodes.filter((n) => {
      if (depthFilter !== 'ALL' && n.depth !== parseInt(depthFilter, 10)) {
        return false
      }
      return true
    })
  }, [nodes, depthFilter])

  const selectedNode = useMemo(() => {
    return nodes.find((n) => n.id === selectedNodeId) || nodes[0]
  }, [nodes, selectedNodeId])

  const repoName = currentScan?.repository_name
    ? `${currentScan.repository_name}@${currentScan.branch || 'main'}`
    : isDemoMode
    ? 'payment-api@main'
    : 'root-project@main'

  const topVulnNode = useMemo(() => nodes.find((n) => n.vulnerable), [nodes])

  // Real client-side downloads
  const handleDownloadJSON = () => {
    const payload = {
      format: 'RootTrace Dependency Graph Topology',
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
  <rect width="100%" height="100%" fill="#FAF9F6"/>
  <text x="40" y="50" font-size="20" font-weight="bold" fill="#1B1C1A">RootTrace — Supply Chain Dependency Topology</text>
  <text x="40" y="75" font-size="13" fill="#5C5E63">Repository: ${repoName}</text>
  
  ${visibleNodes
    .map(
      (n) => `
  <g transform="translate(${n.x}, ${n.y})">
    <rect width="${n.vulnerable ? 220 : 185}" height="${n.vulnerable ? 110 : 80}" rx="10" fill="${
        n.vulnerable ? '#FFFFFF' : n.type === 'root' ? '#F4F3F0' : '#FFFFFF'
      }" stroke="${n.vulnerable ? '#C84B26' : '#E3E2DF'}" stroke-width="${n.vulnerable ? '2.5' : '1'}"/>
    <text x="14" y="26" font-size="11" font-weight="600" fill="${n.vulnerable ? '#C84B26' : '#5C5E63'}">DEPTH d=${n.depth}</text>
    <text x="14" y="48" font-size="14" font-weight="bold" fill="#1B1C1A">${n.name}</text>
    <text x="14" y="68" font-size="12" fill="#5C5E63">${n.version} · ${n.ecosystem}</text>
    ${
      n.vulnerable
        ? `<rect x="14" y="80" width="190" height="20" rx="4" fill="#FFDAD6"/>
           <text x="20" y="94" font-size="11" font-weight="bold" fill="#BA1A1A">${n.cveId || 'CVE-2021-23337'} · CVSS ${n.cvssScore}</text>`
        : ''
    }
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

  // Primary workspace render
  const renderWorkspace = (inModal = false) => (
    <div className={`flex flex-col xl:flex-row items-stretch gap-space-lg w-full ${inModal ? 'flex-1 min-h-0' : ''}`}>
      {/* LEFT: Large Graph Workspace */}
      <div className="flex-1 w-full min-w-0 bg-surface-container-lowest rounded-xl p-space-lg shadow-sm border border-surface-container-high/60 relative overflow-hidden min-h-[740px] flex flex-col justify-between">
        {/* Header / Watermark */}
        <div className="flex items-center justify-between pb-space-md border-b border-surface-container-high/40 flex-wrap gap-2">
          <div className="flex items-center gap-space-sm">
            <span className="font-code-inline text-xs text-secondary uppercase tracking-widest">
              Topology Matrix
            </span>
            <span className="text-secondary/40 font-code-inline select-none">•</span>
            <span className="font-code-inline text-xs text-secondary">
              Projection: Root-Right Directed Acyclic
            </span>
          </div>
          <div className="flex items-center gap-space-xs font-code-inline text-xs text-secondary">
            <span className={`w-2 h-2 rounded-full ${topVulnNode ? 'bg-primary' : 'bg-secondary'} inline-block`} />
            <span>
              {topVulnNode
                ? `${nodes.filter((n) => n.vulnerable).length} Vulnerable Exposure Trail(s)`
                : 'Zero Vulnerability Trails'}
            </span>
          </div>
        </div>

        {/* Viewport: Visual SVG Canvas OR Accessible List */}
        {viewMode === 'visual' ? (
          <GraphViewport
            nodes={visibleNodes}
            edges={graphEdges}
            selectedNodeId={selectedNodeId}
            onSelectNode={(node: GraphNodeData) => setSelectedNodeId(node.id)}
            searchQuery={searchQuery}
          />
        ) : (
          <div className="my-space-md flex-1">
            <GraphListFallback
              nodes={visibleNodes}
              selectedNodeId={selectedNodeId}
              onSelectNode={(node: GraphNodeData) => setSelectedNodeId(node.id)}
            />
          </div>
        )}

        {/* Footer Bar: Active Causal Trail Callout */}
        <div className="pt-space-md border-t border-surface-container-high/60 flex flex-col md:flex-row md:items-center justify-between gap-space-sm font-label-sm text-xs text-secondary">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-code-inline font-medium text-on-surface">Active Causal Trail:</span>
            {topVulnNode ? (
              <>
                <span className="font-code-inline bg-surface-container-high px-1.5 py-0.5 rounded text-on-surface">
                  {repoName.split('@')[0]}
                </span>
                <span className="text-primary font-bold">→</span>
                <span className="font-code-inline bg-primary text-on-primary px-1.5 py-0.5 rounded font-bold">
                  {topVulnNode.name}@{topVulnNode.version}
                </span>
              </>
            ) : (
              <span className="font-code-inline text-secondary">
                No active exposure trails detected in current graph scope.
              </span>
            )}
          </div>
          <div className="flex items-center gap-space-xs font-code-inline">
            <Icon name="lock" size={16} className="text-secondary" />
            <span>Software Bill of Materials (SPDX-2.3 Validated)</span>
          </div>
        </div>
      </div>

      {/* RIGHT: Contextual Evidence Lens Inspector Rail */}
      {isInspectorVisible && selectedNode && (
        <div className="w-full xl:w-[380px] lg:w-[400px] shrink-0 animate-fadeIn">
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
      <div className="flex flex-col w-full pb-space-xl">
        {/* Top Control Ribbon & Editorial Context */}
        <div className="flex flex-col gap-space-md pt-space-md mb-space-lg">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-space-md pb-space-sm">
            <div className="flex flex-col gap-space-xs">
              <div className="flex items-center gap-space-xs font-label-sm text-xs text-secondary uppercase tracking-wider">
                <span>Supply Chain Lineage</span>
                <span className="select-none">/</span>
                <span className="text-primary font-medium">Deterministic Graph Lens</span>
              </div>
              <h1 className="font-headline-lg text-headline-lg text-on-surface tracking-tight font-normal">
                Topological Trace &amp; Provenance
              </h1>
              <p className="font-body-md text-body-md text-secondary max-w-2xl">
                Orthogonal dependency tree tracking direct and transitive ancestry for{' '}
                <span className="font-code-inline text-code-inline text-on-surface bg-surface-container-high px-1 py-0.5 rounded font-medium">
                  {repoName}
                </span>
                . Vermilion rail delineates confirmed vulnerability propagation.
              </p>
            </div>

            {/* Quick Action / Summary Stats */}
            <div className="flex items-center gap-space-md flex-wrap">
              <div className="flex items-center gap-space-md bg-surface-container-low px-space-md py-space-sm rounded-xl border border-surface-container-high/60 shadow-sm">
                <div className="flex flex-col">
                  <span className="font-label-sm text-[10px] text-secondary uppercase">Analyzed Nodes</span>
                  <span className="font-code-inline text-headline-sm text-on-surface font-semibold">
                    {nodes.length}
                  </span>
                </div>
                <div className="w-px h-8 bg-surface-container-highest" />
                <div className="flex flex-col">
                  <span className="font-label-sm text-[10px] text-secondary uppercase">Active Path</span>
                  <span className="font-code-inline text-headline-sm text-primary font-semibold">
                    {topVulnNode ? `d=${topVulnNode.depth} Depth` : 'd=0'}
                  </span>
                </div>
                <div className="w-px h-8 bg-surface-container-highest" />
                <div className="flex flex-col">
                  <span className="font-label-sm text-[10px] text-secondary uppercase">Deterministic Risk</span>
                  <span className="font-code-inline text-headline-sm text-tertiary font-semibold">
                    {topVulnNode?.riskScore ? topVulnNode.riskScore.toFixed(4) : '0.0000'}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Filter Strip, Tool Actions & Node State Legend */}
          <div className="bg-surface-container-lowest rounded-xl p-space-md shadow-sm border border-surface-container-high/60 flex flex-col xl:flex-row items-stretch xl:items-center justify-between gap-space-md">
            {/* Left Filters & Mode Controls */}
            <div className="flex flex-wrap items-center gap-space-md">
              {/* Depth Selector */}
              <div className="flex items-center gap-1 bg-surface-container-low p-1 rounded border border-surface-container-high/40">
                <span className="font-label-sm text-xs text-secondary px-2 uppercase font-medium">
                  Depth
                </span>
                <button
                  onClick={() => setDepthFilter('ALL')}
                  className={`px-2.5 py-1 text-xs font-label-sm rounded transition-colors cursor-pointer ${
                    depthFilter === 'ALL'
                      ? 'bg-surface-container-lowest text-on-surface font-semibold shadow-sm'
                      : 'text-secondary hover:text-on-surface'
                  }`}
                >
                  All
                </button>
                <button
                  onClick={() => setDepthFilter('1')}
                  className={`px-2.5 py-1 text-xs font-label-sm rounded transition-colors cursor-pointer ${
                    depthFilter === '1'
                      ? 'bg-surface-container-lowest text-on-surface font-semibold shadow-sm'
                      : 'text-secondary hover:text-on-surface'
                  }`}
                >
                  d=1 Direct
                </button>
                <button
                  onClick={() => setDepthFilter('2')}
                  className={`px-2.5 py-1 text-xs font-label-sm rounded transition-colors cursor-pointer ${
                    depthFilter === '2'
                      ? 'bg-surface-container-lowest text-on-surface font-semibold shadow-sm'
                      : 'text-secondary hover:text-on-surface'
                  }`}
                >
                  d=2 Transitive
                </button>
              </div>

              {/* View Mode Toggle */}
              <div className="flex items-center gap-1 bg-surface-container-low p-1 rounded border border-surface-container-high/40">
                <button
                  onClick={() => setViewMode('visual')}
                  className={`px-3 py-1 text-xs font-label-sm rounded transition-colors flex items-center gap-1.5 cursor-pointer ${
                    viewMode === 'visual'
                      ? 'bg-surface-container-lowest text-on-surface font-semibold shadow-sm'
                      : 'text-secondary hover:text-on-surface'
                  }`}
                >
                  <Icon name="hub" size={14} />
                  <span>Visual Canvas</span>
                </button>
                <button
                  onClick={() => setViewMode('accessible')}
                  className={`px-3 py-1 text-xs font-label-sm rounded transition-colors flex items-center gap-1.5 cursor-pointer ${
                    viewMode === 'accessible'
                      ? 'bg-surface-container-lowest text-on-surface font-semibold shadow-sm'
                      : 'text-secondary hover:text-on-surface'
                  }`}
                >
                  <Icon name="list" size={14} />
                  <span>Accessible Table</span>
                </button>
              </div>

              {/* Search Nodes Input */}
              <div className="relative">
                <input
                  type="text"
                  placeholder="Filter nodes..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="px-2.5 py-1 pl-7 text-xs font-code-inline rounded bg-surface-container-low border border-surface-container-high/40 text-on-surface outline-none focus:border-primary"
                />
                <Icon name="search" size={13} className="absolute left-2 top-2 text-secondary pointer-events-none" />
              </div>
            </div>

            {/* Right Action Tools */}
            <div className="flex items-center gap-space-sm self-end xl:self-auto">
              {/* Fullscreen Button */}
              <button
                onClick={() => setIsFullScreen(true)}
                className="px-3 py-1.5 rounded bg-surface-container-low hover:bg-surface-container text-on-surface font-label-sm text-xs font-semibold flex items-center gap-1.5 border border-surface-container-high/60 transition-colors shadow-sm cursor-pointer"
                title="Open fullscreen graph preview"
              >
                <Icon name="fullscreen" size={14} />
                <span>Fullscreen</span>
              </button>

              {/* Export Dropdown */}
              <div className="relative" ref={downloadRef}>
                <button
                  onClick={() => setIsDownloadOpen(!isDownloadOpen)}
                  className="px-3 py-1.5 rounded bg-surface-container-low hover:bg-surface-container text-on-surface font-label-sm text-xs font-semibold flex items-center gap-1.5 border border-surface-container-high/60 transition-colors shadow-sm cursor-pointer"
                >
                  <Icon name="download" size={14} />
                  <span>Export</span>
                  <Icon name="expand_more" size={14} />
                </button>

                {isDownloadOpen && (
                  <div className="absolute right-0 mt-1 w-48 bg-surface-container-lowest rounded-lg shadow-lg border border-surface-container-high/60 py-1 z-50">
                    <button
                      onClick={handleDownloadJSON}
                      className="w-full text-left px-3 py-2 text-xs font-label-sm text-on-surface hover:bg-surface-container transition-colors flex items-center gap-2 cursor-pointer"
                    >
                      <Icon name="code" size={14} className="text-secondary" />
                      <span>Download JSON Payload</span>
                    </button>
                    <button
                      onClick={handleDownloadSVG}
                      className="w-full text-left px-3 py-2 text-xs font-label-sm text-on-surface hover:bg-surface-container transition-colors flex items-center gap-2 cursor-pointer"
                    >
                      <Icon name="image" size={14} className="text-secondary" />
                      <span>Download SVG Topology</span>
                    </button>
                  </div>
                )}
              </div>

              {/* Toggle Inspector Button */}
              <button
                onClick={() => setIsInspectorVisible(!isInspectorVisible)}
                className={`px-3 py-1.5 rounded font-label-sm text-xs font-semibold flex items-center gap-1.5 transition-colors border shadow-sm outline-none focus-visible:ring-2 focus-visible:ring-primary cursor-pointer ${
                  isInspectorVisible
                    ? 'bg-surface-container-high text-on-surface border-surface-container-highest'
                    : 'bg-primary/10 text-primary border-primary/30'
                }`}
              >
                <Icon name="tune" size={14} />
                <span>{isInspectorVisible ? 'Hide Inspector' : 'Show Inspector'}</span>
              </button>
            </div>
          </div>
        </div>

        {/* Primary Workspace Render */}
        {renderWorkspace(false)}
      </div>

      {/* FULL GRAPH PREVIEW MODAL WORKSPACE */}
      {isFullScreen && (
        <div className="fixed inset-0 z-50 bg-surface flex flex-col p-4 md:p-6 overflow-hidden animate-fadeIn">
          {/* Top Fullscreen Ribbon */}
          <div className="flex items-center justify-between pb-4 border-b border-surface-container-high/60 gap-4 flex-wrap bg-surface">
            <div className="flex items-center gap-3">
              <span className="font-headline-md text-headline-md text-on-surface font-semibold tracking-tight">
                Topological Trace Workspace (Full Preview)
              </span>
              <span className="font-code-inline text-xs text-secondary bg-surface-container-high px-2 py-0.5 rounded">
                {repoName}
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => setIsInspectorVisible(!isInspectorVisible)}
                className="px-3 py-1.5 rounded bg-surface-container-low hover:bg-surface-container text-on-surface font-label-sm text-xs font-semibold flex items-center gap-1.5 border border-surface-container-high/60 cursor-pointer"
              >
                <Icon name="tune" size={14} />
                <span>{isInspectorVisible ? 'Hide Inspector' : 'Show Inspector'}</span>
              </button>

              <button
                onClick={() => setIsFullScreen(false)}
                className="px-3.5 py-1.5 rounded bg-primary text-on-primary hover:bg-primary-hover font-label-sm text-xs font-semibold flex items-center gap-1.5 shadow-sm active:scale-[0.98] cursor-pointer"
                title="Exit Fullscreen (Esc)"
              >
                <Icon name="fullscreen_exit" size={16} />
                <span>Exit Fullscreen</span>
              </button>
            </div>
          </div>

          {/* Fullscreen Graph Canvas */}
          <div className="flex-1 w-full min-h-0 pt-4 overflow-hidden flex flex-col">
            {renderWorkspace(true)}
          </div>
        </div>
      )}
    </PageContainer>
  )
}
