/**
 * frontend/src/context/ScanContext.tsx
 * Shared state management for RootTrace end-to-end scanning and analysis.
 */

import React, { createContext, useContext, useState, useEffect, useMemo, useCallback } from 'react'
import { api, ApiError } from '../api/client'
import type { ApiScanResponse, ApiScanSummaryOut, ApiScanGraphResponse } from '../api/types'
import type { Finding, ExposureRoute, ScopeMetrics, MonitoredRepo, GraphNodeData, GraphEdgeData } from '../types'
import {
  mapFindingOutToFinding,
  mapFindingsToExposureRoutes,
  mapScanToScopeMetrics,
  mapScanToMonitoredRepo,
  mapGraphResponseToNodes,
  mapGraphResponseToEdges,
} from '../api/adapters'
import {
  DEMO_FINDINGS,
  DEMO_EXPOSURE_ROUTES,
  DEMO_SCOPE_METRICS,
  DEMO_MONITORED_REPOS,
  DEMO_GRAPH_NODES,
} from '../fixtures/demoData'

interface ScanContextValue {
  // State
  currentScan: ApiScanResponse | null
  currentGraph: ApiScanGraphResponse | null
  scansList: ApiScanSummaryOut[]
  isLoading: boolean
  scanStep: string | null
  scanError: string | null
  isDemoMode: boolean

  // Computed domain views
  findings: Finding[]
  exposureRoutes: ExposureRoute[]
  scopeMetrics: ScopeMetrics
  monitoredRepos: MonitoredRepo[]
  graphNodes: GraphNodeData[]
  graphEdges: GraphEdgeData[]

  // Actions
  startRepositoryScan: (url: string, branch?: string) => Promise<boolean>
  startLockfileScan: (file: File, repoName?: string, branch?: string) => Promise<boolean>
  selectScan: (scanId: string) => Promise<void>
  refreshScans: () => Promise<void>
  setDemoMode: (enabled: boolean) => void
  clearError: () => void
}

const ScanContext = createContext<ScanContextValue | undefined>(undefined)

export const ScanProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [currentScan, setCurrentScan] = useState<ApiScanResponse | null>(null)
  const [currentGraph, setCurrentGraph] = useState<ApiScanGraphResponse | null>(null)
  const [scansList, setScansList] = useState<ApiScanSummaryOut[]>([])
  const [isLoading, setIsLoading] = useState<boolean>(false)
  const [scanStep, setScanStep] = useState<string | null>(null)
  const [scanError, setScanError] = useState<string | null>(null)
  const [isDemoMode, setIsDemoMode] = useState<boolean>(false)

  // Fetch scans list on initial load
  const refreshScans = useCallback(async () => {
    try {
      const list = await api.listScans(20)
      setScansList(list)

      // If no scan is currently selected and we have scans, load the newest one
      if (list.length > 0 && !currentScan) {
        const newest = list[0]
        const fullScan = await api.getScan(newest.scan_id)
        setCurrentScan(fullScan)
        try {
          const graph = await api.getScanGraph(newest.scan_id)
          setCurrentGraph(graph)
        } catch {
          // ignore graph fetch failure
        }
      }
    } catch {
      // Backend not running or no scans yet — user can run a scan or use demo mode
    }
  }, [currentScan])

  useEffect(() => {
    refreshScans()
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  // Select a historical scan by ID
  const selectScan = useCallback(async (scanId: string) => {
    setIsLoading(true)
    setScanError(null)
    try {
      const scanData = await api.getScan(scanId)
      setCurrentScan(scanData)
      try {
        const graphData = await api.getScanGraph(scanId)
        setCurrentGraph(graphData)
      } catch {
        setCurrentGraph(null)
      }
      setIsDemoMode(false)
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setScanError(err.message)
      } else {
        setScanError('Failed to retrieve scan results from backend.')
      }
    } finally {
      setIsLoading(false)
    }
  }, [])

  // Start a repository scan
  const startRepositoryScan = useCallback(async (url: string, branch?: string): Promise<boolean> => {
    setIsLoading(true)
    setScanError(null)
    setScanStep('Ingesting repository and validating lockfile...')

    try {
      setScanStep('Building dependency graph and topological depths...')
      const response = await api.scanRepository(url, branch)

      setScanStep('Persisting multi-source intelligence and risk priorities...')
      setCurrentScan(response)
      setIsDemoMode(false)

      try {
        const graphData = await api.getScanGraph(response.scan_id)
        setCurrentGraph(graphData)
      } catch {
        // graph failure non-fatal
      }

      await refreshScans()
      setScanStep(null)
      return true
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setScanError(err.message)
      } else if (err instanceof Error) {
        setScanError(err.message)
      } else {
        setScanError('An unexpected error occurred while scanning the repository.')
      }
      setScanStep(null)
      return false
    } finally {
      setIsLoading(false)
    }
  }, [refreshScans])

  // Start direct lockfile upload scan
  const startLockfileScan = useCallback(async (file: File, repoName?: string, branch?: string): Promise<boolean> => {
    setIsLoading(true)
    setScanError(null)
    setScanStep('Uploading lockfile and constructing dependency tree...')

    try {
      const response = await api.uploadLockfile(file, repoName, branch)
      setCurrentScan(response)
      setIsDemoMode(false)

      try {
        const graphData = await api.getScanGraph(response.scan_id)
        setCurrentGraph(graphData)
      } catch {
        // graph failure non-fatal
      }

      await refreshScans()
      setScanStep(null)
      return true
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setScanError(err.message)
      } else if (err instanceof Error) {
        setScanError(err.message)
      } else {
        setScanError('Failed to execute lockfile scan.')
      }
      setScanStep(null)
      return false
    } finally {
      setIsLoading(false)
    }
  }, [refreshScans])

  const clearError = useCallback(() => setScanError(null), [])

  // Computed domain views based on active scan or demo mode
  const findings: Finding[] = useMemo(() => {
    if (isDemoMode || (!currentScan && scansList.length === 0)) {
      return DEMO_FINDINGS
    }
    if (!currentScan) return []
    return currentScan.findings.map((f) => mapFindingOutToFinding(f, currentScan))
  }, [isDemoMode, currentScan, scansList.length])

  const exposureRoutes: ExposureRoute[] = useMemo(() => {
    if (isDemoMode || (!currentScan && scansList.length === 0)) {
      return DEMO_EXPOSURE_ROUTES
    }
    return mapFindingsToExposureRoutes(findings)
  }, [isDemoMode, currentScan, scansList.length, findings])

  const scopeMetrics: ScopeMetrics = useMemo(() => {
    if (isDemoMode || (!currentScan && scansList.length === 0)) {
      return DEMO_SCOPE_METRICS
    }
    return mapScanToScopeMetrics(currentScan, scansList.length)
  }, [isDemoMode, currentScan, scansList.length])

  const monitoredRepos: MonitoredRepo[] = useMemo(() => {
    if (isDemoMode || (!currentScan && scansList.length === 0)) {
      return DEMO_MONITORED_REPOS
    }
    if (!currentScan) return []
    return [mapScanToMonitoredRepo(currentScan)]
  }, [isDemoMode, currentScan, scansList.length])

  const graphNodes: GraphNodeData[] = useMemo(() => {
    if (isDemoMode || !currentGraph) {
      return DEMO_GRAPH_NODES
    }
    return mapGraphResponseToNodes(currentGraph)
  }, [isDemoMode, currentGraph])

  const graphEdges: GraphEdgeData[] = useMemo(() => {
    if (isDemoMode || !currentGraph) {
      return []
    }
    return mapGraphResponseToEdges(currentGraph)
  }, [isDemoMode, currentGraph])

  const value: ScanContextValue = {
    currentScan,
    currentGraph,
    scansList,
    isLoading,
    scanStep,
    scanError,
    isDemoMode,
    findings,
    exposureRoutes,
    scopeMetrics,
    monitoredRepos,
    graphNodes,
    graphEdges,
    startRepositoryScan,
    startLockfileScan,
    selectScan,
    refreshScans,
    setDemoMode: setIsDemoMode,
    clearError,
  }

  return <ScanContext.Provider value={value}>{children}</ScanContext.Provider>
}

export const useScan = (): ScanContextValue => {
  const ctx = useContext(ScanContext)
  if (!ctx) {
    throw new Error('useScan must be used within a ScanProvider')
  }
  return ctx
}
