/**
 * frontend/src/context/ScanContext.tsx
 * Shared state management for RootTrace end-to-end scanning and analysis.
 */

import React, { useState, useEffect, useMemo, useCallback } from 'react'
import { api, ApiError, getStoredAuthToken } from '../api/client'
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
  DEMO_GRAPH_NODES,
  DEMO_GRAPH_EDGES,
} from '../fixtures/demoData'
import { ScanContext, type ScanContextValue } from './scanContextDef'

export const ScanProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [currentScan, setCurrentScan] = useState<ApiScanResponse | null>(null)
  const [currentGraph, setCurrentGraph] = useState<ApiScanGraphResponse | null>(null)
  const [scansList, setScansList] = useState<ApiScanSummaryOut[]>([])
  const [isLoading, setIsLoading] = useState<boolean>(false)
  const [scanStep, setScanStep] = useState<string | null>(null)
  const [scanError, setScanError] = useState<string | null>(null)
  const [isDemoMode, setIsDemoMode] = useState<boolean>(false)
  const [backendOffline, setBackendOffline] = useState<boolean>(false)

  const refreshScans = useCallback(async () => {
    try {
      const list = await api.listScans(20)
      setBackendOffline(false)
      setScansList(list)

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
      setBackendOffline(true)
    }
  }, [currentScan])

  useEffect(() => {
    let active = true
    const loadInitial = () => {
      if (!getStoredAuthToken()) return
      api
        .listScans(20)
        .then(async (list) => {
          if (!active) return
          setBackendOffline(false)
          setScansList(list)
          if (list.length > 0) {
            const newest = list[0]
            const fullScan = await api.getScan(newest.scan_id)
            if (!active) return
            setCurrentScan(fullScan)
            try {
              const graph = await api.getScanGraph(newest.scan_id)
              if (active) setCurrentGraph(graph)
            } catch {
              // ignore graph fetch failure
            }
          }
        })
        .catch(() => {
          if (active) setBackendOffline(true)
        })
    }

    const handleAuthenticated = () => {
      loadInitial()
    }
    const handleUnauthorized = () => {
      setCurrentScan(null)
      setCurrentGraph(null)
      setScansList([])
    }

    loadInitial()
    window.addEventListener('roottrace:authenticated', handleAuthenticated)
    window.addEventListener('roottrace:unauthorized', handleUnauthorized)
    return () => {
      active = false
      window.removeEventListener('roottrace:authenticated', handleAuthenticated)
      window.removeEventListener('roottrace:unauthorized', handleUnauthorized)
    }
  }, [])

  const selectScan = useCallback(async (scanId: string) => {
    setIsLoading(true)
    setScanError(null)
    try {
      const scanData = await api.getScan(scanId)
      setBackendOffline(false)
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

  const startRepositoryScan = useCallback(async (url: string, branch?: string): Promise<boolean> => {
    setIsLoading(true)
    setScanError(null)
    setScanStep('Ingesting repository and validating lockfile...')

    try {
      setScanStep('Building dependency graph and correlating advisories...')
      const response = await api.scanRepository(url, branch)

      setBackendOffline(false)
      setCurrentScan(response)
      setIsDemoMode(false)

      try {
        const graphData = await api.getScanGraph(response.scan_id)
        setCurrentGraph(graphData)
      } catch {
        // non-fatal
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

  const startLockfileScan = useCallback(async (file: File, repoName?: string, branch?: string): Promise<boolean> => {
    setIsLoading(true)
    setScanError(null)
    setScanStep('Uploading lockfile and analyzing dependencies...')

    try {
      const response = await api.uploadLockfile(file, repoName, branch)
      setBackendOffline(false)
      setCurrentScan(response)
      setIsDemoMode(false)

      try {
        const graphData = await api.getScanGraph(response.scan_id)
        setCurrentGraph(graphData)
      } catch {
        // non-fatal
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

  const usingSample = isDemoMode || (!currentScan && scansList.length === 0)

  const findings: Finding[] = useMemo(() => {
    if (usingSample) return DEMO_FINDINGS
    if (!currentScan) return []
    return currentScan.findings.map((f) => mapFindingOutToFinding(f, currentScan))
  }, [usingSample, currentScan])

  const exposureRoutes: ExposureRoute[] = useMemo(() => {
    if (usingSample) return DEMO_EXPOSURE_ROUTES
    return mapFindingsToExposureRoutes(findings)
  }, [usingSample, findings])

  const scopeMetrics: ScopeMetrics = useMemo(() => {
    if (usingSample) return DEMO_SCOPE_METRICS
    return mapScanToScopeMetrics(currentScan, scansList.length)
  }, [usingSample, currentScan, scansList.length])

  const monitoredRepos: MonitoredRepo[] = useMemo(() => {
    if (!currentScan) return []
    return [mapScanToMonitoredRepo(currentScan)]
  }, [currentScan])

  const graphNodes: GraphNodeData[] = useMemo(() => {
    if (usingSample || !currentGraph) return DEMO_GRAPH_NODES
    return mapGraphResponseToNodes(currentGraph)
  }, [usingSample, currentGraph])

  const graphEdges: GraphEdgeData[] = useMemo(() => {
    if (usingSample || !currentGraph) return DEMO_GRAPH_EDGES
    return mapGraphResponseToEdges(currentGraph)
  }, [usingSample, currentGraph])

  const value: ScanContextValue = {
    currentScan,
    currentGraph,
    scansList,
    isLoading,
    scanStep,
    scanError,
    isDemoMode,
    backendOffline,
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
