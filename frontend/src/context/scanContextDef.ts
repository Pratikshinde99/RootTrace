import { createContext } from 'react'
import type { ApiScanResponse, ApiScanSummaryOut, ApiScanGraphResponse } from '../api/types'
import type {
  Finding,
  ExposureRoute,
  ScopeMetrics,
  MonitoredRepo,
  GraphNodeData,
  GraphEdgeData,
} from '../types'

export interface ScanContextValue {
  currentScan: ApiScanResponse | null
  currentGraph: ApiScanGraphResponse | null
  scansList: ApiScanSummaryOut[]
  isLoading: boolean
  scanStep: string | null
  scanError: string | null
  isDemoMode: boolean
  backendOffline: boolean

  findings: Finding[]
  exposureRoutes: ExposureRoute[]
  scopeMetrics: ScopeMetrics
  monitoredRepos: MonitoredRepo[]
  graphNodes: GraphNodeData[]
  graphEdges: GraphEdgeData[]

  startRepositoryScan: (url: string, branch?: string) => Promise<boolean>
  startLockfileScan: (file: File, repoName?: string, branch?: string) => Promise<boolean>
  selectScan: (scanId: string) => Promise<void>
  refreshScans: () => Promise<void>
  setDemoMode: (enabled: boolean) => void
  clearError: () => void
}

export const ScanContext = createContext<ScanContextValue | undefined>(undefined)
