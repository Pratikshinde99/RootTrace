/**
 * RootTrace Core Types
 * Pure domain representations decoupled from presentation and mock layers.
 */

export type CVSSSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type RiskPriority = 'Critical' | 'High' | 'Medium' | 'Low'
export type Ecosystem = 'npm' | 'Maven' | 'PyPI' | 'Go' | 'Cargo'

export interface PropagationStep {
  name: string
  version?: string
  depth: number
  label: string
  isTarget?: boolean
}

export interface Finding {
  id: string
  cveId: string
  advisoryId: string // e.g. GHSA-35jh-r3h4-6jhm
  title: string
  cwe: string
  packageName: string
  installedVersion: string
  fixedVersion: string
  depth: number // 0 = Root, 1 = Direct, 2+ = Transitive
  depthType: 'Direct' | 'Transitive'
  ecosystem: Ecosystem
  cvssScore: number
  cvssSeverity: CVSSSeverity
  cvssVector?: string
  epssScore: number // e.g. 0.2133 (21.3%)
  epssPercentile: number
  isKev: boolean
  riskScore: number // R(d,v), e.g. 0.4940
  riskPriority: RiskPriority
  repository: string
  branch: string
  commitSha: string
  manifestPath: string
  propagationPath: PropagationStep[]
  description: string
  remediationAdvice: string
  remediationCommand: string
  compatibilityImpact: 'Low' | 'Medium' | 'High' | 'None'
  publishedDate?: string
}

export interface ExposureRoute {
  id: string
  findingId: string
  cveId: string
  repository: string
  branch: string
  commitSha: string
  packageName: string
  installedVersion: string
  fixedVersion: string
  depth: number
  cvssScore: number
  cvssSeverity: CVSSSeverity
  isKev: boolean
  riskScore: number
  riskPriority: RiskPriority
  summary: string
  path: PropagationStep[]
  remediationTarget: string
  breakingChangesText: string
}

export interface EvidenceSourceRecord {
  id: string
  sourceName: string
  identifier: string
  secondaryIdentifier?: string
  status: 'Retrieved' | 'Checked'
  date?: string
  metricsSummary?: string
  attributes: Array<{ label: string; value: string; isAccent?: boolean; isMono?: boolean }>
  officialUrl: string
  officialUrlText: string
  rawJson: Record<string, unknown>
}

export interface MonitoredRepo {
  id: string
  name: string
  branch: string
  commitSha: string
  lastScanTime: string
  findingsCount: number
  kevCount: number
  status: 'passed' | 'warning' | 'critical'
  ecosystem: Ecosystem
  dependencyCount: number
}

export interface ScopeMetrics {
  monitoredRepos: number
  resolvedNodes: number
  activeFindings: number
  activeKevCount: number
  distribution: {
    critical: number
    high: number
    medium: number
    low: number
  }
}

export interface GraphNodeData {
  id: string
  name: string
  version: string
  depth: number // 0: root repo, 1: direct, 2: transitive, 3: leaf
  type: 'root' | 'direct' | 'transitive'
  ecosystem: Ecosystem
  vulnerable: boolean
  cveId?: string
  cvssScore?: number
  epssScore?: number
  riskScore?: number
  riskPriority?: RiskPriority
  isKev?: boolean
  attested: boolean
  inActiveTrail: boolean
  x: number
  y: number
}

export interface GraphEdgeData {
  id: string
  from: string
  to: string
  isActiveTrail: boolean
}
