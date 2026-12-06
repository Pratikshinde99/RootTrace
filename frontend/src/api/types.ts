/**
 * frontend/src/api/types.ts
 * Type definitions matching backend FastAPI schemas.
 */

export interface ApiEvidenceOut {
  source: string
  source_record_id: string
  evidence_status: string
  http_status?: number | null
  source_url?: string | null
  error_state?: string | null
}

export interface ApiFindingOut {
  id?: number | null
  canonical_id: string
  cve_id?: string | null
  ghsa_ids: string[]
  osv_ids: string[]
  related_records: string[]
  package_name: string
  package_version: string
  ecosystem: string
  cvss_score?: number | null
  cvss_vector?: string | null
  cvss_severity?: string | null
  cvss_score_source?: string | null
  epss_score?: number | null
  epss_percentile?: number | null
  kev_active: boolean
  kev_date_added?: string | null
  depth: number
  dependency_path: string[]
  risk_score?: number | null
  priority: string // 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNSCORED'
  policy_decision: string // 'BLOCK' | 'NOT BLOCKING'
  fixed_version?: string | null
  title?: string | null
  description?: string | null
  evidence_records: ApiEvidenceOut[]
}

export interface ApiScanResponse {
  scan_id: string
  status: string
  repository_name?: string | null
  branch?: string | null
  commit_sha?: string | null
  package_count: number
  dependency_count: number
  finding_count: number
  findings: ApiFindingOut[]
  created_at: string
  completed_at?: string | null
}

export interface ApiScanSummaryOut {
  scan_id: string
  status: string
  repository_name?: string | null
  branch?: string | null
  commit_sha?: string | null
  package_count: number
  dependency_count: number
  finding_count: number
  created_at: string
  completed_at?: string | null
}

export interface ApiGraphNodeOut {
  id: string
  name: string
  version: string
  depth: number
  type: string
  ecosystem: string
  vulnerable: boolean
  cve_id?: string | null
  cvss_score?: number | null
  epss_score?: number | null
  risk_score?: number | null
  risk_priority?: string | null
  is_kev: boolean
  in_active_trail: boolean
}

export interface ApiGraphEdgeOut {
  id: string
  from: string
  to: string
  relationship_type: string
  is_active_trail: boolean
}

export interface ApiScanGraphResponse {
  scan_id: string
  repository_name?: string | null
  root_node_id: string
  nodes: ApiGraphNodeOut[]
  edges: ApiGraphEdgeOut[]
}

export interface ApiRepositoryScanRequest {
  repository_url: string
  branch?: string
}

export interface ApiRemediationStep {
  action: string
  fixed_version_supported: boolean
  target_version?: string | null
  remediation_command?: string | null
}

export interface ApiAiGuidance {
  finding_id: number
  canonical_id: string
  status: 'READY' | 'INSUFFICIENT_EVIDENCE' | 'UNAVAILABLE' | 'ERROR'
  model_id: string
  prompt_version: string
  evidence_fingerprint: string
  summary?: string | null
  technical_explanation?: string | null
  evidence_refs: string[]
  remediation?: ApiRemediationStep | null
  limitations: string[]
  cached: boolean
  generated_at: string
  message?: string | null
}

export interface ApiRemediationPlan {
  finding_id: number
  canonical_id: string
  package_name: string
  installed_version: string
  fixed_version?: string | null
  has_fix: boolean
  depth: number
  dependency_path: string[]
  remediation_strategy: string
  recommended_command?: string | null
  authoritative_sources: string[]
  limitations?: string[]
  is_compatibility_verified?: boolean
}

export interface ApiAuthUser {
  id: number
  email: string
  full_name?: string | null
  auth_provider: 'local' | 'google' | 'github' | string
  avatar_url?: string | null
  created_at: string
}

export interface ApiAuthResponse {
  access_token: string
  token_type: string
  user: ApiAuthUser
}

export interface ApiOAuthProviders {
  google: boolean
  github: boolean
}

