/**
 * frontend/src/api/client.ts
 * Centralized typed HTTP API client for RootTrace backend.
 * Base URL configurable via VITE_API_BASE_URL (defaults to http://127.0.0.1:8000).
 */

import type {
  ApiScanResponse,
  ApiScanSummaryOut,
  ApiScanGraphResponse,
  ApiFindingOut,
  ApiAiGuidance,
  ApiRemediationPlan,
} from './types'

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string) || 'http://127.0.0.1:8000'

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let errorDetail = `HTTP ${res.status}: ${res.statusText}`
    try {
      const body = await res.json()
      if (body.detail) {
        errorDetail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)
      }
    } catch {
      // response was not JSON
    }
    throw new ApiError(errorDetail, res.status)
  }
  return res.json() as Promise<T>
}

export const api = {
  /**
   * Scan a public HTTPS GitHub repository.
   */
  async scanRepository(repositoryUrl: string, branch?: string): Promise<ApiScanResponse> {
    const res = await fetch(`${API_BASE}/scan/repository`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        repository_url: repositoryUrl,
        branch: branch && branch.trim() !== '' ? branch.trim() : undefined,
      }),
    })
    return handleResponse<ApiScanResponse>(res)
  },

  /**
   * Upload package-lock.json directly to run a scan.
   */
  async uploadLockfile(
    file: File,
    repositoryName?: string,
    branch?: string
  ): Promise<ApiScanResponse> {
    const formData = new FormData()
    formData.append('file', file)
    if (repositoryName) formData.append('repository_name', repositoryName)
    if (branch) formData.append('branch', branch)

    const res = await fetch(`${API_BASE}/scan`, {
      method: 'POST',
      body: formData,
    })
    return handleResponse<ApiScanResponse>(res)
  },

  /**
   * Retrieve scan results by scan ID.
   */
  async getScan(scanId: string): Promise<ApiScanResponse> {
    const res = await fetch(`${API_BASE}/scan/${encodeURIComponent(scanId)}`)
    return handleResponse<ApiScanResponse>(res)
  },

  /**
   * Retrieve graph representation for a scan.
   */
  async getScanGraph(scanId: string): Promise<ApiScanGraphResponse> {
    const res = await fetch(`${API_BASE}/scan/${encodeURIComponent(scanId)}/graph`)
    return handleResponse<ApiScanGraphResponse>(res)
  },

  /**
   * Retrieve individual finding with multi-source evidence.
   */
  async getFinding(findingId: number | string): Promise<ApiFindingOut> {
    const res = await fetch(`${API_BASE}/findings/${encodeURIComponent(String(findingId))}`)
    return handleResponse<ApiFindingOut>(res)
  },

  /**
   * List historical scans.
   */
  async listScans(limit: number = 50): Promise<ApiScanSummaryOut[]> {
    const res = await fetch(`${API_BASE}/scans?limit=${limit}`)
    return handleResponse<ApiScanSummaryOut[]>(res)
  },

  /**
   * Backend readiness check.
   */
  async getHealth(): Promise<{ project: string; status: string; phase: number }> {
    const res = await fetch(`${API_BASE}/health`)
    return handleResponse<{ project: string; status: string; phase: number }>(res)
  },

  /**
   * Generate or retrieve on-demand AI guidance for a finding.
   */
  async generateAiGuidance(
    findingId: number | string,
    forceRefresh: boolean = false
  ): Promise<ApiAiGuidance> {
    const query = forceRefresh ? '?force_refresh=true' : ''
    const res = await fetch(
      `${API_BASE}/findings/${encodeURIComponent(String(findingId))}/ai-guidance${query}`,
      {
        method: 'POST',
      }
    )
    return handleResponse<ApiAiGuidance>(res)
  },

  /**
   * Retrieve existing persisted AI guidance for a finding.
   */
  async getAiGuidance(findingId: number | string): Promise<ApiAiGuidance> {
    const res = await fetch(
      `${API_BASE}/findings/${encodeURIComponent(String(findingId))}/ai-guidance`
    )
    return handleResponse<ApiAiGuidance>(res)
  },

  /**
   * Retrieve deterministic remediation plan for a finding.
   */
  async getRemediationPlan(findingId: number | string): Promise<ApiRemediationPlan> {
    const res = await fetch(
      `${API_BASE}/findings/${encodeURIComponent(String(findingId))}/remediation-plan`
    )
    return handleResponse<ApiRemediationPlan>(res)
  },
}

