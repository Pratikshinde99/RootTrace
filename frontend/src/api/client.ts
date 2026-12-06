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
  ApiAuthUser,
  ApiAuthResponse,
  ApiOAuthProviders,
} from './types'

export function normalizeApiBase(rawUrl?: string): string {
  const value = (rawUrl ?? '').trim() || 'http://127.0.0.1:8000'
  return value.replace(/\/+$/, '')
}

const API_BASE = normalizeApiBase(import.meta.env.VITE_API_BASE_URL as string | undefined)
export const AUTH_TOKEN_KEY = 'roottrace_auth_token'

export function getStoredAuthToken(): string | null {
  try {
    return window.localStorage.getItem(AUTH_TOKEN_KEY)
  } catch {
    return null
  }
}

export function setStoredAuthToken(token: string): void {
  try {
    window.localStorage.setItem(AUTH_TOKEN_KEY, token)
  } catch {
    // ignore storage errors
  }
}

export function clearStoredAuthToken(): void {
  try {
    window.localStorage.removeItem(AUTH_TOKEN_KEY)
  } catch {
    // ignore storage errors
  }
}

function getAuthHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const token = getStoredAuthToken()
  if (token) {
    return { ...extra, Authorization: `Bearer ${token}` }
  }
  return extra
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function handleResponse<T>(res: Response, emitUnauthorized = true): Promise<T> {
  if (!res.ok) {
    if (res.status === 401 && emitUnauthorized) {
      clearStoredAuthToken()
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new Event('roottrace:unauthorized'))
      }
    }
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
   * Authentication endpoints
   */
  async register(email: string, password: string, fullName?: string): Promise<ApiAuthResponse> {
    const res = await fetch(`${API_BASE}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password, full_name: fullName || undefined }),
    })
    return handleResponse<ApiAuthResponse>(res, false)
  },

  async login(email: string, password: string): Promise<ApiAuthResponse> {
    const res = await fetch(`${API_BASE}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    })
    return handleResponse<ApiAuthResponse>(res, false)
  },

  async getMe(): Promise<ApiAuthUser> {
    const res = await fetch(`${API_BASE}/api/v1/auth/me`, {
      headers: getAuthHeaders(),
    })
    return handleResponse<ApiAuthUser>(res)
  },

  async getAuthProviders(): Promise<ApiOAuthProviders> {
    const res = await fetch(`${API_BASE}/api/v1/auth/providers`)
    return handleResponse<ApiOAuthProviders>(res, false)
  },

  getGoogleOAuthUrl(): string {
    return `${API_BASE}/api/v1/auth/oauth/google/login`
  },

  getGitHubOAuthUrl(): string {
    return `${API_BASE}/api/v1/auth/oauth/github/login`
  },

  /**
   * Scan a public HTTPS GitHub repository.
   */
  async scanRepository(repositoryUrl: string, branch?: string): Promise<ApiScanResponse> {
    const res = await fetch(`${API_BASE}/scan/repository`, {
      method: 'POST',
      headers: getAuthHeaders({
        'Content-Type': 'application/json',
      }),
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
      headers: getAuthHeaders(),
      body: formData,
    })
    return handleResponse<ApiScanResponse>(res)
  },

  /**
   * Retrieve scan results by scan ID.
   */
  async getScan(scanId: string): Promise<ApiScanResponse> {
    const res = await fetch(`${API_BASE}/scan/${encodeURIComponent(scanId)}`, {
      headers: getAuthHeaders(),
    })
    return handleResponse<ApiScanResponse>(res)
  },

  /**
   * Retrieve graph representation for a scan.
   */
  async getScanGraph(scanId: string): Promise<ApiScanGraphResponse> {
    const res = await fetch(`${API_BASE}/scan/${encodeURIComponent(scanId)}/graph`, {
      headers: getAuthHeaders(),
    })
    return handleResponse<ApiScanGraphResponse>(res)
  },

  /**
   * Retrieve individual finding with multi-source evidence.
   */
  async getFinding(findingId: number | string): Promise<ApiFindingOut> {
    const res = await fetch(`${API_BASE}/findings/${encodeURIComponent(String(findingId))}`, {
      headers: getAuthHeaders(),
    })
    return handleResponse<ApiFindingOut>(res)
  },

  /**
   * List historical scans.
   */
  async listScans(limit: number = 50): Promise<ApiScanSummaryOut[]> {
    const res = await fetch(`${API_BASE}/scans?limit=${limit}`, {
      headers: getAuthHeaders(),
    })
    return handleResponse<ApiScanSummaryOut[]>(res)
  },

  /**
   * Backend readiness check.
   */
  async getHealth(): Promise<{ project: string; status: string; phase: number }> {
    const res = await fetch(`${API_BASE}/health`)
    return handleResponse<{ project: string; status: string; phase: number }>(res, false)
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
        headers: getAuthHeaders(),
      }
    )
    return handleResponse<ApiAiGuidance>(res)
  },

  /**
   * Retrieve existing persisted AI guidance for a finding.
   */
  async getAiGuidance(findingId: number | string): Promise<ApiAiGuidance> {
    const res = await fetch(
      `${API_BASE}/findings/${encodeURIComponent(String(findingId))}/ai-guidance`,
      {
        headers: getAuthHeaders(),
      }
    )
    return handleResponse<ApiAiGuidance>(res)
  },

  /**
   * Retrieve deterministic remediation plan for a finding.
   */
  async getRemediationPlan(findingId: number | string): Promise<ApiRemediationPlan> {
    const res = await fetch(
      `${API_BASE}/findings/${encodeURIComponent(String(findingId))}/remediation-plan`,
      {
        headers: getAuthHeaders(),
      }
    )
    return handleResponse<ApiRemediationPlan>(res)
  },
}

