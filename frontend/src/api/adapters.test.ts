import { describe, it, expect } from 'vitest'
import {
  mapFindingOutToFinding,
  mapFindingsToExposureRoutes,
  mapScanToScopeMetrics,
} from './adapters'
import { normalizeApiBase } from './client'
import type { ApiFindingOut, ApiScanResponse } from './types'

const sampleApiFinding = (overrides: Partial<ApiFindingOut> = {}): ApiFindingOut => ({
  id: 1,
  canonical_id: 'CVE-2021-23337',
  cve_id: 'CVE-2021-23337',
  ghsa_ids: ['GHSA-35jh-r3h4-6jhm'],
  osv_ids: [],
  related_records: [],
  package_name: 'lodash',
  package_version: '4.17.15',
  ecosystem: 'npm',
  cvss_score: 7.2,
  cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H',
  cvss_severity: 'HIGH',
  cvss_score_source: 'NVD',
  epss_score: 0.2133,
  epss_percentile: 0.98,
  kev_active: false,
  kev_date_added: null,
  depth: 2,
  dependency_path: ['payment-api', 'internal-router', 'lodash'],
  risk_score: 0.494,
  priority: 'MEDIUM',
  policy_decision: 'NOT BLOCKING',
  fixed_version: '4.17.21',
  title: 'Command Injection in lodash',
  description: 'CWE-94: Code Injection vulnerability in template.',
  evidence_records: [],
  ...overrides,
})

describe('API adapters', () => {
  it('maps fixed_version=null to empty string instead of fake "None known" label', () => {
    const mapped = mapFindingOutToFinding(sampleApiFinding({ fixed_version: null }))
    expect(mapped.fixedVersion).toBe('')
    const routes = mapFindingsToExposureRoutes([mapped])
    expect(routes[0].remediationTarget).toBe('No fix yet')
  })

  it('maps valid finding metrics and propagation path accurately', () => {
    const scan: ApiScanResponse = {
      scan_id: 'scan-1',
      repository_name: 'payment-api',
      branch: 'main',
      commit_sha: 'abc1234',
      status: 'COMPLETED',
      package_count: 15,
      dependency_count: 20,
      finding_count: 1,
      created_at: '2026-01-01T00:00:00Z',
      completed_at: '2026-01-01T00:01:00Z',
      findings: [sampleApiFinding()],
    }

    const mapped = mapFindingOutToFinding(scan.findings[0], scan)
    expect(mapped.cveId).toBe('CVE-2021-23337')
    expect(mapped.depthType).toBe('Transitive')
    expect(mapped.fixedVersion).toBe('4.17.21')
    expect(mapped.cwe).toContain('CWE-94')

    const metrics = mapScanToScopeMetrics(scan, 1)
    expect(metrics.resolvedNodes).toBe(15)
    expect(metrics.activeFindings).toBe(1)
    expect(metrics.distribution.medium).toBe(1)
  })

  it('strips trailing slashes from VITE_API_BASE_URL to prevent double-slash OAuth 404s', () => {
    expect(normalizeApiBase('https://roottrace-b1i5.onrender.com/')).toBe(
      'https://roottrace-b1i5.onrender.com'
    )
    expect(normalizeApiBase('https://roottrace-b1i5.onrender.com///')).toBe(
      'https://roottrace-b1i5.onrender.com'
    )
    expect(normalizeApiBase('')).toBe('http://127.0.0.1:8000')
  })
})
