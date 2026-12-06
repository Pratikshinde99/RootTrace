/**
 * frontend/src/api/adapters.ts
 * Adapters mapping raw backend API structures to frontend domain interfaces.
 */

import type {
  Finding,
  ExposureRoute,
  ScopeMetrics,
  MonitoredRepo,
  GraphNodeData,
  GraphEdgeData,
  EvidenceSourceRecord,
  RiskPriority,
  CVSSSeverity,
  Ecosystem,
  PropagationStep,
} from '../types'
import type {
  ApiFindingOut,
  ApiScanResponse,
  ApiScanGraphResponse,
} from './types'

export function toRiskPriority(priorityStr: string): RiskPriority {
  const norm = priorityStr.trim().toUpperCase()
  if (norm === 'CRITICAL') return 'Critical'
  if (norm === 'HIGH') return 'High'
  if (norm === 'MEDIUM') return 'Medium'
  if (norm === 'LOW') return 'Low'
  return 'Low'
}

export function toCvssSeverity(severityStr?: string | null, score?: number | null): CVSSSeverity {
  if (severityStr) {
    const s = severityStr.toUpperCase()
    if (s === 'CRITICAL' || s === 'HIGH' || s === 'MEDIUM' || s === 'LOW') {
      return s as CVSSSeverity
    }
  }
  if (score != null) {
    if (score >= 9.0) return 'CRITICAL'
    if (score >= 7.0) return 'HIGH'
    if (score >= 4.0) return 'MEDIUM'
    return 'LOW'
  }
  return 'LOW'
}

export function mapFindingOutToFinding(
  f: ApiFindingOut,
  scan?: ApiScanResponse | null
): Finding {
  const repoName = scan?.repository_name || 'scanned-repository'
  const branchName = scan?.branch || 'main'
  const commitSha = scan?.commit_sha || 'head'

  // Build propagation path from dependency_path
  const pathSteps: PropagationStep[] = []
  if (f.dependency_path && f.dependency_path.length > 0) {
    f.dependency_path.forEach((stepName, idx) => {
      pathSteps.push({
        name: stepName,
        depth: idx,
        label: idx === 0 ? 'Root Origin' : idx === f.dependency_path.length - 1 ? 'Direct Target' : 'Transitive Hop',
        isTarget: idx === f.dependency_path.length - 1,
      })
    })
  } else {
    pathSteps.push(
      { name: repoName, depth: 0, label: 'Root Origin' },
      { name: `${f.package_name}@${f.package_version}`, depth: f.depth, label: 'Direct Target', isTarget: true }
    )
  }

  const advisoryId = f.ghsa_ids[0] || f.osv_ids[0] || f.canonical_id
  const cveId = f.cve_id || f.canonical_id

  // Extract or synthesize CWE description
  let cwe = 'CWE-Unknown'
  if (f.description && f.description.includes('CWE-')) {
    const match = f.description.match(/CWE-\d+[^:.]*(?::[^.]*)?/)
    if (match) cwe = match[0]
  } else if (f.title && f.title.includes('Command Injection')) {
    cwe = "CWE-94: Improper Control of Generation of Code ('Code Injection')"
  }

  const cvssScore = f.cvss_score ?? 0.0
  const cvssSeverity = toCvssSeverity(f.cvss_severity, f.cvss_score)
  const epssScore = f.epss_score ?? 0.0
  const epssPercentile = f.epss_percentile ? f.epss_percentile * 100 : 0.0
  const riskScore = f.risk_score ?? 0.0
  const riskPriority = toRiskPriority(f.priority)

  const fixedVersion = f.fixed_version || ''
  const isPyPi = (f.ecosystem || '').trim().toLowerCase() === 'pypi'
  const remediationAdvice = f.fixed_version
    ? `Upgrade ${f.package_name} to version ${f.fixed_version} or higher to remediate ${f.canonical_id}.`
    : `No official fix currently published for ${f.canonical_id}. Monitor upstream releases or isolate component.`
  const remediationCommand = f.fixed_version
    ? isPyPi
      ? f.depth > 1
        ? `pip install --upgrade ${f.package_name}==${f.fixed_version}`
        : `pip install ${f.package_name}==${f.fixed_version}`
      : `npm install ${f.package_name}@${f.fixed_version}`
    : isPyPi
    ? 'pip list --outdated'
    : 'npm audit fix'

  return {
    id: String(f.id ?? f.canonical_id),
    cveId,
    advisoryId,
    title: f.title || `Vulnerability in ${f.package_name}`,
    cwe,
    packageName: f.package_name,
    installedVersion: f.package_version,
    fixedVersion,
    depth: f.depth,
    depthType: f.depth === 1 ? 'Direct' : 'Transitive',
    ecosystem: (f.ecosystem as Ecosystem) || 'npm',
    cvssScore,
    cvssSeverity,
    cvssVector: f.cvss_vector || undefined,
    epssScore,
    epssPercentile,
    isKev: f.kev_active,
    riskScore,
    riskPriority,
    repository: repoName,
    branch: branchName,
    commitSha,
    manifestPath: isPyPi ? 'requirements.txt / poetry.lock' : 'package-lock.json',
    propagationPath: pathSteps,
    description: f.description || 'No description provided by upstream advisory feeds.',
    remediationAdvice,
    remediationCommand,
    compatibilityImpact: 'Low',
    publishedDate: f.kev_date_added || undefined,
  }
}

export function mapFindingsToExposureRoutes(findings: Finding[]): ExposureRoute[] {
  // Sort findings by priority / risk score descending
  const sorted = [...findings].sort((a, b) => b.riskScore - a.riskScore)

  return sorted.slice(0, 5).map((f) => {
    const cleanDesc = f.description
      .replace(/^#+\s*/gm, '')
      .replace(/[*_`]/g, '')
      .replace(/\s+/g, ' ')
      .trim()
    return {
      id: `route-${f.id}`,
      findingId: f.id,
      cveId: f.cveId,
      repository: f.repository,
      branch: f.branch,
      commitSha: f.commitSha,
      packageName: f.packageName,
      installedVersion: f.installedVersion,
      fixedVersion: f.fixedVersion,
      depth: f.depth,
      cvssScore: f.cvssScore,
      cvssSeverity: f.cvssSeverity,
      isKev: f.isKev,
      riskScore: f.riskScore,
      riskPriority: f.riskPriority,
      summary: cleanDesc.slice(0, 160) + (cleanDesc.length > 160 ? '...' : ''),
      path: f.propagationPath,
      remediationTarget: f.fixedVersion ? `${f.packageName}@${f.fixedVersion}` : 'No fix yet',
      breakingChangesText: f.depth > 1 ? 'Transitive dependency override recommended.' : 'Direct update compatible.',
    }
  })
}

export function mapScanToScopeMetrics(
  scan: ApiScanResponse | null,
  totalScansCount: number = 1
): ScopeMetrics {
  if (!scan) {
    return {
      monitoredRepos: 0,
      resolvedNodes: 0,
      activeFindings: 0,
      activeKevCount: 0,
      distribution: { critical: 0, high: 0, medium: 0, low: 0 },
    }
  }

  const distribution = { critical: 0, high: 0, medium: 0, low: 0 }
  let kevCount = 0

  for (const f of scan.findings) {
    if (f.kev_active) kevCount += 1
    const p = f.priority.toUpperCase()
    if (p === 'CRITICAL') distribution.critical += 1
    else if (p === 'HIGH') distribution.high += 1
    else if (p === 'MEDIUM') distribution.medium += 1
    else distribution.low += 1
  }

  return {
    monitoredRepos: Math.max(1, totalScansCount),
    resolvedNodes: scan.package_count,
    activeFindings: scan.finding_count,
    activeKevCount: kevCount,
    distribution,
  }
}

export function mapScanToMonitoredRepo(scan: ApiScanResponse): MonitoredRepo {
  let kevCount = 0
  let hasBlock = false
  for (const f of scan.findings) {
    if (f.kev_active) kevCount += 1
    if (f.policy_decision === 'BLOCK') hasBlock = true
  }

  let status: 'passed' | 'warning' | 'critical' = 'passed'
  if (hasBlock || kevCount > 0) status = 'critical'
  else if (scan.finding_count > 0) status = 'warning'

  const formattedTime = scan.completed_at
    ? new Date(scan.completed_at).toLocaleDateString()
    : 'Just now'

  return {
    id: scan.scan_id,
    name: scan.repository_name || 'root-repo',
    branch: scan.branch || 'main',
    commitSha: scan.commit_sha ? scan.commit_sha.slice(0, 7) : 'head',
    lastScanTime: formattedTime,
    findingsCount: scan.finding_count,
    kevCount,
    status,
    ecosystem: 'npm',
    dependencyCount: scan.dependency_count,
  }
}

export function mapGraphResponseToNodes(graph: ApiScanGraphResponse): GraphNodeData[] {
  // Compute positions dynamically by depth column, placing vulnerable nodes first
  const depthColumns: Record<number, ApiScanGraphResponse['nodes']> = {}
  for (const node of graph.nodes) {
    const d = node.depth
    depthColumns[d] = depthColumns[d] || []
    depthColumns[d].push(node)
  }

  for (const col of Object.values(depthColumns)) {
    col.sort((a, b) => Number(b.vulnerable) - Number(a.vulnerable))
  }

  const rowSpacing = 122
  const colSpacing = 270
  const maxRowsPerSubcol = 5

  // Calculate visual rows/cols per depth so wide fan-outs (e.g. 10 direct deps) wrap neatly
  const depthCoords: Array<{ d: number; colNodes: ApiScanGraphResponse['nodes']; startX: number; rows: number; subcols: number }> = []
  let cursorX = 24
  const sortedDepths = Object.keys(depthColumns)
    .map((s) => parseInt(s, 10))
    .sort((a, b) => a - b)

  for (const d of sortedDepths) {
    const colNodes = depthColumns[d]
    const subcols = colNodes.length > maxRowsPerSubcol ? Math.ceil(colNodes.length / maxRowsPerSubcol) : 1
    const rows = Math.ceil(colNodes.length / subcols)
    depthCoords.push({ d, colNodes, startX: cursorX, rows, subcols })
    cursorX += subcols * colSpacing
  }

  const maxRows = Math.max(1, ...depthCoords.map((c) => c.rows))
  const totalHeight = maxRows * rowSpacing

  const result: GraphNodeData[] = []

  for (const { colNodes, startX, rows } of depthCoords) {
    const colHeight = rows * rowSpacing
    const startY = 24 + Math.max(0, (totalHeight - colHeight) / 2)

    colNodes.forEach((node, idx) => {
      const subCol = Math.floor(idx / rows)
      const rowIdx = idx % rows
      const x = Math.round(startX + subCol * colSpacing)
      const y = Math.round(startY + rowIdx * rowSpacing)

      result.push({
        id: node.id,
        name: node.name,
        version: node.version,
        depth: node.depth,
        type: node.type as 'root' | 'direct' | 'transitive',
        ecosystem: (node.ecosystem as Ecosystem) || 'npm',
        vulnerable: node.vulnerable,
        cveId: node.cve_id || undefined,
        cvssScore: node.cvss_score || undefined,
        epssScore: node.epss_score || undefined,
        riskScore: node.risk_score || undefined,
        riskPriority: node.risk_priority ? toRiskPriority(node.risk_priority) : undefined,
        isKev: node.is_kev,
        attested: true,
        inActiveTrail: node.in_active_trail,
        x,
        y,
      })
    })
  }

  return result
}

export function mapGraphResponseToEdges(graph: ApiScanGraphResponse): GraphEdgeData[] {
  return graph.edges.map((e) => ({
    id: e.id,
    from: e.from,
    to: e.to,
    isActiveTrail: e.is_active_trail,
  }))
}

export function mapEvidenceOutToSourceRecords(f: ApiFindingOut): EvidenceSourceRecord[] {
  if (!f.evidence_records || f.evidence_records.length === 0) {
    return []
  }

  const sourceMeta: Record<string, { name: string; url: string }> = {
    OSV: {
      name: 'Open Source Vulnerabilities (OSV)',
      url: `https://osv.dev/vulnerability/${f.osv_ids[0] || f.canonical_id}`,
    },
    NVD: {
      name: 'National Vulnerability Database (NVD 2.0)',
      url: `https://nvd.nist.gov/vuln/detail/${f.cve_id || f.canonical_id}`,
    },
    FIRST_EPSS: {
      name: 'FIRST Exploit Prediction Scoring System (EPSS)',
      url: `https://www.first.org/epss/api?cve=${f.cve_id || f.canonical_id}`,
    },
    CISA_KEV: {
      name: 'CISA Known Exploited Vulnerabilities (KEV)',
      url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    },
  }

  return f.evidence_records.map((ev, idx) => {
    const meta = sourceMeta[ev.source] || {
      name: ev.source,
      url: ev.source_url || '#',
    }

    const attrs: Array<{ label: string; value: string; isAccent?: boolean; isMono?: boolean }> = []

    if (ev.source === 'OSV') {
      attrs.push(
        { label: 'Schema Version', value: '1.6.0' },
        { label: 'Target Package', value: f.package_name, isMono: true },
        { label: 'Installed Version', value: f.package_version, isMono: true }
      )
    } else if (ev.source === 'NVD') {
      const cweMatch = f.description?.match(/CWE-\d+/)
      attrs.push(
        { label: 'CVSS v3.1 Score', value: f.cvss_score != null ? String(f.cvss_score) : 'N/A', isAccent: true },
        { label: 'Vector String', value: f.cvss_vector || 'N/A', isMono: true },
        { label: 'Primary Weakness', value: cweMatch ? cweMatch[0] : 'NVD Assigned' }
      )
    } else if (ev.source === 'FIRST_EPSS') {
      attrs.push(
        {
          label: 'Exploit Probability',
          value: f.epss_score != null ? `${(f.epss_score * 100).toFixed(2)}%` : 'N/A',
          isAccent: true,
        },
        {
          label: 'EPSS Percentile',
          value: f.epss_percentile != null ? `${(f.epss_percentile * 100).toFixed(1)}th` : 'N/A',
        }
      )
    } else if (ev.source === 'CISA_KEV') {
      attrs.push(
        {
          label: 'Known Exploited',
          value: f.kev_active ? 'CONFIRMED ACTIVE' : 'Not Listed',
          isAccent: f.kev_active,
        },
        { label: 'Date Added', value: f.kev_date_added || 'N/A' }
      )
    }

    const status = ev.evidence_status === 'Retrieved' ? 'Retrieved' : 'Checked'

    return {
      id: `ev-${ev.source.toLowerCase()}-${idx}`,
      sourceName: meta.name,
      identifier: ev.source_record_id,
      secondaryIdentifier: ev.source === 'NVD' ? f.cve_id || undefined : undefined,
      status,
      date: 'Live Feed',
      metricsSummary: ev.error_state ? `Notice: ${ev.error_state}` : undefined,
      attributes: attrs,
      officialUrl: ev.source_url || meta.url,
      officialUrlText: (ev.source_url || meta.url).replace('https://', ''),
      rawJson: {
        source: ev.source,
        record_id: ev.source_record_id,
        http_status: ev.http_status,
        status: ev.evidence_status,
      },
    }
  })
}
