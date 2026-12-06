import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import DashboardPage from './DashboardPage'
import { ScanContext, type ScanContextValue } from '../context/scanContextDef'
import { DEMO_FINDINGS, DEMO_GRAPH_NODES, DEMO_EXPOSURE_ROUTES, DEMO_SCOPE_METRICS } from '../fixtures/demoData'

const mockContext: ScanContextValue = {
  currentScan: null,
  currentGraph: null,
  scansList: [],
  isLoading: false,
  scanStep: null,
  scanError: null,
  isDemoMode: true,
  backendOffline: false,
  findings: DEMO_FINDINGS,
  exposureRoutes: DEMO_EXPOSURE_ROUTES,
  scopeMetrics: DEMO_SCOPE_METRICS,
  monitoredRepos: [],
  graphNodes: DEMO_GRAPH_NODES,
  graphEdges: [],
  startRepositoryScan: async () => true,
  startLockfileScan: async () => true,
  selectScan: async () => {},
  refreshScans: async () => {},
  setDemoMode: () => {},
  clearError: () => {},
}

describe('DashboardPage', () => {
  it('renders mathematically consistent KPIs and omits debug tabs', () => {
    render(
      <MemoryRouter>
        <ScanContext.Provider value={mockContext}>
          <DashboardPage />
        </ScanContext.Provider>
      </MemoryRouter>
    )

    expect(screen.getByText('Security Overview')).toBeInTheDocument()
    expect(screen.getByText('Total Packages')).toBeInTheDocument()
    expect(screen.getByText('11')).toBeInTheDocument()
    expect(screen.getByText(/1 direct, 3 transitive/i)).toBeInTheDocument()
    expect(screen.getByText('Fix Readiness')).toBeInTheDocument()

    // Ensure developer debug tabs stay removed
    expect(screen.queryByText('Skeleton View')).not.toBeInTheDocument()
    expect(screen.queryByText('Empty State')).not.toBeInTheDocument()
  })

  it('shows all zero metrics and empty state for a new user with no scans', () => {
    const emptyContext: ScanContextValue = {
      ...mockContext,
      isDemoMode: false,
      currentScan: null,
      findings: [],
      exposureRoutes: [],
      graphNodes: [],
      scopeMetrics: {
        monitoredRepos: 0,
        resolvedNodes: 0,
        activeFindings: 0,
        activeKevCount: 0,
        distribution: { critical: 0, high: 0, medium: 0, low: 0 },
      },
    }

    render(
      <MemoryRouter>
        <ScanContext.Provider value={emptyContext}>
          <DashboardPage />
        </ScanContext.Provider>
      </MemoryRouter>
    )

    expect(screen.getByText('No Scans Yet')).toBeInTheDocument()
    expect(screen.getByText('0 dependencies')).toBeInTheDocument()
    expect(screen.getByText('(0 direct, 0 transitive)')).toBeInTheDocument()
    expect(screen.getByText('No vulnerabilities')).toBeInTheDocument()
  })
})
