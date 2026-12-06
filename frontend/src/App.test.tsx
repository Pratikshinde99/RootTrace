import { describe, it, expect } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import App from './App'
import { AuthContext, type AuthContextValue } from './context/authContextDef'
import { ScanContext, type ScanContextValue } from './context/scanContextDef'
import {
  DEMO_FINDINGS,
  DEMO_EXPOSURE_ROUTES,
  DEMO_SCOPE_METRICS,
  DEMO_GRAPH_NODES,
  DEMO_GRAPH_EDGES,
} from './fixtures/demoData'

const baseContext: ScanContextValue = {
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
  graphEdges: DEMO_GRAPH_EDGES,
  startRepositoryScan: async () => true,
  startLockfileScan: async () => true,
  selectScan: async () => {},
  refreshScans: async () => {},
  setDemoMode: () => {},
  clearError: () => {},
}

const authenticatedAuthContext: AuthContextValue = {
  user: {
    id: 1,
    email: 'pratik@roottrace.dev',
    full_name: 'Pratik',
    auth_provider: 'google',
    avatar_url: null,
    created_at: '2026-12-06T00:00:00Z',
  },
  token: 'test-jwt-token',
  isAuthenticated: true,
  isInitializing: false,
  providers: { google: true, github: true },
  loginLocal: async () => {},
  registerLocal: async () => {},
  completeOAuthToken: async () => {},
  logout: () => {},
  startGoogleOAuth: () => {},
  startGitHubOAuth: () => {},
}

const unauthenticatedAuthContext: AuthContextValue = {
  ...authenticatedAuthContext,
  user: null,
  token: null,
  isAuthenticated: false,
}

function renderRoute(
  initialEntry: string,
  authCtx: AuthContextValue = authenticatedAuthContext
) {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <AuthContext.Provider value={authCtx}>
        <ScanContext.Provider value={baseContext}>
          <App />
        </ScanContext.Provider>
      </AuthContext.Provider>
    </MemoryRouter>
  )
}

describe('RootTrace Workspace Routes (E2E Smoke)', () => {
  it('renders /overview with Workspace nav and New Scan button', async () => {
    renderRoute('/overview')
    await waitFor(
      () => {
        expect(screen.getByRole('heading', { name: 'Security Overview' })).toBeInTheDocument()
      },
      { timeout: 5000 }
    )
    expect(screen.getByRole('button', { name: /new scan/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /ai remediation/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /scans & policy/i })).toBeInTheDocument()
  })

  it('renders /findings table and Dossier links', async () => {
    renderRoute('/findings')
    await waitFor(
      () => {
        expect(screen.getByRole('heading', { name: 'Vulnerabilities' })).toBeInTheDocument()
      },
      { timeout: 5000 }
    )
    expect(screen.getByText('CVE-2021-23337')).toBeInTheDocument()
  })

  it('renders /graph visual canvas and inspector', async () => {
    renderRoute('/graph')
    await waitFor(
      () => {
        expect(screen.getByRole('heading', { name: 'Dependency Graph' })).toBeInTheDocument()
      },
      { timeout: 5000 }
    )
    expect(screen.getByText(/12 packages mapped/i)).toBeInTheDocument()
  })

  it('renders /remediation workbench', async () => {
    renderRoute('/remediation')
    await waitFor(
      () => {
        expect(screen.getByRole('heading', { level: 1, name: /ai remediation/i })).toBeInTheDocument()
      },
      { timeout: 5000 }
    )
    expect(screen.getByText('Recommended Fix')).toBeInTheDocument()
  })

  it('renders /scans policy gates and scan history', async () => {
    renderRoute('/scans')
    await waitFor(
      () => {
        expect(screen.getByRole('heading', { name: /scans & policy gates/i })).toBeInTheDocument()
      },
      { timeout: 5000 }
    )
    expect(screen.getByText(/saved scan history/i)).toBeInTheDocument()
  })

  it('renders /findings/:id dossier with trace rail and risk breakdown', async () => {
    renderRoute('/findings/cve-2021-23337')
    await waitFor(
      () => {
        expect(screen.getByText('How It Enters Your Project')).toBeInTheDocument()
      },
      { timeout: 5000 }
    )
    expect(screen.getByText('Risk Score Breakdown')).toBeInTheDocument()
    expect(screen.getByText('Verified Advisory Sources')).toBeInTheDocument()
  })

  it('redirects unauthenticated visitors to /login with Google & GitHub OAuth sign-in and sign-up options', async () => {
    renderRoute('/overview', unauthenticatedAuthContext)
    await waitFor(
      () => {
        expect(screen.getByRole('heading', { name: /sign in to roottrace/i })).toBeInTheDocument()
      },
      { timeout: 5000 }
    )
    expect(screen.getByRole('button', { name: /sign in with google/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /sign in with github/i })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('tab', { name: /create account/i }))
    await waitFor(
      () => {
        expect(screen.getByRole('heading', { name: /create your roottrace account/i })).toBeInTheDocument()
      },
      { timeout: 5000 }
    )
    expect(screen.getByRole('button', { name: /sign up with google/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /sign up with github/i })).toBeInTheDocument()
    expect(screen.getByLabelText(/full name/i)).toBeInTheDocument()
  })

  it('shows authenticated user profile and sign-out button in workspace header', async () => {
    renderRoute('/overview', authenticatedAuthContext)
    await waitFor(
      () => {
        expect(screen.getByText('Pratik')).toBeInTheDocument()
      },
      { timeout: 5000 }
    )
    expect(screen.getByRole('button', { name: /sign out/i })).toBeInTheDocument()
  })
})
