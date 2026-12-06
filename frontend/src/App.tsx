import { lazy, Suspense } from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import AppShell from './components/layout/AppShell'
import ProtectedRoute from './components/auth/ProtectedRoute'

const OAuthCallbackPage = lazy(() => import('./pages/OAuthCallbackPage'))
const PrivacyPage = lazy(() => import('./pages/PrivacyPage'))

const AuthPage = lazy(() => import('./pages/AuthPage'))
const DashboardPage = lazy(() => import('./pages/DashboardPage'))
const LedgerPage = lazy(() => import('./pages/LedgerPage'))
const DossierPage = lazy(() => import('./pages/DossierPage'))
const GraphPage = lazy(() => import('./pages/GraphPage'))
const RemediationPage = lazy(() => import('./pages/RemediationPage'))
const ScansPage = lazy(() => import('./pages/ScansPage'))

function PageFallback() {
  return (
    <div className="flex items-center justify-center min-h-[50vh]">
      <div className="w-7 h-7 rounded-full border-2 border-blue-600 border-t-transparent animate-spin" />
    </div>
  )
}

export default function App() {
  return (
    <Suspense fallback={<PageFallback />}>
      <Routes>
        {/* Authentication & public pages — no shell */}
        <Route path="/login" element={<AuthPage />} />
        <Route path="/oauth/callback" element={<OAuthCallbackPage />} />
        <Route path="/privacy" element={<PrivacyPage />} />

        {/* Protected workspace shell routes */}
        <Route element={<ProtectedRoute />}>
          <Route element={<AppShell />}>
            <Route path="/" element={<Navigate to="/overview" replace />} />
            <Route path="/overview" element={<DashboardPage />} />
            <Route path="/findings" element={<LedgerPage />} />
            <Route path="/findings/:id" element={<DossierPage />} />
            <Route path="/graph" element={<GraphPage />} />
            <Route path="/remediation" element={<RemediationPage />} />
            <Route path="/scans" element={<ScansPage />} />
          </Route>
        </Route>

        {/* Fallback */}
        <Route path="*" element={<Navigate to="/overview" replace />} />
      </Routes>
    </Suspense>
  )
}
