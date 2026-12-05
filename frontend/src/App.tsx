import { Routes, Route, Navigate } from 'react-router-dom'
import AuthPage from './pages/AuthPage'
import DashboardPage from './pages/DashboardPage'
import LedgerPage from './pages/LedgerPage'
import DossierPage from './pages/DossierPage'
import GraphPage from './pages/GraphPage'
import AppShell from './components/layout/AppShell'

export default function App() {
  return (
    <Routes>
      {/* Authentication — no shell */}
      <Route path="/login" element={<AuthPage />} />

      {/* Authenticated shell routes */}
      <Route element={<AppShell />}>
        <Route path="/" element={<Navigate to="/overview" replace />} />
        <Route path="/overview" element={<DashboardPage />} />
        <Route path="/findings" element={<LedgerPage />} />
        <Route path="/findings/:id" element={<DossierPage />} />
        <Route path="/graph" element={<GraphPage />} />
      </Route>

      {/* Fallback */}
      <Route path="*" element={<Navigate to="/login" replace />} />
    </Routes>
  )
}
