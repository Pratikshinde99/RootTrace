import { NavLink } from 'react-router-dom'
import {
  LayoutDashboard,
  ShieldAlert,
  GitBranch,
  Sparkles,
  History,
  CheckCircle2,
} from 'lucide-react'
import { useScan } from '../../context/useScan'

interface NavItemProps {
  to: string
  label: string
  icon: React.ComponentType<{ className?: string }>
  badge?: string
}

function NavItem({ to, label, icon: IconComponent, badge }: NavItemProps) {
  return (
    <NavLink
      to={to}
      className={({ isActive }) =>
        `mx-3 px-3 py-2.5 rounded-lg text-[13.5px] font-medium transition-colors flex items-center justify-between ${
          isActive
            ? 'bg-blue-50 text-blue-700 font-semibold'
            : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
        }`
      }
    >
      <span className="flex items-center gap-2.5">
        <IconComponent className="w-4 h-4 shrink-0" />
        <span>{label}</span>
      </span>
      {badge !== undefined && (
        <span className="font-mono text-[11px] px-2 py-0.5 rounded-full bg-slate-100 text-slate-700 font-semibold border border-slate-200">
          {badge}
        </span>
      )}
    </NavLink>
  )
}

export default function Sidebar() {
  const { findings, scansList, currentScan, isDemoMode, scopeMetrics } = useScan()

  const usingSampleFallback = isDemoMode
  const findingsBadge = String(findings.length)
  const scansBadge = scansList.length > 0 ? String(scansList.length) : undefined
  const activeRepo = currentScan?.repository_name || (usingSampleFallback ? 'payment-api' : 'No active scan')
  const kevCount = scopeMetrics.activeKevCount

  return (
    <aside className="fixed left-0 top-0 h-full w-[230px] bg-white z-50 hidden md:flex flex-col justify-between py-5 border-r border-slate-200">
      {/* Upper: Brand + Complete Working Workspace Navigation */}
      <div className="flex flex-col gap-7">
        {/* Brand Logo */}
        <div className="px-5 flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-blue-600 flex items-center justify-center text-white font-bold text-sm shadow-xs">
            R
          </div>
          <div className="flex flex-col">
            <span className="text-[17px] leading-tight font-bold text-slate-900 tracking-tight">
              RootTrace
            </span>
            <span className="text-[11px] text-slate-500 font-medium">
              Supply Chain Security
            </span>
          </div>
        </div>

        {/* Workspace Navigation — All Core Capabilities */}
        <div className="flex flex-col gap-1">
          <div className="px-6 mb-1.5">
            <span className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
              Workspace
            </span>
          </div>
          <nav className="flex flex-col gap-1" aria-label="Primary Navigation">
            <NavItem to="/overview" label="Overview" icon={LayoutDashboard} />
            <NavItem
              to="/findings"
              label="Vulnerabilities"
              icon={ShieldAlert}
              badge={findingsBadge}
            />
            <NavItem to="/graph" label="Dependency Graph" icon={GitBranch} />
            <NavItem to="/remediation" label="AI Remediation" icon={Sparkles} />
            <NavItem
              to="/scans"
              label="Scans & Policy"
              icon={History}
              badge={scansBadge}
            />
          </nav>
        </div>
      </div>

      {/* Lower: Current Scan Status */}
      <div className="px-4">
        <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 flex flex-col gap-2">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Active Project
            </span>
            <span
              className={`w-2 h-2 rounded-full ${
                kevCount > 0 ? 'bg-red-600' : 'bg-emerald-500'
              }`}
            />
          </div>
          <span
            className="font-mono text-xs font-semibold text-slate-900 truncate"
            title={activeRepo}
          >
            {activeRepo}
          </span>
          <div className="flex items-center gap-1.5 text-[11px] text-slate-600">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
            <span>
              {usingSampleFallback
                ? 'Sample project loaded'
                : currentScan
                ? 'Live scan database'
                : 'No scans yet'}
            </span>
          </div>
        </div>
      </div>
    </aside>
  )
}
