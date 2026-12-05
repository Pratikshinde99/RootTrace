import { NavLink } from 'react-router-dom'
import { LayoutDashboard, ShieldAlert, GitBranch, Sparkles, History } from 'lucide-react'

export default function MobileTabNav() {
  const tabs = [
    { to: '/overview', label: 'Overview', icon: LayoutDashboard },
    { to: '/findings', label: 'Findings', icon: ShieldAlert },
    { to: '/graph', label: 'Graph', icon: GitBranch },
    { to: '/remediation', label: 'AI Fix', icon: Sparkles },
    { to: '/scans', label: 'Scans', icon: History },
  ]

  return (
    <nav
      aria-label="Mobile Navigation"
      className="md:hidden fixed bottom-0 left-0 right-0 z-50 bg-white/95 backdrop-blur-md border-t border-slate-200 pb-[env(safe-area-inset-bottom,0px)]"
    >
      <div className="h-16 px-2 flex items-center justify-around">
        {tabs.map((tab) => {
          const IconComponent = tab.icon
          return (
            <NavLink
              key={tab.label}
              to={tab.to}
              className={({ isActive }) =>
                `flex flex-col items-center justify-center min-w-[56px] h-11 rounded-lg transition-colors ${
                  isActive
                    ? 'text-blue-600 font-semibold'
                    : 'text-slate-500 hover:text-slate-900'
                }`
              }
            >
              <IconComponent className="w-5 h-5" />
              <span className="text-[10px] mt-0.5">{tab.label}</span>
            </NavLink>
          )
        })}
      </div>
    </nav>
  )
}
