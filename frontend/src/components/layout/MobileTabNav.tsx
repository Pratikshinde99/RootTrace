import { NavLink } from 'react-router-dom'
import { LayoutDashboard, FileSearch, Network, ShieldCheck, Sliders } from 'lucide-react'

export default function MobileTabNav() {
  const tabs = [
    { to: '/overview', label: 'Overview', icon: LayoutDashboard },
    { to: '/findings', label: 'Findings', icon: FileSearch },
    { to: '/graph', label: 'Graph', icon: Network },
    { to: '#', label: 'Gates', icon: ShieldCheck },
    { to: '#', label: 'Settings', icon: Sliders },
  ]

  return (
    <nav
      aria-label="Mobile Navigation"
      className="md:hidden fixed bottom-0 left-0 right-0 z-50 bg-surface/95 backdrop-blur-xl border-t border-surface-container-high/60 shadow-[0_-2px_12px_rgba(0,0,0,0.04)] pb-[env(safe-area-inset-bottom,0px)]"
    >
      <div className="h-16 px-2 flex items-center justify-around">
        {tabs.map((tab) => {
          const Icon = tab.icon
          const isPlaceholder = tab.to === '#'

          if (isPlaceholder) {
            return (
              <span
                key={tab.label}
                className="flex flex-col items-center justify-center min-w-[56px] h-11 text-on-surface-variant/60 cursor-default"
              >
                <Icon className="w-5 h-5" />
                <span className="font-[var(--font-family-mono)] text-[10px] mt-0.5 tracking-tight">
                  {tab.label}
                </span>
              </span>
            )
          }

          return (
            <NavLink
              key={tab.label}
              to={tab.to}
              className={({ isActive }) =>
                `flex flex-col items-center justify-center min-w-[56px] h-11 transition-colors ${
                  isActive
                    ? 'text-primary font-semibold'
                    : 'text-on-surface-variant hover:text-on-surface'
                }`
              }
            >
              <Icon className="w-5 h-5" />
              <span className="font-[var(--font-family-mono)] text-[10px] mt-0.5 tracking-tight">
                {tab.label}
              </span>
            </NavLink>
          )
        })}
      </div>
    </nav>
  )
}
