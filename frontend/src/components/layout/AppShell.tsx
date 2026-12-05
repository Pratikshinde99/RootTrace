import { Outlet } from 'react-router-dom'
import Sidebar from './Sidebar'
import Header from './Header'
import MobileTabNav from './MobileTabNav'

export default function AppShell() {
  return (
    <div className="min-h-screen bg-background">
      {/* Desktop sidebar — hidden on mobile */}
      <Sidebar />

      {/* Main content area offset by sidebar */}
      <div className="md:pl-[230px]">
        <Header />

        <main className="w-full pt-14 px-4 sm:px-6 lg:px-8 min-h-screen">
          <Outlet />
        </main>
      </div>

      {/* Mobile bottom nav — visible only on mobile */}
      <MobileTabNav />
    </div>
  )
}
