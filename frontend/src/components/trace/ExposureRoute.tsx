import React from 'react'
import { useNavigate } from 'react-router-dom'
import { ArrowRight, ChevronRight } from 'lucide-react'
import type { ExposureRoute as ExposureRouteType } from '../../types'
import PriorityBadge from '../badges/PriorityBadge'
import DepthBadge from '../badges/DepthBadge'
import ThreatSignalBadge from '../badges/ThreatSignalBadge'

interface ExposureRouteProps {
  route: ExposureRouteType
}

export const ExposureRoute: React.FC<ExposureRouteProps> = ({ route }) => {
  const navigate = useNavigate()
  const isCritical = route.riskPriority === 'Critical' || route.isKev

  const handleInspect = () => {
    navigate(`/findings/${route.findingId}`)
  }

  return (
    <article
      onClick={handleInspect}
      className={`bg-white rounded-xl p-4 sm:p-5 shadow-xs border transition-all cursor-pointer hover:shadow-sm ${
        isCritical
          ? 'border-slate-200 border-l-4 border-l-red-600 hover:border-slate-300'
          : 'border-slate-200 hover:border-slate-300'
      }`}
    >
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        {/* Left: Vulnerability Summary + Clean Dependency Path */}
        <div className="flex flex-col gap-2.5 min-w-0 flex-1">
          {/* Top badges row */}
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-sm font-bold text-slate-900">
              {route.cveId}
            </span>
            <PriorityBadge
              score={route.riskScore}
              isKev={route.isKev}
              priority={route.riskPriority}
            />
            <DepthBadge
              depth={route.depth}
              type={route.depth <= 1 ? 'Direct' : 'Transitive'}
            />
            {route.isKev && <ThreatSignalBadge active compact />}
          </div>

          {/* Plain title */}
          <p className="text-sm text-slate-700 font-medium line-clamp-1" title={route.summary}>
            {route.summary}
          </p>

          {/* Clean horizontal path breadcrumb */}
          <div className="flex items-center gap-1.5 flex-wrap text-xs font-mono">
            <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200">
              {route.repository}
            </span>
            {route.depth >= 2 && route.path[1] && (
              <>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200">
                  {route.path[1].name}@{route.path[1].version}
                </span>
              </>
            )}
            <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <span className="px-2 py-0.5 rounded bg-red-50 text-red-700 border border-red-200 font-semibold">
              {route.packageName}@{route.installedVersion}
            </span>
          </div>
        </div>

        {/* Right: Fix target + Action */}
        <div className="flex items-center justify-between lg:justify-end gap-4 pt-3 lg:pt-0 border-t lg:border-t-0 border-slate-100 shrink-0">
          <div className="flex flex-col lg:items-end">
            <span className="text-[11px] font-medium text-slate-500">Recommended Fix</span>
            {route.fixedVersion && route.fixedVersion !== 'None known' ? (
              <span className="font-mono text-xs font-semibold text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded mt-0.5">
                {route.remediationTarget}
              </span>
            ) : (
              <span className="font-mono text-xs font-medium text-slate-500 bg-slate-100 border border-slate-200 px-2 py-0.5 rounded mt-0.5">
                No fix yet
              </span>
            )}
          </div>

          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation()
              handleInspect()
            }}
            className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-slate-900 text-white hover:bg-slate-800 transition-colors flex items-center gap-1 cursor-pointer"
          >
            <span>Details</span>
            <ChevronRight className="w-4 h-4" />
          </button>
        </div>
      </div>
    </article>
  )
}

export default ExposureRoute
