import React from 'react'
import { useNavigate } from 'react-router-dom'
import type { ExposureRoute as ExposureRouteType } from '../../types'
import Icon from '../common/Icon'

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
      className={`bg-surface-container-lowest rounded-lg p-space-md shadow-sm hover:shadow-md border transition-all duration-200 cursor-pointer relative overflow-hidden ${
        isCritical
          ? 'border-primary/30 hover:border-primary'
          : 'border-surface-container-high/60 hover:border-surface-dim'
      }`}
    >
      {isCritical && <div className="absolute left-0 top-0 bottom-0 w-1 bg-primary" />}

      {/* Desktop View */}
      <div className="hidden md:flex flex-col xl:flex-row xl:items-center justify-between gap-space-md pl-1">
        {/* Route Chain Stream */}
        <div className="flex-1 overflow-x-auto pb-2 xl:pb-0">
          <div className="min-w-[980px] flex items-center gap-2 relative">
            {/* Origin */}
            <div className="flex flex-col gap-1 bg-surface-container-low px-3 py-2 rounded shrink-0 border border-surface-container-high/40 min-w-[150px]">
              <span className="font-label-sm text-[10px] uppercase text-secondary">Root Origin</span>
              <span className="font-code-inline text-body-sm font-semibold text-on-surface truncate">
                {route.repository}
              </span>
              <span className="font-code-inline text-[11px] text-secondary truncate">
                {route.branch}
              </span>
            </div>

            <div className="flex items-center px-1 text-primary shrink-0 select-none" aria-hidden="true">
              <span className="font-code-inline text-xs font-bold">────→</span>
            </div>

            {/* Direct Manifest */}
            <div className="flex flex-col gap-1 bg-surface-container-low px-3 py-2 rounded shrink-0 border border-surface-container-high/40 min-w-[150px]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-label-sm text-[10px] uppercase text-secondary font-medium">
                  Manifest ({route.depth === 1 ? 'd=1' : 'd=1'})
                </span>
                <span className="font-code-inline text-[10px] px-1 rounded bg-surface-container text-secondary font-medium">
                  Direct
                </span>
              </div>
              <span className="font-code-inline text-body-sm text-on-surface font-semibold truncate">
                {route.path[1]?.name || route.packageName}
              </span>
              <span className="font-code-inline text-[11px] text-secondary">
                {route.path[1]?.version || route.installedVersion}
              </span>
            </div>

            {/* Transitive step if depth >= 2 */}
            {route.depth >= 2 && (
              <>
                <div className="flex items-center px-1 text-secondary shrink-0 select-none" aria-hidden="true">
                  <span className="font-code-inline text-xs">────→</span>
                </div>
                <div className="flex flex-col gap-1 bg-surface-container-low px-3 py-2 rounded shrink-0 border border-surface-container-high/40 min-w-[150px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-label-sm text-[10px] uppercase text-primary font-semibold">
                      Manifest (d={route.depth})
                    </span>
                    <span className="font-code-inline text-[10px] px-1 rounded bg-primary/10 text-primary font-medium">
                      Transitive
                    </span>
                  </div>
                  <span className="font-code-inline text-body-sm text-on-surface font-semibold truncate">
                    {route.packageName}
                  </span>
                  <span className="font-code-inline text-[11px] text-secondary">
                    {route.installedVersion}
                  </span>
                </div>
              </>
            )}

            <div className="flex items-center px-1 text-primary shrink-0 select-none" aria-hidden="true">
              <span className="font-code-inline text-xs font-bold">────→</span>
            </div>

            {/* CVE Finding Card - Guaranteed NOT clipped */}
            <div className="flex flex-col gap-1 bg-surface-container px-3.5 py-2 rounded shrink-0 min-w-[280px] max-w-[340px] border border-surface-container-high/60">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="font-label-sm text-[11px] uppercase text-on-surface font-semibold whitespace-nowrap">
                  {route.cveId}
                </span>
                <span
                  className={`font-code-inline text-[10px] px-1.5 py-0.5 rounded font-bold whitespace-nowrap ${
                    isCritical
                      ? 'bg-primary text-on-primary'
                      : 'bg-tertiary-container text-on-tertiary'
                  }`}
                >
                  [CVSS {route.cvssScore.toFixed(1)}]
                </span>
                {route.isKev && (
                  <span className="font-code-inline text-[10px] px-1.5 py-0.5 rounded bg-on-surface text-surface-container-lowest font-medium tracking-wide whitespace-nowrap">
                    KEV ACTIVE
                  </span>
                )}
              </div>
              <span className="font-body-sm text-body-sm text-on-surface font-medium line-clamp-1" title={route.summary}>
                {route.summary}
              </span>
              <span className="font-code-inline text-[11px] text-primary font-medium">
                RootTrace Risk Priority: R={route.riskScore.toFixed(4)} ({route.riskPriority})
              </span>
            </div>

            <div className="flex items-center px-1 text-primary shrink-0 select-none" aria-hidden="true">
              <span className="font-code-inline text-xs font-bold">────→</span>
            </div>

            {/* Remediate Target */}
            <div className="flex flex-col gap-1 bg-surface-container-low px-3 py-2 rounded shrink-0 border border-surface-container-high/40 min-w-[150px]">
              <span className="font-label-sm text-[10px] uppercase text-on-surface font-semibold">
                Remediate Target
              </span>
              <span className="font-code-inline text-body-sm font-bold text-on-surface truncate">
                {route.remediationTarget}
              </span>
              <span className="font-label-sm text-[11px] text-secondary truncate">
                {route.breakingChangesText}
              </span>
            </div>
          </div>
        </div>

        {/* Action Button */}
        <div className="shrink-0 flex items-center justify-end xl:pl-4">
          <button
            onClick={(e) => {
              e.stopPropagation()
              handleInspect()
            }}
            className={`px-space-md py-2 font-label-lg text-label-lg rounded transition-colors flex items-center gap-1 shadow-sm active:scale-[0.98] ${
              isCritical
                ? 'bg-primary text-on-primary hover:bg-primary-hover'
                : 'bg-surface-container hover:bg-surface-container-high text-on-surface border border-surface-container-high/60'
            }`}
          >
            <span>Inspect Dossier</span>
            <Icon name="chevron_right" size={16} aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Mobile Stack View (<768px) */}
      <div className="md:hidden flex flex-col gap-3">
        <div className="flex items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className="font-label-sm text-label-sm font-semibold text-on-surface bg-surface-container-high px-1.5 py-0.5 rounded">
                {route.repository}
              </span>
              <span className="font-label-sm text-label-sm text-secondary">
                branch: <code className="font-code-inline text-on-surface">{route.branch}</code>
              </span>
            </div>
            <span
              className={`font-label-sm text-label-sm font-medium mt-1 inline-block ${
                isCritical ? 'text-error' : 'text-secondary'
              }`}
            >
              {isCritical ? 'High Severity Causal Vector' : 'Deep Graph Transitive Exposure'}
            </span>
          </div>

          <div
            className={`px-2 py-1 rounded flex flex-col items-end shrink-0 ${
              isCritical ? 'bg-error-container/40 text-error' : 'bg-surface-container-high text-secondary'
            }`}
          >
            <span className="font-code-inline text-xs font-semibold">
              R(d,v): {route.riskScore.toFixed(4)}
            </span>
            <span className="font-label-sm text-[10px] uppercase font-bold">
              {route.riskPriority}
            </span>
          </div>
        </div>

        {/* Mobile Vertical Stepper */}
        <div className="relative pl-6 flex flex-col gap-3 my-1">
          <div className="absolute left-[7px] top-2 bottom-2 w-[1.5px] bg-[#D3CEBE]" aria-hidden="true" />

          {/* Root node */}
          <div className="relative flex items-start gap-2">
            <div className="absolute -left-6 top-1 w-3.5 h-3.5 rounded-full bg-surface-container-lowest shadow-sm flex items-center justify-center">
              <div className="w-2 h-2 rounded-full bg-on-surface" />
            </div>
            <div className="flex flex-col">
              <span className="font-label-sm text-[10px] text-secondary uppercase">Root Origin</span>
              <span className="font-body-sm text-body-sm text-on-surface font-medium">
                {route.repository}
              </span>
            </div>
          </div>

          {/* Intermediate direct */}
          <div className="relative flex items-start gap-2">
            <div className="absolute -left-6 top-1 w-3.5 h-3.5 rounded-full bg-surface-container-lowest shadow-sm flex items-center justify-center">
              <div className="w-2 h-2 rounded-full bg-primary" />
            </div>
            <div className="flex flex-col">
              <span className="font-label-sm text-[10px] text-secondary uppercase">
                Direct Manifest (d=1)
              </span>
              <span className="font-code-inline text-body-sm text-on-surface font-medium">
                {route.path[1]?.name || route.packageName}
              </span>
            </div>
          </div>

          {/* Vulnerable finding */}
          <div className="relative flex items-start gap-2">
            <div className="absolute -left-6 top-1 w-3.5 h-3.5 rounded-full bg-surface-container-lowest shadow-sm flex items-center justify-center">
              <div className="w-2.5 h-2.5 rounded-full bg-primary animate-pulse" />
            </div>
            <div className="flex flex-col w-full p-2 rounded bg-surface-container-low border border-surface-container-high/40">
              <div className="flex items-center justify-between flex-wrap gap-1">
                <span className="font-code-inline text-code-inline font-semibold text-primary">
                  {route.cveId}
                </span>
                <div className="flex items-center gap-1">
                  <span className="px-1.5 py-0.5 rounded bg-surface-container font-label-sm text-xs font-semibold text-on-surface">
                    CVSS {route.cvssScore.toFixed(1)}
                  </span>
                  {route.isKev && (
                    <span className="px-1.5 py-0.5 rounded bg-inverse-surface text-inverse-on-surface font-label-sm text-[10px] uppercase font-bold">
                      KEV
                    </span>
                  )}
                </div>
              </div>
              <span className="font-body-sm text-xs text-on-surface-variant mt-1">
                {route.summary}
              </span>
            </div>
          </div>
        </div>

        <button
          onClick={(e) => {
            e.stopPropagation()
            handleInspect()
          }}
          className="w-full h-10 rounded bg-surface-container text-on-surface font-label-sm text-label-sm font-semibold flex items-center justify-center gap-1 hover:bg-surface-container-high transition-colors active:scale-[0.99]"
        >
          <span>Inspect Dossier</span>
          <Icon name="chevron_right" size={16} aria-hidden="true" />
        </button>
      </div>
    </article>
  )
}
export default ExposureRoute
