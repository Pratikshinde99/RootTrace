import React, { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import type { Finding } from '../../types'
import Icon from '../common/Icon'

interface EvidenceLensProps {
  finding: Finding
  onClose: () => void
}

export const EvidenceLens: React.FC<EvidenceLensProps> = ({ finding, onClose }) => {
  const navigate = useNavigate()
  const lensRef = useRef<HTMLDivElement>(null)
  const [copied, setCopied] = useState(false)

  // Escape key closes lens
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        onClose()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [onClose])

  // Focus management on mount
  useEffect(() => {
    lensRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  }, [])

  const handleCopyOverride = (e: React.MouseEvent) => {
    e.stopPropagation()
    const overrideCmd = `npm override: "${finding.packageName}": "^${finding.fixedVersion}"`
    navigator.clipboard.writeText(overrideCmd)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  const handleOpenDossier = (e: React.MouseEvent) => {
    e.stopPropagation()
    navigate(`/findings/${finding.id}`)
  }

  return (
    <div
      ref={lensRef}
      role="region"
      aria-label={`Evidence Lens for ${finding.cveId}`}
      tabIndex={-1}
      className="relative mx-space-md mb-space-md bg-surface-container-lowest rounded-xl shadow-md p-space-md flex flex-col gap-space-md transition-all border border-primary/20 focus:outline-none"
    >
      {/* Visual connector pipe from row */}
      <div
        className="absolute -top-3 left-[17px] w-[2px] h-3 bg-primary"
        aria-hidden="true"
      />

      {/* Header bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-space-sm pb-space-sm border-b border-surface-container">
        <div className="flex items-center gap-space-sm flex-wrap">
          <div className="w-2.5 h-2.5 rounded-full bg-primary shrink-0" aria-hidden="true" />
          <h2 className="font-headline-md text-headline-md text-on-surface font-semibold">
            Evidence Lens &amp; Provenance Trace for {finding.cveId}
          </h2>
          <span className="font-code-inline text-xs px-2 py-0.5 rounded bg-surface-container text-[#44403C] font-medium whitespace-nowrap">
            ID: r-{finding.id}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface-container-low font-label-sm text-xs text-on-surface whitespace-nowrap">
            <Icon name="verified" size={14} className="text-primary" aria-hidden="true" />{' '}
            NVD Retrieved
          </span>
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface-container-low font-label-sm text-xs text-on-surface whitespace-nowrap">
            <Icon name="cloud_done" size={14} className="text-[#55534E]" aria-hidden="true" />{' '}
            OSV Retrieved
          </span>
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface-container-low font-label-sm text-xs text-on-surface whitespace-nowrap">
            <Icon name="bookmark" size={14} className="text-[#55534E]" aria-hidden="true" />{' '}
            GHSA Retrieved
          </span>
          <span className="inline-flex items-center px-2 py-0.5 rounded bg-surface-container text-primary font-code-inline text-xs font-semibold whitespace-nowrap">
            EPSS {(finding.epssScore * 100).toFixed(1)}%
          </span>
          <span className="inline-flex items-center px-2 py-0.5 rounded bg-surface-container text-[#55534E] font-code-inline text-xs whitespace-nowrap">
            KEV: {finding.isKev ? 'Active' : 'Not Listed'}
          </span>
          <button
            onClick={onClose}
            className="p-1 rounded hover:bg-surface-container text-secondary hover:text-on-surface transition-colors ml-2 focus-visible:ring-2 focus-visible:ring-primary outline-none"
            aria-label="Close Evidence Lens"
            title="Close Lens (Esc)"
          >
            <Icon name="close" size={18} aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Dependency Path Lineage */}
      <div className="flex flex-col gap-space-xs">
        <span className="font-label-sm text-xs uppercase tracking-wider text-[#55534E] font-medium whitespace-nowrap">
          Dependency Path Lineage
        </span>
        <div className="flex flex-col md:flex-row md:items-center gap-3 p-3 rounded-lg bg-surface-container-low relative border border-surface-container-high/40 overflow-x-auto">
          {finding.propagationPath.map((node, i) => {
            const isLast = i === finding.propagationPath.length - 1
            const isRoot = i === 0

            return (
              <React.Fragment key={i}>
                <div
                  className={`flex items-center gap-2 p-1.5 rounded shrink-0 ${
                    isLast ? 'bg-error-container/40 border border-primary/20' : ''
                  }`}
                >
                  <div
                    className={`w-7 h-7 rounded flex items-center justify-center ${
                      isLast
                        ? 'bg-primary text-on-primary'
                        : 'bg-surface-container-highest text-[#55534E]'
                    }`}
                  >
                    <Icon
                      name={isRoot ? 'folder' : isLast ? 'bug_report' : 'device_hub'}
                      size={16}
                      aria-hidden="true"
                    />
                  </div>
                  <div className="flex flex-col min-w-0">
                    <span
                      className={`font-code-inline text-xs font-bold whitespace-nowrap ${
                        isLast ? 'text-primary' : 'text-on-surface'
                      }`}
                    >
                      {node.name}
                      {node.version && ` (${node.version})`}
                    </span>
                    <span className="font-label-sm text-xs text-[#55534E] whitespace-nowrap">
                      {node.label}
                    </span>
                  </div>
                </div>

                {!isLast && (
                  <div className="hidden md:flex flex-1 items-center px-2 min-w-[32px]" aria-hidden="true">
                    <div className="h-[1.5px] w-full bg-primary relative">
                      <span className="absolute right-0 -top-1 w-2 h-2 rounded-full bg-primary" />
                    </div>
                  </div>
                )}
              </React.Fragment>
            )
          })}
        </div>
      </div>

      {/* 2-Column Analytical Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-space-md pt-1">
        {/* Left: Deterministic Risk Calculation */}
        <div className="lg:col-span-5 flex flex-col gap-space-xs p-3 rounded-lg bg-surface-container-low border border-surface-container-high/40">
          <span className="font-label-sm text-xs uppercase tracking-wider text-[#55534E] font-medium whitespace-nowrap">
            Deterministic Risk Calculation
          </span>
          <div className="flex items-center justify-between font-code-inline text-xs">
            <span className="text-on-surface font-medium">RootTrace Risk Priority R(d,v)</span>
            <span className="text-primary font-bold text-base">
              {finding.riskScore.toFixed(4)}
            </span>
          </div>
          <div className="font-code-inline text-xs text-[#44403C] leading-relaxed bg-surface-container-lowest p-2 rounded border border-surface-container">
            R(d,v) = 0.45·S_norm(v) + 0.35·E(v) + 0.20·G(d)
            <br />
            where G(d) = 1/(1 + ln(1 + d))
            <br />
            R({finding.depth}, {finding.cvssScore.toFixed(1)}) = [{(finding.cvssScore / 10).toFixed(4)} × 0.45 = {(0.45 * finding.cvssScore / 10).toFixed(4)}] + [{finding.epssScore.toFixed(4)} × 0.35 = {(0.35 * finding.epssScore).toFixed(4)}] + [G({finding.depth})={(1 / (1 + Math.log(1 + finding.depth))).toFixed(4)} × 0.20 = {(0.20 / (1 + Math.log(1 + finding.depth))).toFixed(4)}] = {finding.riskScore.toFixed(4)}
          </div>
          <span className="font-body-sm text-xs text-[#55534E] mt-1 leading-relaxed">
            Resolved to {finding.riskPriority.toUpperCase()} PRIORITY based on CVSS {finding.cvssScore.toFixed(1)}, EPSS {(finding.epssScore * 100).toFixed(1)}%, and depth d={finding.depth}.
          </span>
        </div>

        {/* Right: Recommended Resolution */}
        <div className="lg:col-span-7 flex flex-col justify-between gap-space-sm p-3 rounded-lg bg-surface-container-high/60 border border-surface-container-high/60">
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between flex-wrap gap-1">
              <span className="font-label-sm text-xs uppercase tracking-wider text-[#55534E] font-medium whitespace-nowrap">
                Recommended Resolution
              </span>
              <span className="font-label-sm text-xs text-[#55534E] font-medium whitespace-nowrap">
                Compatibility impact: {finding.compatibilityImpact}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="font-code-inline text-xs px-2.5 py-1 rounded bg-surface-container-lowest font-semibold text-primary whitespace-nowrap border border-surface-container">
                Recommended Fix: {finding.fixedVersion}
              </span>
            </div>
            <div className="flex items-center gap-2 font-code-inline text-xs bg-surface-container-lowest p-2 rounded border border-surface-container">
              <span className="text-[#55534E] select-none">$</span>
              <span className="text-on-surface flex-1 whitespace-nowrap overflow-x-auto">
                npm override: "{finding.packageName}": "^{finding.fixedVersion}"
              </span>
              <button
                onClick={handleCopyOverride}
                aria-label="Copy override command"
                className="text-[#55534E] hover:text-on-surface flex items-center gap-1 font-label-sm text-xs focus-visible:ring-2 focus-visible:ring-primary outline-none"
                title="Copy Command"
              >
                <Icon name={copied ? 'check' : 'content_copy'} size={16} aria-hidden="true" />
              </button>
            </div>
            <span className="font-body-sm text-xs text-[#55534E]">
              Resolved from repository lockfile dependency graph. Expected compatibility impact: {finding.compatibilityImpact}. Application-level compatibility should be verified through the project's test suite.
            </span>
          </div>

          <div className="flex flex-wrap items-center justify-end gap-space-sm pt-2">
            <button
              onClick={handleOpenDossier}
              className="px-3 py-1.5 rounded-lg bg-surface-container-lowest hover:bg-surface-container text-on-surface font-label-md text-xs transition-colors shadow-sm flex items-center gap-1 focus-visible:ring-2 focus-visible:ring-primary outline-none whitespace-nowrap border border-surface-container-high/60"
            >
              <span>Open Full Dossier</span>
              <Icon name="arrow_forward" size={14} aria-hidden="true" />
            </button>
            <button
              onClick={handleCopyOverride}
              className="px-4 py-1.5 rounded-lg bg-primary hover:bg-primary-hover text-on-primary font-label-md text-xs transition-colors shadow-sm flex items-center gap-1.5 focus-visible:ring-2 focus-visible:ring-primary outline-none whitespace-nowrap"
            >
              <Icon name="content_copy" size={16} aria-hidden="true" />
              <span>{copied ? 'Copied' : 'Copy Override'}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
export default EvidenceLens
