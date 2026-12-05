import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import type { GraphNodeData } from '../../types'
import Icon from '../common/Icon'

interface NodeInspectorRailProps {
  node: GraphNodeData | null
  className?: string
  onClose?: () => void
}

export const NodeInspectorRail: React.FC<NodeInspectorRailProps> = ({
  node,
  className = '',
  onClose,
}) => {
  const navigate = useNavigate()
  const [copied, setCopied] = useState(false)

  if (!node) {
    return (
      <div className={`bg-surface-container-lowest rounded-xl p-space-lg shadow-sm flex flex-col items-center justify-center text-center p-8 border border-surface-container-high/60 ${className}`}>
        <Icon name="touch_app" size={32} className="text-secondary mb-2" aria-hidden="true" />
        <h3 className="font-headline-sm text-headline-sm text-on-surface font-medium">
          Select a Graph Node
        </h3>
        <p className="font-body-sm text-body-sm text-secondary mt-1">
          Click any dependency node in the topology canvas to inspect ancestry, deterministic risk weights, and remediation paths.
        </p>
      </div>
    )
  }

  const isVulnerable = node.vulnerable
  const fixCommand = `npm install ${node.name}@^4.17.21 --save`

  const handleCopy = () => {
    navigator.clipboard.writeText(fixCommand)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <aside
      aria-label="Node Inspector Rail"
      className={`bg-surface-container-lowest rounded-xl p-space-lg shadow-sm flex flex-col gap-space-lg border border-surface-container-high/60 ${className}`}
    >
      {/* Header: Selected Target Details */}
      <div className="flex flex-col gap-space-xs border-b border-surface-container-high/60 pb-space-md">
        <div className="flex items-center justify-between flex-wrap gap-1">
          <span className="font-label-sm text-label-sm text-primary uppercase tracking-wider font-semibold">
            Evidence Lens Inspection
          </span>
          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1 bg-[#111418] text-white px-2 py-0.5 rounded font-code-inline text-label-sm font-medium">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  node.isKev ? 'bg-primary animate-pulse' : 'bg-secondary'
                }`}
                aria-hidden="true"
              />
              <span>KEV: {node.isKev ? 'Active' : 'Not Listed'}</span>
            </div>
            {onClose && (
              <button
                onClick={onClose}
                className="text-secondary hover:text-on-surface p-1 rounded hover:bg-surface-container"
                aria-label="Close Inspector"
                title="Close Inspector"
              >
                <Icon name="close" size={16} />
              </button>
            )}
          </div>
        </div>

        <div className="flex items-baseline gap-2 pt-1">
          <h2 className="font-headline-md text-headline-md text-on-surface font-semibold tracking-tight break-words">
            {node.name}@{node.version}
          </h2>
        </div>

        <div className="flex items-center gap-space-xs text-secondary font-code-inline text-code-inline flex-wrap">
          <span>{node.depth === 0 ? 'Root Repository' : node.depth === 1 ? 'Direct Specifier' : 'Transitive Dependency'}</span>
          <span>•</span>
          <span className="text-primary font-medium">d={node.depth}</span>
          {node.inActiveTrail && (
            <>
              <span>via</span>
              <span className="text-on-surface bg-surface-container px-1 rounded">
                internal-router@1.4.0
              </span>
            </>
          )}
        </div>
      </div>

      {/* Vulnerability Identifier & Synopsis if vulnerable */}
      {isVulnerable ? (
        <>
          <div className="flex flex-col gap-space-xs bg-surface-container-low p-space-md rounded-lg border border-surface-container-high/40">
            <div className="flex items-center justify-between flex-wrap gap-1">
              <span className="font-code-inline text-body-sm font-bold text-primary">
                {node.cveId || 'CVE-2021-23337'}
              </span>
              <span className="font-label-sm text-label-sm bg-primary/10 text-primary px-2 py-0.5 rounded font-medium">
                CWE-94: Code Injection
              </span>
            </div>
            <span className="font-headline-sm text-headline-sm text-on-surface font-medium pt-1">
              Command Injection via template engine
            </span>
            <p className="font-body-sm text-body-sm text-secondary pt-1 leading-relaxed">
              A vulnerability in lodash prior to 4.17.21 allows attackers to inject arbitrary commands through customized template function parameters under untrusted input conditions.
            </p>
          </div>

          {/* Deterministic Risk Function */}
          <div className="flex flex-col gap-space-sm bg-surface-container-lowest border border-surface-container-high/80 p-space-md rounded-lg">
            <div className="flex items-center justify-between">
              <span className="font-label-sm text-label-sm text-secondary uppercase tracking-wider">
                Deterministic Risk Function
              </span>
              <span className="font-code-inline text-label-sm text-primary font-semibold">
                R(d,v) Model
              </span>
            </div>

            <div className="bg-surface-container-low p-space-sm rounded font-code-inline text-xs text-on-surface overflow-x-auto border border-surface-container-high/40">
              R(d,v) = 0.45·S_norm(v) + 0.35·E(v) + 0.20·G(d)
            </div>

            {/* Coefficients breakdown */}
            <div className="grid grid-cols-3 gap-2 pt-1">
              <div className="bg-surface-container-low p-2 rounded flex flex-col border border-surface-container-high/30">
                <span className="font-label-sm text-label-sm text-secondary">
                  CVSS {node.cvssScore?.toFixed(1) || '7.2'}
                </span>
                <span className="font-code-inline text-code-inline text-on-surface font-medium">
                  S=0.7200
                </span>
                <span className="font-label-sm text-label-sm text-secondary/70">W: 45%</span>
              </div>
              <div className="bg-surface-container-low p-2 rounded flex flex-col border border-surface-container-high/30">
                <span className="font-label-sm text-label-sm text-secondary">
                  EPSS {((node.epssScore || 0.2133) * 100).toFixed(1)}%
                </span>
                <span className="font-code-inline text-code-inline text-on-surface font-medium">
                  E=0.2133
                </span>
                <span className="font-label-sm text-label-sm text-secondary/70">W: 35%</span>
              </div>
              <div className="bg-surface-container-low p-2 rounded flex flex-col border border-surface-container-high/30">
                <span className="font-label-sm text-label-sm text-secondary">
                  Depth d={node.depth}
                </span>
                <span className="font-code-inline text-code-inline text-on-surface font-medium">
                  G=0.4765
                </span>
                <span className="font-label-sm text-label-sm text-secondary/70">W: 20%</span>
              </div>
            </div>

            {/* Computed outcome */}
            <div className="flex items-center justify-between pt-2 border-t border-surface-container-high/60">
              <span className="font-body-sm text-body-sm text-secondary">Computed Risk Factor</span>
              <div className="flex items-center gap-2">
                <span className="font-code-inline text-body-lg text-primary font-bold">
                  R = {node.riskScore?.toFixed(4) || '0.4940'}
                </span>
                <span className="font-label-sm text-label-sm bg-surface-container text-on-surface px-1.5 py-0.5 rounded font-medium">
                  {node.riskPriority || 'Medium'} Priority
                </span>
              </div>
            </div>

            <div className="bg-surface-container-low/70 p-2.5 rounded font-body-sm text-xs text-secondary leading-snug border border-surface-container-high/30">
              <strong className="text-on-surface font-medium">Medium because:</strong> CVSS 7.2 is high, but exploit probability is low (21.3%) and the dependency is transitive (d=2).
            </div>
          </div>

          {/* Threat Landscape Status */}
          <div className="flex flex-col gap-space-xs">
            <span className="font-label-sm text-label-sm text-secondary uppercase tracking-wider">
              Threat Landscape Status
            </span>
            <div className="grid grid-cols-2 gap-space-sm">
              <div className="bg-surface-container-low p-space-sm rounded flex flex-col border border-surface-container-high/30">
                <span className="font-label-sm text-label-sm text-secondary">CISA KEV Catalog</span>
                <span className="font-code-inline text-code-inline text-on-surface font-medium mt-0.5">
                  Not Active in Wild
                </span>
              </div>
              <div className="bg-surface-container-low p-space-sm rounded flex flex-col border border-surface-container-high/30">
                <span className="font-label-sm text-label-sm text-secondary">Relationship</span>
                <span className="font-code-inline text-code-inline text-primary font-medium mt-0.5">
                  d={node.depth} Transitive
                </span>
              </div>
            </div>
          </div>

          {/* Recommended Fix Box */}
          <div className="flex flex-col gap-space-sm bg-surface-container-low p-space-md rounded-xl border border-surface-container-high/40">
            <div className="flex items-center justify-between">
              <span className="font-label-sm text-label-sm text-on-surface uppercase tracking-wider font-semibold">
                Recommended Fix
              </span>
              <span className="font-label-sm text-label-sm text-[#2E7D32] bg-[#E8F5E9] px-1.5 py-0.5 rounded font-medium">
                Low Impact
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="font-body-md text-body-md text-on-surface">Target Remediation:</span>
              <span className="font-code-inline text-body-md text-on-surface font-semibold bg-surface-container-lowest px-2 py-0.5 rounded border border-surface-container-high">
                Upgrade to 4.17.21
              </span>
            </div>

            {/* Shell Code Block with Copy Button */}
            <div className="relative bg-[#1C1917] text-white p-space-sm rounded font-code-inline text-xs flex items-center justify-between overflow-x-auto">
              <span className="truncate pr-2 select-all">{fixCommand}</span>
              <button
                onClick={handleCopy}
                className="font-label-sm text-xs bg-white/10 hover:bg-white/20 text-white px-2 py-1 rounded transition-colors uppercase flex items-center gap-1 shrink-0"
              >
                <Icon name={copied ? 'check' : 'content_copy'} size={13} aria-hidden="true" />
                <span>{copied ? 'COPIED' : 'COPY'}</span>
              </button>
            </div>

            <p className="font-body-sm text-xs text-secondary pt-1 leading-snug">
              Expected compatibility impact: <span className="text-on-surface font-medium">Low</span>. Application-level compatibility should be verified through the project's test suite.
            </p>

            {/* Action CTAs */}
            <div className="pt-2 flex flex-col gap-2">
              <button
                onClick={() => navigate('/findings/cve-2021-23337')}
                className="w-full bg-primary hover:bg-primary-hover text-on-primary py-2.5 px-space-md rounded font-label-lg text-label-lg transition-colors flex items-center justify-center gap-2 shadow-sm focus-visible:ring-2 focus-visible:ring-primary outline-none cursor-pointer"
              >
                <Icon name="article" size={18} aria-hidden="true" />
                <span>Inspect Full Evidence Dossier</span>
              </button>
            </div>
          </div>
        </>
      ) : (
        /* Non-vulnerable node details */
        <div className="flex flex-col gap-space-md">
          <div className="p-space-md rounded bg-surface-container-low border border-surface-container-high/40 flex flex-col gap-2">
            <span className="font-label-sm text-label-sm uppercase text-secondary">
              Package Status
            </span>
            <span className="font-body-md text-on-surface">
              {node.depth === 0
                ? 'Root repository workspace manifest.'
                : node.depth === 1
                ? 'Direct dependency declared in root package.json manifest.'
                : 'Transitive dependency resolved in lockfile.'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-space-sm">
            <div className="bg-surface-container-low p-space-sm rounded flex flex-col border border-surface-container-high/30">
              <span className="font-label-sm text-label-sm text-secondary">Vulnerabilities</span>
              <span className="font-code-inline text-code-inline text-[#2E7D32] font-semibold mt-0.5">
                0 Active
              </span>
            </div>
            <div className="bg-surface-container-low p-space-sm rounded flex flex-col border border-surface-container-high/30">
              <span className="font-label-sm text-label-sm text-secondary">Ecosystem</span>
              <span className="font-code-inline text-code-inline text-on-surface font-medium mt-0.5">
                {node.ecosystem}
              </span>
            </div>
          </div>
        </div>
      )}
    </aside>
  )
}
export default NodeInspectorRail
