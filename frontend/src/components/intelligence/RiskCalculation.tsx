import React, { useState } from 'react'
import Icon from '../common/Icon'

interface RiskCalculationProps {
  cvssScore: number
  epssScore: number
  depth: number
  riskScore: number
  riskPriority: string
  cveId: string
  className?: string
}

export const RiskCalculation: React.FC<RiskCalculationProps> = ({
  cvssScore,
  epssScore,
  depth,
  riskScore,
  riskPriority,
  cveId,
  className = '',
}) => {
  const [showProof, setShowProof] = useState(false)

  // Calibrated calculations
  const sNorm = cvssScore / 10.0
  const gD = 1 / (1 + Math.log(1 + depth))
  const sevContrib = 0.45 * sNorm
  const expContrib = 0.35 * epssScore
  const proxContrib = 0.20 * gD

  return (
    <section
      className={`flex flex-col p-space-lg rounded bg-surface-container-lowest shadow-sm border border-surface-container-high/60 ${className}`}
    >
      <div className="flex items-center justify-between pb-space-sm flex-wrap gap-2">
        <div className="flex items-center gap-space-sm">
          <Icon name="function" size={20} className="text-primary" aria-hidden="true" />
          <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold tracking-tight">
            Deterministic Priority Explainer
          </h2>
        </div>
        <span className="font-label-sm text-label-sm px-2 py-0.5 bg-surface-container rounded text-secondary font-medium">
          Deterministic Risk Calculation
        </span>
      </div>

      <p className="font-body-md text-body-md text-on-surface-variant mb-space-md">
        Unlike subjective triage matrices, RootTrace prioritizes vulnerabilities deterministically by combining normalized intrinsic severity, empirical exploitation telemetry, and dependency tree distance.
      </p>

      {/* The Mathematical Formula Display */}
      <div className="p-space-md rounded bg-surface-container-low flex flex-col md:flex-row md:items-center justify-between gap-space-md mb-space-md border border-surface-container-high/40">
        <div className="flex flex-col gap-1">
          <span className="font-label-sm text-label-sm uppercase tracking-wider text-secondary">
            Deterministic Risk Function
          </span>
          <div className="font-code-inline text-body-lg text-on-surface font-semibold tracking-tight">
            R(d,v) = <span className="text-primary font-bold">0.45</span>·S<sub>norm</sub>(v) +{' '}
            <span className="text-primary font-bold">0.35</span>·E(v) +{' '}
            <span className="text-primary font-bold">0.20</span>·G(d)
            <span className="text-secondary text-body-sm font-normal block sm:inline sm:ml-2 font-body-sm">
              where G(d) = 1 / (1 + ln(1 + d))
            </span>
          </div>
        </div>

        <div className="flex flex-col items-start md:items-end gap-1 shrink-0">
          <div className="flex items-center gap-space-sm">
            <div className="flex flex-col text-left md:text-right">
              <span className="font-label-sm text-label-sm text-secondary">RootTrace Risk Priority</span>
              <span className="font-headline-md text-headline-md text-primary font-bold">
                {riskScore.toFixed(4)}
              </span>
            </div>
            <div className="w-3 h-3 rounded-full bg-primary" aria-hidden="true" />
          </div>
          <p className="font-body-sm text-[12px] text-secondary text-left md:text-right max-w-xs leading-tight">
            {riskPriority} because: CVSS {cvssScore.toFixed(1)} is high, but exploit probability is{' '}
            {(epssScore * 100).toFixed(1)}% and dependency depth is d={depth}.
          </p>
        </div>
      </div>

      {/* 3 Connected Dimensions Stack */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-space-sm">
        {/* Dimension 1: Severity */}
        <div className="p-space-sm rounded bg-surface-container-low flex flex-col justify-between border border-surface-container-high/40">
          <div>
            <div className="flex items-center justify-between text-secondary mb-1">
              <span className="font-label-sm text-label-sm">Severity Dimension</span>
              <span className="font-code-inline text-code-inline">w = 0.45</span>
            </div>
            <div className="font-headline-sm text-headline-sm text-on-surface font-semibold">
              {sevContrib.toFixed(4)}
            </div>
            <p className="font-body-sm text-body-sm text-secondary mt-1">
              0.45 × ({cvssScore.toFixed(1)} CVSS / 10.0) based on NVD base vector score.
            </p>
          </div>
          <div className="w-full bg-surface-container-high h-1.5 rounded-full mt-3 overflow-hidden">
            <div
              className="bg-primary h-full rounded-full transition-all duration-500"
              style={{ width: `${Math.min(100, sevContrib * 100)}%` }}
            />
          </div>
        </div>

        {/* Dimension 2: Exploitability */}
        <div className="p-space-sm rounded bg-surface-container-low flex flex-col justify-between border border-surface-container-high/40">
          <div>
            <div className="flex items-center justify-between text-secondary mb-1">
              <span className="font-label-sm text-label-sm">Exploitability Dimension</span>
              <span className="font-code-inline text-code-inline">w = 0.35</span>
            </div>
            <div className="font-headline-sm text-headline-sm text-on-surface font-semibold">
              {expContrib.toFixed(4)}
            </div>
            <p className="font-body-sm text-body-sm text-secondary mt-1">
              0.35 × {epssScore.toFixed(4)} EPSS real-world exploitation probability.
            </p>
          </div>
          <div className="w-full bg-surface-container-high h-1.5 rounded-full mt-3 overflow-hidden">
            <div
              className="bg-primary h-full rounded-full transition-all duration-500"
              style={{ width: `${Math.min(100, expContrib * 100)}%` }}
            />
          </div>
        </div>

        {/* Dimension 3: Remediation Proximity */}
        <div className="p-space-sm rounded bg-surface-container-low flex flex-col justify-between border border-surface-container-high/40">
          <div>
            <div className="flex items-center justify-between text-secondary mb-1">
              <span className="font-label-sm text-label-sm">Remediation Proximity</span>
              <span className="font-code-inline text-code-inline">w = 0.20</span>
            </div>
            <div className="font-headline-sm text-headline-sm text-on-surface font-semibold">
              {proxContrib.toFixed(4)}
            </div>
            <p className="font-body-sm text-body-sm text-secondary mt-1">
              0.20 × {gD.toFixed(4)} Proximity factor G({depth}) where G(d) = 1 / (1 + ln(1 + d)).
            </p>
          </div>
          <div className="w-full bg-surface-container-high h-1.5 rounded-full mt-3 overflow-hidden">
            <div
              className="bg-primary h-full rounded-full transition-all duration-500"
              style={{ width: `${Math.min(100, proxContrib * 100)}%` }}
            />
          </div>
        </div>
      </div>

      {/* Expandable Mathematical Breakdown */}
      <div className="mt-space-md pt-space-sm">
        <button
          onClick={() => setShowProof(!showProof)}
          className="text-primary hover:text-primary-hover font-label-lg text-label-lg flex items-center gap-1 transition-colors outline-none focus-visible:ring-1 focus-visible:ring-primary rounded"
          aria-expanded={showProof}
        >
          <Icon name={showProof ? 'expand_less' : 'expand_more'} size={16} aria-hidden="true" />
          <span>Inspect Risk Calculation Breakdown</span>
        </button>

        {showProof && (
          <div className="mt-space-sm p-space-md rounded bg-surface-container-low font-code-inline text-xs text-on-surface-variant flex flex-col gap-2 border border-surface-container-high/60 animate-fadeIn leading-relaxed">
            <div>// Step 1: Normalization of NIST Vulnerability Score</div>
            <div>
              S_norm(v) = CVSS_Base / 10.0 = {cvssScore.toFixed(1)} / 10.0 = {sNorm.toFixed(4)}
            </div>
            <div>// Step 2: Ingestion of FIRST EPSS probability</div>
            <div>
              E(v) = EPSS({cveId}) = {epssScore.toFixed(4)}
            </div>
            <div>// Step 3: Remediation Proximity Factor G(d) at depth d={depth}</div>
            <div>
              G({depth}) = 1 / (1 + ln(1 + {depth})) = 1 / (1 + ln({1 + depth})) ≈ {gD.toFixed(4)}
            </div>
            <div>// Step 4: Deterministic Risk Calculation: R(d,v) = 0.45 · S_norm(v) + 0.35 · E(v) + 0.20 · G(d)</div>
            <div>
              R({depth}, {cvssScore.toFixed(1)}) = (0.45 × {sNorm.toFixed(4)}) + (0.35 × {epssScore.toFixed(4)}) + (0.20 × {gD.toFixed(4)})
            </div>
            <div>
              R({depth}, {cvssScore.toFixed(1)}) = {sevContrib.toFixed(5)} + {expContrib.toFixed(5)} + {proxContrib.toFixed(5)} = {riskScore.toFixed(4)} (RootTrace Risk Priority: {riskScore.toFixed(4)}, {riskPriority.toUpperCase()} PRIORITY)
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
export default RiskCalculation
