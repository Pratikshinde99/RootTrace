import React, { useState } from 'react'
import { ChevronDown, ChevronUp } from 'lucide-react'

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

  const sNorm = cvssScore / 10.0
  const gD = 1 / (1 + Math.log(1 + depth))
  const sevContrib = 0.45 * sNorm
  const expContrib = 0.35 * epssScore
  const proxContrib = 0.20 * gD

  return (
    <section
      className={`flex flex-col p-5 rounded-xl bg-white shadow-xs border border-slate-200 gap-4 ${className}`}
    >
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-base font-bold text-slate-900">
          Risk Score Breakdown
        </h2>
        <span className="font-mono text-sm font-bold text-blue-600">
          R = {riskScore.toFixed(4)}
        </span>
      </div>

      <p className="text-xs text-slate-600 leading-relaxed">
        Priority is scored from severity (45%), exploit likelihood (35%), and dependency closeness (20%).
      </p>

      {/* Formula pill */}
      <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 font-mono text-[11px] text-slate-700 overflow-x-auto">
        R(d,v) = 0.45·(CVSS/10) + 0.35·EPSS + 0.20·G(d)
      </div>

      {/* 3 Factor Bars */}
      <div className="flex flex-col gap-3">
        {/* Severity */}
        <div className="flex flex-col gap-1">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-slate-700">Severity (45%)</span>
            <span className="font-mono text-slate-900 font-semibold">{sevContrib.toFixed(4)}</span>
          </div>
          <div className="w-full bg-slate-100 h-2 rounded-full overflow-hidden">
            <div
              className="bg-blue-600 h-full rounded-full"
              style={{ width: `${Math.min(100, (sevContrib / 0.45) * 100)}%` }}
            />
          </div>
        </div>

        {/* EPSS */}
        <div className="flex flex-col gap-1">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-slate-700">Exploitability (35%)</span>
            <span className="font-mono text-slate-900 font-semibold">{expContrib.toFixed(4)}</span>
          </div>
          <div className="w-full bg-slate-100 h-2 rounded-full overflow-hidden">
            <div
              className="bg-orange-500 h-full rounded-full"
              style={{ width: `${Math.min(100, (expContrib / 0.35) * 100)}%` }}
            />
          </div>
        </div>

        {/* Proximity */}
        <div className="flex flex-col gap-1">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-slate-700">Depth Proximity d={depth} (20%)</span>
            <span className="font-mono text-slate-900 font-semibold">{proxContrib.toFixed(4)}</span>
          </div>
          <div className="w-full bg-slate-100 h-2 rounded-full overflow-hidden">
            <div
              className="bg-emerald-600 h-full rounded-full"
              style={{ width: `${Math.min(100, (proxContrib / 0.2) * 100)}%` }}
            />
          </div>
        </div>
      </div>

      {/* Collapsible Step-by-Step Math */}
      <div className="pt-2 border-t border-slate-100">
        <button
          type="button"
          onClick={() => setShowProof(!showProof)}
          className="text-blue-600 hover:text-blue-700 text-xs font-semibold flex items-center gap-1 cursor-pointer"
          aria-expanded={showProof}
        >
          <span>{showProof ? 'Hide formula steps' : 'Show formula steps'}</span>
          {showProof ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        </button>

        {showProof && (
          <div className="mt-2.5 p-3 rounded-lg bg-slate-50 border border-slate-200 font-mono text-[11px] text-slate-700 flex flex-col gap-1.5 leading-relaxed">
            <div>S_norm = {cvssScore.toFixed(1)} / 10 = {sNorm.toFixed(4)}</div>
            <div>E({cveId}) = {epssScore.toFixed(4)}</div>
            <div>G({depth}) = 1 / (1 + ln(1 + {depth})) = {gD.toFixed(4)}</div>
            <div className="pt-1 border-t border-slate-200 font-semibold text-slate-900">
              R = {sevContrib.toFixed(4)} + {expContrib.toFixed(4)} + {proxContrib.toFixed(4)} = {riskScore.toFixed(4)} ({riskPriority})
            </div>
          </div>
        )}
      </div>
    </section>
  )
}

export default RiskCalculation
