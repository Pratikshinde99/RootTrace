import React from 'react'
import type { EvidenceSourceRecord } from '../../types'
import EvidenceSource from './EvidenceSource'

interface ProvenanceStackProps {
  sources: EvidenceSourceRecord[]
  className?: string
}

export const ProvenanceStack: React.FC<ProvenanceStackProps> = ({
  sources,
  className = '',
}) => {
  return (
    <section
      className={`flex flex-col p-5 sm:p-6 rounded-xl bg-white shadow-xs border border-slate-200 gap-4 ${className}`}
    >
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div>
          <h2 className="text-base font-bold text-slate-900">
            Verified Advisory Sources
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Corroborated records retrieved from OSV, NVD 2.0, FIRST EPSS, and CISA KEV.
          </p>
        </div>
        <span className="text-xs font-medium px-2.5 py-1 rounded-full bg-slate-100 text-slate-700 border border-slate-200">
          {sources.length} Sources
        </span>
      </div>

      <div className="flex flex-col gap-3">
        {sources.map((source) => (
          <EvidenceSource key={source.id} source={source} />
        ))}
      </div>
    </section>
  )
}

export default ProvenanceStack
