import React from 'react'
import type { EvidenceSourceRecord } from '../../types'
import EvidenceSource from './EvidenceSource'
import Icon from '../common/Icon'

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
      className={`flex flex-col p-space-lg rounded bg-surface-container-lowest shadow-sm border border-surface-container-high/60 ${className}`}
    >
      <div className="flex items-center justify-between pb-space-md flex-wrap gap-2">
        <div className="flex items-center gap-space-sm flex-wrap">
          <Icon name="layers" size={20} className="text-on-surface" aria-hidden="true" />
          <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold tracking-tight">
            Provenance Stack
          </h2>
          <span className="font-label-sm text-label-sm px-2 py-0.5 rounded bg-surface-container text-secondary font-medium">
            {sources.length} Independent Source Records
          </span>
        </div>
        <span className="font-label-sm text-label-sm text-secondary">
          Authoritative Multi-Source Evidence
        </span>
      </div>

      <p className="font-body-md text-body-md text-on-surface-variant mb-space-lg">
        Canonical records retrieved from authoritative vulnerability registries with raw source provenance retained.
      </p>

      {/* Vertical Stack with Thin Lateral Trace Line */}
      <div className="relative pl-6 flex flex-col gap-space-md">
        {/* Connecting lateral trace line */}
        <div
          className="absolute left-2.5 top-3 bottom-6 w-[1.5px] bg-outline-variant"
          aria-hidden="true"
        />

        {sources.map((source) => (
          <EvidenceSource key={source.id} source={source} />
        ))}
      </div>
    </section>
  )
}
export default ProvenanceStack
