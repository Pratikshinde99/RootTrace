import React, { useState } from 'react'
import type { EvidenceSourceRecord } from '../../types'
import Icon from '../common/Icon'

interface EvidenceSourceProps {
  source: EvidenceSourceRecord
}

export const EvidenceSource: React.FC<EvidenceSourceProps> = ({ source }) => {
  const [showJson, setShowJson] = useState(false)

  return (
    <div className="relative p-space-md rounded bg-surface-container-low flex flex-col gap-space-xs group hover:bg-surface-container transition-colors border border-surface-container-high/40">
      {/* Node bullet for the lateral trace stack */}
      <div
        className={`absolute -left-6 top-5 w-2 h-2 rounded-full ${
          source.status === 'Retrieved' ? 'bg-primary' : 'bg-secondary'
        }`}
        aria-hidden="true"
      />

      {/* Header bar */}
      <div className="flex flex-wrap items-center justify-between gap-space-sm">
        <div className="flex items-center gap-space-sm flex-wrap">
          <span className="font-label-lg text-label-lg text-on-surface font-semibold">
            {source.sourceName}
          </span>
          <span className="font-code-inline text-code-inline text-secondary">
            {source.identifier}
          </span>
          {source.secondaryIdentifier && (
            <>
              <span className="font-code-inline text-code-inline text-outline select-none">•</span>
              <span className="font-code-inline text-code-inline text-secondary">
                {source.secondaryIdentifier}
              </span>
            </>
          )}
        </div>
        <span className="font-label-sm text-label-sm text-secondary px-2 py-0.5 rounded bg-surface-container">
          {source.status}
        </span>
      </div>

      {/* Attributes row - no text overlap */}
      <div className="flex items-center gap-x-space-md gap-y-1 text-body-sm font-body-sm text-on-surface-variant flex-wrap py-1">
        {source.attributes.map((attr, idx) => (
          <React.Fragment key={idx}>
            <span className="flex items-center gap-1.5 whitespace-nowrap">
              <span className="text-secondary">{attr.label}:</span>
              <strong
                className={`font-medium ${
                  attr.isAccent ? 'text-primary' : 'text-on-surface'
                } ${attr.isMono ? 'font-code-inline text-xs' : ''}`}
              >
                {attr.value}
              </strong>
            </span>
            {idx < source.attributes.length - 1 && (
              <span className="text-secondary/50 select-none">•</span>
            )}
          </React.Fragment>
        ))}
      </div>

      {/* Action links */}
      <div className="flex items-center justify-between pt-1 border-t border-surface-container-high/40 flex-wrap gap-2">
        <a
          href={source.officialUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="font-label-sm text-label-sm text-primary hover:underline flex items-center gap-1"
        >
          <span>{source.officialUrlText}</span>
          <Icon name="open_in_new" size={13} aria-hidden="true" />
        </a>
        <button
          onClick={() => setShowJson(!showJson)}
          className="font-label-sm text-label-sm text-secondary hover:text-on-surface flex items-center gap-1 transition-colors outline-none focus-visible:ring-1 focus-visible:ring-primary rounded px-1"
          aria-expanded={showJson}
        >
          <span>{showJson ? 'Hide Raw Feed JSON' : 'Inspect Raw Feed JSON'}</span>
          <Icon name="code" size={14} aria-hidden="true" />
        </button>
      </div>

      {/* Expandable JSON Feed */}
      {showJson && (
        <pre className="mt-2 p-space-sm rounded bg-surface-container-highest font-code-inline text-code-inline text-on-surface overflow-x-auto text-[11px] leading-tight border border-surface-container-high animate-fadeIn">
          {JSON.stringify(source.rawJson, null, 2)}
        </pre>
      )}
    </div>
  )
}
export default EvidenceSource
