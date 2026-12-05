import React, { useState } from 'react'
import { ExternalLink, Code } from 'lucide-react'
import type { EvidenceSourceRecord } from '../../types'

interface EvidenceSourceProps {
  source: EvidenceSourceRecord
}

export const EvidenceSource: React.FC<EvidenceSourceProps> = ({ source }) => {
  const [showJson, setShowJson] = useState(false)

  return (
    <div className="p-4 rounded-lg bg-slate-50 flex flex-col gap-2 border border-slate-200">
      {/* Header bar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-sm font-semibold text-slate-900">{source.sourceName}</span>
          <span className="font-mono text-xs text-slate-600">{source.identifier}</span>
          {source.secondaryIdentifier && (
            <>
              <span className="text-slate-300">•</span>
              <span className="font-mono text-xs text-slate-600">
                {source.secondaryIdentifier}
              </span>
            </>
          )}
        </div>
        <span className="text-[11px] font-medium text-emerald-700 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded-full">
          {source.status}
        </span>
      </div>

      {/* Attributes */}
      <div className="flex items-center gap-x-4 gap-y-1 text-xs text-slate-600 flex-wrap py-1">
        {source.attributes.map((attr, idx) => (
          <span key={idx} className="flex items-center gap-1 whitespace-nowrap">
            <span className="text-slate-500">{attr.label}:</span>
            <strong
              className={`font-semibold ${
                attr.isAccent ? 'text-blue-700' : 'text-slate-900'
              } ${attr.isMono ? 'font-mono' : ''}`}
            >
              {attr.value}
            </strong>
          </span>
        ))}
      </div>

      {/* Links */}
      <div className="flex items-center justify-between pt-2 border-t border-slate-200/80 flex-wrap gap-2">
        <a
          href={source.officialUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="text-xs font-medium text-blue-600 hover:text-blue-800 hover:underline flex items-center gap-1"
        >
          <span>{source.officialUrlText}</span>
          <ExternalLink className="w-3 h-3" />
        </a>
        <button
          type="button"
          onClick={() => setShowJson(!showJson)}
          className="text-xs font-medium text-slate-600 hover:text-slate-900 flex items-center gap-1 cursor-pointer"
          aria-expanded={showJson}
        >
          <Code className="w-3.5 h-3.5" />
          <span>{showJson ? 'Hide Raw JSON' : 'View Raw JSON'}</span>
        </button>
      </div>

      {showJson && (
        <pre className="mt-1 p-3 rounded-lg bg-slate-900 text-slate-100 font-mono overflow-x-auto text-[11px] leading-relaxed">
          {JSON.stringify(source.rawJson, null, 2)}
        </pre>
      )}
    </div>
  )
}

export default EvidenceSource
