import React, { useState, useEffect, useMemo } from 'react'
import { ArrowDown, ArrowUp } from 'lucide-react'
import type { Finding } from '../../types'
import FindingRow from './FindingRow'
import EvidenceLens from '../intelligence/EvidenceLens'
import { EmptyState } from '../common/EmptyState'

type SortField = 'priority' | 'severity' | 'package' | 'depth' | 'cve'
type SortOrder = 'asc' | 'desc'

interface FindingTableProps {
  findings: Finding[]
  activeLensId: string | null
  onToggleLens: (id: string | null) => void
  onResetFilters?: () => void
}

export const FindingTable: React.FC<FindingTableProps> = ({
  findings,
  activeLensId,
  onToggleLens,
  onResetFilters,
}) => {
  const [selectedIndex, setSelectedIndex] = useState<number>(0)
  const [sortField, setSortField] = useState<SortField>('priority')
  const [sortOrder, setSortOrder] = useState<SortOrder>('desc')

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortOrder(sortOrder === 'asc' ? 'desc' : 'asc')
    } else {
      setSortField(field)
      setSortOrder('desc')
    }
  }

  const sortedFindings = useMemo(() => {
    return [...findings].sort((a, b) => {
      let comparison = 0
      switch (sortField) {
        case 'priority':
          comparison = a.riskScore - b.riskScore
          break
        case 'severity':
          comparison = a.cvssScore - b.cvssScore
          break
        case 'package':
          comparison = a.packageName.localeCompare(b.packageName)
          break
        case 'depth':
          comparison = a.depth - b.depth
          break
        case 'cve':
          comparison = a.cveId.localeCompare(b.cveId)
          break
      }
      return sortOrder === 'desc' ? -comparison : comparison
    })
  }, [findings, sortField, sortOrder])

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (['INPUT', 'SELECT', 'TEXTAREA'].includes((e.target as HTMLElement)?.tagName)) {
        return
      }
      if (e.key === 'ArrowDown') {
        e.preventDefault()
        setSelectedIndex((prev) => Math.min(findings.length - 1, prev + 1))
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setSelectedIndex((prev) => Math.max(0, prev - 1))
      } else if (e.key === 'Escape' && activeLensId) {
        e.preventDefault()
        onToggleLens(null)
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [findings.length, activeLensId, onToggleLens])

  if (findings.length === 0) {
    return (
      <EmptyState
        icon="search_off"
        title="No matching vulnerabilities"
        description="No results match your current search or filter criteria."
        actionLabel="Clear Filters"
        onAction={onResetFilters || (() => window.location.reload())}
      />
    )
  }

  const SortIcon = sortOrder === 'desc' ? ArrowDown : ArrowUp

  return (
    <div className="bg-white rounded-xl shadow-xs border border-slate-200 overflow-x-auto">
      <div
        role="table"
        aria-label="Vulnerabilities Table"
        className="min-w-[820px] w-full flex flex-col"
      >
        {/* Header */}
        <div role="rowgroup" className="bg-slate-50 border-b border-slate-200">
          <div
            role="row"
            className="grid grid-cols-12 gap-3 px-4 py-3 text-xs font-semibold text-slate-600 uppercase tracking-wider items-center select-none"
          >
            <div
              role="columnheader"
              onClick={() => handleSort('cve')}
              className="col-span-3 flex items-center gap-1 cursor-pointer hover:text-slate-900"
            >
              <span>Vulnerability</span>
              {sortField === 'cve' && <SortIcon className="w-3.5 h-3.5" />}
            </div>

            <div
              role="columnheader"
              onClick={() => handleSort('package')}
              className="col-span-3 flex items-center gap-1 cursor-pointer hover:text-slate-900"
            >
              <span>Package &amp; Depth</span>
              {sortField === 'package' && <SortIcon className="w-3.5 h-3.5" />}
            </div>

            <div
              role="columnheader"
              onClick={() => handleSort('severity')}
              className="col-span-2 flex items-center gap-1 cursor-pointer hover:text-slate-900"
            >
              <span>CVSS / EPSS</span>
              {sortField === 'severity' && <SortIcon className="w-3.5 h-3.5" />}
            </div>

            <div
              role="columnheader"
              onClick={() => handleSort('priority')}
              className="col-span-2 flex items-center gap-1 cursor-pointer text-blue-700 hover:text-blue-900"
            >
              <span>Priority Score</span>
              {sortField === 'priority' && <SortIcon className="w-3.5 h-3.5" />}
            </div>

            <div role="columnheader" className="col-span-2 text-right">
              Fix / Action
            </div>
          </div>
        </div>

        {/* Rows */}
        <div role="rowgroup" className="divide-y divide-slate-200">
          {sortedFindings.map((finding: Finding, index: number) => {
            const isLensOpen = activeLensId === finding.id
            return (
              <React.Fragment key={finding.id}>
                <FindingRow
                  finding={finding}
                  rowIndex={index}
                  isSelected={selectedIndex === index || isLensOpen}
                  isLensOpen={isLensOpen}
                  onSelect={() => setSelectedIndex(index)}
                  onToggleLens={() => onToggleLens(isLensOpen ? null : finding.id)}
                />
                {isLensOpen && (
                  <div className="bg-slate-50 p-3 border-t border-slate-200">
                    <EvidenceLens
                      finding={finding}
                      onClose={() => onToggleLens(null)}
                    />
                  </div>
                )}
              </React.Fragment>
            )
          })}
        </div>
      </div>
    </div>
  )
}

export default FindingTable
