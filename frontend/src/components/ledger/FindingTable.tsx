import React, { useState, useEffect, useMemo } from 'react'
import type { Finding } from '../../types'
import FindingRow from './FindingRow'
import EvidenceLens from '../intelligence/EvidenceLens'
import { EmptyState } from '../common/EmptyState'
import Icon from '../common/Icon'

type SortField = 'priority' | 'severity' | 'package' | 'depth' | 'cve'
type SortOrder = 'asc' | 'desc'

interface FindingTableProps {
  findings: Finding[]
  activeLensId: string | null
  onToggleLens: (id: string | null) => void
}

export const FindingTable: React.FC<FindingTableProps> = ({
  findings,
  activeLensId,
  onToggleLens,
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

  // Sorted list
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

  // Keyboard navigation across rows
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      // Don't intercept if user is typing in an input
      if (['INPUT', 'SELECT', 'TEXTAREA'].includes((e.target as HTMLElement)?.tagName)) {
        return
      }

      if (e.key === 'ArrowDown') {
        e.preventDefault()
        setSelectedIndex((prev) => Math.min(findings.length - 1, prev + 1))
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setSelectedIndex((prev) => Math.max(0, prev - 1))
      } else if (e.key === 'Enter') {
        const selectedFinding = sortedFindings[selectedIndex]
        if (selectedFinding) {
          e.preventDefault()
          onToggleLens(activeLensId === selectedFinding.id ? null : selectedFinding.id)
        }
      } else if (e.key === 'Escape') {
        if (activeLensId) {
          e.preventDefault()
          onToggleLens(null)
        }
      }
    }

    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [findings.length, selectedIndex, activeLensId, onToggleLens, sortedFindings])

  if (findings.length === 0) {
    return (
      <EmptyState
        icon="search_off"
        title="No matching findings"
        description="Try relaxing your search terms or facet filters to view the full inventory."
        actionLabel="Clear Filters"
        onAction={() => window.location.reload()}
      />
    )
  }

  return (
    <div className="relative flex flex-col bg-surface-container-lowest rounded-xl shadow-sm overflow-hidden border border-surface-container-high/60">
      <div
        role="table"
        aria-label="Findings Ledger Prioritized Exposures"
        className="w-full flex flex-col text-on-surface"
      >
        {/* Table Header */}
        <div role="rowgroup" className="bg-surface-container-low border-b border-surface-container">
          <div
            role="row"
            className="grid grid-cols-12 gap-3 px-space-md py-3 text-[#55534E] font-label-sm text-xs uppercase tracking-wider items-center select-none"
          >
            <div
              role="columnheader"
              onClick={() => handleSort('depth')}
              className="col-span-1 flex items-center gap-1 font-medium whitespace-nowrap cursor-pointer hover:text-on-surface transition-colors"
              title="Sort by depth"
            >
              <span>Rail</span>
              {sortField === 'depth' && (
                <Icon
                  name={sortOrder === 'desc' ? 'arrow_downward' : 'arrow_upward'}
                  size={13}
                  aria-hidden="true"
                />
              )}
            </div>

            <div
              role="columnheader"
              onClick={() => handleSort('cve')}
              className="col-span-2 font-medium whitespace-nowrap cursor-pointer hover:text-on-surface transition-colors flex items-center gap-1"
              title="Sort by canonical CVE"
            >
              <span>Canonical Finding</span>
              {sortField === 'cve' && (
                <Icon
                  name={sortOrder === 'desc' ? 'arrow_downward' : 'arrow_upward'}
                  size={13}
                  aria-hidden="true"
                />
              )}
            </div>

            <div
              role="columnheader"
              onClick={() => handleSort('package')}
              className="col-span-2 font-medium whitespace-nowrap cursor-pointer hover:text-on-surface transition-colors flex items-center gap-1"
              title="Sort by package name"
            >
              <span>Affected Artifact</span>
              {sortField === 'package' && (
                <Icon
                  name={sortOrder === 'desc' ? 'arrow_downward' : 'arrow_upward'}
                  size={13}
                  aria-hidden="true"
                />
              )}
            </div>

            <div
              role="columnheader"
              onClick={() => handleSort('severity')}
              className="col-span-2 font-medium whitespace-nowrap cursor-pointer hover:text-on-surface transition-colors flex items-center gap-1"
              title="Sort by CVSS severity"
            >
              <span>CVSS Severity</span>
              {sortField === 'severity' && (
                <Icon
                  name={sortOrder === 'desc' ? 'arrow_downward' : 'arrow_upward'}
                  size={13}
                  aria-hidden="true"
                />
              )}
            </div>

            <div
              role="columnheader"
              onClick={() => handleSort('priority')}
              className="col-span-2 font-medium whitespace-nowrap cursor-pointer text-primary hover:text-primary-hover transition-colors flex items-center gap-1"
              title="Sort by RootTrace Risk Priority R(d,v)"
            >
              <span>Priority R(d,v)</span>
              {sortField === 'priority' && (
                <Icon
                  name={sortOrder === 'desc' ? 'arrow_downward' : 'arrow_upward'}
                  size={13}
                  aria-hidden="true"
                />
              )}
            </div>

            <div role="columnheader" className="col-span-2 font-medium whitespace-nowrap">
              Threat Signals
            </div>

            <div role="columnheader" className="col-span-1 font-medium whitespace-nowrap text-right">
              Fixed
            </div>
          </div>
        </div>

        {/* Table Body */}
        <div role="rowgroup" className="divide-y divide-surface-container">
          {sortedFindings.map((finding: Finding, index: number) => {
            const isLensOpen = activeLensId === finding.id

            return (
              <React.Fragment key={finding.id}>
                <FindingRow
                  finding={finding}
                  rowIndex={index}
                  isSelected={selectedIndex === index || isLensOpen}
                  onSelect={() => setSelectedIndex(index)}
                  onToggleLens={() => onToggleLens(isLensOpen ? null : finding.id)}
                />

                {isLensOpen && (
                  <div className="bg-surface-container-low/70 py-2">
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
