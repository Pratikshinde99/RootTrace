import React from 'react'
import { Download, Search } from 'lucide-react'

export interface FilterState {
  searchQuery: string
  priority: string
  highEpssOnly: boolean
  depth: string
  ecosystem: string
}

interface FilterFacetBarProps {
  filters: FilterState
  onFilterChange: (newFilters: FilterState) => void
  onReset: () => void
  onExportSarif: () => void
  onExportCsv: () => void
}

export const FilterFacetBar: React.FC<FilterFacetBarProps> = ({
  filters,
  onFilterChange,
  onReset,
  onExportSarif,
  onExportCsv,
}) => {
  const hasActiveFilters =
    filters.searchQuery.trim() !== '' ||
    filters.priority !== 'ALL' ||
    filters.highEpssOnly ||
    filters.depth !== 'ALL' ||
    filters.ecosystem !== 'ALL'

  return (
    <div className="flex flex-col gap-3 bg-white p-4 rounded-xl shadow-xs border border-slate-200">
      <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        {/* Search Input */}
        <div className="relative flex-1">
          <label htmlFor="findings-search-input" className="sr-only">
            Search by CVE ID, package name, or vulnerability title
          </label>
          <Search
            className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none"
            aria-hidden="true"
          />
          <input
            id="findings-search-input"
            type="text"
            value={filters.searchQuery}
            onChange={(e) => onFilterChange({ ...filters, searchQuery: e.target.value })}
            placeholder="Search by CVE ID, package name, or title..."
            className="w-full pl-9 pr-4 py-2 bg-slate-50 rounded-lg text-sm text-slate-900 placeholder:text-slate-400 border border-slate-200 focus:bg-white focus:border-blue-600 focus:ring-2 focus:ring-blue-100 outline-none transition-all"
          />
        </div>

        {/* Export Actions */}
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onExportCsv}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-white hover:bg-slate-50 text-xs font-semibold text-slate-700 border border-slate-300 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-slate-500" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            onClick={onExportSarif}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-white hover:bg-slate-50 text-xs font-semibold text-slate-700 border border-slate-300 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-slate-500" />
            <span>Export SARIF</span>
          </button>
        </div>
      </div>

      {/* Filter Controls */}
      <div className="flex flex-wrap items-center gap-2 pt-1">
        <span className="text-xs font-medium text-slate-500 mr-1">Filter:</span>

        <select
          value={filters.priority}
          onChange={(e) => onFilterChange({ ...filters, priority: e.target.value })}
          aria-label="Filter by Priority"
          className="px-2.5 py-1.5 rounded-lg bg-slate-50 hover:bg-slate-100 text-slate-800 text-xs font-medium border border-slate-200 focus:outline-none focus:border-blue-600 cursor-pointer"
        >
          <option value="ALL">Priority: All</option>
          <option value="Critical">Critical (≥ 0.85)</option>
          <option value="High">High (0.60–0.84)</option>
          <option value="Medium">Medium (0.35–0.59)</option>
          <option value="Low">Low (&lt; 0.35)</option>
        </select>

        <select
          value={filters.depth}
          onChange={(e) => onFilterChange({ ...filters, depth: e.target.value })}
          aria-label="Filter by Dependency Depth"
          className="px-2.5 py-1.5 rounded-lg bg-slate-50 hover:bg-slate-100 text-slate-800 text-xs font-medium border border-slate-200 focus:outline-none focus:border-blue-600 cursor-pointer"
        >
          <option value="ALL">Depth: All</option>
          <option value="1">Direct (d=1)</option>
          <option value="2">Transitive (d=2)</option>
          <option value="3">Deep Transitive (d≥3)</option>
        </select>

        <button
          type="button"
          onClick={() => onFilterChange({ ...filters, highEpssOnly: !filters.highEpssOnly })}
          className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors cursor-pointer ${
            filters.highEpssOnly
              ? 'bg-blue-50 text-blue-700 border-blue-200 font-semibold'
              : 'bg-slate-50 hover:bg-slate-100 text-slate-700 border-slate-200'
          }`}
          aria-pressed={filters.highEpssOnly}
        >
          High EPSS (≥ 50%)
        </button>

        {hasActiveFilters && (
          <button
            type="button"
            onClick={onReset}
            className="text-xs font-semibold text-blue-600 hover:text-blue-700 hover:underline ml-auto px-2 py-1 cursor-pointer"
          >
            Clear filters
          </button>
        )}
      </div>
    </div>
  )
}

export default FilterFacetBar
