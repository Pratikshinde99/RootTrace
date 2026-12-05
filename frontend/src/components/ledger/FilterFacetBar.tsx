import React from 'react'
import Icon from '../common/Icon'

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
  onRefresh: () => void
}

export const FilterFacetBar: React.FC<FilterFacetBarProps> = ({
  filters,
  onFilterChange,
  onReset,
  onExportSarif,
  onExportCsv,
  onRefresh,
}) => {
  return (
    <div className="flex flex-col gap-space-sm bg-surface-container-lowest p-space-md rounded-xl shadow-sm border border-surface-container-high/60">
      <div className="flex flex-col xl:flex-row items-stretch xl:items-center justify-between gap-space-md">
        {/* Search Input */}
        <div className="relative flex-1">
          <label htmlFor="findings-search-input" className="sr-only">
            Filter by CVE, package name, CWE or manifest
          </label>
          <Icon
            name="search"
            size={18}
            className="absolute left-3 top-1/2 -translate-y-1/2 text-[#55534E] select-none"
            aria-hidden="true"
          />
          <input
            id="findings-search-input"
            aria-label="Filter by CVE, package name, CWE or manifest"
            type="text"
            value={filters.searchQuery}
            onChange={(e) => onFilterChange({ ...filters, searchQuery: e.target.value })}
            placeholder="Filter by CVE, package name, CWE..."
            className="w-full pl-9 pr-16 py-2 bg-surface-container-low rounded-lg font-body-sm text-body-sm text-on-surface placeholder:text-[#55534E] focus:outline-none focus:bg-surface-container focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 transition-all border border-surface-container-high/40"
          />
          <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center">
            <kbd className="min-w-[40px] h-6 px-1.5 rounded bg-surface-container text-[#44403C] font-code-inline text-xs flex items-center justify-center font-medium select-none whitespace-nowrap border border-surface-container-high">
              ⌘K
            </kbd>
          </div>
        </div>

        {/* Utility Export & Action Strip */}
        <div className="flex items-center gap-space-sm shrink-0 flex-wrap">
          <button
            onClick={onExportSarif}
            aria-label="Export findings as SARIF report"
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-surface-container-low hover:bg-surface-container font-label-md text-label-md text-on-surface transition-colors shadow-sm focus-visible:ring-2 focus-visible:ring-primary outline-none whitespace-nowrap border border-surface-container-high/40"
          >
            <Icon name="file_download" size={16} className="text-[#55534E]" aria-hidden="true" />
            <span className="whitespace-nowrap">Export SARIF</span>
          </button>

          <button
            onClick={onExportCsv}
            aria-label="Export findings as CSV Ledger"
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-surface-container-low hover:bg-surface-container font-label-md text-label-md text-on-surface transition-colors shadow-sm focus-visible:ring-2 focus-visible:ring-primary outline-none whitespace-nowrap border border-surface-container-high/40"
          >
            <Icon name="table_view" size={16} className="text-[#55534E]" aria-hidden="true" />
            <span className="whitespace-nowrap">CSV Ledger</span>
          </button>

          <button
            onClick={onRefresh}
            aria-label="Refresh Telemetry and Recompute Priorities"
            className="p-2 rounded-lg bg-primary hover:bg-primary-hover text-on-primary transition-colors shadow-sm focus-visible:ring-2 focus-visible:ring-primary outline-none flex items-center justify-center"
            title="Refresh Telemetry"
          >
            <Icon name="sync" size={18} aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Compact Filter Facets */}
      <div className="flex flex-wrap items-center gap-space-xs pt-1">
        <span className="font-label-sm text-label-sm text-secondary uppercase tracking-wider mr-1">
          Facets:
        </span>

        {/* Priority Filter */}
        <div className="relative inline-flex items-center">
          <select
            value={filters.priority}
            onChange={(e) => onFilterChange({ ...filters, priority: e.target.value })}
            aria-label="Filter by Priority"
            className="appearance-none pl-2.5 pr-7 py-1 rounded bg-surface-container-low hover:bg-surface-container text-on-surface font-label-sm text-label-sm transition-colors border border-surface-container-high/40 focus:outline-none focus:ring-1 focus:ring-primary cursor-pointer"
          >
            <option value="ALL">Priority: All</option>
            <option value="Critical">Critical (≥0.85)</option>
            <option value="High">High (0.60–0.84)</option>
            <option value="Medium">Medium (0.35–0.59)</option>
            <option value="Low">Low (&lt;0.35)</option>
          </select>
          <Icon
            name="expand_more"
            size={14}
            className="text-secondary pointer-events-none absolute right-1.5"
            aria-hidden="true"
          />
        </div>

        {/* High EPSS Toggle */}
        <button
          onClick={() => onFilterChange({ ...filters, highEpssOnly: !filters.highEpssOnly })}
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded font-label-sm text-label-sm transition-colors border outline-none focus-visible:ring-1 focus-visible:ring-primary ${
            filters.highEpssOnly
              ? 'bg-primary/10 text-primary border-primary/30 font-semibold'
              : 'bg-surface-container-low hover:bg-surface-container text-on-surface border-surface-container-high/40'
          }`}
          aria-pressed={filters.highEpssOnly}
        >
          <span>High EPSS ≥ 50%</span>
          <Icon
            name={filters.highEpssOnly ? 'check' : 'toggle_off'}
            size={14}
            aria-hidden="true"
          />
        </button>

        {/* Depth Filter */}
        <div className="relative inline-flex items-center">
          <select
            value={filters.depth}
            onChange={(e) => onFilterChange({ ...filters, depth: e.target.value })}
            aria-label="Filter by Depth"
            className="appearance-none pl-2.5 pr-7 py-1 rounded bg-surface-container-low hover:bg-surface-container text-on-surface font-label-sm text-label-sm transition-colors border border-surface-container-high/40 focus:outline-none focus:ring-1 focus:ring-primary cursor-pointer"
          >
            <option value="ALL">Depth: All</option>
            <option value="1">Direct (d=1)</option>
            <option value="2">Transitive (d=2)</option>
            <option value="3">Deep Transitive (d≥3)</option>
          </select>
          <Icon
            name="expand_more"
            size={14}
            className="text-secondary pointer-events-none absolute right-1.5"
            aria-hidden="true"
          />
        </div>

        {/* Ecosystem Filter */}
        <div className="relative inline-flex items-center">
          <select
            value={filters.ecosystem}
            onChange={(e) => onFilterChange({ ...filters, ecosystem: e.target.value })}
            aria-label="Filter by Ecosystem"
            className="appearance-none pl-2.5 pr-7 py-1 rounded bg-surface-container-low hover:bg-surface-container text-on-surface font-label-sm text-label-sm transition-colors border border-surface-container-high/40 focus:outline-none focus:ring-1 focus:ring-primary cursor-pointer"
          >
            <option value="ALL">Ecosystem: All</option>
            <option value="npm">npm</option>
            <option value="Maven">Maven</option>
            <option value="PyPI">PyPI</option>
          </select>
          <Icon
            name="expand_more"
            size={14}
            className="text-secondary pointer-events-none absolute right-1.5"
            aria-hidden="true"
          />
        </div>

        {/* Reset button */}
        <button
          onClick={onReset}
          className="font-label-sm text-label-sm text-primary hover:underline ml-auto outline-none focus-visible:ring-1 focus-visible:ring-primary px-1 rounded"
        >
          Reset Filters
        </button>
      </div>
    </div>
  )
}
export default FilterFacetBar
