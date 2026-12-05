/**
 * frontend/src/components/scan/RepositoryOnboardingCard.tsx
 * Repository onboarding and live security scan launcher.
 * Connects directly to RootTrace backend API.
 */

import React, { useState } from 'react'
import { useScan } from '../../context/ScanContext'
import Icon from '../common/Icon'

export const RepositoryOnboardingCard: React.FC = () => {
  const {
    startRepositoryScan,
    startLockfileScan,
    isLoading,
    scanStep,
    scanError,
    clearError,
    scansList,
    currentScan,
    selectScan,
    isDemoMode,
    setDemoMode,
  } = useScan()

  const [inputMode, setInputMode] = useState<'github' | 'upload'>('github')
  const [repoUrl, setRepoUrl] = useState<string>('')
  const [branch, setBranch] = useState<string>('')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [validationError, setValidationError] = useState<string | null>(null)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setValidationError(null)
    clearError()

    if (inputMode === 'github') {
      const trimmed = repoUrl.trim()
      if (!trimmed) {
        setValidationError('Please provide a GitHub repository URL.')
        return
      }

      if (!trimmed.startsWith('https://github.com/')) {
        setValidationError('Only HTTPS GitHub URLs are supported (e.g. https://github.com/owner/repo).')
        return
      }

      const parts = trimmed.replace('https://github.com/', '').split('/')
      if (parts.length < 2 || !parts[0] || !parts[1]) {
        setValidationError('Repository URL must specify both owner and repository name.')
        return
      }

      await startRepositoryScan(trimmed, branch.trim() || undefined)
    } else {
      if (!selectedFile) {
        setValidationError('Please select a package-lock.json file to upload.')
        return
      }
      if (!selectedFile.name.endsWith('.json')) {
        setValidationError('Uploaded file must be a JSON lockfile (e.g. package-lock.json).')
        return
      }
      await startLockfileScan(selectedFile, undefined, branch.trim() || undefined)
    }
  }

  return (
    <div className="bg-surface-container-lowest rounded-xl p-5 md:p-6 shadow-sm border border-surface-container-high/60 flex flex-col gap-4">
      {/* Header & Mode Switch */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-surface-container-high/40 pb-4">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-primary-container flex items-center justify-center text-on-primary">
            <Icon name="security" size={18} />
          </div>
          <div className="flex flex-col">
            <h2 className="font-headline-sm text-base text-on-surface font-semibold tracking-tight">
              Repository Onboarding &amp; Scan Execution
            </h2>
            <p className="font-body-sm text-xs text-secondary">
              Ingest a public GitHub npm codebase or upload a package-lock.json to execute deterministic risk triage.
            </p>
          </div>
        </div>

        {/* Mode & Demo Controls */}
        <div className="flex items-center gap-2 self-start sm:self-auto flex-wrap">
          <div className="flex items-center bg-surface-container-low p-0.5 rounded-lg border border-surface-container-high/60 text-xs font-label-sm">
            <button
              type="button"
              onClick={() => {
                setInputMode('github')
                setValidationError(null)
              }}
              className={`px-2.5 py-1 rounded transition-colors ${
                inputMode === 'github'
                  ? 'bg-surface-container-lowest text-on-surface font-semibold shadow-xs'
                  : 'text-secondary hover:text-on-surface'
              }`}
            >
              Public GitHub
            </button>
            <button
              type="button"
              onClick={() => {
                setInputMode('upload')
                setValidationError(null)
              }}
              className={`px-2.5 py-1 rounded transition-colors ${
                inputMode === 'upload'
                  ? 'bg-surface-container-lowest text-on-surface font-semibold shadow-xs'
                  : 'text-secondary hover:text-on-surface'
              }`}
            >
              Upload Lockfile
            </button>
          </div>

          <button
            type="button"
            onClick={() => setDemoMode(!isDemoMode)}
            className={`px-2.5 py-1 text-xs rounded border transition-colors flex items-center gap-1.5 font-code-inline ${
              isDemoMode
                ? 'bg-primary-container/20 border-primary text-primary font-bold'
                : 'bg-surface-container-low border-surface-container-high/60 text-secondary hover:text-on-surface'
            }`}
            title="Toggle between live scanned results and static Tracefield demonstration fixture"
          >
            <span className={`w-2 h-2 rounded-full ${isDemoMode ? 'bg-primary' : 'bg-secondary'}`} />
            <span>{isDemoMode ? 'DEMO FIXTURE ACTIVE' : 'LIVE SCAN MODE'}</span>
          </button>
        </div>
      </div>

      {/* Form Controls */}
      <form onSubmit={handleSubmit} className="flex flex-col gap-3">
        {inputMode === 'github' ? (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            <div className="md:col-span-8 flex flex-col gap-1">
              <label htmlFor="repo-url-input" className="font-label-sm text-xs text-secondary font-medium">
                Public GitHub Repository URL
              </label>
              <div className="relative">
                <input
                  id="repo-url-input"
                  type="url"
                  disabled={isLoading}
                  placeholder="https://github.com/owner/repository"
                  value={repoUrl}
                  onChange={(e) => {
                    setRepoUrl(e.target.value)
                    setValidationError(null)
                  }}
                  className="w-full px-3 py-2 pl-9 rounded-lg bg-surface-container-lowest border border-surface-container-high focus:border-primary text-on-surface font-code-inline text-xs outline-none transition-colors disabled:opacity-60"
                />
                <Icon
                  name="hub"
                  size={16}
                  className="absolute left-3 top-2.5 text-secondary pointer-events-none"
                />
              </div>
            </div>

            <div className="md:col-span-2 flex flex-col gap-1">
              <label htmlFor="repo-branch-input" className="font-label-sm text-xs text-secondary font-medium">
                Branch (Optional)
              </label>
              <input
                id="repo-branch-input"
                type="text"
                disabled={isLoading}
                placeholder="main"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-surface-container-high focus:border-primary text-on-surface font-code-inline text-xs outline-none transition-colors disabled:opacity-60"
              />
            </div>

            <div className="md:col-span-2">
              <button
                type="submit"
                disabled={isLoading}
                className="w-full px-4 py-2 bg-primary text-on-primary hover:bg-primary-hover font-label-lg text-xs font-semibold rounded-lg transition-colors flex items-center justify-center gap-1.5 shadow-sm disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
              >
                {isLoading ? (
                  <>
                    <Icon name="sync" size={14} className="animate-spin" />
                    <span>Scanning...</span>
                  </>
                ) : (
                  <>
                    <Icon name="bolt" size={14} />
                    <span>Launch Scan</span>
                  </>
                )}
              </button>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            <div className="md:col-span-8 flex flex-col gap-1">
              <label htmlFor="lockfile-file-input" className="font-label-sm text-xs text-secondary font-medium">
                Choose npm package-lock.json file
              </label>
              <input
                id="lockfile-file-input"
                type="file"
                accept=".json"
                disabled={isLoading}
                onChange={(e) => {
                  if (e.target.files && e.target.files[0]) {
                    setSelectedFile(e.target.files[0])
                    setValidationError(null)
                  }
                }}
                className="w-full px-3 py-1.5 rounded-lg bg-surface-container-lowest border border-surface-container-high text-on-surface font-code-inline text-xs file:mr-3 file:py-1 file:px-2.5 file:rounded file:border-0 file:bg-surface-container file:text-on-surface file:text-xs file:font-medium disabled:opacity-60"
              />
            </div>

            <div className="md:col-span-2 flex flex-col gap-1">
              <label htmlFor="upload-branch-input" className="font-label-sm text-xs text-secondary font-medium">
                Target Ref / Label
              </label>
              <input
                id="upload-branch-input"
                type="text"
                disabled={isLoading}
                placeholder="local-build"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-surface-container-lowest border border-surface-container-high focus:border-primary text-on-surface font-code-inline text-xs outline-none transition-colors disabled:opacity-60"
              />
            </div>

            <div className="md:col-span-2">
              <button
                type="submit"
                disabled={isLoading}
                className="w-full px-4 py-2 bg-primary text-on-primary hover:bg-primary-hover font-label-lg text-xs font-semibold rounded-lg transition-colors flex items-center justify-center gap-1.5 shadow-sm disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
              >
                {isLoading ? (
                  <>
                    <Icon name="sync" size={14} className="animate-spin" />
                    <span>Processing...</span>
                  </>
                ) : (
                  <>
                    <Icon name="file_download" size={14} />
                    <span>Upload &amp; Scan</span>
                  </>
                )}
              </button>
            </div>
          </div>
        )}
      </form>

      {/* Loading Progress Indicator */}
      {isLoading && (
        <div className="p-3 rounded-lg bg-surface-container-low border border-primary/30 flex items-center gap-3 animate-fadeIn">
          <Icon name="sync" size={18} className="text-primary animate-spin shrink-0" />
          <div className="flex flex-col gap-0.5 flex-1">
            <span className="font-code-inline text-xs font-semibold text-on-surface">
              Pipeline In Progress
            </span>
            <span className="font-body-sm text-xs text-secondary">
              {scanStep || 'Executing dependency graph resolution and multi-source intelligence correlation...'}
            </span>
          </div>
        </div>
      )}

      {/* Validation Error Alert */}
      {validationError && (
        <div className="p-3 rounded-lg bg-error-container/20 border border-error-container text-on-error-container text-xs flex items-center justify-between gap-2 animate-fadeIn">
          <div className="flex items-center gap-2">
            <Icon name="warning" size={16} className="text-error" />
            <span>{validationError}</span>
          </div>
          <button
            type="button"
            onClick={() => setValidationError(null)}
            className="hover:opacity-75 transition-opacity"
            aria-label="Dismiss error"
          >
            <Icon name="close" size={14} />
          </button>
        </div>
      )}

      {/* Backend API Error Alert */}
      {scanError && (
        <div className="p-3 rounded-lg bg-error-container/20 border border-error-container text-on-error-container text-xs flex items-center justify-between gap-2 animate-fadeIn">
          <div className="flex items-center gap-2">
            <Icon name="warning" size={16} className="text-error" />
            <span>Scan Error: {scanError}</span>
          </div>
          <button
            type="button"
            onClick={clearError}
            className="hover:opacity-75 transition-opacity"
            aria-label="Dismiss error"
          >
            <Icon name="close" size={14} />
          </button>
        </div>
      )}

      {/* Historical Scans Picker Bar */}
      {scansList.length > 0 && (
        <div className="pt-2 border-t border-surface-container-high/40 flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2 text-xs text-secondary font-code-inline">
            <Icon name="timeline" size={14} />
            <span>Persisted Scans ({scansList.length}):</span>
          </div>
          <div className="flex items-center gap-1.5 flex-wrap">
            {scansList.slice(0, 4).map((s) => {
              const isSelected = currentScan?.scan_id === s.scan_id
              return (
                <button
                  key={s.scan_id}
                  type="button"
                  onClick={() => selectScan(s.scan_id)}
                  className={`px-2 py-0.5 rounded text-[11px] font-code-inline transition-colors border ${
                    isSelected
                      ? 'bg-primary text-on-primary border-primary font-semibold'
                      : 'bg-surface-container-low text-secondary border-surface-container-high hover:text-on-surface'
                  }`}
                >
                  {s.repository_name || 'root'} ({s.finding_count} findings)
                </button>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}

export default RepositoryOnboardingCard
