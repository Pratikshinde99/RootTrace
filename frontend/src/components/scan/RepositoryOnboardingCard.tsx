/**
 * frontend/src/components/scan/RepositoryOnboardingCard.tsx
 * Clean project scan input supporting public GitHub repos or package-lock.json upload.
 */

import React, { useState, useEffect, useRef } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useScan } from '../../context/useScan'
import Icon from '../common/Icon'

export const RepositoryOnboardingCard: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams()
  const cardRef = useRef<HTMLDivElement>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const urlInputRef = useRef<HTMLInputElement>(null)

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
  } = useScan()

  const [inputMode, setInputMode] = useState<'github' | 'upload'>('upload')
  const [repoUrl, setRepoUrl] = useState<string>('')
  const [branch, setBranch] = useState<string>('')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [validationError, setValidationError] = useState<string | null>(null)
  const [highlighted, setHighlighted] = useState<boolean>(false)

  // Respond to Header "New Scan" button click from any page (including /overview itself)
  const newScanTrigger = searchParams.get('newScan')
  useEffect(() => {
    if (!newScanTrigger) return

    cardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' })

    const focusTimer = setTimeout(() => {
      setValidationError(null)
      clearError()
      setSelectedFile(null)
      setRepoUrl('')
      setBranch('')
      if (fileInputRef.current) fileInputRef.current.value = ''
      setHighlighted(true)

      if (inputMode === 'github') {
        urlInputRef.current?.focus()
      } else {
        fileInputRef.current?.focus()
      }

      const next = new URLSearchParams(searchParams)
      next.delete('newScan')
      setSearchParams(next, { replace: true })
    }, 150)

    const ringTimer = setTimeout(() => setHighlighted(false), 1600)

    return () => {
      clearTimeout(focusTimer)
      clearTimeout(ringTimer)
    }
  }, [newScanTrigger, inputMode, clearError, searchParams, setSearchParams])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setValidationError(null)
    clearError()

    if (inputMode === 'github') {
      const trimmed = repoUrl.trim()
      if (!trimmed) {
        setValidationError('Please enter a public GitHub repository URL.')
        return
      }
      if (!trimmed.startsWith('https://github.com/')) {
        setValidationError('URL must start with https://github.com/ (e.g. https://github.com/lodash/lodash).')
        return
      }
      const parts = trimmed.replace('https://github.com/', '').split('/')
      if (parts.length < 2 || !parts[0] || !parts[1]) {
        setValidationError('URL must include both owner and repository name.')
        return
      }
      await startRepositoryScan(trimmed, branch.trim() || undefined)
    } else {
      if (!selectedFile) {
        setValidationError('Please select a package-lock.json, poetry.lock, or requirements.txt file.')
        return
      }
      const lower = selectedFile.name.toLowerCase()
      if (!lower.endsWith('.json') && !lower.endsWith('.lock') && !lower.endsWith('.txt')) {
        setValidationError(
          'File must be package-lock.json (.json), poetry.lock (.lock), or requirements.txt (.txt).'
        )
        return
      }
      await startLockfileScan(selectedFile, undefined, branch.trim() || undefined)
    }
  }

  return (
    <div
      id="scan-project-card"
      ref={cardRef}
      className={`bg-white rounded-xl p-5 md:p-6 shadow-xs border flex flex-col gap-4 transition-all duration-300 ${highlighted ? 'border-blue-600 ring-4 ring-blue-100' : 'border-slate-200'
        }`}
    >
      {/* Header & Input Mode Tabs */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-4">
        <div className="flex flex-col">
          <h2 className="text-base font-semibold text-slate-900">
            Scan a Project
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Analyze <code className="font-mono text-slate-700">package-lock.json</code>,{' '}
            <code className="font-mono text-slate-700">poetry.lock</code>,{' '}
            <code className="font-mono text-slate-700">requirements.txt</code>, or a public GitHub repo.
          </p>
        </div>

        <div className="inline-flex items-center bg-slate-100 p-1 rounded-lg border border-slate-200 self-start sm:self-auto">
          <button
            type="button"
            onClick={() => {
              setInputMode('upload')
              setValidationError(null)
            }}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${inputMode === 'upload'
              ? 'bg-white text-slate-900 shadow-xs font-semibold'
              : 'text-slate-600 hover:text-slate-900'
              }`}
          >
            Upload Lockfile
          </button>
          <button
            type="button"
            onClick={() => {
              setInputMode('github')
              setValidationError(null)
            }}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${inputMode === 'github'
              ? 'bg-white text-slate-900 shadow-xs font-semibold'
              : 'text-slate-600 hover:text-slate-900'
              }`}
          >
            GitHub Repository
          </button>
        </div>
      </div>

      {/* Form Controls */}
      <form onSubmit={handleSubmit} className="flex flex-col gap-3">
        {inputMode === 'github' ? (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            <div className="md:col-span-7 flex flex-col gap-1.5">
              <label htmlFor="repo-url-input" className="text-xs font-medium text-slate-700">
                GitHub Repository URL
              </label>
              <input
                ref={urlInputRef}
                id="repo-url-input"
                type="url"
                disabled={isLoading}
                placeholder="https://github.com/owner/repository"
                value={repoUrl}
                onChange={(e) => {
                  setRepoUrl(e.target.value)
                  setValidationError(null)
                }}
                className="w-full px-3 py-2 rounded-lg bg-white border border-slate-300 focus:border-blue-600 focus:ring-2 focus:ring-blue-100 text-slate-900 font-mono text-xs outline-none transition-all disabled:opacity-60"
              />
            </div>

            <div className="md:col-span-3 flex flex-col gap-1.5">
              <label htmlFor="repo-branch-input" className="text-xs font-medium text-slate-700">
                Branch (optional)
              </label>
              <input
                id="repo-branch-input"
                type="text"
                disabled={isLoading}
                placeholder="main"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-white border border-slate-300 focus:border-blue-600 focus:ring-2 focus:ring-blue-100 text-slate-900 font-mono text-xs outline-none transition-all disabled:opacity-60"
              />
            </div>

            <div className="md:col-span-2">
              <button
                type="submit"
                disabled={isLoading}
                className="w-full px-4 py-2 bg-blue-600 text-white hover:bg-blue-700 text-xs font-semibold rounded-lg transition-colors flex items-center justify-center gap-1.5 shadow-xs disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
              >
                {isLoading ? (
                  <>
                    <Icon name="sync" size={14} className="animate-spin" />
                    <span>Scanning...</span>
                  </>
                ) : (
                  <span>Scan Repo</span>
                )}
              </button>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            <div className="md:col-span-7 flex flex-col gap-1.5">
              <label htmlFor="lockfile-file-input" className="text-xs font-medium text-slate-700">
                Select lockfile (<code className="font-mono">package-lock.json</code>, <code className="font-mono">poetry.lock</code>, <code className="font-mono">requirements.txt</code>)
              </label>
              <input
                ref={fileInputRef}
                id="lockfile-file-input"
                type="file"
                accept=".json,.lock,.txt"
                disabled={isLoading}
                onChange={(e) => {
                  if (e.target.files && e.target.files[0]) {
                    setSelectedFile(e.target.files[0])
                    setValidationError(null)
                  }
                }}
                className="w-full px-3 py-1.5 rounded-lg bg-white border border-slate-300 text-slate-900 font-mono text-xs file:mr-3 file:py-1 file:px-3 file:rounded-md file:border-0 file:bg-slate-100 file:text-slate-700 file:text-xs file:font-semibold hover:file:bg-slate-200 disabled:opacity-60 cursor-pointer"
              />
            </div>

            <div className="md:col-span-3 flex flex-col gap-1.5">
              <label htmlFor="upload-branch-input" className="text-xs font-medium text-slate-700">
                Label / Branch (optional)
              </label>
              <input
                id="upload-branch-input"
                type="text"
                disabled={isLoading}
                placeholder="main"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-white border border-slate-300 focus:border-blue-600 focus:ring-2 focus:ring-blue-100 text-slate-900 font-mono text-xs outline-none transition-all disabled:opacity-60"
              />
            </div>

            <div className="md:col-span-2">
              <button
                type="submit"
                disabled={isLoading}
                className="w-full px-4 py-2 bg-blue-600 text-white hover:bg-blue-700 text-xs font-semibold rounded-lg transition-colors flex items-center justify-center gap-1.5 shadow-xs disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
              >
                {isLoading ? (
                  <>
                    <Icon name="sync" size={14} className="animate-spin" />
                    <span>Scanning...</span>
                  </>
                ) : (
                  <span>Upload &amp; Scan</span>
                )}
              </button>
            </div>
          </div>
        )}
      </form>

      {/* Progress */}
      {isLoading && (
        <div className="p-3 rounded-lg bg-blue-50 border border-blue-200 flex items-center gap-3">
          <Icon name="sync" size={18} className="text-blue-600 animate-spin shrink-0" />
          <div className="flex flex-col">
            <span className="text-xs font-semibold text-blue-900">Scanning dependencies...</span>
            <span className="text-xs text-blue-700">
              {scanStep || 'Resolving dependency tree and checking OSV, NVD, EPSS, and CISA KEV feeds.'}
            </span>
          </div>
        </div>
      )}

      {/* Validation / API Errors */}
      {(validationError || scanError) && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-red-800 text-xs flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Icon name="warning" size={16} className="text-red-600 shrink-0" />
            <span>{validationError || scanError}</span>
          </div>
          <button
            type="button"
            onClick={() => {
              setValidationError(null)
              clearError()
            }}
            className="text-red-600 hover:text-red-800 p-0.5 cursor-pointer"
            aria-label="Dismiss error"
          >
            <Icon name="close" size={14} />
          </button>
        </div>
      )}

      {/* Recent Scans Switcher */}
      {scansList.length > 0 && (
        <div className="pt-3 border-t border-slate-100 flex items-center justify-between gap-2 flex-wrap">
          <span className="text-xs font-medium text-slate-500">
            Recent Scans:
          </span>
          <div className="flex items-center gap-1.5 flex-wrap">
            {scansList.slice(0, 5).map((s) => {
              const isSelected = currentScan?.scan_id === s.scan_id
              return (
                <button
                  key={s.scan_id}
                  type="button"
                  onClick={() => selectScan(s.scan_id)}
                  className={`px-2.5 py-1 rounded-md text-xs font-mono transition-colors border cursor-pointer ${isSelected
                    ? 'bg-blue-600 text-white border-blue-600 font-semibold'
                    : 'bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100'
                    }`}
                >
                  {s.repository_name || 'upload'} ({s.finding_count})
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
