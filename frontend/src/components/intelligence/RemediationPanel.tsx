import React, { useState } from 'react'
import Icon from '../common/Icon'

interface RemediationPanelProps {
  installedVersion: string
  fixedVersion: string
  packageName: string
  remediationCommand: string
  compatibilityImpact: string
  className?: string
}

export const RemediationPanel: React.FC<RemediationPanelProps> = ({
  installedVersion,
  fixedVersion,
  packageName,
  remediationCommand,
  compatibilityImpact = 'Low',
  className = '',
}) => {
  const [copiedSnippet, setCopiedSnippet] = useState<string | null>(null)

  const copyToClipboard = (text: string, key: string) => {
    navigator.clipboard.writeText(text)
    setCopiedSnippet(key)
    setTimeout(() => setCopiedSnippet(null), 2000)
  }

  const overrideJson = `{\n  "overrides": {\n    "${packageName}": "^${fixedVersion}"\n  }\n}`

  return (
    <section
      className={`p-space-lg rounded bg-surface-container-lowest shadow-md flex flex-col gap-space-md border border-surface-container-high/60 ${className}`}
    >
      <div className="flex items-center justify-between pb-space-sm flex-wrap gap-2">
        <div className="flex items-center gap-space-xs">
          <Icon name="healing" size={20} className="text-primary" aria-hidden="true" />
          <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold tracking-tight">
            Remediation Action
          </h2>
        </div>
        <span className="font-label-sm text-label-sm px-2 py-0.5 rounded bg-surface-container text-on-surface-variant font-semibold">
          Expected compatibility impact: {compatibilityImpact}
        </span>
      </div>

      <p className="font-body-sm text-body-sm text-on-surface-variant leading-relaxed">
        Application-level compatibility should be verified through the project's test suite.
      </p>

      {/* Version Differential Ribbon */}
      <div className="p-space-md rounded bg-surface-container-low flex items-center justify-between border border-surface-container-high/40">
        <div className="flex flex-col">
          <span className="font-label-sm text-label-sm text-secondary">Installed Version</span>
          <span className="font-code-inline text-code-inline text-error font-semibold">
            {installedVersion}
          </span>
        </div>
        <Icon name="trending_flat" size={18} className="text-outline select-none" aria-hidden="true" />
        <div className="flex flex-col text-right">
          <span className="font-label-sm text-label-sm text-secondary">Recommended Fix</span>
          <span className="font-code-inline text-code-inline text-primary font-bold">
            {fixedVersion}
          </span>
        </div>
      </div>

      {/* Strategy 1: npm override (Recommended) */}
      <div className="flex flex-col gap-space-xs">
        <div className="flex items-center justify-between">
          <span className="font-label-sm text-label-sm uppercase tracking-wider text-on-surface font-semibold">
            Option A: npm override (Recommended)
          </span>
          <span className="font-label-sm text-label-sm text-primary font-medium">
            Leaves parent specifier untouched
          </span>
        </div>
        <p className="font-body-sm text-body-sm text-secondary">
          Inject this lockfile resolution override in your root <code className="font-code-inline">package.json</code>:
        </p>

        <div className="relative group mt-1">
          <pre className="p-space-sm rounded bg-surface-container-high font-code-inline text-code-inline text-on-surface overflow-x-auto text-[12px] border border-surface-container-high/80">
            {overrideJson}
          </pre>
          <button
            onClick={() => copyToClipboard(overrideJson, 'override')}
            className="absolute top-2 right-2 px-2 py-1 rounded bg-surface-container-lowest text-on-surface font-label-sm text-label-sm shadow-sm hover:bg-surface-container flex items-center gap-1 transition-all cursor-pointer border border-surface-container-high/60 focus-visible:ring-2 focus-visible:ring-primary outline-none"
            aria-label="Copy package.json override snippet"
          >
            <Icon name={copiedSnippet === 'override' ? 'check' : 'content_copy'} size={14} aria-hidden="true" />
            <span>{copiedSnippet === 'override' ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      </div>

      {/* Strategy 2: Copyable CLI Command */}
      <div className="flex flex-col gap-space-xs pt-2">
        <span className="font-label-sm text-label-sm uppercase tracking-wider text-secondary font-medium">
          Option B: Copyable CLI Command
        </span>
        <div className="relative group mt-1">
          <div className="p-space-sm rounded bg-surface-container-high font-code-inline text-code-inline text-on-surface flex items-center justify-between text-[12px] border border-surface-container-high/80">
            <span className="truncate pr-2">{remediationCommand}</span>
            <button
              onClick={() => copyToClipboard(remediationCommand, 'cli')}
              className="text-secondary hover:text-on-surface ml-2 shrink-0 p-1 rounded focus-visible:ring-1 focus-visible:ring-primary outline-none"
              aria-label="Copy CLI command to clipboard"
              title="Copy Command"
            >
              <Icon name={copiedSnippet === 'cli' ? 'check' : 'content_copy'} size={15} aria-hidden="true" />
            </button>
          </div>
        </div>
      </div>

      {/* Action Dispatch CTA */}
      <div className="flex flex-col gap-space-xs pt-space-sm">
        <button
          onClick={() => copyToClipboard(overrideJson, 'override-main')}
          className="w-full py-2.5 px-space-md rounded bg-primary hover:bg-primary-hover text-on-primary font-label-lg text-label-lg shadow transition-all flex items-center justify-center gap-2 cursor-pointer active:scale-[0.99] focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 outline-none"
        >
          <Icon name={copiedSnippet === 'override-main' ? 'check' : 'content_copy'} size={18} aria-hidden="true" />
          <span>{copiedSnippet === 'override-main' ? 'Copied to Clipboard' : 'Copy Transitive Override'}</span>
        </button>

        <button
          className="w-full py-2 px-space-md rounded bg-surface-container-low text-on-surface hover:bg-surface-container font-label-lg text-label-lg transition-all flex items-center justify-center gap-2 border border-surface-container-high/60 focus-visible:ring-2 focus-visible:ring-primary outline-none"
        >
          <Icon name="tune" size={18} className="text-secondary" aria-hidden="true" />
          <span>Configure Policy Exception</span>
        </button>
      </div>

      <div className="text-center font-body-sm text-[12px] text-secondary pt-1">
        Resolved from repository lockfile dependency graph.
      </div>
    </section>
  )
}
export default RemediationPanel
