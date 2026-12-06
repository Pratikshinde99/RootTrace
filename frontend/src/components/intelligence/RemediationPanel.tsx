import React, { useState } from 'react'
import { ArrowRight, Check, Copy } from 'lucide-react'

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

  const hasValidFix = Boolean(fixedVersion && fixedVersion !== 'None' && fixedVersion !== 'Unfixed')
  const isPyPi = remediationCommand.trim().toLowerCase().startsWith('pip ')

  const copyToClipboard = (text: string, key: string) => {
    navigator.clipboard.writeText(text)
    setCopiedSnippet(key)
    setTimeout(() => setCopiedSnippet(null), 2000)
  }

  const overrideJson = hasValidFix
    ? isPyPi
      ? `${packageName}==${fixedVersion}`
      : `{\n  "overrides": {\n    "${packageName}": "^${fixedVersion}"\n  }\n}`
    : isPyPi
    ? '# No fixed version reported by advisory feeds yet'
    : `// No fixed version reported by advisory feeds yet`

  return (
    <section
      className={`p-5 rounded-xl bg-white shadow-xs flex flex-col gap-4 border border-slate-200 ${className}`}
    >
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <h2 className="text-base font-bold text-slate-900">Recommended Fix</h2>
        <span className="text-[11px] px-2 py-0.5 rounded-full bg-slate-100 text-slate-700 font-medium border border-slate-200">
          Impact: {compatibilityImpact}
        </span>
      </div>

      {/* Installed -> Fixed Version Comparison */}
      <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 flex items-center justify-between gap-2">
        <div className="flex flex-col">
          <span className="text-[11px] font-medium text-slate-500">Installed</span>
          <span className="font-mono text-sm font-bold text-red-600">{installedVersion}</span>
        </div>

        <ArrowRight className="w-4 h-4 text-slate-400 shrink-0" />

        <div className="flex flex-col text-right">
          <span className="text-[11px] font-medium text-slate-500">Fixed Version</span>
          <span
            className={`font-mono text-sm font-bold ${
              hasValidFix ? 'text-emerald-600' : 'text-slate-500'
            }`}
          >
            {hasValidFix ? fixedVersion : 'Not available'}
          </span>
        </div>
      </div>

      {hasValidFix ? (
        <>
          {/* Option 1: Lockfile / Manifest pin */}
          <div className="flex flex-col gap-1.5">
            <span className="text-xs font-semibold text-slate-700">
              {isPyPi ? (
                <>
                  Option 1: Pin version in <code className="font-mono">requirements.txt</code>
                </>
              ) : (
                <>
                  Option 1: Add override in <code className="font-mono">package.json</code>
                </>
              )}
            </span>
            <div className="relative">
              <pre className="p-3 rounded-lg bg-slate-900 text-slate-100 font-mono text-xs overflow-x-auto">
                {overrideJson}
              </pre>
              <button
                type="button"
                onClick={() => copyToClipboard(overrideJson, 'override')}
                className="absolute top-2 right-2 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] flex items-center gap-1 cursor-pointer"
              >
                {copiedSnippet === 'override' ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>{copiedSnippet === 'override' ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
          </div>

          {/* Option 2: CLI command */}
          <div className="flex flex-col gap-1.5">
            <span className="text-xs font-semibold text-slate-700">Option 2: Run CLI command</span>
            <div className="p-2.5 rounded-lg bg-slate-100 border border-slate-200 font-mono text-xs text-slate-900 flex items-center justify-between gap-2">
              <span className="truncate">{remediationCommand}</span>
              <button
                type="button"
                onClick={() => copyToClipboard(remediationCommand, 'cli')}
                className="text-slate-600 hover:text-slate-900 shrink-0 p-1 cursor-pointer"
                aria-label="Copy CLI command"
              >
                {copiedSnippet === 'cli' ? (
                  <Check className="w-4 h-4 text-emerald-600" />
                ) : (
                  <Copy className="w-4 h-4" />
                )}
              </button>
            </div>
          </div>
        </>
      ) : (
        <p className="text-xs text-slate-600 leading-relaxed">
          Upstream advisories have not published a fixed version yet. Consider replacing or isolating <code className="font-mono">{packageName}</code>.
        </p>
      )}

      <p className="text-[11px] text-slate-500 pt-1 border-t border-slate-100">
        Verify compatibility by running your project test suite after updating.
      </p>
    </section>
  )
}

export default RemediationPanel
