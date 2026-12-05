import React, { useState, useEffect } from 'react'
import Icon from '../common/Icon'
import { api, ApiError } from '../../api/client'
import type { ApiAiGuidance, ApiRemediationPlan } from '../../api/types'

interface AiGuidanceCardProps {
  findingId?: number | string | null
  repository: string
  parentPackage: string
  vulnerablePackage: string
  fixedVersion?: string | null
  isDemoMode?: boolean
  className?: string
}

export const AiGuidanceCard: React.FC<AiGuidanceCardProps> = ({
  findingId,
  repository,
  parentPackage,
  vulnerablePackage,
  fixedVersion,
  isDemoMode = false,
  className = '',
}) => {
  const [guidance, setGuidance] = useState<ApiAiGuidance | null>(null)
  const [remediationPlan, setRemediationPlan] = useState<ApiRemediationPlan | null>(null)
  const [loading, setLoading] = useState<boolean>(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [copied, setCopied] = useState<boolean>(false)

  // Load existing persisted guidance and deterministic plan on mount or finding change
  useEffect(() => {
    let active = true

    if (findingId && !isDemoMode) {
      // 1. Fetch deterministic plan
      api
        .getRemediationPlan(findingId)
        .then((plan) => {
          if (active) setRemediationPlan(plan)
        })
        .catch(() => {
          // Non-critical, ignore
        })

      // 2. Check for existing persisted guidance
      api
        .getAiGuidance(findingId)
        .then((data) => {
          if (active) {
            setGuidance(data)
            setErrorMsg(null)
          }
        })
        .catch(() => {
          // No guidance generated yet; waiting for user action
          if (active) setGuidance(null)
        })
    } else {
      setGuidance(null)
      setRemediationPlan(null)
    }

    return () => {
      active = false
    }
  }, [findingId, isDemoMode])

  const handleGenerate = async (forceRefresh: boolean = false) => {
    if (!findingId || isDemoMode) return

    setLoading(true)
    setErrorMsg(null)

    try {
      const result = await api.generateAiGuidance(findingId, forceRefresh)
      setGuidance(result)
      if (result.status === 'ERROR' || result.status === 'UNAVAILABLE') {
        setErrorMsg(result.message || 'AI Guidance is currently unavailable.')
      }
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setErrorMsg(err.message)
      } else {
        setErrorMsg('Failed to communicate with RootTrace AI Guidance service.')
      }
    } finally {
      setLoading(false)
    }
  }

  const handleCopyCommand = (cmd: string) => {
    navigator.clipboard.writeText(cmd)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <section
      className={`p-space-lg rounded bg-surface-container-lowest shadow-sm flex flex-col gap-space-sm relative border border-surface-container-high/60 ${className}`}
    >
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div className="flex items-center gap-2">
          <Icon name="psychology" size={20} className="text-primary" aria-hidden="true" />
          <h2 className="font-headline-sm text-headline-sm text-on-surface font-semibold tracking-tight">
            Evidence-Grounded AI Guidance
          </h2>
          {isDemoMode && (
            <span className="font-label-sm text-[11px] px-2 py-0.5 rounded bg-surface-container-high text-secondary border border-outline-variant/60 font-medium">
              Demo Fixture
            </span>
          )}
        </div>

        {guidance ? (
          <div className="flex items-center gap-2">
            <span
              className={`font-label-sm text-xs px-2.5 py-0.5 rounded font-semibold ${
                guidance.status === 'READY'
                  ? 'bg-emerald-500/10 text-emerald-600 border border-emerald-500/20'
                  : guidance.status === 'INSUFFICIENT_EVIDENCE'
                  ? 'bg-amber-500/10 text-amber-600 border border-amber-500/20'
                  : 'bg-surface-container text-secondary'
              }`}
            >
              {guidance.status.replace('_', ' ')}
            </span>
            <button
              type="button"
              disabled={loading}
              onClick={() => handleGenerate(true)}
              className="px-2 py-1 text-xs rounded bg-surface-container hover:bg-surface-container-high text-on-surface transition-colors flex items-center gap-1 cursor-pointer disabled:opacity-50"
              title="Regenerate guidance bypassing cache"
            >
              <Icon name="refresh" size={14} className={loading ? 'animate-spin' : ''} />
              <span>Regenerate</span>
            </button>
          </div>
        ) : (
          !isDemoMode &&
          findingId && (
            <button
              type="button"
              disabled={loading}
              onClick={() => handleGenerate(false)}
              className="px-3 py-1.5 rounded-lg bg-primary text-on-primary hover:bg-primary/90 text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-xs cursor-pointer disabled:opacity-50"
            >
              <Icon name="smart_toy" size={16} className={loading ? 'animate-spin' : ''} />
              <span>{loading ? 'Synthesizing Guidance...' : 'Generate Guidance'}</span>
            </button>
          )
        )}
      </div>

      {/* Sub-header / Disclaimer */}
      <div className="p-space-sm rounded bg-surface-container-low flex items-start gap-2 border border-surface-container-high/40">
        <Icon name="verified" size={16} className="text-primary mt-0.5 shrink-0 select-none" aria-hidden="true" />
        <span className="font-label-sm text-label-sm text-secondary leading-normal">
          Advisory interpretation strictly grounded in verified RootTrace multi-source intelligence. Review before applying.
        </span>
      </div>

      {/* Loading state */}
      {loading && (
        <div className="py-8 flex flex-col items-center justify-center gap-3 text-secondary">
          <div className="w-8 h-8 rounded-full border-2 border-primary border-t-transparent animate-spin" />
          <p className="font-body-sm text-xs font-medium">
            Synthesizing bounded evidence context via structured schema...
          </p>
        </div>
      )}

      {/* Error or Unavailable banner */}
      {errorMsg && !loading && (
        <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-800 text-xs flex items-start gap-2">
          <Icon name="warning" size={16} className="mt-0.5 shrink-0 text-amber-600" />
          <div className="flex flex-col gap-1">
            <span className="font-semibold">AI Guidance Unavailable</span>
            <span>{errorMsg}</span>
          </div>
        </div>
      )}

      {/* LIVE GUIDANCE CONTENT */}
      {guidance && guidance.status === 'READY' && !loading && (
        <div className="flex flex-col gap-3 mt-1 font-body-md text-body-md text-on-surface-variant">
          {/* Executive Summary */}
          {guidance.summary && (
            <div className="p-3 rounded-lg bg-surface-container-low border border-surface-container-high/40">
              <span className="font-label-sm text-[11px] uppercase tracking-wider text-secondary font-semibold block mb-1">
                Executive Synthesis
              </span>
              <p className="text-on-surface text-sm leading-relaxed">{guidance.summary}</p>
            </div>
          )}

          {/* Technical Explanation */}
          {guidance.technical_explanation && (
            <div>
              <span className="font-label-sm text-[11px] uppercase tracking-wider text-secondary font-semibold block mb-1">
                Technical Context &amp; Root Trace
              </span>
              <p className="leading-relaxed text-sm whitespace-pre-line text-on-surface-variant">
                {guidance.technical_explanation}
              </p>
            </div>
          )}

          {/* Evidence Citations */}
          {guidance.evidence_refs && guidance.evidence_refs.length > 0 && (
            <div className="flex flex-col gap-1.5 pt-2 border-t border-surface-container-high/40">
              <span className="font-label-sm text-[11px] uppercase tracking-wider text-secondary font-semibold">
                Corroborated Evidence References ({guidance.evidence_refs.length})
              </span>
              <div className="flex flex-wrap gap-1.5">
                {guidance.evidence_refs.map((ref, idx) => (
                  <span
                    key={idx}
                    className="inline-flex items-center px-2 py-0.5 rounded text-xs font-code-inline bg-surface-container text-on-surface border border-surface-container-high/60"
                  >
                    <Icon name="check_circle" size={12} className="text-emerald-500 mr-1" />
                    {ref}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Remediation Action & Copyable Command */}
          {guidance.remediation && (
            <div className="p-3 rounded-lg bg-surface-container-low border border-surface-container-high/60 flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <span className="font-label-sm text-xs font-semibold text-on-surface flex items-center gap-1.5">
                  <Icon name="build" size={14} className="text-primary" />
                  Recommended Action: {guidance.remediation.action}
                </span>
                {guidance.remediation.fixed_version_supported && (
                  <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-600 font-semibold">
                    Fixed in {guidance.remediation.target_version}
                  </span>
                )}
              </div>

              {guidance.remediation.remediation_command && (
                <div className="flex items-center justify-between p-2 rounded bg-surface-container text-xs font-code-inline border border-surface-container-high/60 gap-2 overflow-x-auto">
                  <code className="text-on-surface select-all">{guidance.remediation.remediation_command}</code>
                  <button
                    type="button"
                    onClick={() => handleCopyCommand(guidance.remediation!.remediation_command!)}
                    className="px-2 py-1 rounded bg-surface-container-high hover:bg-surface-container-highest text-on-surface transition-colors text-[11px] flex items-center gap-1 shrink-0 cursor-pointer"
                  >
                    <Icon name={copied ? 'check' : 'content_copy'} size={12} />
                    <span>{copied ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Limitations */}
          {guidance.limitations && guidance.limitations.length > 0 && (
            <div className="pt-2 border-t border-surface-container-high/40 flex flex-col gap-1 text-xs text-secondary">
              <span className="font-semibold text-secondary flex items-center gap-1">
                <Icon name="info" size={12} />
                Limitations &amp; Unresolved Considerations:
              </span>
              <ul className="list-disc list-inside flex flex-col gap-0.5 pl-1">
                {guidance.limitations.map((lim, idx) => (
                  <li key={idx}>{lim}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Model Provenance Footer */}
          <div className="pt-2 border-t border-surface-container-high/40 flex items-center justify-between flex-wrap gap-2 text-secondary font-label-sm text-[11px]">
            <div className="flex items-center gap-2">
              <span className="font-code-inline text-on-surface/80">Model: {guidance.model_id}</span>
              <span>•</span>
              <span className="font-code-inline text-secondary">Schema: {guidance.prompt_version}</span>
            </div>
            <div className="flex items-center gap-2">
              {guidance.cached && (
                <span className="px-1.5 py-0.5 rounded bg-surface-container text-secondary text-[10px]">
                  Zero-cost Cache Hit
                </span>
              )}
              <span>{new Date(guidance.generated_at).toLocaleTimeString()}</span>
            </div>
          </div>
        </div>
      )}

      {/* INSUFFICIENT EVIDENCE STATE */}
      {guidance && guidance.status === 'INSUFFICIENT_EVIDENCE' && !loading && (
        <div className="flex flex-col gap-3 mt-1 font-body-md text-sm text-on-surface-variant">
          <div className="p-3 rounded-lg bg-amber-500/5 border border-amber-500/20 text-on-surface">
            <span className="font-semibold text-amber-700 block mb-1">Insufficient Authoritative Evidence</span>
            <p className="text-secondary text-xs leading-relaxed">
              {guidance.technical_explanation ||
                'The authoritative advisories (OSV/NVD) for this vulnerability do not provide a confirmed fixed version or safe upgrade path.'}
            </p>
          </div>

          {remediationPlan && (
            <div className="p-3 rounded-lg bg-surface-container-low border border-surface-container-high/40 text-xs flex flex-col gap-2">
              <div>
                <span className="font-semibold text-on-surface block mb-1">Deterministic Fallback</span>
                <p className="text-secondary">
                  Strategy: <code className="font-code-inline font-semibold">{remediationPlan.remediation_strategy}</code>
                </p>
              </div>
              {remediationPlan.recommended_command && (
                <div className="flex items-center justify-between p-2 rounded bg-surface-container font-code-inline gap-2 overflow-x-auto border border-surface-container-high/60">
                  <code className="text-on-surface select-all">{remediationPlan.recommended_command}</code>
                  <button
                    type="button"
                    onClick={() => handleCopyCommand(remediationPlan.recommended_command!)}
                    className="px-2 py-1 rounded bg-surface-container-high hover:bg-surface-container-highest text-on-surface transition-colors text-[11px] flex items-center gap-1 shrink-0 cursor-pointer"
                  >
                    <Icon name={copied ? 'check' : 'content_copy'} size={12} />
                    <span>{copied ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              )}
              {remediationPlan.limitations && remediationPlan.limitations.length > 0 && (
                <ul className="list-disc list-inside text-[11px] text-secondary flex flex-col gap-0.5">
                  {remediationPlan.limitations.map((lim, idx) => (
                    <li key={idx}>{lim}</li>
                  ))}
                </ul>
              )}
            </div>
          )}

        </div>
      )}

      {/* UNINITIALIZED STATE (Prompt user to generate) */}
      {!guidance && !loading && !isDemoMode && (
        <div className="py-6 flex flex-col items-center justify-center gap-3 text-center text-secondary border border-dashed border-surface-container-high/80 rounded-lg">
          <Icon name="psychology_alt" size={32} className="text-primary/70" />
          <div className="flex flex-col gap-1 max-w-sm">
            <span className="font-semibold text-on-surface text-sm">On-Demand AI Synthesis</span>
            <span className="text-xs text-secondary leading-normal">
              Click below to generate grounded security analysis and safe remediation instructions tailored to this repository's graph depth.
            </span>
          </div>
          {findingId && (
            <button
              type="button"
              onClick={() => handleGenerate(false)}
              className="px-3.5 py-1.5 rounded-lg bg-primary text-on-primary hover:bg-primary/90 text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-xs cursor-pointer mt-1"
            >
              <Icon name="auto_awesome" size={14} />
              <span>Generate Guidance</span>
            </button>
          )}
        </div>
      )}

      {/* DEMO MODE FALLBACK (Preserve existing visual demo when in demo fixture mode) */}
      {isDemoMode && !guidance && (
        <div className="font-body-md text-body-md text-on-surface-variant flex flex-col gap-space-sm mt-1">
          <p className="leading-relaxed">
            In your architecture, <code className="font-code-inline text-code-inline px-1 py-0.5 rounded bg-surface-container text-on-surface font-medium">{repository}</code> never calls <code className="font-code-inline text-code-inline px-1 py-0.5 rounded bg-surface-container text-on-surface font-medium">{vulnerablePackage}</code> functions directly
            <span className="inline-flex items-center px-1.5 py-0.2 rounded text-[11px] font-code-inline bg-surface-container-high text-on-surface-variant border border-outline-variant/60 ml-1.5 align-middle select-none">
              lockfile L412
            </span>. The dependency is introduced transitively by <strong className="text-on-surface font-medium">{parentPackage}</strong>, which invokes template formatting for route error messages
            <span className="inline-flex items-center px-1.5 py-0.2 rounded text-[11px] font-code-inline bg-surface-container-high text-on-surface-variant border border-outline-variant/60 ml-1.5 align-middle select-none">
              OSV
            </span>.
          </p>

          <p className="leading-relaxed">
            Because untrusted query strings can trigger template interpolation without strict sanitization, this transitive dependency represents a potential command injection path
            <span className="inline-flex items-center px-1.5 py-0.2 rounded text-[11px] font-code-inline bg-surface-container-high text-on-surface-variant border border-outline-variant/60 ml-1.5 align-middle select-none">
              NVD
            </span>. Upgrading directly to <code className="font-code-inline px-1 py-0.5 rounded bg-surface-container font-semibold text-primary">{fixedVersion || 'latest'}</code> via npm resolution override eliminates the injection vector while preserving the router contract.
          </p>
        </div>
      )}

      {/* Static Footer */}
      <div className="pt-2 border-t border-surface-container-high/40 flex items-center gap-1.5 text-secondary font-label-sm text-xs">
        <Icon name="info" size={14} aria-hidden="true" />
        <span>RootTrace AI is an interpretive synthesizer, not an authoritative vulnerability oracle.</span>
      </div>
    </section>
  )
}

export default AiGuidanceCard
