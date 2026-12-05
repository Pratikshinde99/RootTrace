import React, { useState, useEffect } from 'react'
import { Check, Copy, RefreshCw, Sparkles, AlertTriangle, Info, CheckCircle2, Wrench } from 'lucide-react'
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
  const targetKey = !isDemoMode && findingId ? String(findingId) : ''

  const [guidanceState, setGuidanceState] = useState<{ key: string; data: ApiAiGuidance } | null>(null)
  const [planState, setPlanState] = useState<{ key: string; data: ApiRemediationPlan } | null>(null)
  const [loading, setLoading] = useState<boolean>(false)
  const [errorState, setErrorState] = useState<{ key: string; msg: string } | null>(null)
  const [copied, setCopied] = useState<boolean>(false)

  const guidance = targetKey && guidanceState?.key === targetKey ? guidanceState.data : null
  const remediationPlan = targetKey && planState?.key === targetKey ? planState.data : null
  const errorMsg = targetKey && errorState?.key === targetKey ? errorState.msg : null

  useEffect(() => {
    if (!targetKey) return

    let active = true
    api
      .getRemediationPlan(targetKey)
      .then((plan) => {
        if (active) setPlanState({ key: targetKey, data: plan })
      })
      .catch(() => {})

    api
      .getAiGuidance(targetKey)
      .then((data) => {
        if (active) {
          setGuidanceState({ key: targetKey, data })
          setErrorState(null)
        }
      })
      .catch(() => {})

    return () => {
      active = false
    }
  }, [targetKey])

  const handleGenerate = async (forceRefresh: boolean = false) => {
    if (!targetKey) return

    setLoading(true)
    setErrorState(null)

    try {
      const result = await api.generateAiGuidance(targetKey, forceRefresh)
      setGuidanceState({ key: targetKey, data: result })
      if (result.status === 'ERROR' || result.status === 'UNAVAILABLE') {
        setErrorState({
          key: targetKey,
          msg: result.message || 'AI Guidance is currently unavailable.',
        })
      }
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        setErrorState({ key: targetKey, msg: err.message })
      } else {
        setErrorState({
          key: targetKey,
          msg: 'Failed to communicate with RootTrace AI Guidance service.',
        })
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
      className={`p-5 sm:p-6 rounded-xl bg-white shadow-xs flex flex-col gap-4 border border-slate-200 ${className}`}
    >
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div className="flex items-center gap-2">
          <Sparkles className="w-4 h-4 text-blue-600 shrink-0" aria-hidden="true" />
          <h2 className="text-base font-bold text-slate-900">
            AI Remediation Guidance
          </h2>
          {isDemoMode && (
            <span className="text-[11px] px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 border border-slate-200 font-medium">
              Sample Preview
            </span>
          )}
        </div>

        {guidance ? (
          <div className="flex items-center gap-2">
            <span
              className={`text-[11px] px-2.5 py-0.5 rounded-full font-semibold border ${
                guidance.status === 'READY'
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                  : guidance.status === 'INSUFFICIENT_EVIDENCE'
                  ? 'bg-amber-50 text-amber-800 border-amber-200'
                  : 'bg-red-50 text-red-700 border-red-200'
              }`}
            >
              {guidance.status.replace('_', ' ')}
            </span>
            <button
              type="button"
              disabled={loading}
              onClick={() => handleGenerate(true)}
              className="px-2.5 py-1 text-xs rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-medium transition-colors flex items-center gap-1 cursor-pointer disabled:opacity-50"
              title="Regenerate guidance"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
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
              className="px-3.5 py-1.5 rounded-lg bg-blue-600 text-white hover:bg-blue-700 text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
            >
              <Sparkles className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{loading ? 'Generating...' : 'Generate Guidance'}</span>
            </button>
          )
        )}
      </div>

      {/* Grounding note */}
      <p className="text-xs text-slate-500">
        Generated strictly from verified advisory records (OSV, NVD, EPSS, KEV) without inventing versions.
      </p>

      {/* Loading */}
      {loading && (
        <div className="py-8 flex flex-col items-center justify-center gap-3 text-slate-600">
          <div className="w-7 h-7 rounded-full border-2 border-blue-600 border-t-transparent animate-spin" />
          <p className="text-xs font-medium">Analyzing verified advisory evidence...</p>
        </div>
      )}

      {/* Error */}
      {errorMsg && !loading && (
        <div className="p-3.5 rounded-lg bg-amber-50 border border-amber-200 text-amber-900 text-xs flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0 text-amber-600" />
          <div className="flex flex-col gap-0.5">
            <span className="font-semibold">AI Guidance Unavailable</span>
            <span className="text-amber-800">{errorMsg}</span>
          </div>
        </div>
      )}

      {/* READY Guidance */}
      {guidance && guidance.status === 'READY' && !loading && (
        <div className="flex flex-col gap-4">
          {guidance.summary && (
            <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 block mb-1">
                Summary
              </span>
              <p className="text-sm text-slate-900 leading-relaxed">{guidance.summary}</p>
            </div>
          )}

          {guidance.technical_explanation && (
            <div>
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 block mb-1">
                Technical Explanation
              </span>
              <p className="text-sm text-slate-700 leading-relaxed whitespace-pre-line">
                {guidance.technical_explanation}
              </p>
            </div>
          )}

          {guidance.evidence_refs && guidance.evidence_refs.length > 0 && (
            <div className="flex flex-col gap-1.5 pt-3 border-t border-slate-100">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Verified References
              </span>
              <div className="flex flex-wrap gap-1.5">
                {guidance.evidence_refs.map((ref, idx) => (
                  <span
                    key={idx}
                    className="inline-flex items-center px-2 py-0.5 rounded-md text-xs font-mono bg-slate-100 text-slate-800 border border-slate-200"
                  >
                    <CheckCircle2 className="w-3 h-3 text-emerald-600 mr-1" />
                    {ref}
                  </span>
                ))}
              </div>
            </div>
          )}

          {guidance.remediation && (
            <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 flex flex-col gap-2">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <span className="text-xs font-semibold text-slate-900 flex items-center gap-1.5">
                  <Wrench className="w-3.5 h-3.5 text-blue-600" />
                  <span>{guidance.remediation.action}</span>
                </span>
                {guidance.remediation.fixed_version_supported && (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 font-semibold">
                    Fixed in {guidance.remediation.target_version}
                  </span>
                )}
              </div>

              {guidance.remediation.remediation_command && (
                <div className="flex items-center justify-between p-2.5 rounded-lg bg-white text-xs font-mono border border-slate-200 gap-2 overflow-x-auto">
                  <code className="text-slate-900 select-all">{guidance.remediation.remediation_command}</code>
                  <button
                    type="button"
                    onClick={() => handleCopyCommand(guidance.remediation!.remediation_command!)}
                    className="px-2.5 py-1 rounded bg-slate-100 hover:bg-slate-200 text-slate-700 font-sans text-[11px] font-medium flex items-center gap-1 shrink-0 cursor-pointer"
                  >
                    {copied ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
                    <span>{copied ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
              )}
            </div>
          )}

          {guidance.limitations && guidance.limitations.length > 0 && (
            <div className="pt-2 border-t border-slate-100 flex flex-col gap-1 text-xs text-slate-600">
              <span className="font-semibold text-slate-700 flex items-center gap-1">
                <Info className="w-3.5 h-3.5" />
                <span>Notes &amp; Limitations</span>
              </span>
              <ul className="list-disc list-inside flex flex-col gap-0.5 pl-1">
                {guidance.limitations.map((lim, idx) => (
                  <li key={idx}>{lim}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="pt-2 border-t border-slate-100 flex items-center justify-between flex-wrap gap-2 text-slate-500 text-[11px]">
            <div className="flex items-center gap-2 font-mono">
              <span>{guidance.model_id}</span>
              <span>•</span>
              <span>{guidance.prompt_version}</span>
            </div>
            <div className="flex items-center gap-2">
              {guidance.cached && (
                <span className="px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 font-medium">
                  Cached
                </span>
              )}
              <span>{new Date(guidance.generated_at).toLocaleTimeString()}</span>
            </div>
          </div>
        </div>
      )}

      {/* INSUFFICIENT_EVIDENCE */}
      {guidance && guidance.status === 'INSUFFICIENT_EVIDENCE' && !loading && (
        <div className="flex flex-col gap-3">
          <div className="p-3.5 rounded-lg bg-amber-50 border border-amber-200 text-amber-900">
            <span className="font-semibold text-xs block mb-1">Insufficient Fix Information</span>
            <p className="text-xs leading-relaxed text-amber-800">
              {guidance.technical_explanation ||
                'Advisories for this finding do not confirm a safe upgrade version yet.'}
            </p>
          </div>

          {remediationPlan?.recommended_command && (
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs flex flex-col gap-2">
              <span className="font-semibold text-slate-700">Fallback Command</span>
              <div className="flex items-center justify-between p-2 rounded bg-white font-mono gap-2 overflow-x-auto border border-slate-200">
                <code className="text-slate-900 select-all">{remediationPlan.recommended_command}</code>
                <button
                  type="button"
                  onClick={() => handleCopyCommand(remediationPlan.recommended_command!)}
                  className="px-2 py-1 rounded bg-slate-100 hover:bg-slate-200 text-slate-700 font-sans text-[11px] flex items-center gap-1 shrink-0 cursor-pointer"
                >
                  {copied ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Empty prompt */}
      {!guidance && !loading && !isDemoMode && (
        <div className="py-6 px-4 flex flex-col items-center justify-center gap-2.5 text-center border border-dashed border-slate-300 rounded-lg bg-slate-50/60">
          <Sparkles className="w-6 h-6 text-blue-600" />
          <p className="text-sm font-semibold text-slate-900">Get Evidence-Based Remediation Guidance</p>
          <p className="text-xs text-slate-500 max-w-md">
            Click Generate Guidance to get a plain-English summary and verified fix steps for this vulnerability.
          </p>
          {findingId && (
            <button
              type="button"
              onClick={() => handleGenerate(false)}
              className="mt-1 px-4 py-2 rounded-lg bg-blue-600 text-white hover:bg-blue-700 text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>Generate Guidance</span>
            </button>
          )}
        </div>
      )}

      {/* Demo mode fallback */}
      {isDemoMode && !guidance && (
        <div className="text-sm text-slate-700 flex flex-col gap-2.5 leading-relaxed">
          <p>
            Your project <code className="font-mono text-xs px-1.5 py-0.5 rounded bg-slate-100 text-slate-900">{repository}</code> pulls in{' '}
            <code className="font-mono text-xs px-1.5 py-0.5 rounded bg-slate-100 text-slate-900">{vulnerablePackage}</code> via{' '}
            <strong className="text-slate-900">{parentPackage}</strong>.
          </p>
          <p>
            Upgrading to{' '}
            <code className="font-mono text-xs px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold">
              {fixedVersion || 'latest'}
            </code>{' '}
            resolves the vulnerability while keeping your direct dependency intact.
          </p>
        </div>
      )}
    </section>
  )
}

export default AiGuidanceCard
