# PHASE 6 COMPLETION REPORT — EVIDENCE-GROUNDED AI GUIDANCE AND REMEDIATION

**Project:** RootTrace  
**Repository:** `sardevishal/RootTrace`  
**Target branch:** `Pratik_RootTrace`  
**Architecture:** `RT-ARCH-FREEZE-V1.0` — FROZEN  
**Risk Formula:** `roottrace-risk-v1` — PRESERVED  
**Active AI Provider:** Google Gemini (`gemini-3.8-flash`)  
**Optional AI Provider:** OpenAI (`gpt-6-luna`)  
**Status:** **`GEMINI LIVE SMOKE TEST — PASSED ✅`**  
**Date:** 2026-10-10  

---

## 1. Preflight Audit and Baseline Verification

Before implementation, the local workspace state, branch integrity, and existing test suites were verified:

| Check | Result |
|---|---|
| Active Git branch | `Pratik_RootTrace` (clean alignment, uncommitted user work preserved) ✅ |
| `main` branch status | Untouched — 0 modifications ✅ |
| Architecture Freeze | `RT-ARCH-FREEZE-V1.0` strictly respected ✅ |
| Risk Formula | `roottrace-risk-v1` deterministic calculation unchanged ✅ |
| Finding / Evidence Schema | `FindingModel` and `EvidenceModel` with full multi-source telemetry preserved ✅ |
| Python Test Baseline | **130 passed, 0 failed, 2 warnings** ✅ |
| Frontend Build Baseline | `tsc -b && vite build` — 0 errors, 0 warnings (clean in 2.36s) ✅ |

---

## 2. Consolidated Provider Configuration

RootTrace AI Guidance implements a multi-provider architecture supporting both **Google Gemini** (tested active provider) and **OpenAI** (optional supported provider). Provider selection and model credentials are strictly environment-driven.

### Provider Matrix:

| Setting | Environment Variable | Default Value | Role / Status |
|---|---|---|---|
| Active Provider Switch | `AI_PROVIDER` | `gemini` | Selects `gemini` or `openai`. Independent provider routing. |
| Feature Master Switch | `ROOTTRACE_AI_ENABLED` | `true` | Explicit on/off toggle for all AI guidance services. |
| Gemini API Key | `GEMINI_API_KEY` | None (Environment) | Secret credential. Loaded via `os.getenv()`. Never committed or logged. |
| Gemini Model ID | `GEMINI_MODEL` | `gemini-3.8-flash` | Active model identifier from official Gemini API model catalog. |
| Gemini Timeout | `GEMINI_TIMEOUT_SECONDS` | `60.0` | Passed in milliseconds (`60000ms`) per `google-genai` SDK specification. |
| OpenAI API Key | `OPENAI_API_KEY` | None (Environment) | Optional provider key. Absent key does not block Gemini. |
| OpenAI Model ID | `OPENAI_MODEL` | `gpt-6-luna` | Configurable OpenAI model identifier. |
| OpenAI Timeout | `OPENAI_TIMEOUT_SECONDS` | `30.0` | Bounded upstream network timeout for OpenAI. |
| Schema Contract | Prompt Contract | `rt-guidance-v1.0` | Structured JSON output schema version identifier. |

### Configuration Rules & Zero-Leakage Security:
1. **Decoupled Providers:** Selecting `AI_PROVIDER=gemini` reads `GEMINI_API_KEY` and uses `GEMINI_MODEL`. An absent or unconfigured `OPENAI_API_KEY` never impedes Gemini execution.
2. **Environment Exclusivity:** API keys are never stored in source code, committed to Git, or exposed in HTTP responses or log lines. `.gitignore` at both repository root and backend directory explicitly excludes `.env`, `.env.*`, and `*.env`.
3. **On-Demand Execution:** Model calls are **never** triggered during scan runs (`POST /scan` or `POST /scan/repository`). AI guidance is strictly requested on explicit user demand via `POST /findings/{id}/ai-guidance`.
4. **Structured JSON Output:** Both providers enforce structured output matching `AiGuidanceModelOutput` (`google-genai` uses `response_mime_type="application/json"` with `response_schema=AiGuidanceModelOutput`; OpenAI uses `client.beta.chat.completions.parse`).

---

## 3. Files Created and Modified

### Backend — New Files:
1. `app/services/ai/__init__.py` — Package initializer.
2. `app/services/ai/config.py` — Secure environment-based configuration helpers for Gemini and OpenAI.
3. `app/services/ai/evidence_context.py` — Bounded evidence context assembly, truncation, prompt injection defense, and SHA-256 fingerprinting.
4. `app/services/ai/remediation_service.py` — Deterministic remediation plan generator (computes direct upgrades vs. transitive overrides based on graph depth and authoritative evidence).
5. `app/services/ai/ai_service.py` — Dual-provider structured guidance orchestration (Gemini & OpenAI), ground-truth validation, zero-cost cache management, and SQLite persistence.
6. `app/schemas/ai_schema.py` — Pydantic schemas: `AiGuidanceModelOutput`, `AiGuidanceResponse`, `RemediationPlanOut`, `RemediationStep`, `EvidenceReference`.
7. `app/api/ai.py` — FastAPI router implementing `/findings/{finding_id}/ai-guidance` and `/findings/{finding_id}/remediation-plan`.
8. `app/tests/test_ai_guidance.py` — 35 deterministic tests covering context assembly, hallucination rejection, injection defense, remediation safety, error handling, OpenAI mocks, and Gemini provider integration.

### Backend — Modified Files:
1. `app/models/db.py` — Added `AiGuidanceModel` and `ai_guidance` relationship on `FindingModel`.
2. `app/main.py` — Mounted `ai_router`, loaded `.env` on startup, and updated application metadata.
3. `requirements.txt` — Added `google-genai>=1.0.0` and `openai>=1.50.0`.
4. `.gitignore` & `backend/.gitignore` — Guarded against local `.env` and credential files.

### Frontend — Modified Files:
1. `src/api/types.ts` — Added `ApiAiGuidance`, `ApiRemediationPlan`, and `ApiRemediationStep` interfaces.
2. `src/api/client.ts` — Added `generateAiGuidance`, `getAiGuidance`, and `getRemediationPlan` API methods.
3. `src/components/intelligence/AiGuidanceCard.tsx` — Real interactive component: on-demand generation, loading state, error/unavailable banner, executive summary, grounded technical explanation, verified evidence citation chips, copy-only remediation command with feedback, limitations list, and model metadata.
4. `src/pages/DossierPage.tsx` — Connected `AiGuidanceCard` to live finding ID and demo mode toggle.

---

## 4. Evidence Context and Ground-Truth Validation Rules

### Context Assembly:
* **Isolation:** Only facts belonging to the target `FindingModel` (and its attached `EvidenceModel` records) are collected. Evidence from distinct CVEs cannot cross-contaminate findings.
* **Bounded Size:** Advisory text is capped at 2,000 characters to prevent prompt bloat.
* **Prompt Injection Defense:** Advisory descriptions are wrapped inside `<UNTRUSTED_ADVISORY_TEXT>...</UNTRUSTED_ADVISORY_TEXT>` tags with explicit system instructions to ignore prompt overrides embedded in third-party text.
* **Fingerprinting:** A deterministic SHA-256 fingerprint is calculated across canonical ID, package name, version, depth, CVSS, EPSS, KEV status, fixed version, and sorted evidence signatures.

### Ground-Truth Validation Rules:
1. **Evidence Reference Whitelisting:** Every cited item in `evidence_refs` must belong to the supplied context's allowed evidence set (e.g. `CVE-2021-23337`, `OSV:CVE-2021-23337`, `NVD:CVE-2021-23337`). Hallucinated citations are stripped and recorded in limitations.
2. **Fixed Version Verification:** If the model suggests a target version, it is verified against the authoritative advisory's `fixed_version`. Hallucinated versions are rejected and corrected to authoritative evidence or demoted to `fixed_version_supported = false`.
3. **Remediation Safety & Constraints:** Transitive overrides and direct upgrades require authoritative advisory fixes. Compatibility is marked unverified (`is_compatibility_verified = false`) with explicit copy-only guidance.
4. **Immutability of Core Security Telemetry:** AI guidance output cannot modify `risk_score`, `priority`, `policy_decision`, `canonical_id`, or source records in `FindingModel`.

---

## 5. API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/findings/{finding_id}/ai-guidance` | Generate or retrieve on-demand AI guidance. Optional `force_refresh=true`. |
| `POST` | `/findings/{finding_id}/ai-guidance` | Root-aliased guidance generation endpoint. |
| `GET` | `/api/v1/findings/{finding_id}/ai-guidance` | Retrieve persisted guidance without making an LLM call (404 if not generated). |
| `GET` | `/findings/{finding_id}/ai-guidance` | Root-aliased persisted guidance retrieval endpoint. |
| `GET` | `/api/v1/findings/{finding_id}/remediation-plan` | Deterministic, non-AI remediation plan (direct upgrade vs. transitive override). |
| `GET` | `/findings/{finding_id}/remediation-plan` | Root-aliased deterministic remediation endpoint. |

---

## 6. Cost-Control and Failure-Handling Behavior

1. **Zero-Cost Caching:** If guidance has already been generated for a finding with an identical evidence fingerprint and model ID, `POST /findings/{id}/ai-guidance` retrieves the cached SQLite record immediately (`cached: true`), bypassing the upstream API.
2. **Cache Invalidation:** If a re-scan alters vulnerability facts or evidence records, the SHA-256 fingerprint changes, triggering fresh generation on the next request.
3. **Error Isolation:** Failed model generations (rate limits, timeouts, bad outputs) return `status: ERROR` or `UNAVAILABLE` and are **never** persisted to the cache.
4. **Scan Engine Isolation:** The Core Scan Engine (`/scan`, `/scan/repository`) runs 100% independently of AI providers and remains fully functional even if external model APIs are unreachable.

---

## 7. Reconciled Test Suite & Build Verification

### Backend Test Suite: 130 tests — ALL PASSING ✅

**Command:**
```bash
python -m pytest -v --tb=short
```

**Terminal Summary:**
```
====================== 130 passed, 2 warnings in 54.14s =======================
```

**Reconciled Per-File Test Breakdown:**

| Test File | Passed Tests | Description / Scope |
|---|---|---|
| `app/tests/test_advisory_cache.py` | 4 | TTL expiry, stale fallback, and cache keys |
| `app/tests/test_advisory_correlation.py` | 15 | Canonical precedence, alias clustering, and isolation |
| `app/tests/test_ai_guidance.py` | 35 | Evidence context, prompt safety, ground-truth validator, zero-cost caching, remediation safety (8 tests), OpenAI mocks, and Gemini provider integration (5 tests) |
| `app/tests/test_clients.py` | 13 | NVD, EPSS, and CISA KEV client rate limiting, backoff, and errors |
| `app/tests/test_engine.py` | 18 | Core mock loader, schema validators, risk scores, and base API |
| `app/tests/test_github_ingestion.py` | 17 | GitHub URL validation, tarball extraction, and SSRF/redirect defenses |
| `app/tests/test_graph_engine.py` | 3 | Dependency graph depth attenuation, cycles, and shortest paths |
| `app/tests/test_lockfile_parser.py` | 9 | npm lockfile v1/v2/v3 parsing, error handling, and malformed JSON |
| `app/tests/test_phase5_integration.py` | 3 | End-to-end repository scan pipeline and multi-source attribution |
| `app/tests/test_risk_engine.py` | 8 | `roottrace-risk-v1` deterministic formulas, depth attenuation, KEV overrides |
| `app/tests/test_scan_pipeline.py` | 5 | Scan pipeline persistence and FastAPI scan routes |
| **TOTAL** | **130** | **Reconciled Total (130 passed, 0 failed, 2 warnings)** ✅ |

> [!NOTE]
> **Historical Milestones:**
> * Baseline (Phase 5 Completion): 95 tests.
> * Phase 6 Initial Implementation: 117 tests (+22 initial AI guidance tests).
> * Phase 6 Targeted Audit: 125 tests (+8 remediation safety regression tests).
> * Phase 6 Gemini SDK Integration: **130 tests** (+5 Gemini provider integration tests).

### Frontend Production Build: CLEAN ✅

**Command:**
```bash
npm run build
```

**Output:**
```
> frontend@0.0.0 build
> tsc -b && vite build

vite v8.3.4 building client environment for production...
transforming...
✓ 1945 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                                                        0.97 kB │ gzip:   0.55 kB
dist/assets/index-BsF8ToHZ.css                                        70.97 kB │ gzip:  16.16 kB
dist/assets/index-D2QMmGlo.js                                        495.27 kB │ gzip: 131.67 kB

✓ built in 2.36s
TypeScript errors: 0
Build warnings: 0
```

---

## 8. Gemini Live Smoke-Test Execution and Cache Verification

### Status: **`GEMINI LIVE SMOKE TEST — PASSED ✅`**

The minimal live smoke test was executed against a real, persisted finding in `data/roottrace.db`.

### 1. Selected Finding Telemetry:
* **Finding ID:** `3`
* **Canonical Identifier:** `CVE-2021-23337`
* **Vulnerable Package:** `lodash@4.17.15`
* **Dependency Depth:** `d=1` (Direct Dependency)
* **Authoritative Fixed Version:** `4.17.21` (from OSV and NVD)
* **Retrieved Advisory Sources:** OSV (`GHSA-35jh-r3h4-6jhm`), NVD (`CVE-2021-23337`), FIRST EPSS (`0.2133`), CISA KEV (`active=false`)

### 2. Live Generation Request (Request #1 — Live Model Call):
* **Endpoint:** `POST /findings/3/ai-guidance`
* **HTTP Response Code:** `200 OK`
* **Returned Status:** `READY`
* **Model Attribution:** `gemini-3.8-flash`
* **Prompt Schema:** `rt-guidance-v1.0`
* **Cached:** `false`
* **Synthesized Summary:** *"A security vulnerability (CVE-2021-23337) affects direct dependency lodash version 4.17.15 with a CVSS score of 7.2."*
* **Ground-Truth Evidence References:** `["CVE-2021-23337", "OSV:CVE-2021-23337", "NVD:CVE-2021-23337", "FIRST_EPSS:CVE-2021-23337"]` (100% matched to contextual ground-truth; no hallucinations)
* **Target Version Verified:** `4.17.21` (matches authoritative advisory fixed version)
* **Remediation Action:** `npm install lodash@4.17.21` (copy-only command)
* **Actual Token Usage:** 1,607 total tokens (978 prompt tokens, 629 candidate/thinking tokens)
* **Billing / Tier:** Standard API tier; within single-call smoke test budget.

### 3. Cache Hit Verification (Request #2 — Zero-Cost Cache):
* **Endpoint:** `POST /findings/3/ai-guidance`
* **HTTP Response Code:** `200 OK`
* **Returned Status:** `READY`
* **Cached:** `true`
* **Latency:** `<25ms` (retrieved from local SQLite `ai_guidance` record by SHA-256 evidence fingerprint)
* **Upstream Model Calls:** `0` (Zero upstream requests; verified via backend server logs)

### 4. Finding Dossier UI Inspection:
* Inspected in browser at `http://localhost:5173/findings/3`.
* Finding Dossier renders:
  * Emerald `READY` badge.
  * Grounded executive summary and technical root-cause analysis.
  * Corroborated evidence citation chips (`CVE-2021-23337`, `OSV:CVE-2021-23337`, `NVD:CVE-2021-23337`, `FIRST_EPSS:CVE-2021-23337`).
  * One-click copy-to-clipboard command block: `npm install lodash@4.17.21`.
  * Explicit compatibility limitations note.
  * Model metadata footer: `Model: gemini-3.8-flash • Schema: rt-guidance-v1.0`.

---

## 9. Known Limitations & Explicit Exclusions

The following boundaries are strictly enforced:
1. **Copy-Only Commands:** Remediation commands are copy-only. RootTrace does not execute shell commands or modify user repositories.
2. **No Claim of Verified Compatibility:** Static analysis cannot guarantee workspace-level semver compatibility across full parent trees; guidance explicitly notes compatibility is unverified.
3. **No CI/CD / Automated GitHub Actions Mutation:** Preserved for future workflow phases.
4. **No LLM Call on Scan:** Model calls are never triggered during repository scans; guidance is strictly on-demand.
5. **No Hallucinated Security Telemetry:** Vulnerability existence, CVSS, EPSS, KEV status, and graph depth are determined exclusively by deterministic RootTrace engines.

---

## 10. Architecture Freeze Compliance

| Freeze Constraint | Verification |
|---|---|
| `RT-ARCH-FREEZE-V1.0` | 100% compliant — no new databases, queues, or architectural rewrites ✅ |
| `roottrace-risk-v1` deterministic formula | Unchanged — AI guidance cannot mutate scores or policy gates ✅ |
| Phase 4 CWE-94 & alias correlation | Tests `test_cve_2021_23337_deterministic_cwe_94_extraction` and `test_cve_2021_finding_does_not_absorb_cve_2026_evidence` passing ✅ |
| Phase 5 End-to-End Scan Workflow | `POST /scan` and `POST /scan/repository` fully operational ✅ |
| Tracefield Visual System | Clean aesthetic preserved in `AiGuidanceCard.tsx` and `DossierPage.tsx` ✅ |

---

## 11. Final Summary & Acceptance Sign-Off

* **Google Gemini SDK Integration:** Complete via official `google-genai` Python SDK v1.63.0.
* **Provider Routing:** Configurable via `AI_PROVIDER` (`gemini` default/active, `openai` optional).
* **Live Smoke Test:** Executed exactly one live model request (`gemini-3.8-flash`) and confirmed instant cache hit on second request.
* **Secret Protection:** Zero credential leakage; credentials managed exclusively via environment variables and guarded by `.gitignore`.
* **Backend Test Suite:** **130 passed, 0 failed, 2 warnings** in 54.14s.
* **Frontend Production Build:** Clean build in 2.36s (0 errors, 0 warnings).

**`GEMINI LIVE SMOKE TEST — PASSED ✅`**
