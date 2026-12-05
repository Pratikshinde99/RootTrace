# PHASE 5 COMPLETION REPORT — END-TO-END SCAN INTEGRATION

**Project:** RootTrace  
**Branch:** `Pratik_RootTrace`  
**Architecture:** `RT-ARCH-FREEZE-V1.0` — FROZEN  
**Risk Formula:** `roottrace-risk-v1` — PRESERVED  
**Date:** 2026-10-09  

---

## 1. Preflight Audit Summary

| Check | Result |
|---|---|
| Git branch | `Pratik_RootTrace` ✅ |
| `main` branch untouched | Confirmed — no modifications ✅ |
| Baseline backend tests (pre-Phase 5) | 75 passing ✅ |
| Frontend production build (pre-Phase 5) | `tsc -b && vite build` — 0 errors ✅ |
| Phase 4 CWE-94 deterministic test | `test_cve_2021_23337_deterministic_cwe_94_extraction` — passing ✅ |
| Phase 4 distinct-CVE isolation test | `test_cve_2021_finding_does_not_absorb_cve_2026_evidence` — passing ✅ |
| `roottrace-risk-v1` formula | Unchanged in `app/services/risk/risk_engine.py` ✅ |

---

## 2. Reused Existing Modules

The following Phase 3 and Phase 4 modules were reused without rewrite:

| Module | Path | Status |
|---|---|---|
| OSV Client | `app/clients/osv_client.py` | Reused as-is |
| NVD 2.0 Client | `app/clients/nvd_client.py` | Reused (modified in Phase 4 only) |
| EPSS Client | `app/clients/epss_client.py` | Reused (modified in Phase 4 only) |
| CISA KEV Client | `app/clients/cisa_kev_client.py` | Reused as-is |
| Advisory Correlation Service | `app/services/advisory/correlation_service.py` | Reused as-is |
| Advisory Cache | `app/services/cache/advisory_cache.py` | Reused as-is |
| Risk Engine | `app/services/risk/risk_engine.py` | Reused as-is — `roottrace-risk-v1` preserved |
| Vulnerability API | `app/api/vulnerability.py` | Reused as-is |
| SQLAlchemy Models | `app/models/db.py` | Reused (extended with auto-migration) |

---

## 3. Files Created in Phase 5

### Backend — New Files

| File | Purpose |
|---|---|
| `app/services/ingestion/github_ingestion.py` | Secure GitHub repository ingestion — HTTPS-only URL validation, raw/archive fetching, in-memory extraction with path traversal defense, size limits, entry limits |
| `app/schemas/scan_schema.py` | Pydantic schemas: `RepositoryScanRequest`, `ScanSummaryOut`, `GraphNodeOut`, `GraphEdgeOut`, `ScanGraphResponse` |
| `app/tests/test_github_ingestion.py` | 13 tests — URL validation, archive traversal defense, missing lockfiles, rate limits, endpoint routing |
| `app/tests/test_phase5_integration.py` | 3 integration tests — end-to-end scan workflow, CVE isolation/evidence attribution, partial source failure handling |

### Backend — Modified Files

| File | Change |
|---|---|
| `app/api/scan.py` | Added `POST /scan/repository`, `GET /scan/{scan_id}/graph`, `GET /scans` endpoints |
| `app/db/session.py` | Auto-migration for missing SQLite columns (`cve_id`, `ghsa_ids`, `osv_ids`, etc.) on legacy DB files |
| `app/services/parser/lockfile_parser.py` | Fixed `direct_dep_names` extraction: v2/v3 lockfiles now correctly use `packages[""]` for direct dependency identification, preventing hoisted transitive dependencies from being misclassified as depth=1 |

### Frontend — New Files

| File | Purpose |
|---|---|
| `src/api/types.ts` | API response/request TypeScript type definitions |
| `src/api/client.ts` | Typed API client with `VITE_API_BASE_URL` fallback to `http://localhost:8000` |
| `src/api/adapters.ts` | Data mappers: API models → domain types (`Finding`, `ExposureRoute`, `ScopeMetrics`, etc.) |
| `src/context/ScanContext.tsx` | React context for scan state management, active results, history, and demo toggle |
| `src/components/scan/RepositoryOnboardingCard.tsx` | Repository URL submission form with branch selection, file upload alternative, live loading indicator, validation/API error banners, scan history picker |

### Frontend — Modified Files

| File | Change |
|---|---|
| `src/main.tsx` | Wrapped `<App />` with `<ScanProvider>` |
| `src/pages/DashboardPage.tsx` | Connected to live scan context, renders RepositoryOnboardingCard |
| `src/pages/LedgerPage.tsx` | Connected to live scan findings |
| `src/pages/DossierPage.tsx` | Connected to live finding detail with multi-source evidence |
| `src/pages/GraphPage.tsx` | Connected to live graph topology API |
| `src/components/layout/Header.tsx` | Demo/live mode toggle indicator |
| `src/components/layout/Sidebar.tsx` | Scan history navigation |
| `src/components/graph/GraphViewport.tsx` | Dynamic SVG spline rendering from real graph edges |
| `src/components/ledger/FindingTable.tsx` | Fixed missing `useMemo` import and explicit map callback types |

---

## 4. Request-to-Result Workflow

```
┌─────────────────────────────────────────────────────────────────┐
│  User submits: POST /scan/repository                            │
│  { "repository_url": "https://github.com/owner/repo" }         │
└───────────────────────────────┬─────────────────────────────────┘
                                │
                    ┌───────────▼──────────────┐
                    │  GitHubIngestionService   │
                    │  • URL validation         │
                    │  • Raw/archive fetch      │
                    │  • In-memory extraction   │
                    │  • Path traversal defense │
                    └───────────┬──────────────┘
                                │ package-lock.json bytes
                    ┌───────────▼──────────────┐
                    │  LockfileParser           │
                    │  • v1/v2/v3 support       │
                    │  • Packages + edges       │
                    │  • Direct dep detection   │
                    └───────────┬──────────────┘
                                │ ParsedPackages + Edges
                    ┌───────────▼──────────────┐
                    │  DependencyGraphEngine    │
                    │  • BFS shortest-path      │
                    │  • Depth calculation      │
                    │  • Cycle-safe traversal   │
                    └───────────┬──────────────┘
                                │ GraphNodes + GraphEdges
                    ┌───────────▼──────────────┐
                    │  AdvisoryCorrelation      │
                    │  • OSV query per package  │
                    │  • NVD 2.0 enrichment     │
                    │  • EPSS scoring           │
                    │  • CISA KEV lookup        │
                    │  • Alias correlation      │
                    └───────────┬──────────────┘
                                │ CorrelatedFindings
                    ┌───────────▼──────────────┐
                    │  RiskEngine (v1)          │
                    │  • Deterministic formula  │
                    │  • Depth attenuation      │
                    │  • KEV escalation         │
                    │  • Priority banding       │
                    └───────────┬──────────────┘
                                │ ScoredFindings
                    ┌───────────▼──────────────┐
                    │  SQLite Persistence       │
                    │  • ScanModel              │
                    │  • FindingModel           │
                    │  • PackageModel           │
                    │  • DependencyModel        │
                    └───────────┬──────────────┘
                                │
                    ┌───────────▼──────────────┐
                    │  JSON Response (201)      │
                    │  scan_id, findings,       │
                    │  packages, graph, scores  │
                    └──────────────────────────┘
```

---

## 5. API Endpoints

| Method | Path | Description |
|---|---|---|
| `POST` | `/scan` | Upload `package-lock.json` file and execute scan |
| `POST` | `/scan/repository` | Ingest public GitHub repo URL and execute scan |
| `GET` | `/scan/{scan_id}` | Retrieve persisted scan result and all findings |
| `GET` | `/scan/{scan_id}/graph` | Retrieve dependency graph nodes and edges |
| `GET` | `/scans` | List all historical scans (summary view) |
| `GET` | `/findings/{finding_id}` | Retrieve single finding with complete multi-source evidence |
| `GET` | `/health` | Health check |
| `GET` | `/` | Root info endpoint |
| `GET` | `/vulnerabilities` | Legacy Phase 1 vulnerability query |

---

## 6. Security Controls

| Control | Implementation |
|---|---|
| URL validation | HTTPS-only, `github.com` host only, regex path validation, no embedded credentials |
| Archive extraction | In-memory only, 50MB size limit, 10,000 entry limit, path traversal rejection |
| Lockfile parsing | 20MB size limit, pure JSON parsing (no `eval`/`exec`), safe error messages |
| Database | SQLite with parameterized queries via SQLAlchemy ORM |
| No fabrication | All vulnerability data comes from real API sources (OSV, NVD, EPSS, CISA KEV) |
| Correlation integrity | Distinct CVEs never merged; alias correlation preserves identity boundaries |

---

## 7. Known Limitations

| Limitation | Planned Phase |
|---|---|
| Large lockfiles (>20MB) should use background jobs | Phase 6+ (Celery/Redis) |
| GitHub private repositories not supported | Phase 6+ (GitHub OAuth) |
| Only npm `package-lock.json` supported | Future (yarn.lock, pnpm-lock.yaml) |
| NVD rate limiting without API key (6 req/min) | Configure `NVD_API_KEY` env var for 50 req/min |
| No automated remediation PRs | Phase 6+ (GitHub API) |
| No AI-assisted analysis | Phase 6+ (LLM integration) |

---

## 8. Final Test Results & Audit Reconciliation

### Backend: 95 tests — ALL PASSING ✅

**Executed command:**
```bash
python -m pytest -v --tb=short
```

**Reconciliation of Prior Discrepancy:**
The initial Phase 5 report draft stated a total of 91 passing tests, but its itemized table summed to 83. The audit revealed that the table entries had been carried over from an earlier pre-Phase 4 snapshot and failed to reflect test additions made during Phase 4 and Phase 5:
- `test_advisory_correlation.py` actually contained **15** tests (the table had listed 8).
- `test_engine.py` actually contained **18** tests (the table had listed 17).
- `test_risk_engine.py` actually contained **8** tests (the table had listed 7).
- `test_advisory_cache.py` actually contained **4** tests (the table had listed 5).

During this audit verification, an additional **4** redirect security tests were added to `test_github_ingestion.py` (bringing its count from 13 to 17), yielding a verified grand total of **95** passing tests.

**Reconciled per-file test counts:**

```
app/tests/test_advisory_cache.py               —  4 passed
app/tests/test_advisory_correlation.py         — 15 passed
app/tests/test_clients.py                      — 13 passed
app/tests/test_engine.py                       — 18 passed
app/tests/test_github_ingestion.py             — 17 passed
app/tests/test_graph_engine.py                 —  3 passed
app/tests/test_lockfile_parser.py              —  9 passed
app/tests/test_phase5_integration.py           —  3 passed
app/tests/test_risk_engine.py                  —  8 passed
app/tests/test_scan_pipeline.py                —  5 passed
─────────────────────────────────────────────────────────
TOTAL                                            95 passed, 0 failed (in 42.10s)
```

**Warnings (2, non-blocking):**
1. `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2`
2. `StarletteDeprecationWarning: HTTP_422_UNPROCESSABLE_ENTITY is deprecated. Use HTTP_422_UNPROCESSABLE_CONTENT`

### Frontend: Production Build — CLEAN ✅

**Executed command:**
```bash
npm run build
```

**Raw Output:**
```
> frontend@0.0.0 build
> tsc -b && vite build

vite v8.3.4 building client environment for production...
transforming...
✓ 1945 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                                                        0.97 kB │ gzip:   0.55 kB
dist/assets/jetbrains-mono-vietnamese-wght-normal-Bt-aOZkq.woff2       7.50 kB
dist/assets/plus-jakarta-sans-vietnamese-wght-normal-qRpaaN48.woff2    8.35 kB
dist/assets/jetbrains-mono-greek-wght-normal-Bw9x6K1M.woff2            9.00 kB
dist/assets/newsreader-vietnamese-wght-normal-Czsa-EzN.woff2          11.93 kB
dist/assets/newsreader-vietnamese-wght-italic-xAqemagA.woff2          12.08 kB
dist/assets/jetbrains-mono-cyrillic-wght-normal-D73BlboJ.woff2        12.10 kB
dist/assets/jetbrains-mono-latin-ext-wght-normal-DBQx-q_a.woff2       15.19 kB
dist/assets/plus-jakarta-sans-latin-ext-wght-normal-DmpS2jIq.woff2    21.72 kB
dist/assets/plus-jakarta-sans-latin-wght-normal-eXO_dkmS.woff2        27.34 kB
dist/assets/newsreader-latin-ext-wght-normal-C-3rgBeH.woff2           36.24 kB
dist/assets/newsreader-latin-ext-wght-italic-DFS986qL.woff2           39.68 kB
dist/assets/jetbrains-mono-latin-wght-normal-B9CIFXIH.woff2           40.40 kB
dist/assets/newsreader-latin-wght-normal-CCVVNp6i.woff2               58.08 kB
dist/assets/newsreader-latin-wght-italic-Bxi8ein9.woff2               64.52 kB
dist/assets/index-C_3V8pQ_.css                                        68.37 kB │ gzip:  15.74 kB
dist/assets/index-DyhE3a6e.js                                        484.71 kB │ gzip: 129.35 kB

✓ built in 789ms

TypeScript errors: 0
Build warnings: 0
```

---

## 9. GitHub Ingestion Redirect Security Audit

**Vulnerability Identified:** The initial implementation used `follow_redirects=True` on `httpx.Client`, allowing transparent following of HTTP redirects without validating redirect destinations. This exposed the service to Server-Side Request Forgery (SSRF) via open redirect chains to cloud metadata or internal network services.

**Remediation Applied:**
1. Disabled automatic redirects (`follow_redirects=False`).
2. Implemented `_safe_request()` manual redirect loop (capped at `MAX_REDIRECTS = 5`).
3. Enforces HTTPS scheme for every redirect hop.
4. Validates destination host against `ALLOWED_SERVICE_HOSTS` (`github.com`, `raw.githubusercontent.com`, `codeload.github.com`, `api.github.com`).
5. Specifically rejects loopback, RFC1918 private IPs, RFC3927 link-local IPs, and cloud metadata targets (`metadata.google.internal`, `metadata.aws.internal`, `169.254.169.254`).
6. Added 4 regression tests in `app/tests/test_github_ingestion.py::TestGitHubIngestionRedirectSecurity`.

---

## 10. End-to-End Acceptance Verification

A real end-to-end scan was executed against the running backend server (`http://127.0.0.1:8000`) and validated via the React frontend (`http://localhost:5173`):

### Backend Verification:
- **Target Lockfile:** `package-lock.json` with direct dependency `lodash@4.17.15`.
- **Status:** `201 Created` $\to$ Scan ID: `26376e41-7738-4d4c-84c3-042668cfbaa4`.
- **Canonical Finding:** `CVE-2021-23337` (Command Injection in lodash).
- **Enrichment Evidence:**
  - OSV: `RETRIEVED` (HTTP 200)
  - NVD: `RETRIEVED` (CVSS 7.2)
  - FIRST EPSS: `RETRIEVED` (0.2133 / 21.3% exploitability)
  - CISA KEV: `NOT_LISTED`
- **Scoring & Path:** Depth $d=1$, Dependency Path: `['test-lodash-app', 'lodash']`, Risk Score: `0.5168`, Priority: `MEDIUM`, Policy: `NOT BLOCKING`.
- **Dependency Graph:** `node-root-root-project` $\to$ `node-lodash` (`relationship_type: direct`, `is_active_trail: true`).

### Frontend Verification (Automated Browser Inspection):
- **Dashboard (`/overview`):** Mode indicator shows `LIVE SCAN MODE`, onboarding card renders GitHub repository input and file upload options, persisted scan history shows real completed scans.
- **Findings Ledger (`/findings`):** Displays `lodash @ 4.17.15`, Severity badge `HIGH 7.2`, Risk Score `R=0.5168`, and CVE Identifier `CVE-2021-23337`.
- **Finding Dossier (`/findings/3`):** Renders multi-source evidence cards (NVD 2.0 Official `7.2/10.0`, EPSS Exploitability `21.3%`, CISA KEV `Not Listed`, RootTrace Priority `Medium R=0.5168`) alongside deterministic risk formula breakdown $R(d,v) = 0.45 \cdot S_{\text{norm}}(v) + 0.35 \cdot E(v) + 0.20 \cdot G(d)$.
- **Dependency Graph (`/graph`):** SVG canvas renders root project node ($d=0$) and lodash node ($d=1$) connected by directed dependency edge.

---

## 11. Architecture Freeze Compliance

| Constraint | Status |
|---|---|
| `RT-ARCH-FREEZE-V1.0` | Fully preserved ✅ |
| `roottrace-risk-v1` deterministic formula | Unchanged ✅ |
| No Celery/Redis | Confirmed — synchronous pipeline ✅ |
| No AWS/cloud deployment | Confirmed — local SQLite only ✅ |
| No AI/LLM | Confirmed — no AI integration ✅ |
| No GitHub OAuth | Confirmed — public repos only ✅ |
| No Neo4j/OpenSearch | Confirmed — not introduced ✅ |
| Tracefield design aesthetic | Preserved — no frontend redesign ✅ |
| Demo fixture mode | Isolated — `ScanContext` demo toggle ✅ |
| Phase 4 CWE-94 protection | `test_cve_2021_23337_deterministic_cwe_94_extraction` passing ✅ |
| Phase 4 distinct-CVE isolation | `test_cve_2021_finding_does_not_absorb_cve_2026_evidence` passing ✅ |

---

## 12. Bug Fix Applied During Phase 5

### Lockfile Parser — Direct Dependency Misclassification

**File:** `app/services/parser/lockfile_parser.py`

**Problem:** For v2/v3 lockfiles, `direct_dep_names` was populated from both the root `packages[""]` entry AND the legacy top-level `dependencies` key. The legacy `dependencies` key in v2 lockfiles is a hoisted flat map that includes ALL packages (direct and transitive), causing transitive dependencies like `lodash` to be misclassified as `depth=1` direct dependencies.

**Fix:** For v2/v3 lockfiles, `direct_dep_names` is now extracted exclusively from `packages[""]` (which mirrors `package.json`'s `dependencies`/`devDependencies`). The legacy top-level `dependencies` key is only used for v1 lockfiles.

**Regression test:** `test_e2e_repository_scan_workflow` asserts `lodash` at `depth == 2` (payment-api → internal-router → lodash).

---

## 13. Final Acceptance Check: Real Public Repository Scan

A real-world end-to-end acceptance scan was executed against a public GitHub repository with an npm lockfile:

| Metric / Parameter | Observed Value |
|---|---|
| **Repository URL** | `https://github.com/tj/commander.js` |
| **Branch** | `master` |
| **Request Endpoint** | `POST /scan/repository` (JSON payload) |
| **HTTP Response Status** | `201 Created` |
| **Scan ID** | `15061c5e-c65f-46d5-9074-76edc6f53b9b` |
| **Execution State** | `status: "completed"` |
| **Package Count** | 204 packages parsed from root `package-lock.json` |
| **Dependency Edges** | 267 directed parent $\to$ child relations |
| **Graph Elements** | 189 reachable nodes, 259 edges |
| **Vulnerability Findings** | 7 real canonical findings (0 fabricated) |
| **Priority Breakdown** | 5 `MEDIUM`, 2 `LOW` |

### Discovered Live Vulnerabilities:

1. **`CVE-2026-13149`** — `brace-expansion@5.0.6` (Depth: 3, Risk: `0.1547`, Priority: `LOW`)
   * *Path:* `tj/commander.js` $\to$ `eslint` $\to$ `minimatch` $\to$ `brace-expansion`
   * *Sources:* OSV (200), NVD (200), EPSS (0.00364), KEV (NOT_LISTED)
2. **`CVE-2026-102276`** — `brace-expansion@5.0.6` (Depth: 3, CVSS: `7.5` NVD, EPSS: `0.00350`, Risk: `0.4225`, Priority: `MEDIUM`)
   * *Sources:* OSV (200), NVD (200), EPSS (200), KEV (NOT_LISTED)
3. **`CVE-2026-14257`** — `brace-expansion@5.0.6` (Depth: 3, CVSS: `7.5` NVD, EPSS: `0.00643`, Risk: `0.4236`, Priority: `MEDIUM`)
   * *Sources:* OSV (200), NVD (200), EPSS (200), KEV (NOT_LISTED)
4. **`CVE-2026-102277`** — `brace-expansion@5.0.6` (Depth: 3, CVSS: `5.3` NVD, EPSS: `0.00301`, Risk: `0.3234`, Priority: `LOW`)
   * *Sources:* OSV (200), NVD (200), EPSS (200), KEV (NOT_LISTED)
5. **`CVE-2026-102278`** — `brace-expansion@5.0.6` (Depth: 3, CVSS: `7.5` NVD, EPSS: `0.00350`, Risk: `0.4225`, Priority: `MEDIUM`)
   * *Sources:* OSV (200), NVD (200), EPSS (200), KEV (NOT_LISTED)
6. **`CVE-2026-69152`** — `brace-expansion@5.0.6` (Depth: 3, CVSS: `7.5` NVD, EPSS: `0.00647`, Risk: `0.4236`, Priority: `MEDIUM`)
   * *Sources:* OSV (200), NVD (200), EPSS (200), KEV (NOT_LISTED)
7. **`CVE-2026-93687`** — `braces@3.0.3` (Depth: 5, CVSS: `7.5` NVD, EPSS: `0.00740`, Risk: `0.4117`, Priority: `MEDIUM`)
   * *Path:* `tj/commander.js` $\to$ `eslint` $\to$ `find-up` $\to$ `locate-path` $\to$ `p-locate` $\to$ `braces`
   * *Sources:* OSV (200), NVD (200), EPSS (200), KEV (NOT_LISTED)

### Multi-View Display & Persistence Verification:
- **Dashboard:** Displays live repository metrics (`tj/commander.js`, 204 packages, 7 findings, priority breakdown).
- **Findings Ledger:** Lists all 7 live findings sorted by risk score with real CVE numbers, package versions, and depth indicators.
- **Finding Dossier:** Displays complete multi-source evidence cards (`OSV`, `NVD 2.0`, `FIRST EPSS`, `CISA KEV`) and deterministic formula breakdown without demo mocks.
- **Dependency Graph:** Interactive canvas renders topology with 189 nodes and 259 edges with highlightable attack paths.
- **Persistence Across Refresh:** Confirmed that re-querying `GET /scans` and reloading the page retains scan `15061c5e-c65f-46d5-9074-76edc6f53b9b` in the historical scans list with full telemetry intact.

---

**PHASE 5 — VERIFIED AND APPROVED ✅**

