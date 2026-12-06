# RootTrace — Presentation Screenshots & Review Slide Guide

This folder contains UI screenshots and talking points organized for your Project Review PowerPoint presentation.

> **Updated V2 UI Screenshots (`v2_ui/`):** Captured live against a real scan of `Pratikshinde99/StudyPortal_IT` (`requirements.txt`, `10` PyPI packages, `18` findings):
> - `v2_ui/01_Login_And_Signup.png` — Split Authentication Screen (Google OAuth, GitHub OAuth, Email/Password)
> - `v2_ui/02_Security_Overview.png` — Security Overview & Dynamic KPIs
> - `v2_ui/03_Vulnerabilities_Ledger.png` — Filterable Vulnerabilities Table (CSV / SARIF export)
> - `v2_ui/04_Dependency_Graph.png` — Interactive Dependency Topology Graph (`Fit` auto-scale + Node Inspector)
> - `v2_ui/05_AI_Remediation_Workbench.png` — Prioritized Fix Queue (`pip` / `npm`) & Gemini Guidance
> - `v2_ui/06_Scans_And_Policy_Gates.png` — CI/CD Policy Gates & Saved Scan History
> - `v2_ui/07_Finding_Dossier_Telemetry.png` — Deep Finding Dossier (`R(d,v)` Proof + Evidence Stack)
> - `v2_ui/08_Privacy_Policy.png` — Public Privacy Policy Page (`/privacy`)

---

## Slide-by-Slide Mapping & Talking Points

### Slide 1: Ingestion & Security Overview
* **File:** `Slide01_Onboarding_And_Scan_Page.png`
* **Route:** `http://localhost:5173/overview`
* **Key Visual Elements:**
  * Two-tab scan launcher (`Upload Lockfile` for `package-lock.json` v1/v2/v3 and `GitHub Repository` URL ingestion)
  * 4 Dynamic KPI Cards (`Total Packages`, `Vulnerabilities`, `Policy Blockers`, `Fix Readiness`)
  * Top Vulnerability Paths with direct links to Dossier
* **Review Talking Points:**
  * Supports automated ingestion without requiring repository write permissions.
  * Deterministic lockfile parsing extracts direct and transitive dependency trees.
  * Secure archive fetching with HTTPS, SSRF, and path-traversal protection.

---

### Slide 2: CI/CD Policy Gates & Scan History
* **File:** `Slide02_Executive_Security_Dashboard.png`
* **Route:** `http://localhost:5173/scans`
* **Key Visual Elements:**
  * Policy Gate status (`BLOCKED` vs `PASSING`) driven by CISA KEV or $R(d,v) \ge 0.70$
  * Persisted SQLite scan history with instant workspace switching
* **Review Talking Points:**
  * Replaces raw CVSS sorting with contextual, supply-chain-aware policy gating.
  * Multi-source telemetry correlated across OSV, NVD 2.0, FIRST EPSS, and CISA KEV.

---

### Slide 3: Vulnerabilities Ledger & Priority Engine
* **File:** `Slide03_Vulnerabilities_Ledger.png`
* **Route:** `http://localhost:5173/findings`
* **Key Visual Elements:**
  * Filterable table with search, Priority tier, Depth (`Direct d=1`, `Transitive d=2`, `Deep d>=3`), and High EPSS ($\ge 50\%$)
  * Deterministic RootTrace Priority $R(d,v)$, EPSS probability, CISA KEV flag, and verified fixed version
  * CSV and SARIF 2.1.0 export buttons
* **Review Talking Points:**
  * Canonical vulnerability resolution merges OSV, GHSA, and CVE records (`CVE > GHSA > OSV`).
  * Harmonic depth attenuation prevents deep transitive noise from obscuring direct high-impact exposures.

---

### Slide 4: Interactive Dependency Graph
* **File:** `Slide04_Interactive_Dependency_Graph.png`
* **Route:** `http://localhost:5173/graph`
* **Key Visual Elements:**
  * Interactive graph showing Root App ($d=0$), Direct ($d=1$), and Transitive ($d \ge 2$) nodes with vulnerable paths highlighted in red
  * Dynamic Node Inspector displaying CVSS, EPSS, $G(d)$, and risk score
  * Accessible List fallback view and JSON / SVG export
* **Review Talking Points:**
  * Shortest-path BFS resolution ensures shared transitive packages inherit their closest exposure path.
  * Deterministic Risk Formula:
    $$R(d,v) = 0.45 \cdot \frac{\text{CVSS}}{10.0} + 0.35 \cdot \text{EPSS} + 0.20 \cdot \frac{1}{1 + \ln(1 + d)}$$

---

### Slide 5: Finding Dossier & Multi-Source Telemetry
* **File:** `Slide05_Finding_Dossier_Telemetry.png`
* **Route:** `http://localhost:5173/findings/:id`
* **Key Visual Elements:**
  * Focused telemetry on canonical findings (e.g., `CVE-2021-23337` in `lodash@4.17.15`)
  * Horizontal dependency chain (`payment-api -> internal-router -> lodash@4.17.15`)
  * Verified Advisory Sources (`OSV`, `NVD 2.0`, `FIRST EPSS`, `CISA KEV`) with expandable raw JSON
* **Review Talking Points:**
  * Demonstrates full evidence attribution without fabricated values.
  * Step-by-step mathematical proof shows exact contribution of Severity (45%), Exploitability (35%), and Depth Proximity (20%).

---

### Slide 6: AI Remediation Workbench & Grounded Guidance
* **File:** `Slide06_AI_Guidance_And_Remediation_Card.png`
* **Route:** `http://localhost:5173/remediation` (and lower Dossier view)
* **Key Visual Elements:**
  * Verified version comparison (`4.17.15 -> 4.17.21`) and copyable `package.json` `overrides` / CLI commands
  * Emerald `READY` status badge for Evidence-Grounded AI Guidance (`gemini-3.5-flash` via `google-genai`)
  * Verified evidence citation chips and limitations notice
* **Review Talking Points:**
  * **Evidence-First Architecture:** The AI model is strictly interpretive; it cannot alter risk scores, invent fixed versions, or hallucinate citations.
  * **Zero-Cost Caching:** Subsequent queries hit local SQLite cache (SHA-256 fingerprint) with 0 upstream LLM calls.
  * **Prompt Injection Defense:** Advisory descriptions are wrapped inside `<UNTRUSTED_ADVISORY_TEXT>` delimiters.
