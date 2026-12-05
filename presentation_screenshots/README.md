# RootTrace — Presentation Screenshots & Review Slide Guide

This folder contains high-resolution (1920×1080) UI screenshots of the RootTrace Software Supply Chain Intelligence platform, organized for your Project Review PowerPoint presentation.

---

## Slide-by-Slide Mapping & Talking Points

### 🖼️ Slide 1: Ingestion & Scan Architecture
* **File:** `Slide01_Onboarding_And_Scan_Page.png`
* **Route:** `http://localhost:5173/` (`/overview`)
* **Key Visual Elements:**
  * GitHub public repository URL ingestion bar
  * npm lockfile upload fallback (`package-lock.json` v1/v2/v3 support)
  * Live scan progress indicator and topology scope configuration
* **Review Talking Points:**
  * Supports automated ingestion without requiring repository write permissions.
  * Deterministic lockfile parsing extracts direct and transitive dependency trees.
  * Secure raw archive fetching with SSRF and redirect protection.

---

### 🖼️ Slide 2: Executive Security Intelligence Dashboard
* **File:** `Slide02_Executive_Security_Dashboard.png`
* **Route:** `http://localhost:5173/overview`
* **Key Visual Elements:**
  * Executive KPIs: Total Packages, Scanned Dependencies, Priority Bands (Critical, High, Medium, Low).
  * Policy Gate evaluation metrics (Blocking vs Non-Blocking).
  * Multi-source telemetry ingestion status (OSV, NVD, FIRST EPSS, CISA KEV).
* **Review Talking Points:**
  * Replaces raw CVSS sorting with contextual, supply-chain-aware risk prioritization.
  * Real-time aggregation of multi-source vulnerability telemetry.

---

### 🖼️ Slide 3: Vulnerabilities Ledger & Priority Engine
* **File:** `Slide03_Vulnerabilities_Ledger.png`
* **Route:** `http://localhost:5173/findings`
* **Key Visual Elements:**
  * Filterable tabular findings ledger with search, priority, ecosystem, and depth filters.
  * RootTrace Risk Priority score $R(d,v)$, EPSS exploitation probability percentage, and CISA KEV flags.
  * SARIF 2.1.0 and CSV export capabilities for DevSecOps pipeline integration.
* **Review Talking Points:**
  * Canonical vulnerability resolution: merges OSV records, GHSA advisories, and CVE IDs into a single source of truth.
  * Depth-attenuated risk calculation prevents transitive noise from obscuring direct high-impact exposures.

---

### 🖼️ Slide 4: Interactive Dependency Graph
* **File:** `Slide04_Interactive_Dependency_Graph.png`
* **Route:** `http://localhost:5173/graph`
* **Key Visual Elements:**
  * Canvas-rendered dependency graph showing root application, direct dependencies ($d=1$), and transitive branches ($d \ge 2$).
  * Color-coded risk nodes with shortest-path resolution and cycle handling.
  * Mathematical breakdown card explaining the deterministic risk formula:
    $$R(d,v) = \left[ 0.6 \cdot \frac{\text{CVSS}}{10} + 0.3 \cdot \text{EPSS} + 0.1 \cdot \text{KEV} \right] \cdot \frac{1}{1 + 0.5(d - 1)}$$
* **Review Talking Points:**
  * Full topological visibility into deep supply chain dependency chains.
  * Shortest-path analysis ensures shared transitive packages inherit their most dangerous exposure path.

---

### 🖼️ Slide 5: Finding Dossier & Multi-Source Telemetry
* **File:** `Slide05_Finding_Dossier_Telemetry.png`
* **Route:** `http://localhost:5173/findings/3`
* **Key Visual Elements:**
  * Focused telemetry on `CVE-2021-23337` (`lodash@4.17.15`).
  * CVSS v3.1 base score (7.2 / High), EPSS probability (0.2133 / 21.3%), and CISA KEV active status.
  * Full dependency trace rail: `demo-app -> direct-lib -> lodash@4.17.15`.
* **Review Talking Points:**
  * Demonstrates full evidence attribution without fabricated values.
  * Authoritative advisory records retrieved and validated against official sources.

---

### 🖼️ Slide 6: Evidence-Grounded AI Guidance & Remediation
* **File:** `Slide06_AI_Guidance_And_Remediation_Card.png`
* **Route:** `http://localhost:5173/findings/3`
* **Key Visual Elements:**
  * Emerald `READY` status badge.
  * Model attribution: `gemini-3.8-flash` via official `google-genai` Python SDK.
  * Corroborated evidence chips (`CVE-2021-23337`, `OSV:CVE-2021-23337`, `NVD:CVE-2021-23337`, `FIRST_EPSS:CVE-2021-23337`).
  * Copy-only remediation command (`npm install lodash@4.17.21` or `npm pkg set overrides`).
  * Explicit limitations note declaring that static analysis cannot guarantee workspace-level semver compatibility.
* **Review Talking Points:**
  * **Evidence-First Architecture:** The AI model is strictly interpretive; it cannot alter risk scores, invent fixed versions, or hallucinate citations.
  * **Zero-Cost Caching:** Subsequent queries hit local SQLite cache in <25ms with 0 upstream API calls.
  * **Prompt Injection Defense:** Advisory descriptions are wrapped inside `<UNTRUSTED_ADVISORY_TEXT>` tags to prevent indirect prompt injection.

---

## Quick Access Folder Paths
* `C:\Users\asus\OneDrive\Desktop\FYP 27\presentation_screenshots\`
* `C:\Users\asus\OneDrive\Desktop\FYP 27\RootTrace\presentation_screenshots\`
