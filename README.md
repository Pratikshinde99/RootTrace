# RootTrace — Software Supply Chain Intelligence Platform

> **Evidence-Grounded Vulnerability Prioritization, Dependency Topology Graphing, and AI Remediation**

---

## 1. Project Overview

**RootTrace** is a software supply chain intelligence platform designed to eliminate vulnerability noise, uncover hidden transitive exposure, and generate safe, evidence-grounded remediation plans.

Traditional vulnerability scanners sort findings solely by raw CVSS base scores, ignoring:
1. **Dependency Depth ($d$):** Direct dependencies ($d = 1$) pose immediate exposure, whereas deep transitive packages ($d \ge 2$) experience harmonic topological attenuation.
2. **Real-World Exploitability:** Most high-CVSS CVEs are never weaponized in practice. RootTrace integrates **FIRST EPSS** (Exploit Prediction Scoring System) and **CISA KEV** (Known Exploited Vulnerabilities catalog).
3. **Evidence-Grounded AI Guidance:** Off-the-shelf LLMs frequently invent non-existent patched versions or fake citations. RootTrace binds **Google Gemini (`gemini-3.5-flash`, configurable via `GEMINI_MODEL`)** strictly to corroborated advisory evidence with SHA-256 fingerprint caching and deterministic post-validation.

---

## 2. Deterministic Risk Priority & Policy Gate (`roottrace-risk-v1`)

RootTrace computes a deterministic priority score $R(d,v) \in [0, 1]$ in `app/services/risk/risk_engine.py`:

$$R(d,v) = 0.45 \cdot S_{\text{norm}}(v) + 0.35 \cdot E(v) + 0.20 \cdot G(d)$$

Where:
* $S_{\text{norm}}(v) = \frac{\text{CVSS}_{\text{base}}}{10.0} \in [0, 1]$
* $E(v) = \text{EPSS}(v) \in [0, 1]$
* $G(d) = \frac{1}{1 + \ln(1 + d)}$ (sub-linear harmonic depth attenuation)

**Priority Bands & Policy Gate:**
* **CRITICAL:** $R \ge 0.85$ **or** CISA KEV active
* **HIGH:** $0.60 \le R < 0.85$
* **MEDIUM:** $0.35 \le R < 0.60$
* **LOW:** $R < 0.35$
* **Policy Gate (`BLOCK` vs `NOT BLOCKING`):** Forces **`BLOCK`** whenever $R \ge 0.70$ **or** CISA KEV is active.

---

## 3. Quick Start (Docker Compose or Local Dev)

### Option A: One-Command Startup with Docker Compose
```powershell
cd "c:\Users\asus\OneDrive\Desktop\FYP 27\RootTrace"
docker compose up --build
```
* **Frontend:** [http://localhost:5173](http://localhost:5173) (Nginx SPA serving built React app)
* **Backend API:** [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health) (runs `alembic upgrade head` automatically + persists SQLite volume)

### Option B: Local Development Servers

* **Python 3.11+** (`python --version`)
* **Node.js 18+ & npm** (`node -v` and `npm -v`)
* **Git** (`git --version`)

Open **two separate terminal windows**:

### Terminal 1: Backend (FastAPI Server in Isolated `.venv`)

```powershell
# 1. Navigate to the backend directory
cd "c:\Users\asus\OneDrive\Desktop\FYP 27\RootTrace\backend"

# 2. Create/activate the project-local virtual environment (if not already present)
# python -m venv .venv
# .\.venv\Scripts\python.exe -m pip install -r requirements.txt -c constraints.txt

# 3. Verify backend/.env configuration:
# ROOTTRACE_AI_ENABLED=true
# AI_PROVIDER=gemini
# GEMINI_API_KEY=your_gemini_api_key_here
# GEMINI_MODEL=gemini-3.5-flash
# GEMINI_TIMEOUT_SECONDS=60.0

# 4. Start the backend server using the isolated .venv Python
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

> **Backend Access Points:**
> * Health Check: [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)
> * Interactive API Documentation (Swagger): [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

---

### Terminal 2: Frontend (React + Vite Client)

```powershell
# 1. Navigate to the frontend directory
cd "c:\Users\asus\OneDrive\Desktop\FYP 27\RootTrace\frontend"

# 2. Install frontend dependencies (if not already installed)
npm install

# 3. Start the Vite development server
npm run dev
```

> **Frontend Access Point:** [http://localhost:5173](http://localhost:5173)

---

## 4. Application Workspace & Screen Walkthrough

### 1. Authentication & Security Overview (`/login`, `/overview`)
* **Sign In & Sign Up (`/login`):** Clean login/registration supporting **Google OAuth 2.0**, **GitHub OAuth 2.0**, and local email/password JWT accounts (`bcrypt`). Scan history and findings are isolated per user (`scans.user_id`).
* **Scan a Project:** Upload npm `package-lock.json` (v1, v2, or v3), Python `poetry.lock`, or Python `requirements.txt`, or scan a public HTTPS GitHub repository URL (`https://github.com/owner/repo`), or switch between saved scans.
* **Dynamic KPI Cards:**
  * **Total Packages** (with direct vs. transitive split)
  * **Vulnerabilities** (exact count + Critical / High / Medium / Low bar)
  * **Policy Blockers** (`BLOCKED` / `PASSING` based on CISA KEV or $R \ge 0.70$)
  * **Fix Readiness** (findings with a verified patched version vs. awaiting upstream patch)
* **Vulnerability Paths:** Shows top priority exposure chains (`repo -> parent -> vulnerable-pkg`) with one-click Dossier inspection.

### 2. Vulnerabilities Ledger (`/findings`)
* **Search & Filters:** Filter by CVE/package/title, Priority tier, Dependency Depth (`Direct d=1`, `Transitive d=2`, `Deep d>=3`), and High EPSS ($\ge 50\%$).
* **Exports:** Export **CSV** or **SARIF 2.1.0** reports.
* **Actions:** Click any CVE ID or **Dossier** button to open the full Finding Dossier, or expand an inline quick preview.

### 3. Dependency Graph (`/graph`)
* **Visual Canvas & List View:** Interactive dependency tree supporting deep transitive depths ($d \ge 3$), zoom controls, search highlighting, depth filters, and **JSON / SVG** export.
* **Dynamic Node Inspector:** Displays selected package depth, CVSS, EPSS, $G(d)$, risk score, and direct link to its Dossier.

### 4. AI Remediation Workbench (`/remediation`)
* **Prioritized Queue:** Select any vulnerability sorted by deterministic risk score $R(d,v)$.
* **Recommended Fix + AI Guidance:** Shows verified installed-to-fixed version diffs, npm `overrides` / CLI commands, and on-demand Gemini guidance grounded strictly in OSV, NVD, EPSS, and KEV evidence.

### 5. Scans & Policy Gates (`/scans`)
* **Policy Gate Audit:** Lists CI/CD policy violations (`BLOCK` decisions).
* **Saved Scan History:** Lists persisted SQLite scans from `GET /scans` with one-click switching.

### 6. Finding Dossier (`/findings/:id`)
* **Risk Metrics:** CVSS Base, RootTrace Risk Score $R(d,v)$, EPSS Exploit Likelihood, and CISA KEV status.
* **Dependency Chain & Evidence Stack:** Shows how the package enters the project (`TraceRail`), raw multi-source advisory provenance (`OSV`, `NVD 2.0`, `FIRST EPSS`, `CISA KEV`), mathematical step-by-step proof, and AI Remediation Guidance with zero-cost SQLite SHA-256 caching.

---

## 5. Testing & Verification

Automated CI runs in GitHub Actions (`.github/workflows/ci.yml`) on every push and pull request.

### Backend Tests (158 Tests Collected):
```powershell
cd "c:\Users\asus\OneDrive\Desktop\FYP 27\RootTrace\backend"
.\.venv\Scripts\python.exe -m pytest -v --tb=short
```

### Frontend Tests, Linter & Build (14 Tests Collected):
```powershell
cd "c:\Users\asus\OneDrive\Desktop\FYP 27\RootTrace\frontend"
npm run lint
npm test
npm run build
```

---

## 6. Presentation Assets

Reference presentation slide screenshots and talking points are located in [`presentation_screenshots/README.md`](file:///C:/Users/asus/OneDrive/Desktop/FYP%2027/RootTrace/presentation_screenshots/README.md).
