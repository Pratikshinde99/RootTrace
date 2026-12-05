# RootTrace — Software Supply Chain Intelligence Platform

> **Evidence-Grounded Vulnerability Prioritization, Dependency Topology Graphing, and AI Remediation**

---

## 📌 1. Project Overview

**RootTrace** is an advanced software supply chain intelligence platform designed to eliminate vulnerability noise, uncover hidden transitive risk, and generate safe, evidence-grounded remediation plans.

Traditional vulnerability scanners sort findings solely by raw CVSS scores, ignoring:
1. **Dependency Depth ($d$):** Direct dependencies pose immediate exposure, whereas deep transitive packages ($d \ge 2$) have attenuated exploitability.
2. **Real-World Exploitability:** Most high-CVSS CVEs are never actively weaponized. RootTrace integrates **FIRST EPSS** (Exploit Prediction Scoring System) and **CISA KEV** (Known Exploited Vulnerabilities catalog).
3. **Evidence-Grounded AI Guidance:** AI models frequently hallucinate fixed versions and non-existent packages. RootTrace binds **Google Gemini (`gemini-3.8-flash`)** strictly to authoritative advisory evidence with zero-cost SHA-256 fingerprint caching.

---

## 🛠️ 2. Prerequisites & Environment

Ensure you have the following installed on your machine:
* **Python 3.11+** (`python --version`)
* **Node.js 18+ & npm** (`node -v` and `npm -v`)
* **Git** (`git --version`)

---

## 🚀 3. Step-by-Step Setup & Run Guide

Open **two separate terminal windows** (PowerShell or Command Prompt).

### Terminal 1: Backend (FastAPI Server)

```powershell
# 1. Navigate to the backend directory
cd "c:\Users\asus\OneDrive\Desktop\FYP 27\RootTrace\backend"

# 2. (Optional but recommended) Activate your Python virtual environment if using one
# venv\Scripts\activate

# 3. Install backend dependencies (if not already installed)
pip install -r requirements.txt

# 4. Verify your .env configuration
# Ensure backend/.env contains:
# ROOTTRACE_AI_ENABLED=true
# AI_PROVIDER=gemini
# GEMINI_API_KEY=your_gemini_api_key_here
# GEMINI_MODEL=gemini-3.8-flash
# GEMINI_TIMEOUT_SECONDS=60.0

# 5. Start the backend server
python -m uvicorn app.main:app --reload --port 8000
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

> **Frontend Access Point:**
> * Application UI: [http://localhost:5173](http://localhost:5173)

---

## 🖥️ 4. End-to-End Application Workflow & Screen Walkthrough

Here is the exact journey to follow when demonstrating or using RootTrace:

### 📍 Step 1: Onboarding & Dependency Ingestion
* **URL:** `http://localhost:5173/`
* **Navigation Bar:** Click **"Overview"** or **"Onboarding"**
* **Available Options:**
  1. **"Scan Public Repository" Input Field:**
     * Paste any public GitHub repository containing a root `package-lock.json` (e.g., `https://github.com/lodash/lodash`).
     * Click **"Scan Repository"**.
  2. **"Upload package-lock.json" Drag-and-Drop Area:**
     * Alternatively, upload a local `package-lock.json` (v1, v2, or v3).
* **What Happens:** RootTrace securely fetches the repository archive or parses the lockfile, validates dependency trees, queries OSV/NVD/EPSS/CISA KEV, and calculates deterministic risk scores.

---

### 📍 Step 2: Executive Security Dashboard
* **URL:** `http://localhost:5173/overview`
* **Navigation Bar:** Click **"Overview"**
* **Key Visual Labels:**
  * **Summary KPI Cards:**
    * **"Total Packages"**: Count of unique packages in the tree.
    * **"Direct Dependencies"**: Packages directly declared in `package.json` ($d=1$).
    * **"Transitive Dependencies"**: Indirect child dependencies ($d \ge 2$).
    * **"Vulnerabilities Identified"**: Total security findings found.
  * **"Policy Gates" Widget:**
    * **"BLOCKING"** (Red): Critical vulnerabilities requiring immediate pipeline halt.
    * **"NOT BLOCKING"** (Green/Gray): Low/medium risk issues allowed to proceed.
  * **"Intelligence Ingestion Status":** Live status indicators for **OSV**, **NVD**, **FIRST EPSS**, and **CISA KEV**.
  * **"Risk Priority Bands":** Breakdown by **CRITICAL**, **HIGH**, **MEDIUM**, and **LOW**.

---

### 📍 Step 3: Interactive Topology Graph
* **URL:** `http://localhost:5173/graph`
* **Navigation Bar:** Click **"Dependency Graph"**
* **Key Visual Labels:**
  * **Interactive Graph Canvas:**
    * **Root Node:** Your application root.
    * **Direct Nodes ($d=1$):** Immediate packages directly imported.
    * **Transitive Branches ($d \ge 2$):** Deep dependencies chained hierarchically.
    * **Risk Color Coding:** Red (Critical), Orange (High), Yellow (Medium), Slate (Low).
  * **Formula Card:** Displays the deterministic RootTrace formula:
    $$R(d,v) = \left[ 0.6 \cdot \frac{\text{CVSS}}{10} + 0.3 \cdot \text{EPSS} + 0.1 \cdot \text{KEV} \right] \cdot \frac{1}{1 + 0.5(d - 1)}$$
  * **Interactive Selection:** Clicking any node highlights its shortest dependency path back to root and reveals its vulnerability telemetry.

---

### 📍 Step 4: Vulnerabilities Ledger
* **URL:** `http://localhost:5173/findings`
* **Navigation Bar:** Click **"Findings"**
* **Key Visual Labels:**
  * **"Search Vulnerabilities" Bar:** Filter findings in real-time by CVE ID (e.g., `CVE-2021-23337`), package name (e.g., `lodash`), or title.
  * **Filter Dropdowns:**
    * **"Priority":** Filter by Critical, High, Medium, Low, or Unscored.
    * **"Ecosystem":** Filter by ecosystem (e.g., `npm`).
    * **"Dependency Depth":** Toggle between Direct ($d=1$) and Transitive ($d \ge 2$).
  * **Ledger Table Columns:**
    1. **Vulnerability ID** (e.g., `CVE-2021-23337` with link to Dossier)
    2. **Package & Installed Version** (e.g., `lodash@4.17.15`)
    3. **Depth** ($d=1$ Direct or $d \ge 2$ Transitive)
    4. **CVSS Score** (NVD v3.1 score)
    5. **EPSS Probability** (Exploit probability percentage)
    6. **CISA KEV Flag** (Active exploit warning tag)
    7. **RootTrace Risk Score** (Computed priority score)
    8. **Policy Decision** (`BLOCK` or `NOT BLOCKING`)
  * **Export Actions:**
    * **"Export SARIF"**: Generates SARIF 2.1.0 output for CI/CD integration.
    * **"Export CSV"**: Downloads spreadsheet report for audit compliance.
* **Action:** Click on any finding row (e.g., **Finding #3 — CVE-2021-23337**) to open the detailed **Finding Dossier**.

---

### 📍 Step 5: Finding Dossier & Telemetry Deep-Dive
* **URL:** `http://localhost:5173/findings/3`
* **Key Visual Labels:**
  * **Dossier Header:** Displays Canonical ID (`CVE-2021-23337`), Affected Package (`lodash@4.17.15`), and Vulnerability Title.
  * **Four Key Telemetry Cards:**
    * **"CVSS v3.1 Base Score"** (e.g., `7.2 / High` from NVD)
    * **"EPSS Exploitation Probability"** (e.g., `21.3%` / high likelihood of exploit)
    * **"CISA KEV Active Exploitation"** (Identifies whether actively targeted in the wild)
    * **"RootTrace Risk Score & Priority"** (Final attenuated composite score)
  * **"Dependency Trace Rail":** Step-by-step visual path:
    `Root Application` $\rightarrow$ `direct-pkg` $\rightarrow$ `lodash@4.17.15`.
  * **"Authoritative Advisory Records":** Corroborated records retrieved from OSV and NVD displaying affected ranges and the verified fixed version (`4.17.21`).

---

### 📍 Step 6: Evidence-Grounded AI Guidance & Remediation Card
* **Location:** Lower half of the Finding Dossier (`/findings/3`)
* **Card Title:** **"Evidence-Grounded AI Guidance"**
* **Key Visual Elements & Interactive Features:**
  * **Status Badge:** **`READY`** (Emerald badge indicating valid, validated guidance).
  * **"Executive Synthesis":** Clear, concise summary of the vulnerability grounded in retrieved facts.
  * **"Technical Root-Cause Analysis":** Deep explanation of how the vulnerability triggers in the dependency context.
  * **"Corroborated Evidence Citations":** Interactive badges for every source cited (e.g., `[CVE-2021-23337]`, `[OSV:CVE-2021-23337]`, `[NVD:CVE-2021-23337]`, `[FIRST_EPSS:CVE-2021-23337]`).
  * **"Remediation Action & Command":**
    * For direct packages ($d=1$): `npm install lodash@4.17.21`
    * For transitive packages ($d \ge 2$): `npm pkg set overrides.lodash="^4.17.21" && npm install`
    * **"Copy Command" Button:** One-click copy with instant visual checkmark feedback.
  * **"Limitations & Safety Notice":** Explicitly documents that compatibility across workspace parent trees is copy-only and unverified.
  * **Metadata Attribution Footer:**
    `Model: gemini-3.8-flash • Schema: rt-guidance-v1.0 • Cached: true`
  * **Zero-Cost Caching Test:**
    * Refreshing the page or requesting guidance a second time loads instantly (<25ms) directly from SQLite with **0 upstream LLM calls**.

---

## 🧪 5. Testing & Verification

Run the test suite anytime to verify system health:

### Run Backend Tests (130 Tests):
```powershell
cd "c:\Users\asus\OneDrive\Desktop\FYP 27\RootTrace\backend"
python -m pytest -v --tb=short
```
* **Expected Result:** `130 passed, 2 warnings in ~54s` (0 failures).

### Verify Frontend Production Build:
```powershell
cd "c:\Users\asus\OneDrive\Desktop\FYP 27\RootTrace\frontend"
npm run build
```
* **Expected Result:** `✓ built in ~2.3s` with 0 TypeScript errors and 0 warnings.

---

## 📁 6. Presentation Assets

High-definition (1920×1080) screenshots for project reviews, viva, and PPT slides are located at:
* [`c:\Users\asus\OneDrive\Desktop\FYP 27\presentation_screenshots`](file:///C:/Users/asus/OneDrive/Desktop/FYP%2027/presentation_screenshots)
* See [`presentation_screenshots/README.md`](file:///C:/Users/asus/OneDrive/Desktop/FYP%2027/presentation_screenshots/README.md) for slide-by-slide talking points.
