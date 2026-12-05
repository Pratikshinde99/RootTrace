"""
Verification script for live RootTrace Phase 3 backend endpoints.
"""

import httpx
import json

client = httpx.Client(base_url="http://127.0.0.1:8000", timeout=30.0)

# 1. Health checks
res_root = client.get("/")
print("GET / ->", res_root.status_code, res_root.json())

res_health = client.get("/health")
print("GET /health ->", res_health.status_code, res_health.json())

res_vuln_health = client.get("/api/v1/vulnerabilities/health")
print("GET /api/v1/vulnerabilities/health ->", res_vuln_health.status_code, res_vuln_health.json())

# 2. Upload payment-api fixture
with open("fixtures/payment-api-lock.json", "rb") as f:
    files = {"file": ("package-lock.json", f, "application/json")}
    data = {"repository_name": "payment-api", "branch": "main"}
    res_scan1 = client.post("/scan", files=files, data=data)

print("\n--- PAYMENT-API SCAN RESULT ---")
print("Status code:", res_scan1.status_code)
scan1_data = res_scan1.json()
print("Scan ID:", scan1_data.get("scan_id"))
print("Status:", scan1_data.get("status"))
print("Package Count:", scan1_data.get("package_count"))
print("Dependency Count:", scan1_data.get("dependency_count"))
print("Finding Count:", scan1_data.get("finding_count"))
for f in scan1_data.get("findings", []):
    print(
        f"  Finding: {f['canonical_id']} | "
        f"Pkg: {f['package_name']}@{f['package_version']} | "
        f"Depth: {f['depth']} | "
        f"R: {f['risk_score']} | "
        f"Priority: {f['priority']} | "
        f"Policy: {f['policy_decision']}"
    )

# 3. Upload auth-service log4j fixture
with open("fixtures/auth-service-log4j-lock.json", "rb") as f:
    files = {"file": ("package-lock.json", f, "application/json")}
    data = {"repository_name": "auth-service", "branch": "main"}
    res_scan2 = client.post("/scan", files=files, data=data)

print("\n--- LOG4J SCAN RESULT ---")
print("Status code:", res_scan2.status_code)
scan2_data = res_scan2.json()
print("Scan ID:", scan2_data.get("scan_id"))
print("Status:", scan2_data.get("status"))
print("Package Count:", scan2_data.get("package_count"))
print("Dependency Count:", scan2_data.get("dependency_count"))
print("Finding Count:", scan2_data.get("finding_count"))
for f in scan2_data.get("findings", []):
    print(
        f"  Finding: {f['canonical_id']} | "
        f"Pkg: {f['package_name']}@{f['package_version']} | "
        f"Depth: {f['depth']} | "
        f"R: {f['risk_score']} | "
        f"Priority: {f['priority']} | "
        f"Policy: {f['policy_decision']}"
    )

# 4. Verify retrieving the scan from SQLite
scan_id = scan1_data.get("scan_id")
res_get = client.get(f"/scan/{scan_id}")
print(f"\n--- GET /scan/{scan_id} (SQLite retrieval) ---")
print("Status code:", res_get.status_code)
print("Retrieved Finding Count:", res_get.json().get("finding_count"))
