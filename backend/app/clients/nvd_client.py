"""
app/clients/nvd_client.py

Client for the National Vulnerability Database (NVD) 2.0 REST API.
Endpoint: https://services.nvd.nist.gov/rest/json/cves/2.0

Features:
- Queries by specific CVE identifier: GET /cves/2.0?cveId=CVE-XXXX-YYYY
- Uses optional NVD_API_KEY from environment (respects public rate limits if absent)
- Transient retry with exponential backoff (429, 500, 502, 503, 504)
- Honors Retry-After header
- Extracts CVSS v3.1 metrics (baseScore, vectorString, baseSeverity), CWEs, descriptions
- Does NOT invent CVSS scores when NVD does not provide one
- Preserves raw response and HTTP status for evidence tracking
"""

import os
import time
import httpx
from typing import Optional, Any
from pydantic import BaseModel, Field
from app.utils.logger import get_logger
from app.utils.constants import NVD_API_BASE_URL, DEFAULT_HTTP_TIMEOUT

logger = get_logger(__name__)

DEFAULT_MAX_RETRIES = int(os.environ.get("MAX_RETRIES", 3))
NVD_TIMEOUT = int(os.environ.get("HTTP_TIMEOUT_SECONDS", DEFAULT_HTTP_TIMEOUT))


class NVDRecord(BaseModel):
    """Normalized NVD CVE record."""
    cve_id: str
    description: Optional[str] = None
    published: Optional[str] = None
    last_modified: Optional[str] = None
    vuln_status: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cvss_severity: Optional[str] = None
    cwes: list[str] = Field(default_factory=list)
    primary_cwe: Optional[str] = None
    weakness_mappings: list[dict[str, Any]] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    raw_payload: Optional[dict[str, Any]] = None
    http_status: Optional[int] = None
    evidence_status: str = "RETRIEVED"  # RETRIEVED / NOT_FOUND / ERROR / STALE
    source_url: str = ""
    error_state: Optional[str] = None


class NVDClient:
    """Production client for NVD 2.0 CVE API."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        timeout: int = NVD_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        self._base_url = NVD_API_BASE_URL
        self._api_key = api_key or os.environ.get("NVD_API_KEY")
        self._timeout = timeout
        self._max_retries = max_retries

    def get_cve(self, cve_id: str) -> NVDRecord:
        """
        Query NVD 2.0 API for a specific CVE ID.

        Args:
            cve_id: Canonical CVE identifier (e.g. 'CVE-2021-23337').

        Returns:
            NVDRecord containing normalized metrics and raw payload.
        """
        cve_id = cve_id.strip().upper()
        url = f"{self._base_url}?cveId={cve_id}"
        headers = {"User-Agent": "RootTrace-Scanner/0.4.0"}
        if self._api_key:
            headers["apiKey"] = self._api_key

        logger.info("NVD | Querying CVE %s (API key configured: %s)", cve_id, bool(self._api_key))

        attempt = 0
        backoff_sec = 1.0

        while attempt <= self._max_retries:
            attempt += 1
            try:
                with httpx.Client(timeout=self._timeout) as client:
                    start_time = time.time()
                    resp = client.get(url, headers=headers)
                    elapsed = time.time() - start_time

                    if resp.status_code == 200:
                        data = resp.json()
                        logger.info("NVD | %s retrieved in %.2fs", cve_id, elapsed)
                        return self._parse_nvd_response(cve_id, data, resp.status_code, url)

                    elif resp.status_code == 404:
                        logger.info("NVD | %s not found (HTTP 404)", cve_id)
                        return NVDRecord(
                            cve_id=cve_id,
                            http_status=404,
                            evidence_status="NOT_FOUND",
                            source_url=url,
                        )

                    elif resp.status_code == 429:
                        retry_after = resp.headers.get("Retry-After")
                        wait_sec = float(retry_after) if retry_after else (backoff_sec * 2)
                        logger.warning("NVD | Rate limited (429) for %s. Backing off %.1fs", cve_id, wait_sec)
                        if attempt <= self._max_retries:
                            time.sleep(wait_sec)
                            backoff_sec *= 2
                            continue
                        return NVDRecord(
                            cve_id=cve_id,
                            http_status=429,
                            evidence_status="ERROR",
                            error_state="RATE_LIMITED",
                            source_url=url,
                        )

                    elif resp.status_code in (500, 502, 503, 504):
                        logger.warning("NVD | HTTP %d on attempt %d for %s", resp.status_code, attempt, cve_id)
                        if attempt <= self._max_retries:
                            time.sleep(backoff_sec)
                            backoff_sec *= 2
                            continue
                        return NVDRecord(
                            cve_id=cve_id,
                            http_status=resp.status_code,
                            evidence_status="ERROR",
                            error_state=f"HTTP_{resp.status_code}",
                            source_url=url,
                        )

                    else:
                        # Non-retryable 4xx
                        logger.error("NVD | Permanent error HTTP %d for %s", resp.status_code, cve_id)
                        return NVDRecord(
                            cve_id=cve_id,
                            http_status=resp.status_code,
                            evidence_status="ERROR",
                            error_state=f"HTTP_{resp.status_code}",
                            source_url=url,
                        )

            except (httpx.TimeoutException, httpx.RequestError) as exc:
                logger.warning("NVD | Network error for %s on attempt %d: %s", cve_id, attempt, exc)
                if attempt <= self._max_retries:
                    time.sleep(backoff_sec)
                    backoff_sec *= 2
                    continue
                return NVDRecord(
                    cve_id=cve_id,
                    evidence_status="ERROR",
                    error_state=f"NETWORK_ERROR: {type(exc).__name__}",
                    source_url=url,
                )

        return NVDRecord(
            cve_id=cve_id,
            evidence_status="ERROR",
            error_state="RETRIES_EXHAUSTED",
            source_url=url,
        )

    def _parse_nvd_response(
        self,
        cve_id: str,
        data: dict[str, Any],
        http_status: int,
        source_url: str,
    ) -> NVDRecord:
        """Parse raw NVD 2.0 JSON payload."""
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return NVDRecord(
                cve_id=cve_id,
                http_status=http_status,
                evidence_status="NOT_FOUND",
                source_url=source_url,
                raw_payload=data,
            )

        cve_item = vulns[0].get("cve", {})
        descriptions = cve_item.get("descriptions", [])
        desc = next((d.get("value") for d in descriptions if d.get("lang") == "en"), None)
        if not desc and descriptions:
            desc = descriptions[0].get("value")

        # Extract CVSS v3.1 metrics
        cvss_score = None
        cvss_vector = None
        cvss_severity = None

        metrics = cve_item.get("metrics", {})
        v31_list = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])
        if v31_list:
            # Prefer Primary source metric
            primary_metric = next((m for m in v31_list if m.get("type") == "Primary"), v31_list[0])
            cvss_data = primary_metric.get("cvssData", {})
            cvss_score = cvss_data.get("baseScore")
            cvss_vector = cvss_data.get("vectorString")
            cvss_severity = cvss_data.get("baseSeverity")

        # Extract Weaknesses (CWEs) preserving source/mapping information
        # Prioritize Primary (e.g. nvd@nist.gov) entries rather than blindly selecting first
        weakness_mappings: list[dict[str, Any]] = []
        primary_cwes: list[str] = []
        secondary_cwes: list[str] = []

        for w in cve_item.get("weaknesses", []):
            w_source = w.get("source")
            w_type = w.get("type", "")
            for d in w.get("description", []):
                val = d.get("value")
                if val:
                    mapping_entry = {
                        "cwe_id": val,
                        "source": w_source,
                        "type": w_type,
                    }
                    if mapping_entry not in weakness_mappings:
                        weakness_mappings.append(mapping_entry)

                    if str(w_type).lower() == "primary" or (w_source and "nvd" in str(w_source).lower()):
                        if val not in primary_cwes:
                            primary_cwes.append(val)
                    else:
                        if val not in secondary_cwes:
                            secondary_cwes.append(val)

        # Primary CWEs take precedence, followed by Secondary CWEs
        cwes: list[str] = []
        for cwe in primary_cwes + secondary_cwes:
            if cwe not in cwes:
                cwes.append(cwe)

        primary_cwe = cwes[0] if cwes else None

        # Extract References
        refs = [r.get("url") for r in cve_item.get("references", []) if r.get("url")]

        return NVDRecord(
            cve_id=cve_item.get("id") or cve_id,
            description=desc,
            published=cve_item.get("published"),
            last_modified=cve_item.get("lastModified"),
            vuln_status=cve_item.get("vulnStatus"),
            cvss_score=float(cvss_score) if cvss_score is not None else None,
            cvss_vector=cvss_vector,
            cvss_severity=cvss_severity,
            cwes=cwes,
            primary_cwe=primary_cwe,
            weakness_mappings=weakness_mappings,
            references=refs,
            raw_payload=data,
            http_status=http_status,
            evidence_status="RETRIEVED",
            source_url=source_url,
        )
