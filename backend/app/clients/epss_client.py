"""
app/clients/epss_client.py

Client for the FIRST.org Exploit Prediction Scoring System (EPSS) API.
Endpoint: https://api.first.org/data/v1/epss

Features:
- Queries by specific CVE: GET /epss?cve=CVE-XXXX-YYYY
- Supports batch comma-separated queries: GET /epss?cve=CVE-1,CVE-2,...
- Extracts EPSS probability normalized to float in [0.0, 1.0]
- Extracts percentile and snapshot date
- Transient retry with exponential backoff (429, 500, 502, 503, 504)
- Preserves raw payload and HTTP status for source evidence
"""

import os
import time
import httpx
from typing import Optional, Any
from pydantic import BaseModel
from app.utils.logger import get_logger
from app.utils.constants import EPSS_API_BASE_URL, DEFAULT_HTTP_TIMEOUT

logger = get_logger(__name__)

DEFAULT_MAX_RETRIES = int(os.environ.get("MAX_RETRIES", 3))
EPSS_TIMEOUT = int(os.environ.get("HTTP_TIMEOUT_SECONDS", DEFAULT_HTTP_TIMEOUT))


class EPSSRecord(BaseModel):
    """Normalized EPSS exploitability probability record."""
    cve_id: str
    epss_score: Optional[float] = None       # float in [0.0, 1.0]
    percentile: Optional[float] = None       # float in [0.0, 1.0]
    date: Optional[str] = None               # snapshot date
    raw_payload: Optional[dict[str, Any]] = None
    http_status: Optional[int] = None
    evidence_status: str = "RETRIEVED"       # RETRIEVED / NOT_FOUND / ERROR / STALE
    source_url: str = ""
    error_state: Optional[str] = None


class EPSSClient:
    """Production client for FIRST.org EPSS REST API."""

    def __init__(
        self,
        timeout: int = EPSS_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        self._base_url = EPSS_API_BASE_URL
        self._timeout = timeout
        self._max_retries = max_retries

    def get_score(self, cve_id: str) -> EPSSRecord:
        """
        Query FIRST EPSS API for exploitability probability of a single CVE.
        """
        cve_id = cve_id.strip().upper()
        url = f"{self._base_url}?cve={cve_id}"
        headers = {"User-Agent": "RootTrace-Scanner/0.4.0"}

        logger.info("EPSS | Querying %s", cve_id)
        data, http_status, err = self._request_epss(url, headers, label=cve_id)
        if err:
            return EPSSRecord(
                cve_id=cve_id,
                http_status=http_status,
                evidence_status="NOT_FOUND" if http_status == 404 else "ERROR",
                error_state=None if http_status == 404 else err,
                source_url=url,
            )

        return self._parse_epss_response(cve_id, data or {}, http_status or 200, url)

    def get_scores_batch(
        self,
        cve_ids: list[str],
        chunk_size: int = 50,
    ) -> dict[str, EPSSRecord]:
        """
        Batch-query FIRST EPSS API using comma-separated CVE parameters.
        Reduces N sequential HTTP calls to ceil(N / chunk_size) calls.
        """
        normalized = list(dict.fromkeys(c.strip().upper() for c in cve_ids if c and c.strip()))
        if not normalized:
            return {}
        if len(normalized) == 1:
            cid = normalized[0]
            return {cid: self.get_score(cid)}

        headers = {"User-Agent": "RootTrace-Scanner/0.4.0"}
        results: dict[str, EPSSRecord] = {}

        for i in range(0, len(normalized), chunk_size):
            chunk = normalized[i : i + chunk_size]
            joined = ",".join(chunk)
            url = f"{self._base_url}?cve={joined}"
            logger.info("EPSS | Batch querying %d CVE(s)", len(chunk))

            data, http_status, err = self._request_epss(url, headers, label=f"batch({len(chunk)})")
            if err:
                status_label = "NOT_FOUND" if http_status == 404 else "ERROR"
                err_val = None if http_status == 404 else err
                for cid in chunk:
                    results[cid] = EPSSRecord(
                        cve_id=cid,
                        http_status=http_status,
                        evidence_status=status_label,
                        error_state=err_val,
                        source_url=f"{self._base_url}?cve={cid}",
                    )
                continue

            payload = data or {}
            items_by_cve: dict[str, dict[str, Any]] = {}
            for item in payload.get("data", []):
                cid = str(item.get("cve", "")).strip().upper()
                if cid:
                    items_by_cve[cid] = item

            for cid in chunk:
                item = items_by_cve.get(cid)
                per_cve_url = f"{self._base_url}?cve={cid}"
                if item:
                    results[cid] = self._parse_epss_item(cid, item, payload, http_status or 200, per_cve_url)
                else:
                    results[cid] = EPSSRecord(
                        cve_id=cid,
                        http_status=http_status or 200,
                        evidence_status="NOT_FOUND",
                        source_url=per_cve_url,
                        raw_payload=payload,
                    )

        return results

    def _request_epss(
        self,
        url: str,
        headers: dict[str, str],
        label: str,
    ) -> tuple[Optional[dict[str, Any]], Optional[int], Optional[str]]:
        """Execute an HTTP GET to FIRST EPSS with transient retry and backoff."""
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
                        logger.info("EPSS | %s retrieved in %.2fs", label, elapsed)
                        return resp.json(), 200, None

                    if resp.status_code == 404:
                        logger.info("EPSS | %s not found (HTTP 404)", label)
                        return None, 404, "HTTP_404"

                    if resp.status_code in (429, 500, 502, 503, 504):
                        logger.warning("EPSS | HTTP %d on attempt %d for %s", resp.status_code, attempt, label)
                        if attempt <= self._max_retries:
                            time.sleep(backoff_sec)
                            backoff_sec *= 2
                            continue
                        return None, resp.status_code, f"HTTP_{resp.status_code}"

                    logger.error("EPSS | Permanent error HTTP %d for %s", resp.status_code, label)
                    return None, resp.status_code, f"HTTP_{resp.status_code}"

            except (httpx.TimeoutException, httpx.RequestError) as exc:
                logger.warning("EPSS | Network error for %s on attempt %d: %s", label, attempt, exc)
                if attempt <= self._max_retries:
                    time.sleep(backoff_sec)
                    backoff_sec *= 2
                    continue
                return None, None, f"NETWORK_ERROR: {type(exc).__name__}"

        return None, None, "RETRIES_EXHAUSTED"

    def _parse_epss_item(
        self,
        cve_id: str,
        item: dict[str, Any],
        raw_payload: dict[str, Any],
        http_status: int,
        source_url: str,
    ) -> EPSSRecord:
        """Normalize a single EPSS data item into EPSSRecord."""
        raw_epss = item.get("epss")
        raw_percentile = item.get("percentile")

        epss_float = None
        if raw_epss is not None:
            try:
                epss_float = max(0.0, min(1.0, float(raw_epss)))
            except ValueError:
                epss_float = None

        percentile_float = None
        if raw_percentile is not None:
            try:
                percentile_float = max(0.0, min(1.0, float(raw_percentile)))
            except ValueError:
                percentile_float = None

        return EPSSRecord(
            cve_id=item.get("cve") or cve_id,
            epss_score=epss_float,
            percentile=percentile_float,
            date=item.get("date"),
            raw_payload=raw_payload,
            http_status=http_status,
            evidence_status="RETRIEVED",
            source_url=source_url,
        )

    def _parse_epss_response(
        self,
        cve_id: str,
        data: dict[str, Any],
        http_status: int,
        source_url: str,
    ) -> EPSSRecord:
        """Parse raw EPSS JSON payload into normalized floating probability [0.0, 1.0]."""
        data_list = data.get("data", [])
        if not data_list:
            return EPSSRecord(
                cve_id=cve_id,
                http_status=http_status,
                evidence_status="NOT_FOUND",
                source_url=source_url,
                raw_payload=data,
            )

        return self._parse_epss_item(cve_id, data_list[0], data, http_status, source_url)
