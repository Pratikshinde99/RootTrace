"""
app/clients/epss_client.py

Client for the FIRST.org Exploit Prediction Scoring System (EPSS) API.
Endpoint: https://api.first.org/data/v1/epss

Features:
- Queries by specific CVE: GET /epss?cve=CVE-XXXX-YYYY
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
        Query FIRST EPSS API for exploitability probability of a CVE.

        Args:
            cve_id: Canonical CVE identifier (e.g. 'CVE-2021-23337').

        Returns:
            EPSSRecord with normalized float probability [0.0, 1.0] and raw payload.
        """
        cve_id = cve_id.strip().upper()
        url = f"{self._base_url}?cve={cve_id}"
        headers = {"User-Agent": "RootTrace-Scanner/0.4.0"}

        logger.info("EPSS | Querying %s", cve_id)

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
                        logger.info("EPSS | %s retrieved in %.2fs", cve_id, elapsed)
                        return self._parse_epss_response(cve_id, data, resp.status_code, url)

                    elif resp.status_code == 404:
                        logger.info("EPSS | %s not found (HTTP 404)", cve_id)
                        return EPSSRecord(
                            cve_id=cve_id,
                            http_status=404,
                            evidence_status="NOT_FOUND",
                            source_url=url,
                        )

                    elif resp.status_code in (429, 500, 502, 503, 504):
                        logger.warning("EPSS | HTTP %d on attempt %d for %s", resp.status_code, attempt, cve_id)
                        if attempt <= self._max_retries:
                            time.sleep(backoff_sec)
                            backoff_sec *= 2
                            continue
                        return EPSSRecord(
                            cve_id=cve_id,
                            http_status=resp.status_code,
                            evidence_status="ERROR",
                            error_state=f"HTTP_{resp.status_code}",
                            source_url=url,
                        )

                    else:
                        logger.error("EPSS | Permanent error HTTP %d for %s", resp.status_code, cve_id)
                        return EPSSRecord(
                            cve_id=cve_id,
                            http_status=resp.status_code,
                            evidence_status="ERROR",
                            error_state=f"HTTP_{resp.status_code}",
                            source_url=url,
                        )

            except (httpx.TimeoutException, httpx.RequestError) as exc:
                logger.warning("EPSS | Network error for %s on attempt %d: %s", cve_id, attempt, exc)
                if attempt <= self._max_retries:
                    time.sleep(backoff_sec)
                    backoff_sec *= 2
                    continue
                return EPSSRecord(
                    cve_id=cve_id,
                    evidence_status="ERROR",
                    error_state=f"NETWORK_ERROR: {type(exc).__name__}",
                    source_url=url,
                )

        return EPSSRecord(
            cve_id=cve_id,
            evidence_status="ERROR",
            error_state="RETRIES_EXHAUSTED",
            source_url=url,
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

        item = data_list[0]
        raw_epss = item.get("epss")
        raw_percentile = item.get("percentile")

        epss_float = None
        if raw_epss is not None:
            try:
                epss_float = float(raw_epss)
                epss_float = max(0.0, min(1.0, epss_float))
            except ValueError:
                epss_float = None

        percentile_float = None
        if raw_percentile is not None:
            try:
                percentile_float = float(raw_percentile)
                percentile_float = max(0.0, min(1.0, percentile_float))
            except ValueError:
                percentile_float = None

        return EPSSRecord(
            cve_id=item.get("cve") or cve_id,
            epss_score=epss_float,
            percentile=percentile_float,
            date=item.get("date"),
            raw_payload=data,
            http_status=http_status,
            evidence_status="RETRIEVED",
            source_url=source_url,
        )
