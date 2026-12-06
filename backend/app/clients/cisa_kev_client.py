"""
app/clients/cisa_kev_client.py

Client for the Cybersecurity and Infrastructure Security Agency (CISA)
Known Exploited Vulnerabilities (KEV) Catalog.
URL: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

Features:
- Configurable URL via CISA_KEV_URL
- In-memory / cache-aware lookup
- For each CVE: distinguishes CHECKED (active) vs NOT_LISTED (safe) vs ERROR
- Preserves dateAdded, requiredAction, dueDate, ransomware usage
- Orthogonal threat signal: does not modify CVSS
"""

import os
import time
import threading
import httpx
from typing import Optional, Any
from pydantic import BaseModel, Field
from app.utils.logger import get_logger
from app.utils.constants import DEFAULT_HTTP_TIMEOUT

logger = get_logger(__name__)

DEFAULT_CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
CISA_KEV_URL = os.environ.get("CISA_KEV_URL", DEFAULT_CISA_KEV_URL)
KEV_TIMEOUT = int(os.environ.get("HTTP_TIMEOUT_SECONDS", DEFAULT_HTTP_TIMEOUT))
DEFAULT_MAX_RETRIES = int(os.environ.get("MAX_RETRIES", 3))


class KEVRecord(BaseModel):
    """Normalized CISA KEV catalog lookup record."""
    cve_id: str
    kev_active: bool = False
    vendor_project: Optional[str] = None
    product: Optional[str] = None
    vulnerability_name: Optional[str] = None
    date_added: Optional[str] = None
    short_description: Optional[str] = None
    required_action: Optional[str] = None
    due_date: Optional[str] = None
    known_ransomware_campaign_use: Optional[str] = None
    raw_payload: Optional[dict[str, Any]] = None
    http_status: Optional[int] = None
    evidence_status: str = "NOT_LISTED"  # CHECKED (active) / NOT_LISTED (absent) / ERROR / STALE
    source_url: str = CISA_KEV_URL
    error_state: Optional[str] = None


class CISAKEVClient:
    """Production client for CISA Known Exploited Vulnerabilities Catalog."""

    def __init__(
        self,
        catalog_url: str = CISA_KEV_URL,
        timeout: int = KEV_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        self._catalog_url = catalog_url
        self._timeout = timeout
        self._max_retries = max_retries
        self._catalog_cache: Optional[dict[str, dict[str, Any]]] = None
        self._catalog_timestamp: float = 0
        self._catalog_ttl_sec: int = int(os.environ.get("KEV_CACHE_TTL_SECONDS", 86400))
        self._catalog_lock = threading.Lock()

    def load_catalog(self, force_refresh: bool = False) -> tuple[dict[str, dict[str, Any]], Optional[str], Optional[int]]:
        """
        Download and parse the CISA KEV catalog safely under lock, caching in-memory for catalog_ttl_sec.

        Returns:
            Tuple of (cve_dict, error_state, http_status)
        """
        now = time.time()
        with self._catalog_lock:
            if (
                not force_refresh
                and self._catalog_cache is not None
                and (now - self._catalog_timestamp) < self._catalog_ttl_sec
            ):
                return self._catalog_cache, None, 200

            logger.info("CISA_KEV | Fetching catalog from %s", self._catalog_url)
            headers = {"User-Agent": "RootTrace-Scanner/0.4.0"}

            attempt = 0
            backoff_sec = 1.0

            while attempt <= self._max_retries:
                attempt += 1
                try:
                    with httpx.Client(timeout=self._timeout) as client:
                        resp = client.get(self._catalog_url, headers=headers)
                        if resp.status_code == 200:
                            data = resp.json()
                            vulns = data.get("vulnerabilities", [])
                            cve_map: dict[str, dict[str, Any]] = {}
                            for v in vulns:
                                cid = v.get("cveID", "").strip().upper()
                                if cid:
                                    cve_map[cid] = v

                            self._catalog_cache = cve_map
                            self._catalog_timestamp = time.time()
                            logger.info("CISA_KEV | Loaded %d catalog items", len(cve_map))
                            return cve_map, None, 200

                        elif resp.status_code in (429, 500, 502, 503, 504):
                            logger.warning("CISA_KEV | HTTP %d on attempt %d", resp.status_code, attempt)
                            if attempt <= self._max_retries:
                                time.sleep(backoff_sec)
                                backoff_sec *= 2
                                continue
                            return {}, f"HTTP_{resp.status_code}", resp.status_code

                        else:
                            logger.error("CISA_KEV | Permanent error HTTP %d", resp.status_code)
                            return {}, f"HTTP_{resp.status_code}", resp.status_code

                except (httpx.TimeoutException, httpx.RequestError) as exc:
                    logger.warning("CISA_KEV | Network error on attempt %d: %s", attempt, exc)
                    if attempt <= self._max_retries:
                        time.sleep(backoff_sec)
                        backoff_sec *= 2
                        continue
                    return {}, f"NETWORK_ERROR: {type(exc).__name__}", None

            return {}, "RETRIES_EXHAUSTED", None

    def check_cve(self, cve_id: str) -> KEVRecord:
        """
        Check if a CVE is actively cataloged in CISA KEV.

        Args:
            cve_id: Canonical CVE identifier (e.g. 'CVE-2021-44228').

        Returns:
            KEVRecord with kev_active and factual status (CHECKED / NOT_LISTED / ERROR).
        """
        cve_id = cve_id.strip().upper()
        catalog, err, http_status = self.load_catalog()

        if err:
            return KEVRecord(
                cve_id=cve_id,
                kev_active=False,
                http_status=http_status,
                evidence_status="ERROR",
                error_state=err,
                source_url=self._catalog_url,
            )

        if cve_id in catalog:
            item = catalog[cve_id]
            logger.info("CISA_KEV | %s is ACTIVE in KEV catalog", cve_id)
            return KEVRecord(
                cve_id=cve_id,
                kev_active=True,
                vendor_project=item.get("vendorProject"),
                product=item.get("product"),
                vulnerability_name=item.get("vulnerabilityName"),
                date_added=item.get("dateAdded"),
                short_description=item.get("shortDescription"),
                required_action=item.get("requiredAction"),
                due_date=item.get("dueDate"),
                known_ransomware_campaign_use=item.get("knownRansomwareCampaignUse"),
                raw_payload=item,
                http_status=http_status or 200,
                evidence_status="CHECKED",
                source_url=self._catalog_url,
            )

        # Successfully checked, but NOT in KEV catalog (factual distinct status)
        return KEVRecord(
            cve_id=cve_id,
            kev_active=False,
            http_status=http_status or 200,
            evidence_status="NOT_LISTED",
            source_url=self._catalog_url,
        )
