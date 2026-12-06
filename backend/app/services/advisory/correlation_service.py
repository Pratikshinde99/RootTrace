"""
app/services/advisory/correlation_service.py

Advisory Correlation & Multi-Source Intelligence Service for RootTrace.

Responsibilities:
1. Merge OSV records referring to the same underlying vulnerability.
2. Canonical identifier precedence: CVE > GHSA > OSV.
3. Deduplicate CVEs across the entire scan before external queries.
4. Coordinate enrichment via NVD 2.0, FIRST EPSS, and CISA KEV.
5. Persistent caching with stale fallback.
6. Generate factual evidence records (RETRIEVED, CHECKED, NOT_FOUND, NOT_LISTED, ERROR, STALE).
7. Apply evidence-first reweighted risk engine.
8. Maintain source attribution (cvss_score_source, fixed_version from OSV, etc.).
"""

import json
from concurrent.futures import ThreadPoolExecutor
from typing import Optional, Any
from sqlalchemy.orm import Session
from pydantic import BaseModel, Field

from app.models.package import Package
from app.clients.osv_client import OSVClient
from app.clients.nvd_client import NVDClient, NVDRecord
from app.clients.epss_client import EPSSClient, EPSSRecord
from app.clients.cisa_kev_client import CISAKEVClient, KEVRecord, CISA_KEV_URL
from app.services.cache.advisory_cache import AdvisoryCacheService
from app.services.risk.risk_engine import calculate_roottrace_risk, RiskResult
from app.utils.constants import NVD_API_BASE_URL, EPSS_API_BASE_URL
from app.utils.logger import get_logger

logger = get_logger(__name__)


class SourceEvidenceData(BaseModel):
    """Raw and normalized payload data for a single advisory source."""
    source: str  # OSV / NVD / FIRST_EPSS / CISA_KEV
    source_record_id: str
    evidence_status: str  # RETRIEVED / CHECKED / NOT_FOUND / NOT_LISTED / ERROR / STALE
    http_status: Optional[int] = None
    source_url: str = ""
    raw_payload: Optional[dict[str, Any]] = None
    normalized_payload: Optional[dict[str, Any]] = None
    error_state: Optional[str] = None


class CorrelatedFinding(BaseModel):
    """Unified vulnerability finding correlating all 4 sources."""
    canonical_id: str
    cve_id: Optional[str] = None
    ghsa_ids: list[str] = Field(default_factory=list)
    osv_ids: list[str] = Field(default_factory=list)
    related_records: list[str] = Field(default_factory=list)
    
    package_name: str
    package_version: str
    ecosystem: str = "npm"
    depth: int = 1
    dependency_path: list[str] = Field(default_factory=list)
    
    affected_range: Optional[str] = None
    fixed_version: Optional[str] = None
    
    # CVSS metrics
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cvss_severity: Optional[str] = None
    cvss_score_source: Optional[str] = None  # "NVD" or "OSV"
    
    # EPSS metrics
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    
    # CWE metrics
    cwe_id: Optional[str] = None
    cwes: list[str] = Field(default_factory=list)
    
    # KEV threat signals
    kev_active: bool = False
    kev_date_added: Optional[str] = None
    
    # Deterministic RootTrace Risk
    risk_score: Optional[float] = None
    priority: str = "UNSCORED"
    policy_decision: str = "NOT BLOCKING"
    
    title: Optional[str] = None
    description: Optional[str] = None
    
    evidence_records: list[SourceEvidenceData] = Field(default_factory=list)


class AdvisoryCorrelationService:
    """Enriches and correlates vulnerabilities across OSV, NVD, FIRST EPSS, and CISA KEV."""

    def __init__(
        self,
        db: Session,
        osv_client: Optional[OSVClient] = None,
        nvd_client: Optional[NVDClient] = None,
        epss_client: Optional[EPSSClient] = None,
        kev_client: Optional[CISAKEVClient] = None,
    ) -> None:
        self._db = db
        self._cache = AdvisoryCacheService(db)
        self._osv = osv_client or OSVClient()
        self._nvd = nvd_client or NVDClient()
        self._epss = epss_client or EPSSClient()
        self._kev = kev_client or CISAKEVClient()

    def correlate_scan_packages(
        self,
        package_nodes: list[dict[str, Any]],
        offline_fixtures: Optional[dict[str, list[dict]]] = None,
    ) -> list[CorrelatedFinding]:
        """
        Scan all packages in a dependency graph, deduplicate external queries,
        correlate multi-source records, and build findings with verifiable evidence.

        Args:
            package_nodes: List of dicts with 'name', 'version', 'ecosystem', 'depth', 'path'.
            offline_fixtures: Optional offline deterministic fixture data for testing.

        Returns:
            List of CorrelatedFinding objects.
        """
        findings: list[CorrelatedFinding] = []
        fixtures = offline_fixtures or {}

        # Step 1: Query OSV for each unique package (cache-first, concurrent on misses)
        raw_osv_by_pkg: dict[str, list[dict[str, Any]]] = {}
        uncached_osv_tasks: dict[str, tuple[str, str, str, str]] = {}

        for node in package_nodes:
            pkg_name = node["name"]
            pkg_version = node["version"]
            ecosystem = node.get("ecosystem", "npm")
            pkg_key = f"{pkg_name}@{pkg_version}"

            if pkg_key in raw_osv_by_pkg or pkg_key in uncached_osv_tasks:
                continue

            if pkg_key in fixtures:
                raw_osv_by_pkg[pkg_key] = fixtures[pkg_key]
                continue

            cache_key = f"osv:{ecosystem}:{pkg_name}:{pkg_version}"
            cached_data, _ = self._cache.get("OSV", cache_key)
            if cached_data is not None:
                raw_osv_by_pkg[pkg_key] = cached_data.get("vulns", [])
            else:
                uncached_osv_tasks[pkg_key] = (pkg_name, pkg_version, ecosystem, cache_key)

        if len(uncached_osv_tasks) == 1:
            pkg_key, (pkg_name, pkg_version, ecosystem, cache_key) = next(iter(uncached_osv_tasks.items()))
            try:
                osv_vulns = self._osv.query(pkg_name, pkg_version, ecosystem)
                raw_osv_by_pkg[pkg_key] = osv_vulns
                self._cache.set(
                    "OSV",
                    cache_key,
                    payload={"vulns": osv_vulns},
                    params={"name": pkg_name, "version": pkg_version, "ecosystem": ecosystem},
                )
            except Exception as exc:
                logger.error("Correlation | OSV query failed for %s: %s", pkg_key, exc)
                raw_osv_by_pkg[pkg_key] = []
        elif len(uncached_osv_tasks) > 1:
            def _fetch_osv(item: tuple[str, tuple[str, str, str, str]]) -> tuple[str, tuple[str, str, str, str], Optional[list[dict[str, Any]]]]:
                p_key, meta = item
                p_name, p_ver, eco, _ = meta
                try:
                    return p_key, meta, self._osv.query(p_name, p_ver, eco)
                except Exception as exc:
                    logger.error("Correlation | OSV query failed for %s: %s", p_key, exc)
                    return p_key, meta, None

            with ThreadPoolExecutor(max_workers=min(4, len(uncached_osv_tasks))) as pool:
                for p_key, meta, osv_vulns in pool.map(_fetch_osv, uncached_osv_tasks.items()):
                    if osv_vulns is not None:
                        p_name, p_ver, eco, c_key = meta
                        raw_osv_by_pkg[p_key] = osv_vulns
                        self._cache.set(
                            "OSV",
                            c_key,
                            payload={"vulns": osv_vulns},
                            params={"name": p_name, "version": p_ver, "ecosystem": eco},
                        )
                    else:
                        raw_osv_by_pkg[p_key] = []

        # Step 2: Cluster OSV records per package into Correlated Vulnerabilities
        package_finding_candidates: list[dict[str, Any]] = []
        unique_cves_to_enrich: set[str] = set()

        for node in package_nodes:
            pkg_name = node["name"]
            pkg_version = node["version"]
            pkg_key = f"{pkg_name}@{pkg_version}"
            raw_vulns = raw_osv_by_pkg.get(pkg_key, [])

            if not raw_vulns:
                continue

            # Group OSV records that share any aliases or IDs
            clusters = self._cluster_osv_records(raw_vulns)

            for cluster in clusters:
                candidate = {
                    "node": node,
                    "cluster": cluster,
                }
                package_finding_candidates.append(candidate)

                cve = cluster.get("cve_id")
                if cve:
                    unique_cves_to_enrich.add(cve)

        # Step 3: Deduplicated Batch Enrichment for NVD, EPSS, and KEV
        logger.info(
            "Correlation | Found %d unique CVE(s) to enrich across %d candidate finding(s)",
            len(unique_cves_to_enrich),
            len(package_finding_candidates),
        )

        nvd_cache_map: dict[str, NVDRecord] = {}
        epss_cache_map: dict[str, EPSSRecord] = {}
        kev_cache_map: dict[str, KEVRecord] = {}

        # 3a. Batch-aware EPSS enrichment (cache/fixture first, comma-separated batch on misses)
        uncached_epss_cves: list[str] = []
        for cve_id in unique_cves_to_enrich:
            fixture_epss = self._get_epss_from_fixtures(cve_id, fixtures)
            if fixture_epss is not None:
                epss_cache_map[cve_id] = fixture_epss
                continue

            cache_key = f"epss:{cve_id}"
            cached_data, is_stale = self._cache.get("FIRST_EPSS", cache_key)
            if cached_data is not None:
                rec = EPSSRecord(**cached_data)
                if is_stale:
                    rec.evidence_status = "STALE"
                epss_cache_map[cve_id] = rec
            else:
                uncached_epss_cves.append(cve_id)

        if len(uncached_epss_cves) > 1 and hasattr(self._epss, "get_scores_batch"):
            batch_res = self._epss.get_scores_batch(uncached_epss_cves)
            if isinstance(batch_res, dict) and all(isinstance(v, EPSSRecord) for v in batch_res.values()):
                for cve_id in uncached_epss_cves:
                    rec = batch_res.get(cve_id) or self._epss.get_score(cve_id)
                    if rec.evidence_status in ("RETRIEVED", "NOT_FOUND"):
                        self._cache.set("FIRST_EPSS", f"epss:{cve_id}", payload=rec.model_dump(), params={"cve": cve_id})
                    epss_cache_map[cve_id] = rec
                uncached_epss_cves = []

        for cve_id in uncached_epss_cves:
            epss_cache_map[cve_id] = self._get_epss_with_cache(cve_id, fixtures)

        # 3b. NVD and KEV enrichment (KEV catalog is cached in-memory after first load)
        for cve_id in unique_cves_to_enrich:
            nvd_cache_map[cve_id] = self._get_nvd_with_cache(cve_id, fixtures)
            kev_cache_map[cve_id] = self._get_kev_with_cache(cve_id, fixtures)

        # Step 4: Assemble CorrelatedFinding objects with Multi-Source Evidence & Risk
        for candidate in package_finding_candidates:
            node = candidate["node"]
            cluster = candidate["cluster"]
            cve_id = cluster.get("cve_id")

            finding = self._build_correlated_finding(
                node=node,
                cluster=cluster,
                nvd_rec=nvd_cache_map.get(cve_id) if cve_id else None,
                epss_rec=epss_cache_map.get(cve_id) if cve_id else None,
                kev_rec=kev_cache_map.get(cve_id) if cve_id else None,
            )
            findings.append(finding)

        return findings

    def _cluster_osv_records(self, raw_vulns: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        Group OSV records for a package that reference the same vulnerability.
        Correlation precedence:
          1. Exact CVE match = same vulnerability
          2. Exact GHSA match = same advisory
          3. Exact OSV ID = same source record
        Aliases are correlation evidence, not proof that distinct CVEs are the same vulnerability.
        Enforces canonical ID precedence: CVE > GHSA > OSV.
        """
        clusters: list[dict[str, Any]] = []

        for v in raw_vulns:
            # Fixtures might already have canonical_id directly
            if "canonical_id" in v:
                cid = v["canonical_id"]
                cve = cid if cid.startswith("CVE-") else None
                clusters.append({
                    "canonical_id": cid,
                    "cve_id": cve,
                    "ghsa_ids": [],
                    "osv_ids": [v.get("osv_id", cid)],
                    "title": v.get("title"),
                    "description": v.get("description"),
                    "cvss_score": v.get("cvss_score"),
                    "fixed_version": v.get("fixed_version"),
                    "raw_osv_records": [v],
                })
                continue

            v_id = (v.get("id") or "").strip()
            aliases = [a.strip() for a in v.get("aliases", []) if isinstance(a, str) and a.strip()]

            # Determine authoritative primary CVE for this record
            cve_id = self._extract_primary_cve(v)

            # Scoped GHSA identification: if record itself is a GHSA, that is its primary identifier
            if v_id.startswith("GHSA-"):
                ghsa_candidates = [v_id]
            else:
                ghsa_candidates = [a for a in aliases if a.startswith("GHSA-")]

            osv_ids = [v_id] if v_id and not v_id.startswith("CVE-") and not v_id.startswith("GHSA-") else []

            # Determine Canonical ID: CVE > GHSA > OSV
            if cve_id:
                canonical_id = cve_id
            elif ghsa_candidates:
                canonical_id = ghsa_candidates[0]
            elif v_id:
                canonical_id = v_id
            else:
                canonical_id = "UNKNOWN"

            # Check if this record correlates with an existing cluster
            merged = False
            for existing in clusters:
                exist_cve = existing.get("cve_id")

                # Precedence 1: Exact CVE match
                if cve_id and exist_cve:
                    if cve_id == exist_cve:
                        self._merge_into_cluster(existing, v, v_id, ghsa_candidates, osv_ids)
                        merged = True
                        break
                    else:
                        # Distinct CVEs must NEVER be collapsed together
                        continue

                # Precedence 2: Exact GHSA match
                exist_ghsas = set(existing.get("ghsa_ids", []))
                common_ghsas = set(ghsa_candidates).intersection(exist_ghsas)
                if common_ghsas and not (cve_id and exist_cve and cve_id != exist_cve):
                    if cve_id and not exist_cve:
                        existing["cve_id"] = cve_id
                        existing["canonical_id"] = cve_id
                    self._merge_into_cluster(existing, v, v_id, ghsa_candidates, osv_ids)
                    merged = True
                    break

                # Precedence 3: Exact OSV ID match
                exist_osvs = set(existing.get("osv_ids", []))
                if v_id and v_id in exist_osvs and not (cve_id and exist_cve and cve_id != exist_cve):
                    if cve_id and not exist_cve:
                        existing["cve_id"] = cve_id
                        existing["canonical_id"] = cve_id
                    self._merge_into_cluster(existing, v, v_id, ghsa_candidates, osv_ids)
                    merged = True
                    break

                # Precedence 4: Alias correlation evidence
                if exist_cve and exist_cve in aliases and not (cve_id and cve_id != exist_cve):
                    self._merge_into_cluster(existing, v, v_id, ghsa_candidates, osv_ids)
                    merged = True
                    break

            if not merged:
                # Extract OSV CVSS score if available
                osv_cvss = None
                for sev in v.get("severity", []):
                    if sev.get("type") in ("CVSS_V3", "CVSS_V2"):
                        score_val = sev.get("score")
                        if isinstance(score_val, (int, float)):
                            osv_cvss = float(score_val)

                # Fixed version extraction
                fixed_ver = None
                for aff in v.get("affected", []):
                    for rng in aff.get("ranges", []):
                        for event in rng.get("events", []):
                            if "fixed" in event:
                                fixed_ver = event["fixed"]
                                break

                # Related records: any alias or ID that is not canonical_id, cve_id, or in ghsa_candidates/osv_ids
                related_records = [
                    a for a in aliases
                    if a != canonical_id and a != cve_id and a not in ghsa_candidates and a not in osv_ids
                ]

                clusters.append({
                    "canonical_id": canonical_id,
                    "cve_id": cve_id,
                    "ghsa_ids": ghsa_candidates,
                    "osv_ids": osv_ids or ([v_id] if v_id else []),
                    "related_records": related_records,
                    "title": v.get("summary") or v.get("title"),
                    "description": v.get("details") or v.get("description"),
                    "cvss_score": osv_cvss,
                    "fixed_version": fixed_ver,
                    "raw_osv_records": [v],
                })

        return clusters

    def _merge_into_cluster(
        self,
        existing: dict[str, Any],
        raw_record: dict[str, Any],
        v_id: str,
        ghsa_candidates: list[str],
        osv_ids: list[str],
    ) -> None:
        """Merge additional source record into an existing vulnerability cluster."""
        for g in ghsa_candidates:
            if g not in existing["ghsa_ids"]:
                existing["ghsa_ids"].append(g)
        for o in osv_ids:
            if o not in existing["osv_ids"]:
                existing["osv_ids"].append(o)
        if v_id and v_id not in existing["osv_ids"] and not v_id.startswith("CVE-") and not v_id.startswith("GHSA-"):
            existing["osv_ids"].append(v_id)
        existing["raw_osv_records"].append(raw_record)
        existing.setdefault("related_records", [])
        for a in raw_record.get("aliases", []):
            if isinstance(a, str) and a.strip():
                a_clean = a.strip()
                if (
                    a_clean != existing.get("canonical_id")
                    and a_clean != existing.get("cve_id")
                    and a_clean not in existing["ghsa_ids"]
                    and a_clean not in existing["osv_ids"]
                    and a_clean not in existing["related_records"]
                ):
                    existing["related_records"].append(a_clean)
        if not existing.get("fixed_version"):
            for aff in raw_record.get("affected", []):
                for rng in aff.get("ranges", []):
                    for event in rng.get("events", []):
                        if "fixed" in event:
                            existing["fixed_version"] = event["fixed"]
                            break

    def _extract_primary_cve(self, v: dict[str, Any]) -> Optional[str]:
        """
        Extract the authoritative primary CVE for an OSV record.
        1. If record ID is a CVE (e.g. 'CVE-2021-23337'), that is the primary CVE.
        2. Inspect references for explicit NVD detail link: 'https://nvd.nist.gov/vuln/detail/CVE-XXXX-YYYY'.
        3. Inspect references for any other canonical CVE URL.
        4. If aliases contain CVEs:
           - If 1 CVE, return it.
           - If multiple CVEs in aliases, match against publication year of the advisory.
        """
        v_id = (v.get("id") or "").strip()
        if v_id.startswith("CVE-"):
            return v_id

        # 1. Check ADVISORY references for explicit NVD detail URL
        for ref in v.get("references", []):
            url = ref.get("url", "")
            if "nvd.nist.gov/vuln/detail/CVE-" in url:
                parts = url.split("detail/")
                if len(parts) > 1:
                    cve_part = parts[1].split("/")[0].split("?")[0].strip()
                    if cve_part.startswith("CVE-"):
                        return cve_part

        # 2. Check other references for /CVE-
        for ref in v.get("references", []):
            url = ref.get("url", "")
            if "/CVE-" in url:
                parts = url.split("/CVE-")
                if len(parts) > 1:
                    cve_cand = "CVE-" + parts[1].split("/")[0].split(".")[0].split("?")[0].strip()
                    if cve_cand.startswith("CVE-"):
                        return cve_cand

        # 3. Check aliases
        aliases = [a.strip() for a in v.get("aliases", []) if isinstance(a, str) and a.strip()]
        cve_aliases = [a for a in aliases if a.startswith("CVE-")]
        if len(cve_aliases) == 1:
            return cve_aliases[0]
        elif len(cve_aliases) > 1:
            pub = v.get("published", "")
            if pub and len(pub) >= 4:
                pub_year = pub[:4]
                year_matches = [c for c in cve_aliases if f"CVE-{pub_year}-" in c]
                if year_matches:
                    return year_matches[0]
            return cve_aliases[0]

        return None

    def _get_nvd_with_cache(self, cve_id: str, fixtures: dict) -> NVDRecord:
        """Fetch NVD record with SQLite caching."""
        # Check fixtures first
        for pkg_vulns in fixtures.values():
            for f in pkg_vulns:
                if f.get("canonical_id") == cve_id and "cvss_score" in f:
                    return NVDRecord(
                        cve_id=cve_id,
                        cvss_score=f.get("cvss_score"),
                        evidence_status="RETRIEVED",
                        source_url=f"{NVD_API_BASE_URL}?cveId={cve_id}",
                        raw_payload=f,
                    )

        cache_key = f"nvd:{cve_id}"
        cached_data, is_stale = self._cache.get("NVD", cache_key)
        if cached_data is not None:
            rec = NVDRecord(**cached_data)
            if is_stale:
                rec.evidence_status = "STALE"
            return rec

        rec = self._nvd.get_cve(cve_id)
        if rec.evidence_status in ("RETRIEVED", "NOT_FOUND"):
            self._cache.set("NVD", cache_key, payload=rec.model_dump(), params={"cveId": cve_id})
        return rec

    def _get_epss_from_fixtures(self, cve_id: str, fixtures: dict) -> Optional[EPSSRecord]:
        """Return fixture EPSSRecord if configured for this CVE."""
        for pkg_vulns in fixtures.values():
            for f in pkg_vulns:
                if f.get("canonical_id") == cve_id and "epss_score" in f:
                    return EPSSRecord(
                        cve_id=cve_id,
                        epss_score=f.get("epss_score"),
                        evidence_status="RETRIEVED",
                        source_url=f"{EPSS_API_BASE_URL}?cve={cve_id}",
                        raw_payload=f,
                    )
        return None

    def _get_epss_with_cache(self, cve_id: str, fixtures: dict) -> EPSSRecord:
        """Fetch EPSS record with SQLite caching."""
        fixture_rec = self._get_epss_from_fixtures(cve_id, fixtures)
        if fixture_rec is not None:
            return fixture_rec

        cache_key = f"epss:{cve_id}"
        cached_data, is_stale = self._cache.get("FIRST_EPSS", cache_key)
        if cached_data is not None:
            rec = EPSSRecord(**cached_data)
            if is_stale:
                rec.evidence_status = "STALE"
            return rec

        rec = self._epss.get_score(cve_id)
        if rec.evidence_status in ("RETRIEVED", "NOT_FOUND"):
            self._cache.set("FIRST_EPSS", cache_key, payload=rec.model_dump(), params={"cve": cve_id})
        return rec

    def _get_kev_with_cache(self, cve_id: str, fixtures: dict) -> KEVRecord:
        """Fetch CISA KEV status."""
        for pkg_vulns in fixtures.values():
            for f in pkg_vulns:
                if f.get("canonical_id") == cve_id and "kev_active" in f:
                    is_active = f.get("kev_active", False)
                    return KEVRecord(
                        cve_id=cve_id,
                        kev_active=is_active,
                        evidence_status="CHECKED" if is_active else "NOT_LISTED",
                        source_url=CISA_KEV_URL,
                        raw_payload=f,
                    )

        return self._kev.check_cve(cve_id)

    def _build_correlated_finding(
        self,
        node: dict[str, Any],
        cluster: dict[str, Any],
        nvd_rec: Optional[NVDRecord],
        epss_rec: Optional[EPSSRecord],
        kev_rec: Optional[KEVRecord],
    ) -> CorrelatedFinding:
        """Combine all multi-source evidence into a single trustworthy finding."""
        cve_id = cluster.get("cve_id")
        canonical_id = cluster.get("canonical_id")
        depth = node.get("depth", 1)
        path = node.get("path", [node["name"]])

        evidence_list: list[SourceEvidenceData] = []

        # 1. OSV Evidence
        for raw_osv in cluster.get("raw_osv_records", []):
            osv_id = raw_osv.get("id") or cluster["osv_ids"][0] if cluster.get("osv_ids") else canonical_id
            evidence_list.append(
                SourceEvidenceData(
                    source="OSV",
                    source_record_id=osv_id,
                    evidence_status="RETRIEVED",
                    http_status=200,
                    source_url="https://api.osv.dev/v1/query",
                    raw_payload=raw_osv,
                )
            )

        # 2. NVD Evidence & CVSS score selection
        cvss_score = None
        cvss_vector = None
        cvss_severity = None
        cvss_score_source = None

        if nvd_rec:
            evidence_list.append(
                SourceEvidenceData(
                    source="NVD",
                    source_record_id=nvd_rec.cve_id,
                    evidence_status=nvd_rec.evidence_status,
                    http_status=nvd_rec.http_status,
                    source_url=nvd_rec.source_url,
                    raw_payload=nvd_rec.raw_payload,
                    error_state=nvd_rec.error_state,
                )
            )
            if nvd_rec.cvss_score is not None:
                cvss_score = nvd_rec.cvss_score
                cvss_vector = nvd_rec.cvss_vector
                cvss_severity = nvd_rec.cvss_severity
                cvss_score_source = "NVD"

        # If NVD CVSS is not available, check OSV CVSS fallback
        if cvss_score is None and cluster.get("cvss_score") is not None:
            cvss_score = cluster["cvss_score"]
            cvss_score_source = "OSV"

        # 3. EPSS Evidence
        epss_score = None
        epss_percentile = None
        if epss_rec:
            evidence_list.append(
                SourceEvidenceData(
                    source="FIRST_EPSS",
                    source_record_id=epss_rec.cve_id,
                    evidence_status=epss_rec.evidence_status,
                    http_status=epss_rec.http_status,
                    source_url=epss_rec.source_url,
                    raw_payload=epss_rec.raw_payload,
                    error_state=epss_rec.error_state,
                )
            )
            epss_score = epss_rec.epss_score
            epss_percentile = epss_rec.percentile

        # 4. CISA KEV Evidence
        kev_active = False
        kev_date_added = None
        if kev_rec:
            evidence_list.append(
                SourceEvidenceData(
                    source="CISA_KEV",
                    source_record_id=kev_rec.cve_id,
                    evidence_status=kev_rec.evidence_status,
                    http_status=kev_rec.http_status,
                    source_url=kev_rec.source_url,
                    raw_payload=kev_rec.raw_payload,
                    error_state=kev_rec.error_state,
                )
            )
            kev_active = kev_rec.kev_active
            kev_date_added = kev_rec.date_added

        # 5. Deterministic Risk & Policy Calculation
        risk_result: RiskResult = calculate_roottrace_risk(
            cvss_score=cvss_score,
            epss_score=epss_score,
            depth=depth,
            kev_active=kev_active,
        )

        title = cluster.get("title") or (nvd_rec.description[:80] if nvd_rec and nvd_rec.description else canonical_id)
        description = cluster.get("description") or (nvd_rec.description if nvd_rec else None)

        cwe_id = None
        cwes = []
        if nvd_rec and nvd_rec.cwes:
            cwe_id = nvd_rec.primary_cwe or nvd_rec.cwes[0]
            cwes = nvd_rec.cwes

        return CorrelatedFinding(
            canonical_id=canonical_id,
            cve_id=cve_id,
            ghsa_ids=cluster.get("ghsa_ids", []),
            osv_ids=cluster.get("osv_ids", []),
            related_records=cluster.get("related_records", []),
            package_name=node["name"],
            package_version=node["version"],
            ecosystem=node.get("ecosystem", "npm"),
            depth=depth,
            dependency_path=path,
            affected_range=cluster.get("affected_range"),
            fixed_version=cluster.get("fixed_version"),
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cvss_severity=cvss_severity,
            cvss_score_source=cvss_score_source,
            epss_score=epss_score,
            epss_percentile=epss_percentile,
            cwe_id=cwe_id,
            cwes=cwes,
            kev_active=kev_active,
            kev_date_added=kev_date_added,
            risk_score=risk_result.risk_score,
            priority=risk_result.priority,
            policy_decision=risk_result.policy_decision,
            title=title,
            description=description,
            evidence_records=evidence_list,
        )
