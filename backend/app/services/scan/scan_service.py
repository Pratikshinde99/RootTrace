"""
app/services/scan/scan_service.py

Core pipeline orchestrator for RootTrace security scans:
package-lock.json
→ validation & parsing (v1, v2/v3)
→ dependency graph construction
→ shortest-path topological depth (d)
→ vulnerability correlation (advisory / OSV layer)
→ RootTrace deterministic risk engine R(d,v)
→ priority & policy gate assignment
→ SQLite persistence (Scan, Package, Dependency, Finding)
→ structured ScanResponse
"""

import json
import uuid
from datetime import datetime
from typing import Optional, Any
from sqlalchemy.orm import Session

from app.models.db import ScanModel, PackageModel, DependencyModel, FindingModel, EvidenceModel
from app.models.package import Package
from app.services.parser.lockfile_parser import (
    parse_dependency_file,
    parse_package_lock_json,
    LockfileParseResult,
)
from app.services.graph.graph_engine import build_dependency_graph, DependencyGraphResult
from app.services.vulnerability.fetcher import VulnerabilityFetcher
from app.services.risk.risk_engine import calculate_roottrace_risk
from app.services.advisory.correlation_service import AdvisoryCorrelationService, CorrelatedFinding
from app.clients.osv_client import OSVClient
from app.clients.nvd_client import NVDClient
from app.clients.epss_client import EPSSClient
from app.clients.cisa_kev_client import CISAKEVClient
from app.schemas.scan_schema import ScanResponse, FindingOut, EvidenceOut
from app.utils.logger import get_logger

logger = get_logger(__name__)

# Known benchmark/deterministic fixtures for offline tests and known CVE enrichment
DETERMINISTIC_FIXTURES: dict[str, list[dict]] = {
    "lodash@4.17.15": [
        {
            "canonical_id": "CVE-2021-23337",
            "title": "Command Injection in lodash",
            "description": "lodash prior to 4.17.21 is vulnerable to Command Injection via template.",
            "cvss_score": 7.2,
            "epss_score": 0.2133,
            "kev_active": False,
            "fixed_version": "4.17.21",
        }
    ],
    "log4j-core@2.14.1": [
        {
            "canonical_id": "CVE-2021-44228",
            "title": "Log4Shell JNDI Remote Code Execution",
            "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP.",
            "cvss_score": 10.0,
            "epss_score": 0.974,
            "kev_active": True,
            "fixed_version": "2.17.1",
        }
    ],
}


class ScanPipelineService:
    """Orchestrates end-to-end lockfile processing and vulnerability correlation."""

    def __init__(
        self,
        fetcher: Optional[VulnerabilityFetcher] = None,
        use_live_osv: bool = True,
        osv_client: Optional[OSVClient] = None,
        nvd_client: Optional[NVDClient] = None,
        epss_client: Optional[EPSSClient] = None,
        kev_client: Optional[CISAKEVClient] = None,
    ) -> None:
        self._fetcher = fetcher or VulnerabilityFetcher()
        self._use_live_osv = use_live_osv
        self._osv_client = osv_client
        self._nvd_client = nvd_client
        self._epss_client = epss_client
        self._kev_client = kev_client

    def execute_scan(
        self,
        content: str | bytes,
        db: Session,
        repository_name: Optional[str] = None,
        branch: Optional[str] = None,
        commit_sha: Optional[str] = None,
        offline_mode: bool = False,
        user_id: Optional[int] = None,
        filename: Optional[str] = None,
    ) -> ScanResponse:
        """
        Execute full scan synchronously and persist results.

        Args:
            content: Raw package-lock.json content.
            db: SQLAlchemy session.
            repository_name: Optional repository name.
            branch: Optional branch name.
            commit_sha: Optional commit SHA.
            offline_mode: If True, skips live OSV network calls and uses deterministic fixtures.

        Returns:
            Structured ScanResponse.
        """
        scan_id = str(uuid.uuid4())
        logger.info("ScanPipeline | Starting scan %s for repo '%s'", scan_id, repository_name or "unknown")

        # 1. Initialize Scan record in DB
        scan_record = ScanModel(
            id=scan_id,
            user_id=user_id,
            status="processing",
            repository_name=repository_name,
            branch=branch,
            commit_sha=commit_sha,
            package_count=0,
            dependency_count=0,
            finding_count=0,
            created_at=datetime.utcnow(),
        )
        db.add(scan_record)
        db.commit()

        try:
            # 2. Parse lockfile / requirements (npm package-lock.json, poetry.lock, or requirements.txt)
            parse_result: LockfileParseResult = parse_dependency_file(content, filename=filename)
            root_repo = repository_name or parse_result.root_name

            # 3. Build directed dependency graph & calculate topological depths
            graph_result: DependencyGraphResult = build_dependency_graph(
                root_name=root_repo,
                packages=parse_result.packages,
                edges=parse_result.edges,
                direct_dependency_names=parse_result.direct_dependency_names,
            )

            # 4. Persist Packages
            package_records: list[PackageModel] = []
            for node_id, node in graph_result.nodes.items():
                if node.depth == 0:
                    continue  # Skip root project itself from packages table
                pkg_rec = PackageModel(
                    scan_id=scan_id,
                    name=node.name,
                    version=node.version or "0.0.0",
                    ecosystem=node.ecosystem,
                    scope=node.scope,
                    depth=node.depth,
                    resolved_url=node.resolved_url,
                    integrity=node.integrity,
                )
                package_records.append(pkg_rec)
            db.bulk_save_objects(package_records)

            # 5. Persist Dependencies
            dependency_records: list[DependencyModel] = []
            for edge in graph_result.edges:
                dep_rec = DependencyModel(
                    scan_id=scan_id,
                    parent_name=edge.parent_name,
                    parent_version=edge.parent_id.split("@")[-1] if "@" in edge.parent_id else None,
                    child_name=edge.child_name,
                    child_version=edge.child_id.split("@")[-1] if "@" in edge.child_id else None,
                    relationship_type=edge.relationship_type,
                    depth=edge.depth,
                )
                dependency_records.append(dep_rec)
            db.bulk_save_objects(dependency_records)

            # 6. Correlate Vulnerabilities & Multi-Source Intelligence via AdvisoryCorrelationService
            package_nodes = [
                {
                    "name": node.name,
                    "version": node.version,
                    "ecosystem": node.ecosystem,
                    "depth": node.depth,
                    "path": node.path_from_root,
                }
                for node in graph_result.nodes.values()
                if node.depth > 0 and node.version
            ]

            correlation_svc = AdvisoryCorrelationService(
                db=db,
                osv_client=self._osv_client,
                nvd_client=self._nvd_client,
                epss_client=self._epss_client,
                kev_client=self._kev_client,
            )

            # Determine fixtures for deterministic testing
            active_fixtures = dict(DETERMINISTIC_FIXTURES)
            correlated_findings = correlation_svc.correlate_scan_packages(
                package_nodes=package_nodes,
                offline_fixtures=active_fixtures,
            )

            findings_out: list[FindingOut] = []
            finding_records: list[FindingModel] = []
            all_evidence_records: list[EvidenceModel] = []

            for cf in correlated_findings:
                finding_rec = FindingModel(
                    scan_id=scan_id,
                    canonical_id=cf.canonical_id,
                    package_name=cf.package_name,
                    package_version=cf.package_version,
                    ecosystem=cf.ecosystem,
                    cve_id=cf.cve_id,
                    ghsa_ids=json.dumps(cf.ghsa_ids),
                    osv_ids=json.dumps(cf.osv_ids),
                    related_records=json.dumps(cf.related_records),
                    affected_range=cf.affected_range,
                    cvss_score=cf.cvss_score,
                    cvss_vector=cf.cvss_vector,
                    cvss_severity=cf.cvss_severity,
                    cvss_score_source=cf.cvss_score_source,
                    epss_score=cf.epss_score,
                    epss_percentile=cf.epss_percentile,
                    kev_active=cf.kev_active,
                    kev_date_added=cf.kev_date_added,
                    depth=cf.depth,
                    dependency_path=json.dumps(cf.dependency_path),
                    risk_score=cf.risk_score,
                    priority=cf.priority,
                    policy_decision=cf.policy_decision,
                    fixed_version=cf.fixed_version,
                    title=cf.title,
                    description=cf.description,
                )
                db.add(finding_rec)
                db.flush()  # Ensures finding_rec.id is populated for foreign keys
                finding_records.append(finding_rec)

                for ev in cf.evidence_records:
                    ev_rec = EvidenceModel(
                        finding_id=finding_rec.id,
                        source=ev.source,
                        source_record_id=ev.source_record_id,
                        evidence_status=ev.evidence_status,
                        http_status=ev.http_status,
                        source_url=ev.source_url,
                        raw_payload=json.dumps(ev.raw_payload) if ev.raw_payload else None,
                        normalized_payload=json.dumps(ev.normalized_payload) if ev.normalized_payload else None,
                        error_state=ev.error_state,
                        retrieved_at=datetime.utcnow(),
                    )
                    all_evidence_records.append(ev_rec)

                findings_out.append(
                    FindingOut(
                        id=finding_rec.id,
                        canonical_id=cf.canonical_id,
                        cve_id=cf.cve_id,
                        ghsa_ids=cf.ghsa_ids,
                        osv_ids=cf.osv_ids,
                        related_records=cf.related_records,
                        package_name=cf.package_name,
                        package_version=cf.package_version,
                        ecosystem=cf.ecosystem,
                        cvss_score=cf.cvss_score,
                        cvss_vector=cf.cvss_vector,
                        cvss_severity=cf.cvss_severity,
                        cvss_score_source=cf.cvss_score_source,
                        epss_score=cf.epss_score,
                        epss_percentile=cf.epss_percentile,
                        kev_active=cf.kev_active,
                        kev_date_added=cf.kev_date_added,
                        depth=cf.depth,
                        dependency_path=cf.dependency_path,
                        risk_score=cf.risk_score,
                        priority=cf.priority,
                        policy_decision=cf.policy_decision,
                        fixed_version=cf.fixed_version,
                        title=cf.title,
                        description=cf.description,
                        evidence_records=[
                            EvidenceOut(
                                source=ev.source,
                                source_record_id=ev.source_record_id,
                                evidence_status=ev.evidence_status,
                                http_status=ev.http_status,
                                source_url=ev.source_url,
                                error_state=ev.error_state,
                            )
                            for ev in cf.evidence_records
                        ],
                    )
                )

            if all_evidence_records:
                db.bulk_save_objects(all_evidence_records)

            # 7. Update Scan metadata
            scan_record.package_count = len(package_records)
            scan_record.dependency_count = len(dependency_records)
            scan_record.finding_count = len(finding_records)
            scan_record.status = "completed"
            scan_record.completed_at = datetime.utcnow()
            db.commit()

            logger.info(
                "ScanPipeline | Completed scan %s: %d packages, %d dependencies, %d findings",
                scan_id,
                scan_record.package_count,
                scan_record.dependency_count,
                scan_record.finding_count,
            )

            return ScanResponse(
                scan_id=scan_id,
                status="completed",
                repository_name=scan_record.repository_name,
                branch=scan_record.branch,
                commit_sha=scan_record.commit_sha,
                package_count=scan_record.package_count,
                dependency_count=scan_record.dependency_count,
                finding_count=scan_record.finding_count,
                findings=findings_out,
                created_at=scan_record.created_at,
                completed_at=scan_record.completed_at,
            )

        except Exception as exc:
            db.rollback()
            # Mark scan as failed
            try:
                failed_scan = db.query(ScanModel).filter(ScanModel.id == scan_id).first()
                if failed_scan:
                    failed_scan.status = "failed"
                    failed_scan.completed_at = datetime.utcnow()
                    db.commit()
            except Exception:
                pass
            logger.exception("ScanPipeline | Scan %s failed: %s", scan_id, exc)
            raise
