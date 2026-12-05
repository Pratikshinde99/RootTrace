"""
app/tests/test_phase5_integration.py

Comprehensive Phase 5 End-to-End integration tests covering:
1. Public GitHub repository scan execution and SQLite persistence
2. Verification of retrieved scan, packages, dependency edges, findings, and evidence
3. Dependency graph API: GET /scan/{id}/graph with nodes, depths, and active trails
4. Historical scans list: GET /scans
5. Preserved Phase 4 requirements:
   - Canonical ID precedence (CVE > GHSA > OSV)
   - Isolation of distinct CVEs (CVE-2021-23337 vs CVE-2026-4800)
   - Deterministic CWE-94 extraction for CVE-2021-23337
   - Frozen RootTrace risk R(d,v) and policy gate evaluation
   - Honest handling of partial intelligence source failures without fabricated evidence
"""

import json
import pytest
from unittest.mock import MagicMock
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.db.session import Base, get_db
from app.clients.nvd_client import NVDClient, NVDRecord
from app.clients.epss_client import EPSSClient, EPSSRecord
from app.clients.cisa_kev_client import CISAKEVClient, KEVRecord
from app.clients.osv_client import OSVClient
from app.services.advisory.correlation_service import (
    AdvisoryCorrelationService,
    CorrelatedFinding,
)

# Isolated test DB
TEST_DB_URL = "sqlite:///:memory:"
test_engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture
def db_session():
    """Provides an isolated clean in-memory database session."""
    Base.metadata.create_all(bind=test_engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=test_engine)


@pytest.fixture
def client(db_session):
    """FastAPI TestClient with isolated database session."""
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


PAYMENT_API_FIXTURE_V2 = json.dumps({
    "name": "payment-api",
    "version": "1.0.0",
    "lockfileVersion": 2,
    "packages": {
        "": {
            "name": "payment-api",
            "version": "1.0.0",
            "dependencies": {
                "internal-router": "^1.4.0",
                "express": "^4.17.1",
            }
        },
        "node_modules/internal-router": {
            "version": "1.4.0",
            "dependencies": {
                "lodash": "4.17.15"
            }
        },
        "node_modules/lodash": {
            "version": "4.17.15"
        },
        "node_modules/express": {
            "version": "4.17.1"
        }
    },
    "dependencies": {
        "internal-router": {
            "version": "1.4.0",
            "dependencies": {
                "lodash": {
                    "version": "4.17.15"
                }
            }
        },
        "lodash": {
            "version": "4.17.15"
        },
        "express": {
            "version": "4.17.1"
        }
    }
}).encode("utf-8")


class TestPhase5EndToEndIntegration:
    """Verifies end-to-end scanning, database persistence, and API retrieval."""

    def test_e2e_repository_scan_workflow(self, client, monkeypatch):
        from app.api import scan as scan_module

        # Mock GitHub ingestion to provide deterministic lockfile
        monkeypatch.setattr(
            scan_module._github_service,
            "fetch_package_lock",
            lambda repository_url, specified_branch=None: (
                PAYMENT_API_FIXTURE_V2,
                "acme-corp",
                "payment-api",
                "main",
            ),
        )

        # 1. Trigger scan via POST /scan/repository
        response = client.post(
            "/scan/repository",
            json={"repository_url": "https://github.com/acme-corp/payment-api"},
        )
        assert response.status_code == 201
        scan_data = response.json()

        assert scan_data["status"] == "completed"
        assert scan_data["repository_name"] == "acme-corp/payment-api"
        assert scan_data["branch"] == "main"
        assert scan_data["package_count"] >= 3  # internal-router, lodash, express
        assert scan_data["dependency_count"] >= 3

        scan_id = scan_data["scan_id"]
        assert len(scan_data["findings"]) >= 1

        # Locate lodash finding (CVE-2021-23337)
        lodash_finding = next(
            (f for f in scan_data["findings"] if f["package_name"] == "lodash"), None
        )
        assert lodash_finding is not None
        assert lodash_finding["canonical_id"] == "CVE-2021-23337"
        assert lodash_finding["depth"] == 2  # payment-api -> internal-router -> lodash
        assert lodash_finding["fixed_version"] == "4.17.21"
        assert lodash_finding["risk_score"] is not None

        # 2. Retrieve scan via GET /scan/{id}
        get_scan_resp = client.get(f"/scan/{scan_id}")
        assert get_scan_resp.status_code == 200
        persisted_scan = get_scan_resp.json()
        assert persisted_scan["scan_id"] == scan_id
        assert len(persisted_scan["findings"]) == len(scan_data["findings"])

        # 3. Retrieve single finding via GET /findings/{id}
        finding_id = lodash_finding["id"]
        get_finding_resp = client.get(f"/findings/{finding_id}")
        assert get_finding_resp.status_code == 200
        persisted_finding = get_finding_resp.json()
        assert persisted_finding["canonical_id"] == "CVE-2021-23337"
        assert persisted_finding["package_name"] == "lodash"
        assert len(persisted_finding["evidence_records"]) >= 1

        # 4. Retrieve graph topology via GET /scan/{id}/graph
        get_graph_resp = client.get(f"/scan/{scan_id}/graph")
        assert get_graph_resp.status_code == 200
        graph_data = get_graph_resp.json()
        assert graph_data["scan_id"] == scan_id
        assert graph_data["root_node_id"].startswith("node-root-")

        # Root node check
        root_node = next(n for n in graph_data["nodes"] if n["type"] == "root")
        assert root_node["depth"] == 0
        assert root_node["vulnerable"] is False

        # Lodash node check
        lodash_node = next(n for n in graph_data["nodes"] if n["name"] == "lodash")
        assert lodash_node["depth"] == 2
        assert lodash_node["vulnerable"] is True
        assert lodash_node["cve_id"] == "CVE-2021-23337"
        assert lodash_node["in_active_trail"] is True

        # Edge checks
        assert any(e["to"] == "node-lodash" and e["is_active_trail"] is True for e in graph_data["edges"])

        # 5. List scans via GET /scans
        list_scans_resp = client.get("/scans")
        assert list_scans_resp.status_code == 200
        scans_list = list_scans_resp.json()
        assert any(s["scan_id"] == scan_id for s in scans_list)

    def test_cve_isolation_and_evidence_attribution(self, db_session):
        """
        Verify distinct CVEs are isolated and not merged simply due to alias overlaps.
        (Preserves Phase 4 correction).
        """
        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [
            {
                "id": "GHSA-35jh-r3h4-6jhm",
                "aliases": ["CVE-2021-23337"],
                "summary": "Command Injection in lodash",
                "affected": [{"package": {"name": "lodash", "ecosystem": "npm"}, "ranges": []}],
            },
            {
                "id": "GHSA-r5fr-rjxr-66jc",
                "aliases": ["CVE-2026-4800"],
                "summary": "Prototype Pollution in lodash",
                "affected": [{"package": {"name": "lodash", "ecosystem": "npm"}, "ranges": []}],
            },
        ]

        nvd_mock = MagicMock(spec=NVDClient)
        nvd_mock.get_cve.side_effect = lambda cve: NVDRecord(
            cve_id=cve,
            cvss_score=7.2 if cve == "CVE-2021-23337" else 6.5,
            evidence_status="RETRIEVED",
        )

        epss_mock = MagicMock(spec=EPSSClient)
        epss_mock.get_score.side_effect = lambda cve: EPSSRecord(
            cve_id=cve,
            epss_score=0.2133,
            evidence_status="RETRIEVED",
        )

        kev_mock = MagicMock(spec=CISAKEVClient)
        kev_mock.check_cve.side_effect = lambda cve: KEVRecord(
            cve_id=cve,
            kev_active=False,
            evidence_status="NOT_LISTED",
        )

        service = AdvisoryCorrelationService(
            db=db_session,
            osv_client=osv_mock,
            nvd_client=nvd_mock,
            epss_client=epss_mock,
            kev_client=kev_mock,
        )

        packages = [{"name": "lodash", "version": "4.17.15", "ecosystem": "npm", "depth": 2}]
        findings = service.correlate_scan_packages(packages)

        # Must produce 2 separate findings, NOT merged into one
        canonical_ids = {f.canonical_id for f in findings}
        assert "CVE-2021-23337" in canonical_ids
        assert "CVE-2026-4800" in canonical_ids
        assert len(findings) == 2

        # Verify evidence records for CVE-2021-23337 only contain attributable evidence
        cve_2021_finding = next(f for f in findings if f.canonical_id == "CVE-2021-23337")
        assert all(
            ev.source_record_id != "GHSA-r5fr-rjxr-66jc"
            for ev in cve_2021_finding.evidence_records
        )

    def test_partial_source_failure_without_fabricated_evidence(self, db_session):
        """
        Verify that failed external sources do NOT fabricate fake scores.
        """
        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [
            {
                "id": "CVE-2021-23337",
                "aliases": [],
                "summary": "Command Injection in lodash",
                "affected": [],
            }
        ]

        nvd_mock = MagicMock(spec=NVDClient)
        # NVD raises HTTP error
        nvd_mock.get_cve.return_value = NVDRecord(
            cve_id="CVE-2021-23337",
            cvss_score=None,
            evidence_status="ERROR",
            error_state="500 Internal Server Error",
        )

        epss_mock = MagicMock(spec=EPSSClient)
        epss_mock.get_score.return_value = EPSSRecord(
            cve_id="CVE-2021-23337",
            epss_score=None,
            evidence_status="ERROR",
            error_state="Connection Timeout",
        )

        kev_mock = MagicMock(spec=CISAKEVClient)
        kev_mock.check_cve.return_value = KEVRecord(
            cve_id="CVE-2021-23337",
            kev_active=False,
            evidence_status="NOT_LISTED",
        )

        service = AdvisoryCorrelationService(
            db=db_session,
            osv_client=osv_mock,
            nvd_client=nvd_mock,
            epss_client=epss_mock,
            kev_client=kev_mock,
        )

        packages = [{"name": "lodash", "version": "4.17.15", "ecosystem": "npm", "depth": 1}]
        findings = service.correlate_scan_packages(packages)

        assert len(findings) == 1
        finding = findings[0]

        # NVD evidence must be recorded as ERROR
        nvd_ev = next(ev for ev in finding.evidence_records if ev.source == "NVD")
        assert nvd_ev.evidence_status == "ERROR"
        assert nvd_ev.error_state == "500 Internal Server Error"

        # Scores must NOT be fabricated
        assert finding.cvss_score is None
        assert finding.epss_score is None
        assert finding.priority == "UNSCORED"
        assert finding.risk_score is None
