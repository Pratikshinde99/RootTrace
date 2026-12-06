"""
app/tests/test_phase6_performance_and_migrations.py

Verification tests for Phase 6 — Backend Performance & Database Migrations:
1. FIRST EPSS batch querying (`get_scores_batch`) reduces N calls to 1.
2. AdvisoryCorrelationService uses batch EPSS and concurrent OSV safely.
3. CISA KEV catalog download is locked and reused across concurrent threads.
4. Alembic `upgrade head` cleanly builds all 7 RootTrace tables on a fresh DB.
"""

from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch
import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.clients.cisa_kev_client import CISAKEVClient, KEVRecord
from app.clients.epss_client import EPSSClient, EPSSRecord
from app.clients.nvd_client import NVDClient, NVDRecord
from app.clients.osv_client import OSVClient
from app.db.session import Base
from app.services.advisory.correlation_service import AdvisoryCorrelationService


@pytest.fixture
def memory_db():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


class TestEPSSBatchClient:
    def test_get_scores_batch_parses_multiple_and_not_found(self):
        mock_data = {
            "status": "OK",
            "data": [
                {"cve": "CVE-2021-23337", "epss": "0.21330", "percentile": "0.96120", "date": "2026-01-01"},
                {"cve": "CVE-2021-44228", "epss": "0.97500", "percentile": "0.99900", "date": "2026-01-01"},
            ],
        }
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_data

        client = EPSSClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp) as mock_get:
            res = client.get_scores_batch(["CVE-2021-23337", "CVE-2021-44228", "CVE-2099-00001"])

        assert mock_get.call_count == 1
        assert "CVE-2021-23337,CVE-2021-44228,CVE-2099-00001" in mock_get.call_args.args[0]
        assert res["CVE-2021-23337"].evidence_status == "RETRIEVED"
        assert res["CVE-2021-23337"].epss_score == pytest.approx(0.2133)
        assert res["CVE-2021-44228"].epss_score == pytest.approx(0.975)
        assert res["CVE-2099-00001"].evidence_status == "NOT_FOUND"
        assert res["CVE-2099-00001"].epss_score is None


class TestCorrelationBatchAndConcurrency:
    def test_correlation_uses_batch_epss_and_concurrent_osv(self, memory_db):
        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.side_effect = lambda name, ver, eco: [
            {
                "id": f"GHSA-{name}-0001",
                "aliases": ["CVE-2021-23337"] if name == "lodash" else ["CVE-2022-24999"],
                "summary": f"Issue in {name}",
            }
        ]

        nvd_mock = MagicMock(spec=NVDClient)
        nvd_mock.get_cve.side_effect = lambda cve: NVDRecord(
            cve_id=cve,
            cvss_score=7.5,
            cvss_severity="HIGH",
            evidence_status="RETRIEVED",
        )

        epss_mock = MagicMock(spec=EPSSClient)
        epss_mock.get_scores_batch.return_value = {
            "CVE-2021-23337": EPSSRecord(cve_id="CVE-2021-23337", epss_score=0.21, evidence_status="RETRIEVED"),
            "CVE-2022-24999": EPSSRecord(cve_id="CVE-2022-24999", epss_score=0.08, evidence_status="RETRIEVED"),
        }

        kev_mock = MagicMock(spec=CISAKEVClient)
        kev_mock.check_cve.side_effect = lambda cve: KEVRecord(
            cve_id=cve, kev_active=False, evidence_status="NOT_LISTED"
        )

        svc = AdvisoryCorrelationService(
            db=memory_db,
            osv_client=osv_mock,
            nvd_client=nvd_mock,
            epss_client=epss_mock,
            kev_client=kev_mock,
        )

        nodes = [
            {"name": "lodash", "version": "4.17.15", "ecosystem": "npm", "depth": 2, "path": ["app", "router", "lodash"]},
            {"name": "qs", "version": "6.5.2", "ecosystem": "npm", "depth": 2, "path": ["app", "express", "qs"]},
        ]

        findings = svc.correlate_scan_packages(nodes)
        assert len(findings) == 2
        assert epss_mock.get_scores_batch.call_count == 1
        assert epss_mock.get_score.call_count == 0
        assert osv_mock.query.call_count == 2


class TestCISAKEVThreadSafety:
    def test_kev_catalog_downloaded_once_across_threads(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}

        client = CISAKEVClient()
        with patch.object(httpx.Client, "get", return_value=mock_resp) as mock_get:
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(lambda _: client.check_cve("CVE-2021-44228"), range(4)))

        assert mock_get.call_count == 1
        assert all(r.kev_active is True for r in results)


class TestAlembicMigrations:
    def test_alembic_upgrade_head_creates_all_tables(self, tmp_path, monkeypatch):
        db_file = tmp_path / "alembic_verify.db"
        db_url = f"sqlite:///{db_file}"
        monkeypatch.setenv("DATABASE_URL", db_url)

        cfg = Config("alembic.ini")
        command.upgrade(cfg, "head")

        verify_engine = create_engine(db_url)
        inspector = inspect(verify_engine)
        tables = set(inspector.get_table_names())
        verify_engine.dispose()

        expected = {
            "scans",
            "packages",
            "dependencies",
            "findings",
            "evidence_records",
            "advisory_cache",
            "ai_guidance",
            "alembic_version",
        }
        assert expected.issubset(tables)
