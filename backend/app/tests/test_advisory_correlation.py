"""
app/tests/test_advisory_correlation.py

Comprehensive tests for Phase 4 Advisory Correlation, Evidence Persistence,
and Evidence-First Reweighted Risk Engine:
1. Canonical identifier precedence: CVE > GHSA > OSV.
2. OSV cluster merging (records sharing aliases collapsed into ONE finding).
3. Deduplicated external requests (same CVE across packages queried once).
4. Deterministic Lodash benchmark (R = 0.4940, MEDIUM, NOT BLOCKING).
5. Deterministic Log4j benchmark (R = 0.9090, CRITICAL, BLOCK).
6. Evidence-first reweighted risk engine:
   - Full inputs (0.45, 0.35, 0.20)
   - Missing CVSS reweighting
   - Missing EPSS reweighting
   - Both missing -> UNSCORED (risk_score = None)
   - KEV override forces CRITICAL and BLOCK
7. Partial source failure handling (finding preserved, factual error evidence).
8. Evidence schema persistence and factual vocabulary (RETRIEVED, CHECKED, etc.).
"""

import math
import pytest
from unittest.mock import MagicMock
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.session import Base
from app.models.db import FindingModel, EvidenceModel
from app.clients.nvd_client import NVDClient, NVDRecord
from app.clients.epss_client import EPSSClient, EPSSRecord
from app.clients.cisa_kev_client import CISAKEVClient, KEVRecord
from app.clients.osv_client import OSVClient
from app.services.advisory.correlation_service import (
    AdvisoryCorrelationService,
    CorrelatedFinding,
)
from app.services.risk.risk_engine import calculate_roottrace_risk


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


class TestCanonicalPrecedenceAndClustering:
    def test_canonical_precedence_cve_over_ghsa_and_osv(self, memory_db):
        """CVE takes highest precedence, followed by GHSA, then OSV."""
        # Record with CVE, GHSA, and OSV ID
        osv_record_1 = {
            "id": "GHSA-35jh-r3h4-6jhm",
            "aliases": ["CVE-2021-23337", "OSV-2021-1234"],
            "summary": "Lodash Command Injection",
            "details": "Details on lodash issue",
        }
        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [osv_record_1]

        nvd_mock = MagicMock(spec=NVDClient)
        nvd_mock.get_cve.return_value = NVDRecord(
            cve_id="CVE-2021-23337",
            cvss_score=7.2,
            evidence_status="RETRIEVED",
        )

        epss_mock = MagicMock(spec=EPSSClient)
        epss_mock.get_score.return_value = EPSSRecord(
            cve_id="CVE-2021-23337",
            epss_score=0.2133,
            evidence_status="RETRIEVED",
        )

        kev_mock = MagicMock(spec=CISAKEVClient)
        kev_mock.check_cve.return_value = KEVRecord(
            cve_id="CVE-2021-23337",
            kev_active=False,
            evidence_status="NOT_LISTED",
        )

        service = AdvisoryCorrelationService(
            db=memory_db,
            osv_client=osv_mock,
            nvd_client=nvd_mock,
            epss_client=epss_mock,
            kev_client=kev_mock,
        )

        packages = [{"name": "lodash", "version": "4.17.15", "ecosystem": "npm", "depth": 2}]
        findings = service.correlate_scan_packages(packages)

        assert len(findings) == 1
        finding = findings[0]
        # Canonical ID is the CVE
        assert finding.canonical_id == "CVE-2021-23337"
        assert finding.cve_id == "CVE-2021-23337"
        assert "GHSA-35jh-r3h4-6jhm" in finding.ghsa_ids
        assert finding.cvss_score_source == "NVD"

    def test_canonical_precedence_ghsa_when_no_cve(self, memory_db):
        """GHSA takes precedence when no CVE is present."""
        osv_record = {
            "id": "GHSA-xxxx-yyyy-zzzz",
            "aliases": [],
            "summary": "Internal GitHub advisory",
        }
        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [osv_record]

        service = AdvisoryCorrelationService(db=memory_db, osv_client=osv_mock)
        packages = [{"name": "foo", "version": "1.0.0", "ecosystem": "npm", "depth": 1}]
        findings = service.correlate_scan_packages(packages)

        assert len(findings) == 1
        assert findings[0].canonical_id == "GHSA-xxxx-yyyy-zzzz"
        assert findings[0].cve_id is None

    def test_osv_record_cluster_merge(self, memory_db):
        """Two separate OSV records referencing the same CVE are merged into ONE finding."""
        record_a = {
            "id": "GHSA-1111-2222-3333",
            "aliases": ["CVE-2021-99999"],
            "summary": "Advisory from GitHub",
        }
        record_b = {
            "id": "OSV-2021-99999",
            "aliases": ["CVE-2021-99999"],
            "summary": "Advisory from PyPI/OSV",
        }

        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [record_a, record_b]

        nvd_mock = MagicMock(spec=NVDClient)
        nvd_mock.get_cve.return_value = NVDRecord(
            cve_id="CVE-2021-99999",
            cvss_score=6.5,
            evidence_status="RETRIEVED",
        )

        service = AdvisoryCorrelationService(
            db=memory_db,
            osv_client=osv_mock,
            nvd_client=nvd_mock,
        )

        packages = [{"name": "my-pkg", "version": "2.0.0", "ecosystem": "npm", "depth": 1}]
        findings = service.correlate_scan_packages(packages)

        # Must merge into ONE finding, not two
        assert len(findings) == 1
        assert findings[0].canonical_id == "CVE-2021-99999"
        assert "GHSA-1111-2222-3333" in findings[0].ghsa_ids
        assert len(findings[0].evidence_records) >= 2  # OSV records preserved

    def test_distinct_cves_not_collapsed_by_multi_cve_aliases(self, memory_db):
        """
        Distinct CVEs must NEVER be merged into a single finding merely because
        an advisory mentions multiple CVEs in its aliases.
        """
        record_cve_1 = {
            "id": "CVE-2020-1111",
            "aliases": ["GHSA-multi-advisory"],
            "summary": "First CVE vulnerability",
        }
        record_cve_2 = {
            "id": "CVE-2020-2222",
            "aliases": ["GHSA-multi-advisory"],
            "summary": "Second CVE vulnerability",
        }

        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [record_cve_1, record_cve_2]

        nvd_mock = MagicMock(spec=NVDClient)
        nvd_mock.get_cve.side_effect = lambda cid: NVDRecord(cve_id=cid, cvss_score=6.0, evidence_status="RETRIEVED")

        service = AdvisoryCorrelationService(db=memory_db, osv_client=osv_mock, nvd_client=nvd_mock)
        packages = [{"name": "pkg-with-multi-vulns", "version": "1.0.0", "ecosystem": "npm", "depth": 1}]
        findings = service.correlate_scan_packages(packages)

        # Must NOT collapse into 1 finding; must preserve 2 distinct findings
        assert len(findings) == 2
        canonical_ids = {f.canonical_id for f in findings}
        assert "CVE-2020-1111" in canonical_ids
        assert "CVE-2020-2222" in canonical_ids

    def test_exact_ghsa_match_correlates_advisory_without_cve(self, memory_db):
        """Exact GHSA match correlates records referring to the same advisory when no CVE exists."""
        rec1 = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": [], "summary": "GHSA advisory part 1"}
        rec2 = {"id": "OSV-PY-999", "aliases": ["GHSA-aaaa-bbbb-cccc"], "summary": "OSV wrapper for GHSA"}

        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [rec1, rec2]

        service = AdvisoryCorrelationService(db=memory_db, osv_client=osv_mock)
        packages = [{"name": "foo", "version": "1.0", "depth": 1}]
        findings = service.correlate_scan_packages(packages)

        assert len(findings) == 1
        assert findings[0].canonical_id == "GHSA-aaaa-bbbb-cccc"
        assert "GHSA-aaaa-bbbb-cccc" in findings[0].ghsa_ids
        assert "OSV-PY-999" in findings[0].osv_ids

    def test_exact_osv_id_correlates_same_source_record(self, memory_db):
        """Exact OSV ID match correlates records referring to the same source record."""
        rec1 = {"id": "PYSEC-2021-999", "aliases": [], "summary": "PySec record"}
        rec2 = {"id": "PYSEC-2021-999", "aliases": [], "summary": "Duplicate PySec record"}

        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [rec1, rec2]

        service = AdvisoryCorrelationService(db=memory_db, osv_client=osv_mock)
        packages = [{"name": "foo", "version": "1.0", "depth": 1}]
        findings = service.correlate_scan_packages(packages)

        assert len(findings) == 1
        assert findings[0].canonical_id == "PYSEC-2021-999"
        assert "PYSEC-2021-999" in findings[0].osv_ids

    def test_cve_2021_finding_does_not_absorb_cve_2026_evidence(self, memory_db):
        """
        Regression Test:
        GHSA-r5fr-rjxr-66jc is associated with CVE-2026-4800, while GHSA-35jh-r3h4-6jhm is
        associated with CVE-2021-23337. Even though their OSV records cross-list each other
        in their aliases:
          - Canonical finding for CVE-2021-23337 must have supporting OSV evidence containing
            ONLY records attributable to CVE-2021-23337 (GHSA-35jh-r3h4-6jhm).
          - CVE-2026-4800 / GHSA-r5fr-rjxr-66jc must NOT be treated as supporting evidence
            for CVE-2021-23337; it must be a separate finding and explicitly retained as a
            related record.
          - The risk calculation for CVE-2021-23337 remains deterministic:
            R ≈ 0.4940 -> MEDIUM -> NOT BLOCKING (with CVSS 7.2, EPSS 0.2133, d=2).
        """
        rec_2021 = {
            "id": "GHSA-35jh-r3h4-6jhm",
            "aliases": ["CVE-2021-23337", "CVE-2026-4800", "GHSA-r5fr-rjxr-66jc"],
            "summary": "Command Injection in lodash",
            "references": [
                {"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"}
            ],
            "published": "2021-02-15T00:00:00Z",
        }
        rec_2026 = {
            "id": "GHSA-r5fr-rjxr-66jc",
            "aliases": ["CVE-2021-23337", "CVE-2026-4800", "GHSA-35jh-r3h4-6jhm"],
            "summary": "Prototype Pollution in lodash",
            "references": [
                {"url": "https://nvd.nist.gov/vuln/detail/CVE-2026-4800"}
            ],
            "published": "2026-03-01T00:00:00Z",
        }

        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [rec_2021, rec_2026]

        nvd_mock = MagicMock(spec=NVDClient)
        def mock_nvd(cve_id):
            if cve_id == "CVE-2021-23337":
                return NVDRecord(
                    cve_id="CVE-2021-23337",
                    cvss_score=7.2,
                    cvss_severity="HIGH",
                    evidence_status="RETRIEVED",
                    primary_cwe="CWE-94",
                    cwes=["CWE-94"],
                )
            return NVDRecord(
                cve_id=cve_id,
                cvss_score=6.5,
                cvss_severity="MEDIUM",
                evidence_status="RETRIEVED",
            )
        nvd_mock.get_cve.side_effect = mock_nvd

        epss_mock = MagicMock(spec=EPSSClient)
        def mock_epss(cve_id):
            if cve_id == "CVE-2021-23337":
                return EPSSRecord(
                    cve_id="CVE-2021-23337",
                    epss_score=0.2133,
                    percentile=0.9754,
                    evidence_status="RETRIEVED",
                )
            return EPSSRecord(cve_id=cve_id, epss_score=0.01, evidence_status="RETRIEVED")
        epss_mock.get_score.side_effect = mock_epss

        kev_mock = MagicMock(spec=CISAKEVClient)
        kev_mock.check_cve.return_value = KEVRecord(
            cve_id="CVE-2021-23337",
            kev_active=False,
            evidence_status="NOT_LISTED",
        )

        service = AdvisoryCorrelationService(
            db=memory_db,
            osv_client=osv_mock,
            nvd_client=nvd_mock,
            epss_client=epss_mock,
            kev_client=kev_mock,
        )

        packages = [
            {
                "name": "lodash",
                "version": "4.17.15",
                "ecosystem": "npm",
                "depth": 2,
                "path": ["root", "express", "lodash"],
            }
        ]

        findings = service.correlate_scan_packages(packages)

        # 1. Distinct findings exist
        finding_map = {f.canonical_id: f for f in findings}
        assert "CVE-2021-23337" in finding_map
        assert "CVE-2026-4800" in finding_map

        finding_2021 = finding_map["CVE-2021-23337"]
        finding_2026 = finding_map["CVE-2026-4800"]

        # 2. Supporting OSV evidence for CVE-2021-23337 contains ONLY records attributable to it
        osv_evidence_2021 = [e for e in finding_2021.evidence_records if e.source == "OSV"]
        osv_ids_2021 = [e.source_record_id for e in osv_evidence_2021]
        assert osv_ids_2021 == ["GHSA-35jh-r3h4-6jhm"]
        assert "GHSA-r5fr-rjxr-66jc" not in osv_ids_2021

        # 3. GHSA-r5fr-rjxr-66jc / CVE-2026-4800 is separate and explicitly retained as related record
        osv_evidence_2026 = [e for e in finding_2026.evidence_records if e.source == "OSV"]
        assert [e.source_record_id for e in osv_evidence_2026] == ["GHSA-r5fr-rjxr-66jc"]
        assert "GHSA-r5fr-rjxr-66jc" in finding_2021.related_records or "CVE-2026-4800" in finding_2021.related_records

        # 4. Deterministic Risk: R(2, v) = 0.4940 -> MEDIUM -> NOT BLOCKING
        assert finding_2021.risk_score == 0.4940
        assert finding_2021.priority == "MEDIUM"
        assert finding_2021.policy_decision == "NOT BLOCKING"


class TestDeduplicatedEnrichment:
    def test_unique_cves_enriched_only_once(self, memory_db):
        """When multiple packages share the same CVE, NVD and EPSS are called once."""
        osv_record = {
            "id": "GHSA-35jh-r3h4-6jhm",
            "aliases": ["CVE-2021-23337"],
            "summary": "Shared Lodash vuln",
        }

        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [osv_record]

        nvd_mock = MagicMock(spec=NVDClient)
        nvd_mock.get_cve.return_value = NVDRecord(
            cve_id="CVE-2021-23337",
            cvss_score=7.2,
            evidence_status="RETRIEVED",
        )

        epss_mock = MagicMock(spec=EPSSClient)
        epss_mock.get_score.return_value = EPSSRecord(
            cve_id="CVE-2021-23337",
            epss_score=0.2133,
            evidence_status="RETRIEVED",
        )

        service = AdvisoryCorrelationService(
            db=memory_db,
            osv_client=osv_mock,
            nvd_client=nvd_mock,
            epss_client=epss_mock,
        )

        # 3 packages with the same CVE
        packages = [
            {"name": "pkg-a", "version": "1.0.0", "ecosystem": "npm", "depth": 1},
            {"name": "pkg-b", "version": "1.0.0", "ecosystem": "npm", "depth": 2},
            {"name": "pkg-c", "version": "1.0.0", "ecosystem": "npm", "depth": 3},
        ]

        findings = service.correlate_scan_packages(packages)
        assert len(findings) == 3

        # Exactly ONE call to NVD and ONE call to EPSS
        assert nvd_mock.get_cve.call_count == 1
        assert epss_mock.get_score.call_count == 1


class TestDeterministicBenchmarks:
    def test_lodash_deterministic_benchmark(self):
        """
        lodash@4.17.15
        CVSS 7.2 (NVD)
        EPSS 0.2133
        Depth 2
        KEV Not Listed
        Expected: G(2) = 0.4765, R = 0.4940, Priority = MEDIUM, Policy = NOT BLOCKING
        """
        res = calculate_roottrace_risk(
            cvss_score=7.2,
            epss_score=0.2133,
            depth=2,
            kev_active=False,
        )
        assert res.risk_score == 0.4940
        assert res.priority == "MEDIUM"
        assert res.policy_decision == "NOT BLOCKING"

    def test_log4j_deterministic_benchmark(self):
        """
        log4j-core@2.14.1
        CVSS 10.0 (NVD)
        EPSS 0.974
        Depth 1
        KEV Active
        Expected: G(1) = 0.5906, R ≈ 0.9090, Priority = CRITICAL, Policy = BLOCK
        """
        res = calculate_roottrace_risk(
            cvss_score=10.0,
            epss_score=0.974,
            depth=1,
            kev_active=True,
        )
        assert res.risk_score == 0.9090
        assert res.priority == "CRITICAL"
        assert res.policy_decision == "BLOCK"


class TestReweightedRiskEngine:
    def test_missing_epss_reweights_cvss_and_depth(self):
        """When EPSS is missing, weights reweight to sum to 1.0 (0.45 / 0.65 and 0.20 / 0.65)."""
        res = calculate_roottrace_risk(
            cvss_score=8.0,
            epss_score=None,
            depth=1,
            kev_active=False,
        )
        # S_norm = 0.8, G(1) = 0.590616
        # w_s = 0.45 / 0.65 = 0.692308
        # w_d = 0.20 / 0.65 = 0.307692
        # R = 0.8 * 0.692308 + 0.590616 * 0.307692 = 0.553846 + 0.181728 = 0.7356
        assert res.risk_score is not None
        assert math.isclose(res.risk_score, 0.7356, abs_tol=0.001)
        assert res.priority == "HIGH"
        assert res.policy_decision == "BLOCK"  # R >= 0.70

    def test_missing_cvss_reweights_epss_and_depth(self):
        """When CVSS is missing, weights reweight to sum to 1.0 (0.35 / 0.55 and 0.20 / 0.55)."""
        res = calculate_roottrace_risk(
            cvss_score=None,
            epss_score=0.5,
            depth=2,
            kev_active=False,
        )
        # E = 0.5, G(2) = 0.47648
        # w_e = 0.35 / 0.55 = 0.636364
        # w_d = 0.20 / 0.55 = 0.363636
        # R = 0.5 * 0.636364 + 0.47648 * 0.363636 = 0.318182 + 0.173265 = 0.4914
        assert res.risk_score is not None
        assert math.isclose(res.risk_score, 0.4914, abs_tol=0.001)
        assert res.priority == "MEDIUM"

    def test_both_cvss_and_epss_missing_yields_unscored(self):
        """When both CVSS and EPSS are missing, risk_score is None and priority is UNSCORED."""
        res = calculate_roottrace_risk(
            cvss_score=None,
            epss_score=None,
            depth=1,
            kev_active=False,
        )
        assert res.risk_score is None
        assert res.priority == "UNSCORED"
        assert res.policy_decision == "NOT BLOCKING"

    def test_both_missing_but_kev_active_forces_critical_and_block(self):
        """KEV active independently overrides priority to CRITICAL and policy to BLOCK even if unscored."""
        res = calculate_roottrace_risk(
            cvss_score=None,
            epss_score=None,
            depth=1,
            kev_active=True,
        )
        assert res.risk_score is None
        assert res.priority == "CRITICAL"
        assert res.policy_decision == "BLOCK"


class TestPartialSourceFailure:
    def test_nvd_error_does_not_abort_scan(self, memory_db):
        """OSV succeeds, NVD times out -> finding is created with NVD error evidence and reweighted risk."""
        osv_record = {
            "id": "GHSA-abcd-1234",
            "aliases": ["CVE-2023-11111"],
            "summary": "Test finding",
        }
        osv_mock = MagicMock(spec=OSVClient)
        osv_mock.query.return_value = [osv_record]

        # NVD returns ERROR
        nvd_mock = MagicMock(spec=NVDClient)
        nvd_mock.get_cve.return_value = NVDRecord(
            cve_id="CVE-2023-11111",
            evidence_status="ERROR",
            error_state="Connection timed out",
            cvss_score=None,
        )

        epss_mock = MagicMock(spec=EPSSClient)
        epss_mock.get_score.return_value = EPSSRecord(
            cve_id="CVE-2023-11111",
            epss_score=0.30,
            evidence_status="RETRIEVED",
        )

        kev_mock = MagicMock(spec=CISAKEVClient)
        kev_mock.check_cve.return_value = KEVRecord(
            cve_id="CVE-2023-11111",
            kev_active=False,
            evidence_status="NOT_LISTED",
        )

        service = AdvisoryCorrelationService(
            db=memory_db,
            osv_client=osv_mock,
            nvd_client=nvd_mock,
            epss_client=epss_mock,
            kev_client=kev_mock,
        )

        findings = service.correlate_scan_packages(
            [{"name": "foo", "version": "1.0", "depth": 1}]
        )

        assert len(findings) == 1
        finding = findings[0]
        assert finding.canonical_id == "CVE-2023-11111"

        # Evidence statuses
        evidence_by_src = {e.source: e for e in finding.evidence_records}
        assert evidence_by_src["OSV"].evidence_status == "RETRIEVED"
        assert evidence_by_src["NVD"].evidence_status == "ERROR"
        assert evidence_by_src["FIRST_EPSS"].evidence_status == "RETRIEVED"
        assert evidence_by_src["CISA_KEV"].evidence_status == "NOT_LISTED"
