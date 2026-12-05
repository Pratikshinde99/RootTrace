"""
app/tests/test_scan_pipeline.py

Integration and persistence tests for the RootTrace Core Scan Engine:
- Lockfile parsing -> graph -> risk calculation -> SQLite persistence
- Database verification: ScanModel, PackageModel, DependencyModel, FindingModel
- API endpoint verification: POST /scan, GET /scan/{id}, GET /health
"""

import json
import pytest
from io import BytesIO
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.db.session import Base, get_db
from app.models.db import ScanModel, PackageModel, DependencyModel, FindingModel
from app.services.scan.scan_service import ScanPipelineService

# Create an in-memory SQLite database specifically for test isolation
TEST_DB_URL = "sqlite:///:memory:"
test_engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture
def db_session():
    """Provides a clean in-memory database session for each test."""
    Base.metadata.create_all(bind=test_engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=test_engine)


@pytest.fixture
def client(db_session):
    """FastAPI TestClient with overridden database session."""
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture
def payment_api_lockfile_content():
    """Valid package-lock.json v2 representing payment-api -> internal-router -> lodash."""
    return json.dumps({
        "name": "payment-api",
        "version": "1.0.0",
        "lockfileVersion": 2,
        "packages": {
            "": {
                "name": "payment-api",
                "dependencies": {
                    "internal-router": "^1.4.0"
                }
            },
            "node_modules/internal-router": {
                "version": "1.4.0",
                "dependencies": {
                    "lodash": "^4.17.15"
                }
            },
            "node_modules/lodash": {
                "version": "4.17.15",
                "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
            }
        }
    }).encode("utf-8")


class TestScanPipelineService:
    def test_pipeline_execution_and_persistence(self, db_session, payment_api_lockfile_content):
        """
        Verify that ScanPipelineService correctly executes the entire scan and
        persists Scan, Packages, Dependencies, and Findings into SQLite.
        """
        service = ScanPipelineService(use_live_osv=False)
        response = service.execute_scan(
            content=payment_api_lockfile_content,
            db=db_session,
            repository_name="payment-api",
            branch="main",
            commit_sha="a1b2c3d",
            offline_mode=True,
        )

        assert response.status == "completed"
        assert response.repository_name == "payment-api"
        assert response.package_count == 2
        assert response.dependency_count >= 2
        assert response.finding_count >= 1

        # Check finding details for lodash
        lodash_finding = next((f for f in response.findings if f.package_name == "lodash"), None)
        assert lodash_finding is not None
        assert lodash_finding.canonical_id == "CVE-2021-23337"
        assert lodash_finding.depth == 2
        assert lodash_finding.risk_score == 0.4940
        assert lodash_finding.priority == "MEDIUM"
        assert lodash_finding.policy_decision == "NOT BLOCKING"

        # Verify SQLite DB directly
        db_scan = db_session.query(ScanModel).filter(ScanModel.id == response.scan_id).first()
        assert db_scan is not None
        assert db_scan.package_count == 2
        assert len(db_scan.packages) == 2
        assert len(db_scan.findings) >= 1

        # Verify Package depths in DB
        db_pkgs = {p.name: p for p in db_scan.packages}
        assert db_pkgs["internal-router"].depth == 1
        assert db_pkgs["lodash"].depth == 2

        # Verify Finding in DB
        db_finding = db_session.query(FindingModel).filter(FindingModel.scan_id == response.scan_id).first()
        assert db_finding is not None
        assert db_finding.canonical_id == "CVE-2021-23337"
        assert db_finding.risk_score == 0.4940


class TestScanAPIEndpoints:
    def test_post_scan_endpoint(self, client, payment_api_lockfile_content):
        """POST /scan should accept multipart/form-data and return structured result."""
        files = {
            "file": ("package-lock.json", BytesIO(payment_api_lockfile_content), "application/json")
        }
        data = {
            "repository_name": "payment-api",
            "branch": "main",
            "commit_sha": "a1b2c3d4",
        }

        response = client.post("/scan", files=files, data=data)
        assert response.status_code == 201

        body = response.json()
        assert "scan_id" in body
        assert body["status"] == "completed"
        assert body["package_count"] == 2
        assert body["finding_count"] >= 1
        assert isinstance(body["findings"], list)

        # Retrieve the scan via GET /scan/{id}
        scan_id = body["scan_id"]
        get_res = client.get(f"/scan/{scan_id}")
        assert get_res.status_code == 200
        get_body = get_res.json()
        assert get_body["scan_id"] == scan_id
        assert get_body["package_count"] == 2

    def test_post_scan_empty_file_rejected(self, client):
        """Empty file upload should return 400 Bad Request."""
        files = {"file": ("package-lock.json", BytesIO(b""), "application/json")}
        response = client.post("/scan", files=files)
        assert response.status_code == 400
        assert "empty" in response.json()["detail"].lower()

    def test_post_scan_malformed_json_rejected(self, client):
        """Malformed JSON should return 422 Unprocessable Entity."""
        files = {"file": ("package-lock.json", BytesIO(b"{invalid-json"), "application/json")}
        response = client.post("/scan", files=files)
        assert response.status_code == 422
        assert "lockfile parse error" in response.json()["detail"].lower()

    def test_health_endpoints(self, client):
        """Both /health and /api/v1/vulnerabilities/health must return 200."""
        r1 = client.get("/health")
        assert r1.status_code == 200
        assert r1.json()["project"] == "RootTrace"
        assert r1.json()["database"] == "sqlite"

        r2 = client.get("/api/v1/vulnerabilities/health")
        assert r2.status_code == 200
        assert r2.json()["status"] == "ok"
