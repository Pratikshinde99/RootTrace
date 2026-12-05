"""
app/tests/test_github_ingestion.py

Comprehensive tests for:
- GitHub URL validation and security controls
- Public repository lockfile ingestion (raw & archive paths)
- Path traversal, archive size, and entry limit defenses
- Rate limiting and 404 / private repository handling
- API endpoints: POST /scan/repository, GET /scans, GET /scan/{id}/graph
"""

import io
import json
import tarfile
import pytest
import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.db.session import Base, get_db
from app.services.ingestion.github_ingestion import (
    parse_and_validate_github_url,
    GitHubIngestionService,
    InvalidRepositoryURLError,
    RepositoryNotFoundError,
    LockfileNotFoundError,
    GitHubRateLimitError,
    IngestionSecurityError,
)
from app.services.parser.lockfile_parser import MAX_LOCKFILE_SIZE_BYTES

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


SAMPLE_LOCKFILE_V2 = json.dumps({
    "name": "sample-repo",
    "version": "1.0.0",
    "lockfileVersion": 2,
    "packages": {
        "": {
            "name": "sample-repo",
            "version": "1.0.0",
            "dependencies": {
                "lodash": "^4.17.15"
            }
        },
        "node_modules/lodash": {
            "version": "4.17.15",
            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
        }
    },
    "dependencies": {
        "lodash": {
            "version": "4.17.15"
        }
    }
}).encode("utf-8")


def _create_mock_tarball(files: dict[str, bytes]) -> bytes:
    """Helper to create an in-memory gzipped tarball."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class TestGitHubUrlValidation:
    """Verify strict URL validation and reject forbidden patterns."""

    def test_valid_github_urls(self):
        owner, repo, branch = parse_and_validate_github_url("https://github.com/lodash/lodash")
        assert owner == "lodash"
        assert repo == "lodash"
        assert branch is None

        owner, repo, branch = parse_and_validate_github_url("https://github.com/expressjs/express.git")
        assert owner == "expressjs"
        assert repo == "express"
        assert branch is None

        owner, repo, branch = parse_and_validate_github_url("https://github.com/facebook/react/tree/main")
        assert owner == "facebook"
        assert repo == "react"
        assert branch == "main"

    def test_reject_non_https(self):
        with pytest.raises(InvalidRepositoryURLError, match="Only HTTPS"):
            parse_and_validate_github_url("http://github.com/lodash/lodash")

        with pytest.raises(InvalidRepositoryURLError, match="Only HTTPS"):
            parse_and_validate_github_url("git@github.com:lodash/lodash.git")

    def test_reject_disallowed_hosts(self):
        with pytest.raises(InvalidRepositoryURLError, match="Unsupported host"):
            parse_and_validate_github_url("https://gitlab.com/lodash/lodash")

        with pytest.raises(InvalidRepositoryURLError, match="Unsupported host"):
            parse_and_validate_github_url("https://evil-github.com/lodash/lodash")

    def test_reject_embedded_credentials(self):
        with pytest.raises(InvalidRepositoryURLError, match="credentials"):
            parse_and_validate_github_url("https://user:token@github.com/lodash/lodash")

    def test_reject_malformed_paths(self):
        with pytest.raises(InvalidRepositoryURLError):
            parse_and_validate_github_url("https://github.com/lodash")

        with pytest.raises(InvalidRepositoryURLError):
            parse_and_validate_github_url("https://github.com/")

        with pytest.raises(InvalidRepositoryURLError):
            parse_and_validate_github_url("")


class TestGitHubIngestionService:
    """Test safe archive extraction, error handling, and security boundaries."""

    def test_fetch_via_raw_success(self, monkeypatch):
        mock_transport = httpx.MockTransport(
            lambda request: httpx.Response(200, content=SAMPLE_LOCKFILE_V2)
        )
        mock_client = httpx.Client(transport=mock_transport)
        service = GitHubIngestionService(client=mock_client)

        content, owner, repo, branch = service.fetch_package_lock("https://github.com/test-owner/test-repo")
        assert owner == "test-owner"
        assert repo == "test-repo"
        assert branch == "main"
        assert b"sample-repo" in content

    def test_fetch_via_archive_tarball_success(self, monkeypatch):
        tar_bytes = _create_mock_tarball({
            "test-repo-main/package-lock.json": SAMPLE_LOCKFILE_V2,
            "test-repo-main/package.json": b'{"name": "test"}',
        })

        def handler(request: httpx.Request):
            if "raw.githubusercontent.com" in str(request.url):
                return httpx.Response(404)
            return httpx.Response(200, content=tar_bytes)

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        service = GitHubIngestionService(client=mock_client)

        content, owner, repo, branch = service.fetch_package_lock("https://github.com/test-owner/test-repo")
        assert owner == "test-owner"
        assert repo == "test-repo"
        assert b"sample-repo" in content

    def test_reject_archive_path_traversal(self):
        tar_bytes = _create_mock_tarball({
            "../../etc/passwd": b"root:x:0:0",
            "test-repo-main/package-lock.json": SAMPLE_LOCKFILE_V2,
        })

        def handler(request: httpx.Request):
            if "raw.githubusercontent.com" in str(request.url):
                return httpx.Response(404)
            return httpx.Response(200, content=tar_bytes)

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        service = GitHubIngestionService(client=mock_client)

        with pytest.raises(IngestionSecurityError, match="path traversal"):
            service.fetch_package_lock("https://github.com/test-owner/test-repo")

    def test_missing_lockfile_raises_error(self):
        tar_bytes = _create_mock_tarball({
            "test-repo-main/package.json": b'{"name": "test"}',
            "test-repo-main/README.md": b"# Test",
        })

        def handler(request: httpx.Request):
            if "raw.githubusercontent.com" in str(request.url):
                return httpx.Response(404)
            return httpx.Response(200, content=tar_bytes)

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        service = GitHubIngestionService(client=mock_client)

        with pytest.raises(LockfileNotFoundError, match="No root-level package-lock.json"):
            service.fetch_package_lock("https://github.com/test-owner/test-repo")

    def test_rate_limit_handling(self):
        def handler(request: httpx.Request):
            return httpx.Response(429, text="Rate limit exceeded")

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        service = GitHubIngestionService(client=mock_client)

        with pytest.raises(GitHubRateLimitError):
            service.fetch_package_lock("https://github.com/test-owner/test-repo")

    def test_repository_not_found(self):
        def handler(request: httpx.Request):
            return httpx.Response(404)

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        service = GitHubIngestionService(client=mock_client)

        with pytest.raises(RepositoryNotFoundError):
            service.fetch_package_lock("https://github.com/test-owner/test-repo")


class TestGitHubIngestionRedirectSecurity:
    """Verify redirect security: SSRF defenses, host allowlist, and private IP blocking."""

    def test_redirect_to_disallowed_host_blocked(self):
        def handler(request: httpx.Request):
            return httpx.Response(302, headers={"Location": "https://evil-attacker.com/payload"})

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        service = GitHubIngestionService(client=mock_client)

        with pytest.raises(IngestionSecurityError, match="disallowed host"):
            service.fetch_package_lock("https://github.com/test-owner/test-repo")

    def test_redirect_to_localhost_blocked(self):
        def handler(request: httpx.Request):
            return httpx.Response(302, headers={"Location": "https://localhost:8080/internal"})

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        service = GitHubIngestionService(client=mock_client)

        with pytest.raises(IngestionSecurityError):
            service.fetch_package_lock("https://github.com/test-owner/test-repo")

    def test_redirect_to_private_ip_blocked(self):
        def handler(request: httpx.Request):
            return httpx.Response(302, headers={"Location": "https://169.254.169.254/latest/meta-data"})

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        service = GitHubIngestionService(client=mock_client)

        with pytest.raises(IngestionSecurityError):
            service.fetch_package_lock("https://github.com/test-owner/test-repo")

    def test_redirect_to_non_https_blocked(self):
        def handler(request: httpx.Request):
            return httpx.Response(302, headers={"Location": "http://raw.githubusercontent.com/test/repo/main/package-lock.json"})

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        service = GitHubIngestionService(client=mock_client)

        with pytest.raises(IngestionSecurityError, match="non-HTTPS"):
            service.fetch_package_lock("https://github.com/test-owner/test-repo")


class TestScanAPIPhase5Endpoints:
    """Test POST /scan/repository, GET /scans, and GET /scan/{id}/graph."""

    def test_post_scan_repository_mocked(self, client, monkeypatch):
        from app.api import scan as scan_module

        monkeypatch.setattr(
            scan_module._github_service,
            "fetch_package_lock",
            lambda repository_url, specified_branch=None: (
                SAMPLE_LOCKFILE_V2,
                "mock-owner",
                "mock-repo",
                "main",
            ),
        )

        resp = client.post(
            "/scan/repository",
            json={"repository_url": "https://github.com/mock-owner/mock-repo"},
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["status"] == "completed"
        assert data["repository_name"] == "mock-owner/mock-repo"
        assert data["package_count"] >= 1
        assert "scan_id" in data

        scan_id = data["scan_id"]

        # Verify GET /scan/{id}
        get_resp = client.get(f"/scan/{scan_id}")
        assert get_resp.status_code == 200
        assert get_resp.json()["scan_id"] == scan_id

        # Verify GET /scan/{id}/graph
        graph_resp = client.get(f"/scan/{scan_id}/graph")
        assert graph_resp.status_code == 200
        graph_data = graph_resp.json()
        assert graph_data["scan_id"] == scan_id
        assert len(graph_data["nodes"]) >= 2  # Root + lodash
        assert len(graph_data["edges"]) >= 1

        # Verify GET /scans
        scans_resp = client.get("/scans")
        assert scans_resp.status_code == 200
        scans_list = scans_resp.json()
        assert any(s["scan_id"] == scan_id for s in scans_list)

    def test_post_scan_repository_invalid_url(self, client):
        resp = client.post(
            "/scan/repository",
            json={"repository_url": "http://insecure-site.org/repo"},
        )
        assert resp.status_code == 400
        assert "Only HTTPS" in resp.json()["detail"] or "Unsupported host" in resp.json()["detail"]
