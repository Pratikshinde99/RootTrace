"""
app/tests/test_auth.py

Authentication, JWT enforcement, local register/login, and Google/GitHub OAuth2 tests.
"""

from urllib.parse import parse_qs, urlparse
import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.session import Base, get_db
from app.main import app
from app.services.auth.rate_limiter import clear_rate_limit_state


@pytest.fixture()
def auth_client(tmp_path, monkeypatch):
    clear_rate_limit_state()
    db_file = tmp_path / "test_auth.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setenv("JWT_SECRET_KEY", "test-auth-secret-key-at-least-32-chars")
    monkeypatch.setenv("FRONTEND_URL", "http://localhost:5173")

    previous_get_db = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            yield client
    finally:
        if previous_get_db is not None:
            app.dependency_overrides[get_db] = previous_get_db
        else:
            app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_protected_endpoints_require_authentication(auth_client: TestClient):
    assert auth_client.get("/health").status_code == 200
    assert auth_client.get("/api/v1/auth/me").status_code == 401
    assert auth_client.get("/scans").status_code == 401
    assert auth_client.get("/findings/1/ai-guidance").status_code == 401
    assert auth_client.post("/scan/repository", json={"repository_url": "https://github.com/expressjs/express"}).status_code == 401


def test_local_register_login_and_authenticated_access(auth_client: TestClient):
    reg_res = auth_client.post(
        "/api/v1/auth/register",
        json={
            "email": "Pratik@Example.com",
            "password": "StrongPassword123!",
            "full_name": "Pratik Tester",
        },
    )
    assert reg_res.status_code == 201
    reg_data = reg_res.json()
    assert reg_data["access_token"]
    assert reg_data["token_type"] == "bearer"
    assert reg_data["user"]["email"] == "pratik@example.com"
    assert reg_data["user"]["auth_provider"] == "local"
    assert reg_data["user"]["full_name"] == "Pratik Tester"

    # Duplicate registration fails with 409
    dup_res = auth_client.post(
        "/api/v1/auth/register",
        json={
            "email": "pratik@example.com",
            "password": "AnotherPassword123!",
        },
    )
    assert dup_res.status_code == 409

    # Wrong password rejected
    bad_login = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "pratik@example.com", "password": "wrongpassword"},
    )
    assert bad_login.status_code == 401

    # Valid login succeeds
    good_login = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "pratik@example.com", "password": "StrongPassword123!"},
    )
    assert good_login.status_code == 200
    token = good_login.json()["access_token"]

    headers = {"Authorization": f"Bearer {token}"}
    me_res = auth_client.get("/api/v1/auth/me", headers=headers)
    assert me_res.status_code == 200
    assert me_res.json()["email"] == "pratik@example.com"

    scans_res = auth_client.get("/scans", headers=headers)
    assert scans_res.status_code == 200
    assert scans_res.json() == []


def test_oauth_providers_and_unconfigured_redirects(auth_client: TestClient, monkeypatch):
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("GITHUB_CLIENT_ID", raising=False)
    monkeypatch.delenv("GITHUB_CLIENT_SECRET", raising=False)

    prov = auth_client.get("/api/v1/auth/providers")
    assert prov.status_code == 200
    assert prov.json() == {"google": False, "github": False}

    g_res = auth_client.get("/api/v1/auth/oauth/google/login", follow_redirects=False)
    assert g_res.status_code == 302
    assert "oauth_error=" in g_res.headers["location"]

    gh_res = auth_client.get("/api/v1/auth/oauth/github/login", follow_redirects=False)
    assert gh_res.status_code == 302
    assert "oauth_error=" in gh_res.headers["location"]


def test_google_oauth_flow_creates_user_and_issues_jwt(auth_client: TestClient, monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "google-client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "google-client-secret")

    prov = auth_client.get("/api/v1/auth/providers")
    assert prov.json()["google"] is True

    login_redirect = auth_client.get("/api/v1/auth/oauth/google/login", follow_redirects=False)
    assert login_redirect.status_code == 302
    loc = login_redirect.headers["location"]
    assert loc.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    state = parse_qs(urlparse(loc).query)["state"][0]

    # Reject invalid state
    bad_cb = auth_client.get("/api/v1/auth/oauth/google/callback?code=abc&state=bad", follow_redirects=False)
    assert bad_cb.status_code == 302
    assert "oauth_error=" in bad_cb.headers["location"]

    # Mock outbound httpx AsyncClient for Google token + userinfo
    class _FakeGoogleClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def post(self, url, **kwargs):
            return httpx.Response(200, json={"access_token": "goog-access-123"})

        async def get(self, url, **kwargs):
            return httpx.Response(
                200,
                json={
                    "sub": "google-uid-42",
                    "email": "google.user@example.com",
                    "name": "Google Developer",
                    "picture": "https://example.com/avatar.png",
                },
            )

    monkeypatch.setattr("app.api.auth.httpx.AsyncClient", _FakeGoogleClient)

    cb = auth_client.get(
        f"/api/v1/auth/oauth/google/callback?code=authcode&state={state}",
        follow_redirects=False,
    )
    assert cb.status_code == 302
    cb_loc = cb.headers["location"]
    assert cb_loc.startswith("http://localhost:5173/oauth/callback#token=")
    token = cb_loc.split("#token=", 1)[1]

    me_res = auth_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_res.status_code == 200
    me = me_res.json()
    assert me["email"] == "google.user@example.com"
    assert me["auth_provider"] == "google"
    assert me["full_name"] == "Google Developer"


def test_github_oauth_flow_with_emails_endpoint(auth_client: TestClient, monkeypatch):
    monkeypatch.setenv("GITHUB_CLIENT_ID", "gh-client-id")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "gh-client-secret")

    prov = auth_client.get("/api/v1/auth/providers")
    assert prov.json()["github"] is True

    login_redirect = auth_client.get("/api/v1/auth/oauth/github/login", follow_redirects=False)
    assert login_redirect.status_code == 302
    loc = login_redirect.headers["location"]
    assert loc.startswith("https://github.com/login/oauth/authorize?")
    state = parse_qs(urlparse(loc).query)["state"][0]

    class _FakeGitHubClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def post(self, url, **kwargs):
            return httpx.Response(200, json={"access_token": "gh-access-456"})

        async def get(self, url, **kwargs):
            if url.endswith("/user/emails"):
                return httpx.Response(
                    200,
                    json=[
                        {"email": "secondary@example.com", "primary": False, "verified": True},
                        {"email": "primary.gh@example.com", "primary": True, "verified": True},
                    ],
                )
            return httpx.Response(
                200,
                json={
                    "id": 98765,
                    "login": "octocat",
                    "name": "The Octocat",
                    "email": None,
                    "avatar_url": "https://avatars.githubusercontent.com/u/98765",
                },
            )

    monkeypatch.setattr("app.api.auth.httpx.AsyncClient", _FakeGitHubClient)

    cb = auth_client.get(
        f"/api/v1/auth/oauth/github/callback?code=ghcode&state={state}",
        follow_redirects=False,
    )
    assert cb.status_code == 302
    cb_loc = cb.headers["location"]
    assert cb_loc.startswith("http://localhost:5173/oauth/callback#token=")
    token = cb_loc.split("#token=", 1)[1]

    me_res = auth_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_res.status_code == 200
    me = me_res.json()
    assert me["email"] == "primary.gh@example.com"
    assert me["auth_provider"] == "github"
    assert me["full_name"] == "The Octocat"


def test_scans_and_findings_are_isolated_per_user(auth_client: TestClient, monkeypatch):
    # Register two separate users
    token_a = auth_client.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "password": "Password123!"},
    ).json()["access_token"]
    token_b = auth_client.post(
        "/api/v1/auth/register",
        json={"email": "bob@example.com", "password": "Password123!"},
    ).json()["access_token"]

    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    # Prevent outbound OSV calls during scan test; rely on DETERMINISTIC_FIXTURES for lodash@4.17.15
    monkeypatch.setattr("app.api.scan._pipeline_service._use_live_osv", False)
    lockfile_json = (
        '{"name":"alice-app","version":"1.0.0","lockfileVersion":3,'
        '"packages":{"":{"dependencies":{"lodash":"4.17.15"}},'
        '"node_modules/lodash":{"version":"4.17.15"}}}'
    )

    upload_res = auth_client.post(
        "/scan",
        headers=headers_a,
        files={"file": ("package-lock.json", lockfile_json.encode("utf-8"), "application/json")},
        data={"repository_name": "alice/private-repo"},
    )
    assert upload_res.status_code == 201
    scan_data = upload_res.json()
    scan_id = scan_data["scan_id"]
    assert scan_data["finding_count"] >= 1
    finding_id = scan_data["findings"][0]["id"]

    # Alice sees her own scan, graph, finding, and remediation plan
    assert len(auth_client.get("/scans", headers=headers_a).json()) == 1
    assert auth_client.get(f"/scan/{scan_id}", headers=headers_a).status_code == 200
    assert auth_client.get(f"/scan/{scan_id}/graph", headers=headers_a).status_code == 200
    assert auth_client.get(f"/findings/{finding_id}", headers=headers_a).status_code == 200
    assert auth_client.get(f"/findings/{finding_id}/remediation-plan", headers=headers_a).status_code == 200

    # Bob sees zero scans and gets 404 for Alice's scan, graph, finding, and AI/remediation endpoints
    assert auth_client.get("/scans", headers=headers_b).json() == []
    assert auth_client.get(f"/scan/{scan_id}", headers=headers_b).status_code == 404
    assert auth_client.get(f"/scan/{scan_id}/graph", headers=headers_b).status_code == 404
    assert auth_client.get(f"/findings/{finding_id}", headers=headers_b).status_code == 404
    assert auth_client.get(f"/findings/{finding_id}/remediation-plan", headers=headers_b).status_code == 404
    assert auth_client.post(f"/findings/{finding_id}/ai-guidance", headers=headers_b).status_code == 404


def test_security_headers_and_auth_rate_limiting(auth_client: TestClient):
    health = auth_client.get("/health")
    assert health.status_code == 200
    assert health.headers.get("x-content-type-options") == "nosniff"
    assert health.headers.get("x-frame-options") == "DENY"
    assert health.headers.get("referrer-policy") == "strict-origin-when-cross-origin"

    auth_resp = auth_client.get("/api/v1/auth/providers")
    assert auth_resp.headers.get("cache-control") == "no-store"

    for i in range(20):
        resp = auth_client.post(
            "/api/v1/auth/login",
            json={"email": "nobody@example.com", "password": f"wrong-{i}"},
        )
        assert resp.status_code == 401

    throttled = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "wrong-overflow"},
    )
    assert throttled.status_code == 429
    assert throttled.headers.get("retry-after") == "60"
