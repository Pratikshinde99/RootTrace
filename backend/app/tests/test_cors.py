"""
app/tests/test_cors.py

Verification tests for Task 2.1 — Strict CORS Configuration.
Tests:
- Allowed development origins receive proper CORS headers.
- Disallowed origins are rejected without CORS headers.
- Credentials flag is preserved without illegal wildcard origins.
- Custom origins configured via environment variable are respected.
"""

import pytest
from fastapi.testclient import TestClient
from app.main import app, get_allowed_origins, DEFAULT_ALLOWED_ORIGINS


@pytest.fixture
def client():
    return TestClient(app)


class TestCORSConfiguration:
    """Verifies that CORS middleware strictly permits only authorized origins."""

    def test_cors_allowed_origin_localhost(self, client):
        """Requests from http://localhost:5173 receive CORS approval."""
        response = client.options(
            "/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
        assert response.headers.get("access-control-allow-credentials") == "true"

    def test_cors_allowed_origin_127_0_0_1(self, client):
        """Requests from http://127.0.0.1:5173 receive CORS approval."""
        response = client.options(
            "/health",
            headers={
                "Origin": "http://127.0.0.1:5173",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"
        assert response.headers.get("access-control-allow-credentials") == "true"

    def test_cors_disallowed_origin_rejected(self, client):
        """Requests from unauthorized origins do not receive Access-Control-Allow-Origin."""
        response = client.options(
            "/health",
            headers={
                "Origin": "http://malicious-attacker.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        # CORS middleware omits allow-origin header for unauthorized origins
        assert "access-control-allow-origin" not in response.headers

    def test_cors_no_wildcard_with_credentials(self, client):
        """Verify wildcard '*' is never returned when allow-credentials is true."""
        for origin in ["http://localhost:5173", "http://127.0.0.1:5173"]:
            response = client.get("/health", headers={"Origin": origin})
            allow_origin = response.headers.get("access-control-allow-origin")
            assert allow_origin != "*", "Wildcard '*' must never be combined with credentials"
            assert allow_origin == origin

    def test_get_allowed_origins_default_fallback(self, monkeypatch):
        """Verify default fallback when CORS_ALLOWED_ORIGINS is empty or unset."""
        monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "")
        origins = get_allowed_origins()
        assert origins == DEFAULT_ALLOWED_ORIGINS

    def test_get_allowed_origins_custom_env(self, monkeypatch):
        """Verify custom comma-separated origins from environment variable."""
        monkeypatch.setenv(
            "CORS_ALLOWED_ORIGINS",
            "https://app.roottrace.io, https://staging.roottrace.io , http://internal:3000",
        )
        origins = get_allowed_origins()
        assert origins == [
            "https://app.roottrace.io",
            "https://staging.roottrace.io",
            "http://internal:3000",
        ]

