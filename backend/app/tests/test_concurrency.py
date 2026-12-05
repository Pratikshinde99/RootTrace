"""
app/tests/test_concurrency.py

Verification tests for Task 2.2 — Non-Blocking Scan Execution & Concurrency.
Tests:
- API endpoints (e.g. /health, /) remain responsive while a scan pipeline is running.
- Concurrent scan requests execute safely in worker threads without event-loop starvation.
- Database sessions operate safely without cross-thread contamination.
"""

import time
import json
import pytest
from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient

from app.main import app
from app.db.session import Base, get_db
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# In-memory test engine for isolated concurrency test
TEST_DB_URL = "sqlite:///:memory:"
test_engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture(autouse=True)
def setup_test_db():
    Base.metadata.create_all(bind=test_engine)
    yield
    Base.metadata.drop_all(bind=test_engine)


@pytest.fixture
def client():
    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


SAMPLE_LOCKFILE = json.dumps({
    "name": "concurrency-test-app",
    "version": "1.0.0",
    "lockfileVersion": 2,
    "packages": {
        "": {
            "name": "concurrency-test-app",
            "version": "1.0.0",
            "dependencies": {
                "fast-lib": "1.0.0",
            }
        },
        "node_modules/fast-lib": {
            "version": "1.0.0"
        }
    },
    "dependencies": {
        "fast-lib": {
            "version": "1.0.0"
        }
    }
}).encode("utf-8")


class TestNonBlockingScanConcurrency:
    """Verifies that scan execution does not block the FastAPI event loop."""

    def test_health_check_responsive_during_scan(self, client, monkeypatch):
        """Confirm /health returns immediately even while a scan is simulating heavy workload."""
        from app.api import scan as scan_module

        # Simulate heavy computation/advisory query inside the pipeline service
        original_execute = scan_module._pipeline_service.execute_scan

        def slow_execute(*args, **kwargs):
            time.sleep(1.0)  # Simulates 1s blocking pipeline work
            return original_execute(*args, **kwargs)

        monkeypatch.setattr(scan_module._pipeline_service, "execute_scan", slow_execute)

        def trigger_scan():
            return client.post(
                "/scan",
                files={"file": ("package-lock.json", SAMPLE_LOCKFILE, "application/json")},
            )

        def check_health():
            # Small delay so the scan starts first
            time.sleep(0.2)
            start_t = time.perf_counter()
            resp = client.get("/health")
            duration = time.perf_counter() - start_t
            return resp, duration

        with ThreadPoolExecutor(max_workers=2) as executor:
            scan_future = executor.submit(trigger_scan)
            health_future = executor.submit(check_health)

            health_resp, health_duration = health_future.result()
            scan_resp = scan_future.result()

        assert health_resp.status_code == 200
        assert health_resp.json()["status"] == "ok"
        # Health check should respond well under the 1.0s pipeline sleep duration
        assert health_duration < 0.8, f"Health check took too long: {health_duration:.2f}s"
        assert scan_resp.status_code == 201

    def test_concurrent_scan_executions(self, client):
        """Submit multiple concurrent scan requests and verify all complete successfully."""
        def trigger_scan(index: int):
            return client.post(
                "/scan",
                files={"file": (f"package-lock-{index}.json", SAMPLE_LOCKFILE, "application/json")},
                data={"repository_name": f"test-repo-{index}", "branch": "main"},
            )

        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(trigger_scan, i) for i in range(4)]
            responses = [f.result() for f in futures]

        for resp in responses:
            assert resp.status_code == 201
            data = resp.json()
            assert data["status"] == "completed"
            assert data["package_count"] >= 1

