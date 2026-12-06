"""
app/tests/test_concurrency.py

Verification tests for Task 2.2 — Non-Blocking Scan Execution & Concurrency.
Tests:
- API endpoints (e.g. /health, /) remain responsive while a scan pipeline is running.
- Concurrent scan requests execute safely in worker threads without event-loop starvation.
- Database sessions operate safely across isolated connections without cross-thread contamination.
"""

import time
import json
import sqlite3
import pytest
from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient

from app.main import app
from app.db.session import Base, get_db
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker


@pytest.fixture
def client(tmp_path):
    """Use a WAL-enabled file-backed SQLite DB so concurrent threads use independent connections."""
    db_path = tmp_path / "concurrency_test.db"
    test_engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(test_engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, _connection_record):
        if isinstance(dbapi_connection, sqlite3.Connection):
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA busy_timeout=10000")
                cursor.execute("PRAGMA synchronous=NORMAL")
            finally:
                cursor.close()

    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=test_engine)
    test_engine.dispose()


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

        original_execute = scan_module._pipeline_service.execute_scan

        def slow_execute(*args, **kwargs):
            time.sleep(1.0)
            return original_execute(*args, **kwargs)

        monkeypatch.setattr(scan_module._pipeline_service, "execute_scan", slow_execute)

        def trigger_scan():
            return client.post(
                "/scan",
                files={"file": ("package-lock.json", SAMPLE_LOCKFILE, "application/json")},
            )

        def check_health():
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
