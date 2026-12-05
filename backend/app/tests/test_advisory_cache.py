"""
app/tests/test_advisory_cache.py

Tests for SQLite-backed AdvisoryCacheService:
- Cache hit when valid
- Cache miss when key does not exist
- Expiration when retrieved_at + TTL < now
- Stale fallback behavior (is_stale=True, marked as STALE evidence status)
- Distinct cache keys by source (OSV, NVD, FIRST_EPSS, CISA_KEV)
"""

import time
import pytest
from datetime import datetime, timedelta
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.session import Base
from app.models.db import AdvisoryCacheModel
from app.services.cache.advisory_cache import AdvisoryCacheService


@pytest.fixture
def cache_db():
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


class TestAdvisoryCacheService:
    def test_cache_miss_returns_none(self, cache_db):
        service = AdvisoryCacheService(cache_db)
        payload, is_stale = service.get("NVD", "nvd:CVE-1999-0001")
        assert payload is None
        assert is_stale is False

    def test_cache_set_and_hit(self, cache_db):
        service = AdvisoryCacheService(cache_db)
        test_payload = {"cvss_score": 7.5, "status": "RETRIEVED"}
        service.set("NVD", "nvd:CVE-2021-23337", payload=test_payload, params={"cveId": "CVE-2021-23337"})

        payload, is_stale = service.get("NVD", "nvd:CVE-2021-23337")
        assert payload is not None
        assert payload["cvss_score"] == 7.5
        assert is_stale is False

    def test_cache_expiry_and_stale_fallback(self, cache_db):
        service = AdvisoryCacheService(cache_db)
        test_payload = {"epss_score": 0.45}
        
        # Directly insert an expired record in DB
        expired_time = datetime.utcnow() - timedelta(hours=48)
        cache_entry = AdvisoryCacheModel(
            cache_key="epss:CVE-2020-0001",
            source="FIRST_EPSS",
            request_params="{}",
            response_payload='{"epss_score": 0.45}',
            retrieved_at=expired_time,
            expires_at=expired_time + timedelta(hours=24),  # Expired 24 hours ago
        )
        cache_db.add(cache_entry)
        cache_db.commit()

        # Without allow_stale -> None
        payload, is_stale = service.get("FIRST_EPSS", "epss:CVE-2020-0001", allow_stale=False)
        assert payload is None

        # With allow_stale -> returns payload with is_stale=True
        payload, is_stale = service.get("FIRST_EPSS", "epss:CVE-2020-0001", allow_stale=True)
        assert payload is not None
        assert payload["epss_score"] == 0.45
        assert is_stale is True

    def test_distinct_keys_per_source(self, cache_db):
        service = AdvisoryCacheService(cache_db)
        service.set("OSV", "key:123", {"source": "OSV"})
        service.set("NVD", "key:123", {"source": "NVD"})

        p1, _ = service.get("OSV", "key:123")
        p2, _ = service.get("NVD", "key:123")
        assert p1["source"] == "OSV"
        assert p2["source"] == "NVD"
