"""
app/services/cache/advisory_cache.py

Persistent source-aware caching in SQLite.
Enforces TTLs, prevents duplicate external network queries, and provides graceful stale fallback.

Environment variables:
- OSV_CACHE_TTL_SECONDS (default 86400)
- NVD_CACHE_TTL_SECONDS (default 86400)
- EPSS_CACHE_TTL_SECONDS (default 86400)
- KEV_CACHE_TTL_SECONDS (default 86400)
- ALLOW_STALE_FALLBACK (default true)
"""

import os
import json
from datetime import datetime, timedelta
from typing import Optional, Any
from sqlalchemy.orm import Session
from app.models.db import AdvisoryCacheModel
from app.utils.logger import get_logger

logger = get_logger(__name__)

DEFAULT_TTL_SECONDS = {
    "OSV": int(os.environ.get("OSV_CACHE_TTL_SECONDS", 86400)),
    "NVD": int(os.environ.get("NVD_CACHE_TTL_SECONDS", 86400)),
    "FIRST_EPSS": int(os.environ.get("EPSS_CACHE_TTL_SECONDS", 86400)),
    "CISA_KEV": int(os.environ.get("KEV_CACHE_TTL_SECONDS", 86400)),
}

ALLOW_STALE_FALLBACK = os.environ.get("ALLOW_STALE_FALLBACK", "true").lower() in ("true", "1", "yes")


class AdvisoryCacheService:
    """Manages SQLite cache entries for external vulnerability advisories."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get(
        self,
        source: str,
        cache_key: str,
        allow_stale: bool = ALLOW_STALE_FALLBACK,
    ) -> tuple[Optional[dict[str, Any]], bool]:
        """
        Look up cached advisory payload.

        Args:
            source: 'OSV', 'NVD', 'FIRST_EPSS', or 'CISA_KEV'
            cache_key: Unique cache key string.
            allow_stale: Whether to return expired entries as fallback.

        Returns:
            Tuple of (payload_dict or None, is_stale: bool).
        """
        entry = (
            self._db.query(AdvisoryCacheModel)
            .filter(
                AdvisoryCacheModel.source == source,
                AdvisoryCacheModel.cache_key == cache_key,
            )
            .first()
        )

        if not entry:
            return None, False

        now = datetime.utcnow()
        if entry.expires_at >= now:
            # Valid cache hit
            try:
                payload = json.loads(entry.response_payload)
                return payload, False
            except Exception:
                return None, False

        # Expired entry
        if allow_stale:
            try:
                payload = json.loads(entry.response_payload)
                logger.info("Cache | Stale fallback hit for %s:%s", source, cache_key)
                return payload, True
            except Exception:
                return None, False

        return None, False

    def set(
        self,
        source: str,
        cache_key: str,
        payload: dict[str, Any],
        params: Optional[dict[str, Any]] = None,
        ttl_seconds: Optional[int] = None,
        etag: Optional[str] = None,
        last_modified: Optional[str] = None,
    ) -> None:
        """Store or update cached advisory payload."""
        now = datetime.utcnow()
        effective_ttl = ttl_seconds or DEFAULT_TTL_SECONDS.get(source, 86400)
        expires_at = now + timedelta(seconds=effective_ttl)

        payload_str = json.dumps(payload)
        params_str = json.dumps(params or {})

        entry = (
            self._db.query(AdvisoryCacheModel)
            .filter(
                AdvisoryCacheModel.source == source,
                AdvisoryCacheModel.cache_key == cache_key,
            )
            .first()
        )

        if entry:
            entry.response_payload = payload_str
            entry.request_params = params_str
            entry.retrieved_at = now
            entry.expires_at = expires_at
            entry.etag = etag
            entry.last_modified = last_modified
        else:
            entry = AdvisoryCacheModel(
                cache_key=cache_key,
                source=source,
                request_params=params_str,
                response_payload=payload_str,
                retrieved_at=now,
                expires_at=expires_at,
                etag=etag,
                last_modified=last_modified,
            )
            self._db.add(entry)

        self._db.commit()
