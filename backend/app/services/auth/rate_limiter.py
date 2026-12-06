"""
app/services/auth/rate_limiter.py

Thread-safe in-memory sliding-window rate limiter protecting auth endpoints
against credential stuffing and brute-force abuse.
"""

from collections import deque
import threading
import time
from fastapi import HTTPException, Request, status

_LOCK = threading.Lock()
_BUCKETS: dict[str, deque[float]] = {}


def clear_rate_limit_state() -> None:
    """Clear stored timestamps (intended for isolated unit tests)."""
    with _LOCK:
        _BUCKETS.clear()


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if fwd:
        return fwd
    return request.client.host if request.client else "unknown"


def enforce_rate_limit(
    request: Request,
    scope: str,
    max_attempts: int = 20,
    window_seconds: int = 60,
) -> None:
    """Raise HTTP 429 if the caller exceeds max_attempts within window_seconds."""
    now = time.monotonic()
    cutoff = now - window_seconds
    key = f"{scope}:{_client_ip(request)}"

    with _LOCK:
        dq = _BUCKETS.setdefault(key, deque())
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= max_attempts:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Please wait a minute and try again.",
                headers={"Retry-After": str(window_seconds)},
            )
        dq.append(now)
