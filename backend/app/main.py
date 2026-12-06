"""
app/main.py

FastAPI application entry point for RootTrace backend.

Registers all routers and configures the application.
Run with:
    uvicorn app.main:app --reload
"""

import os
from contextlib import asynccontextmanager
from dotenv import load_dotenv

# Load local environment configuration
load_dotenv()

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from app.api.vulnerability import router as vulnerability_router
from app.api.scan import router as scan_router
from app.api.ai import router as ai_router
from app.api.auth import router as auth_router
from app.db.session import init_db
from app.utils.logger import get_logger

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize database tables on application startup."""
    logger.info("RootTrace | Initializing database tables...")
    init_db()
    logger.info("RootTrace | Core Scan Engine online — Phase 3")
    yield


app = FastAPI(
    title="RootTrace — Software Supply Chain Intelligence",
    description=(
        "Phase 3: Real package-lock parsing → Directed dependency graph → "
        "Topological depth d → OSV advisory correlation → Deterministic Risk Priority R(d,v) → "
        "Policy Gates → SQLite persistence → Evidence-grounded AI Guidance."
    ),
    version="0.3.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# ── CORS Configuration ────────────────────────────────────────────────────────
# Default development origins for Vite frontend; configurable via CORS_ALLOWED_ORIGINS
DEFAULT_ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]


def get_allowed_origins() -> list[str]:
    """Retrieve explicit CORS origins from environment or default allowlist."""
    raw = os.environ.get("CORS_ALLOWED_ORIGINS", "")
    if raw.strip():
        return [orig.strip().rstrip("/") for orig in raw.split(",") if orig.strip()]
    return list(DEFAULT_ALLOWED_ORIGINS)


ALLOWED_CORS_ORIGINS = get_allowed_origins()

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "Accept", "X-Requested-With", "Origin"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.url.path.startswith("/api/v1/auth") or request.url.path.startswith("/auth"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response

# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(auth_router)
app.include_router(scan_router)
app.include_router(vulnerability_router)
app.include_router(ai_router)


@app.get("/", tags=["Root"])
def root() -> dict:
    """Root health check — confirms the API is running."""
    return {
        "project": "RootTrace",
        "module": "Software Supply Chain Intelligence",
        "phase": 3,
        "status": "running",
        "docs": "/docs",
    }


logger.info("RootTrace | Software Supply Chain Intelligence starting up — Phase 3")
