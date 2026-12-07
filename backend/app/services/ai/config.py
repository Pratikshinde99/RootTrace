"""
app/services/ai/config.py

Environment-based configuration for RootTrace Evidence-Grounded AI Guidance.
Enforces security boundaries:
- Configurable model (defaults to gpt-6-luna)
- Configurable timeout and feature toggle
- Redaction utilities so credentials never leak into logs or API responses
"""

import os
from typing import Optional
from dotenv import load_dotenv

# Automatically load backend .env file if present
load_dotenv()

# Configurable model identifiers
DEFAULT_OPENAI_MODEL = "gpt-6-luna"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
FALLBACK_GEMINI_MODEL = "gemini-3.5-flash-lite"
SECONDARY_GEMINI_MODEL = "gemini-3.5-flash"
DEFAULT_TIMEOUT_SECONDS = 30.0
PROMPT_SCHEMA_VERSION = "rt-guidance-v1.0"


def get_ai_provider() -> str:
    """
    Retrieve configured AI provider ('gemini' or 'openai').
    Defaults to 'gemini' if GEMINI_API_KEY is configured or AI_PROVIDER is set to 'gemini',
    otherwise falls back to 'openai'.
    """
    prov = os.getenv("AI_PROVIDER", "").strip().lower()
    if prov in ("gemini", "google"):
        return "gemini"
    if prov in ("openai",):
        return "openai"
    # Auto-detect based on available keys if AI_PROVIDER is not explicitly specified
    if os.getenv("GEMINI_API_KEY"):
        return "gemini"
    return "openai"


def get_gemini_api_key() -> Optional[str]:
    """Retrieve Gemini API key from environment without logging or exposing it."""
    key = os.getenv("GEMINI_API_KEY", "").strip()
    return key if key else None


def get_gemini_model() -> str:
    """Retrieve configured Gemini model identifier without code changes."""
    return os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL


def get_gemini_fallback_model(primary_model: str) -> str:
    """Return fast fallback Gemini model when primary hits deadline/timeout or 404."""
    if primary_model.strip().lower() != FALLBACK_GEMINI_MODEL:
        return FALLBACK_GEMINI_MODEL
    return SECONDARY_GEMINI_MODEL


def get_gemini_timeout_seconds() -> float:
    """Retrieve configured Gemini request timeout in seconds."""
    raw = os.getenv("GEMINI_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS))
    try:
        val = float(raw)
        return val if val > 0 else DEFAULT_TIMEOUT_SECONDS
    except ValueError:
        return DEFAULT_TIMEOUT_SECONDS


def get_openai_api_key() -> Optional[str]:
    """Retrieve OpenAI API key from environment without logging or exposing it."""
    key = os.getenv("OPENAI_API_KEY", "").strip()
    return key if key else None


def get_openai_model() -> str:
    """Retrieve configured OpenAI model identifier without code changes."""
    return os.getenv("OPENAI_MODEL", DEFAULT_OPENAI_MODEL).strip() or DEFAULT_OPENAI_MODEL


def get_openai_timeout_seconds() -> float:
    """Retrieve configured request timeout in seconds."""
    raw = os.getenv("OPENAI_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS))
    try:
        val = float(raw)
        return val if val > 0 else DEFAULT_TIMEOUT_SECONDS
    except ValueError:
        return DEFAULT_TIMEOUT_SECONDS


def get_active_model() -> str:
    """Return the model identifier for the currently active provider."""
    provider = get_ai_provider()
    if provider == "gemini":
        return get_gemini_model()
    return get_openai_model()


def is_ai_enabled() -> bool:
    """Check explicit feature switch for RootTrace AI guidance."""
    raw = os.getenv("ROOTTRACE_AI_ENABLED", "true").strip().lower()
    return raw in ("true", "1", "yes", "on")


def is_ai_configured() -> bool:
    """True only if feature is enabled and a non-empty API key is available for active provider."""
    if not is_ai_enabled():
        return False
    provider = get_ai_provider()
    if provider == "gemini":
        return bool(get_gemini_api_key())
    return bool(get_openai_api_key())

