"""
app/api/auth.py

Authentication & OAuth2 router for RootTrace:
    POST /api/v1/auth/register              - Create local account (bcrypt + JWT)
    POST /api/v1/auth/login                 - Sign in with email & password
    GET  /api/v1/auth/me                    - Retrieve current authenticated user
    GET  /api/v1/auth/providers             - Check Google/GitHub OAuth availability
    GET  /api/v1/auth/oauth/google/login    - Redirect to Google OAuth consent screen
    GET  /api/v1/auth/oauth/google/callback - Exchange Google code -> RootTrace JWT
    GET  /api/v1/auth/oauth/github/login    - Redirect to GitHub OAuth authorize screen
    GET  /api/v1/auth/oauth/github/callback - Exchange GitHub code -> RootTrace JWT
"""

import os
from urllib.parse import urlencode
import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.db import UserModel
from app.schemas.auth_schema import (
    AuthResponse,
    LoginRequest,
    OAuthProvidersOut,
    RegisterRequest,
    UserOut,
)
from app.services.auth.auth_service import (
    authenticate_local_user,
    create_access_token,
    create_oauth_state,
    get_frontend_url,
    get_github_oauth_config,
    get_google_oauth_config,
    register_local_user,
    require_current_user,
    upsert_oauth_user,
    verify_oauth_state,
)
from app.services.auth.rate_limiter import enforce_rate_limit
from app.utils.logger import get_logger

logger = get_logger(__name__)

router = APIRouter(tags=["Authentication"])


def _to_user_out(user: UserModel) -> UserOut:
    return UserOut(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        auth_provider=user.auth_provider,
        avatar_url=user.avatar_url,
        created_at=user.created_at,
    )


def _oauth_error_redirect(message: str) -> RedirectResponse:
    frontend_url = get_frontend_url()
    qs = urlencode({"oauth_error": message})
    return RedirectResponse(url=f"{frontend_url}/login?{qs}", status_code=status.HTTP_302_FOUND)


def _callback_url(request: Request, provider: str) -> str:
    public_url = os.environ.get("BACKEND_PUBLIC_URL", "").strip().rstrip("/")
    if public_url:
        return f"{public_url}/api/v1/auth/oauth/{provider}/callback"

    fwd_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip()
    fwd_host = request.headers.get("x-forwarded-host", "").split(",")[0].strip()
    if fwd_proto and fwd_host:
        return f"{fwd_proto}://{fwd_host}/api/v1/auth/oauth/{provider}/callback"

    base = str(request.base_url).rstrip("/")
    return f"{base}/api/v1/auth/oauth/{provider}/callback"


# ── Local Email/Password Auth ────────────────────────────────────────────────
@router.post("/api/v1/auth/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
@router.post("/auth/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED, include_in_schema=False)
def register(
    request: Request,
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> AuthResponse:
    enforce_rate_limit(request, scope="register", max_attempts=20, window_seconds=60)
    user = register_local_user(
        db=db,
        email=payload.email,
        password=payload.password,
        full_name=payload.full_name,
    )
    token = create_access_token(user)
    return AuthResponse(access_token=token, user=_to_user_out(user))


@router.post("/api/v1/auth/login", response_model=AuthResponse)
@router.post("/auth/login", response_model=AuthResponse, include_in_schema=False)
def login(
    request: Request,
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> AuthResponse:
    enforce_rate_limit(request, scope="login", max_attempts=20, window_seconds=60)
    user = authenticate_local_user(db=db, email=payload.email, password=payload.password)
    token = create_access_token(user)
    return AuthResponse(access_token=token, user=_to_user_out(user))


@router.get("/api/v1/auth/me", response_model=UserOut)
@router.get("/auth/me", response_model=UserOut, include_in_schema=False)
def get_me(current_user: UserModel = Depends(require_current_user)) -> UserOut:
    return _to_user_out(current_user)


@router.get("/api/v1/auth/providers", response_model=OAuthProvidersOut)
@router.get("/auth/providers", response_model=OAuthProvidersOut, include_in_schema=False)
def get_providers() -> OAuthProvidersOut:
    google_id, google_secret = get_google_oauth_config()
    github_id, github_secret = get_github_oauth_config()
    return OAuthProvidersOut(
        google=bool(google_id and google_secret),
        github=bool(github_id and github_secret),
    )


# ── Google OAuth 2.0 ─────────────────────────────────────────────────────────
@router.get("/api/v1/auth/oauth/google/login")
@router.get("/auth/oauth/google/login", include_in_schema=False)
def google_oauth_login(request: Request) -> RedirectResponse:
    client_id, client_secret = get_google_oauth_config()
    if not client_id or not client_secret:
        return _oauth_error_redirect(
            "Google OAuth is not configured yet. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET to backend/.env."
        )

    state = create_oauth_state("google")
    params = urlencode({
        "client_id": client_id,
        "redirect_uri": _callback_url(request, "google"),
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "access_type": "offline",
        "prompt": "select_account",
    })
    return RedirectResponse(
        url=f"https://accounts.google.com/o/oauth2/v2/auth?{params}",
        status_code=status.HTTP_302_FOUND,
    )


@router.get("/api/v1/auth/oauth/google/callback")
@router.get("/auth/oauth/google/callback", include_in_schema=False)
async def google_oauth_callback(
    request: Request,
    code: str = Query(default=""),
    state: str = Query(default=""),
    error: str = Query(default=""),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    if error:
        return _oauth_error_redirect(f"Google sign-in cancelled or failed: {error}")

    if not code or not state or not verify_oauth_state(state, "google"):
        return _oauth_error_redirect("Invalid or expired Google OAuth state. Please try again.")

    client_id, client_secret = get_google_oauth_config()
    if not client_id or not client_secret:
        return _oauth_error_redirect("Google OAuth credentials are missing on the server.")

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            token_resp = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "code": code,
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "redirect_uri": _callback_url(request, "google"),
                    "grant_type": "authorization_code",
                },
            )
            if token_resp.status_code != 200:
                logger.warning("Auth | Google token exchange failed: HTTP %d", token_resp.status_code)
                return _oauth_error_redirect("Failed to exchange Google authorization code.")

            access_token = token_resp.json().get("access_token")
            if not access_token:
                return _oauth_error_redirect("Google did not return an access token.")

            profile_resp = await client.get(
                "https://www.googleapis.com/oauth2/v3/userinfo",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if profile_resp.status_code != 200:
                return _oauth_error_redirect("Failed to retrieve Google user profile.")

            profile = profile_resp.json()
    except httpx.HTTPError as exc:
        logger.warning("Auth | Google OAuth network error: %s", exc)
        return _oauth_error_redirect("Network error communicating with Google OAuth.")

    email = profile.get("email")
    sub = profile.get("sub")
    if not email or not sub or profile.get("email_verified") is False:
        return _oauth_error_redirect("Google account did not return a verified email address.")

    user = upsert_oauth_user(
        db=db,
        provider="google",
        provider_user_id=str(sub),
        email=email,
        full_name=profile.get("name"),
        avatar_url=profile.get("picture"),
    )
    jwt_token = create_access_token(user)
    return RedirectResponse(
        url=f"{get_frontend_url()}/oauth/callback#token={jwt_token}",
        status_code=status.HTTP_302_FOUND,
    )


# ── GitHub OAuth 2.0 ─────────────────────────────────────────────────────────
@router.get("/api/v1/auth/oauth/github/login")
@router.get("/auth/oauth/github/login", include_in_schema=False)
def github_oauth_login(request: Request) -> RedirectResponse:
    client_id, client_secret = get_github_oauth_config()
    if not client_id or not client_secret:
        return _oauth_error_redirect(
            "GitHub OAuth is not configured yet. Add GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET to backend/.env."
        )

    state = create_oauth_state("github")
    params = urlencode({
        "client_id": client_id,
        "redirect_uri": _callback_url(request, "github"),
        "scope": "read:user user:email",
        "state": state,
    })
    return RedirectResponse(
        url=f"https://github.com/login/oauth/authorize?{params}",
        status_code=status.HTTP_302_FOUND,
    )


@router.get("/api/v1/auth/oauth/github/callback")
@router.get("/auth/oauth/github/callback", include_in_schema=False)
async def github_oauth_callback(
    request: Request,
    code: str = Query(default=""),
    state: str = Query(default=""),
    error: str = Query(default=""),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    if error:
        return _oauth_error_redirect(f"GitHub sign-in cancelled or failed: {error}")

    if not code or not state or not verify_oauth_state(state, "github"):
        return _oauth_error_redirect("Invalid or expired GitHub OAuth state. Please try again.")

    client_id, client_secret = get_github_oauth_config()
    if not client_id or not client_secret:
        return _oauth_error_redirect("GitHub OAuth credentials are missing on the server.")

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            token_resp = await client.post(
                "https://github.com/login/oauth/access_token",
                headers={"Accept": "application/json"},
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "code": code,
                    "redirect_uri": _callback_url(request, "github"),
                },
            )
            if token_resp.status_code != 200:
                return _oauth_error_redirect("Failed to exchange GitHub authorization code.")

            gh_token = token_resp.json().get("access_token")
            if not gh_token:
                return _oauth_error_redirect("GitHub did not return an access token.")

            gh_headers = {
                "Authorization": f"Bearer {gh_token}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "RootTrace-Auth",
            }
            user_resp = await client.get("https://api.github.com/user", headers=gh_headers)
            if user_resp.status_code != 200:
                return _oauth_error_redirect("Failed to retrieve GitHub user profile.")

            profile = user_resp.json()
            email = profile.get("email")
            if not email:
                emails_resp = await client.get("https://api.github.com/user/emails", headers=gh_headers)
                if emails_resp.status_code == 200:
                    emails = emails_resp.json()
                    primary_verified = next(
                        (e.get("email") for e in emails if e.get("primary") and e.get("verified")),
                        None,
                    )
                    any_verified = next((e.get("email") for e in emails if e.get("verified")), None)
                    email = primary_verified or any_verified
    except httpx.HTTPError as exc:
        logger.warning("Auth | GitHub OAuth network error: %s", exc)
        return _oauth_error_redirect("Network error communicating with GitHub OAuth.")

    gh_id = profile.get("id")
    if not email or not gh_id:
        return _oauth_error_redirect("GitHub account did not return a verified email address.")

    user = upsert_oauth_user(
        db=db,
        provider="github",
        provider_user_id=str(gh_id),
        email=email,
        full_name=profile.get("name") or profile.get("login"),
        avatar_url=profile.get("avatar_url"),
    )
    jwt_token = create_access_token(user)
    return RedirectResponse(
        url=f"{get_frontend_url()}/oauth/callback#token={jwt_token}",
        status_code=status.HTTP_302_FOUND,
    )
