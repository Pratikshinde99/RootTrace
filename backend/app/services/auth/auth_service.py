"""
app/services/auth/auth_service.py

JWT authentication, bcrypt password hashing, and OAuth2 user provisioning
for local accounts, Google OAuth, and GitHub OAuth.
"""

from datetime import datetime, timedelta, timezone
import os
import secrets
from typing import Any, Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.db import UserModel
from app.utils.logger import get_logger

logger = get_logger(__name__)

# Ephemeral runtime fallback if JWT_SECRET_KEY is unset; production/dev should set JWT_SECRET_KEY in .env
_RUNTIME_FALLBACK_SECRET = secrets.token_urlsafe(48)
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))

_bearer_scheme = HTTPBearer(auto_error=False)


def get_jwt_secret() -> str:
    val = os.environ.get("JWT_SECRET_KEY", "").strip()
    return val if val else _RUNTIME_FALLBACK_SECRET


def get_frontend_url() -> str:
    return os.environ.get("FRONTEND_URL", "http://localhost:5173").rstrip("/")


def get_google_oauth_config() -> tuple[str, str]:
    return (
        os.environ.get("GOOGLE_CLIENT_ID", "").strip(),
        os.environ.get("GOOGLE_CLIENT_SECRET", "").strip(),
    )


def get_github_oauth_config() -> tuple[str, str]:
    return (
        os.environ.get("GITHUB_CLIENT_ID", "").strip(),
        os.environ.get("GITHUB_CLIENT_SECRET", "").strip(),
    )


def hash_password(password: str) -> str:
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    return hashed.decode("utf-8")


def verify_password(plain_password: str, password_hash: Optional[str]) -> bool:
    if not password_hash:
        return False
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


def create_access_token(user: UserModel) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "provider": user.auth_provider,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)).timestamp()),
        "type": "access",
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)


def verify_access_token(token: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
        if payload.get("type") != "access" or not payload.get("sub"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication token.",
            )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please sign in again.",
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials.",
        )


def create_oauth_state(provider: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "provider": provider,
        "nonce": secrets.token_urlsafe(16),
        "type": "oauth_state",
        "exp": int((now + timedelta(minutes=10)).timestamp()),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)


def verify_oauth_state(state: str, expected_provider: str) -> bool:
    try:
        payload = jwt.decode(state, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
        return payload.get("type") == "oauth_state" and payload.get("provider") == expected_provider
    except jwt.PyJWTError:
        return False


def register_local_user(
    db: Session,
    email: str,
    password: str,
    full_name: Optional[str] = None,
) -> UserModel:
    normalized_email = email.strip().lower()
    existing = db.query(UserModel).filter(UserModel.email == normalized_email).first()
    if existing:
        if existing.auth_provider != "local" and not existing.password_hash:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"An account with this email already exists via {existing.auth_provider.capitalize()}. Please sign in with {existing.auth_provider.capitalize()}.",
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = UserModel(
        email=normalized_email,
        full_name=full_name,
        password_hash=hash_password(password),
        auth_provider="local",
        is_active=True,
        last_login_at=datetime.utcnow(),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    logger.info("Auth | Registered local user %s (id=%d)", normalized_email, user.id)
    return user


def authenticate_local_user(db: Session, email: str, password: str) -> UserModel:
    normalized_email = email.strip().lower()
    user = db.query(UserModel).filter(UserModel.email == normalized_email).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.password_hash:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"This account uses {user.auth_provider.capitalize()} sign-in. Please continue with {user.auth_provider.capitalize()}.",
        )

    if not verify_password(password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    user.last_login_at = datetime.utcnow()
    db.commit()
    db.refresh(user)
    return user


def upsert_oauth_user(
    db: Session,
    provider: str,
    provider_user_id: str,
    email: str,
    full_name: Optional[str] = None,
    avatar_url: Optional[str] = None,
) -> UserModel:
    normalized_email = email.strip().lower()
    user = (
        db.query(UserModel)
        .filter(
            UserModel.auth_provider == provider,
            UserModel.provider_user_id == str(provider_user_id),
        )
        .first()
    )

    if not user:
        user = db.query(UserModel).filter(UserModel.email == normalized_email).first()

    if user:
        user.auth_provider = provider
        user.provider_user_id = str(provider_user_id)
        if full_name:
            user.full_name = full_name
        if avatar_url:
            user.avatar_url = avatar_url
        user.last_login_at = datetime.utcnow()
        db.commit()
        db.refresh(user)
        return user

    user = UserModel(
        email=normalized_email,
        full_name=full_name,
        password_hash=None,
        auth_provider=provider,
        provider_user_id=str(provider_user_id),
        avatar_url=avatar_url,
        is_active=True,
        last_login_at=datetime.utcnow(),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    logger.info("Auth | Provisioned OAuth user %s via %s (id=%d)", normalized_email, provider, user.id)
    return user


def require_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
    db: Session = Depends(get_db),
) -> UserModel:
    """FastAPI dependency verifying Bearer JWT and loading active UserModel."""
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = verify_access_token(credentials.credentials)
    try:
        user_id = int(payload["sub"])
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject.",
        )

    user = db.query(UserModel).filter(UserModel.id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive.",
        )
    return user
