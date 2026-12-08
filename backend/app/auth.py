from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Cookie, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from sqlalchemy.orm import Session

from .db import get_db
from .models import RevokedSession, User

password_hash = PasswordHash.recommended()
bearer = HTTPBearer(auto_error=False)
ALGORITHM = "HS256"


def _secret() -> str:
    secret = os.getenv("JWT_SECRET", "").strip()
    if len(secret) < 32 or secret.startswith("replace-with-"):
        raise RuntimeError("JWT_SECRET must be set to a random value of at least 32 characters.")
    return secret


def validate_auth_config() -> None:
    _secret()


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, encoded: str) -> bool:
    try:
        return password_hash.verify(password, encoded)
    except Exception:
        return False


def create_access_token(user_id: int) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user_id), "iat": now, "exp": now + timedelta(hours=12), "jti": secrets.token_urlsafe(24)}
    return jwt.encode(payload, _secret(), algorithm=ALGORITHM)


@dataclass(frozen=True)
class AuthenticatedSession:
    user: User
    digest: str
    expires_at: int


def get_authenticated_session(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    session_cookie: str | None = Cookie(default=None, alias="ehai_session"),
    db: Session = Depends(get_db),
) -> AuthenticatedSession:
    token = credentials.credentials if credentials else session_cookie
    if not token:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    try:
        payload = jwt.decode(token, _secret(), algorithms=[ALGORITHM], options={"require": ["sub", "iat", "exp"]})
        user_id = int(payload["sub"])
        expires_at = int(payload["exp"])
    except (jwt.InvalidTokenError, KeyError, TypeError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=401, detail="Your session is invalid or expired. Sign in again.") from exc
    digest = hashlib.sha256(token.encode()).hexdigest()
    if db.get(RevokedSession, digest) is not None:
        raise HTTPException(status_code=401, detail="Your session has been signed out. Sign in again.")
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=401, detail="Account not found.")
    return AuthenticatedSession(user, digest, expires_at)


def get_current_user(session: AuthenticatedSession = Depends(get_authenticated_session)) -> User:
    return session.user
