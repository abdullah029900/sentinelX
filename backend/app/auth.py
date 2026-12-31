"""Authentication & authorization: bcrypt password hashing, JWT tokens, RBAC.

Roles (most → least privileged):
  administrator     — full platform management
  security_engineer — security assessment, automation management
  soc_analyst        — monitoring, incident investigation, threat intelligence
  viewer            — read-only dashboard access
"""
from __future__ import annotations

import bcrypt
import jwt
from datetime import datetime, timedelta, timezone
from typing import Annotated, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .config import get_settings
from .database import get_db
from .models import ROLES, User

# ---------------------------------------------------------------- password hashing


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        return False


# ---------------------------------------------------------------- JWT

bearer_scheme = HTTPBearer(auto_error=False, description="JWT access token")


def _create_token(user_id: int, email: str, role: str, kind: str) -> str:
    settings = get_settings()
    if kind == "refresh":
        expire = timedelta(days=settings.refresh_token_expire_days)
    else:
        expire = timedelta(minutes=settings.access_token_expire_minutes)
    payload = {
        "sub": str(user_id),
        "email": email,
        "role": role,
        "type": kind,
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "exp": datetime.now(timezone.utc) + expire,
        "iss": "sentinelx",
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")


def create_access_token(user: User) -> str:
    return _create_token(user.id, user.email, user.role, "access")


def create_refresh_token(user: User) -> str:
    return _create_token(user.id, user.email, user.role, "refresh")


def decode_token(token: str) -> dict:
    settings = get_settings()
    return jwt.decode(token, settings.secret_key, algorithms=["HS256"], issuer="sentinelx")


# ---------------------------------------------------------------- current user / RBAC

class Principal(BaseModel):
    id: int
    email: str
    name: str
    role: str


def get_current_user(
    credentials: Annotated[Optional[HTTPAuthorizationCredentials], Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = decode_token(credentials.credentials)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Access token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid access token")

    if payload.get("type") != "access":
        raise HTTPException(status_code=401, detail="Wrong token type")

    user = db.get(User, int(payload["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="Account disabled or removed")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_role(*allowed: str):
    """Route dependency factory enforcing RBAC on the backend.

    Usage: `Depends(require_role("administrator", "soc_analyst"))`
    Allowed values: any of administrator/security_engineer/soc_analyst/viewer,
    or the special `authenticated` (any logged-in user).
    """
    allowed_set = set(allowed)

    def checker(user: CurrentUser) -> User:
        if "authenticated" in allowed_set or user.role in allowed_set:
            if user.role not in ROLES:
                raise HTTPException(status_code=403, detail="Invalid role")
            return user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{user.role}' is not permitted for this operation",
        )

    return checker


# Convenience aliases used across routers
RequireAdmin = Depends(require_role("administrator"))
RequireEngineer = Depends(require_role("administrator", "security_engineer"))
RequireAnalyst = Depends(require_role("administrator", "soc_analyst", "security_engineer"))
RequireViewer = Depends(require_role("administrator", "soc_analyst", "security_engineer", "viewer"))
