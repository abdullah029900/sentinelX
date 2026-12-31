"""Authentication routes: register, login, refresh, logout, profile."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import (
    CurrentUser, RequireAdmin, bearer_scheme, create_access_token,
    create_refresh_token, decode_token, get_current_user, hash_password,
    verify_password,
)
from ..database import get_db
from ..models import User
from ..schemas import (
    LoginRequest, PasswordChange, RefreshRequest, RegisterRequest, RoleUpdate,
    TokenResponse, UserOut,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])

REFRESH_ERR = "Invalid refresh token"


@router.post("/register", response_model=UserOut, status_code=201)
def register(body: RegisterRequest, db: Annotated[Session, Depends(get_db)]):
    if db.execute(select(User).where(User.email == body.email.lower())).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    user = User(
        name=body.name.strip(),
        email=body.email.lower(),
        password_hash=hash_password(body.password),
        role="viewer",  # self-registration starts read-only; admins promote
        is_active=True,
    )
    db.add(user)
    audit.record(db, "user_registered", user=user, resource="self-registration")
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, db: Annotated[Session, Depends(get_db)]):
    user = db.execute(select(User).where(User.email == body.email.lower())).scalar_one_or_none()
    if user is None or not verify_password(body.password, user.password_hash):
        audit.record(db, "login_failed", resource=body.email, severity="medium",
                     details={"email": body.email[:120]}, commit=True)
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account disabled — contact an administrator")
    audit.record(db, "login_success", user=user)
    db.commit()
    return TokenResponse(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        user=UserOut.model_validate(user),
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh(body: RefreshRequest, db: Annotated[Session, Depends(get_db)]):
    from ..auth import jwt as _jwt  # local import to avoid confusion
    try:
        payload = decode_token(body.refresh_token)
    except Exception:
        raise HTTPException(status_code=401, detail=REFRESH_ERR)
    if payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail=REFRESH_ERR)
    user = db.get(User, int(payload["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail=REFRESH_ERR)
    return TokenResponse(
        access_token=create_access_token(user),
        refresh_token=create_refresh_token(user),
        user=UserOut.model_validate(user),
    )


@router.post("/logout")
def logout(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
):
    user = None
    if credentials:
        try:
            user = get_current_user(credentials, db)
        except HTTPException:
            pass
    audit.record(db, "logout", user=user, commit=True)
    return {"detail": "Logged out"}


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser):
    return user


@router.post("/change-password")
def change_password(body: PasswordChange, user: CurrentUser, db: Annotated[Session, Depends(get_db)]):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    from ..schemas import RegisterRequest as _R  # reuse strength validation
    try:
        _R.model_validate({"name": "x", "email": "x@x.co", "password": body.new_password,
                            "confirm_password": body.new_password})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e.errors()[0]["msg"]) if hasattr(e, "errors") else str(e))
    user.password_hash = hash_password(body.new_password)
    audit.record(db, "password_changed", user=user)
    db.commit()
    return {"detail": "Password updated"}


# ------------------------------------------------- admin: user management

@router.get("/users", response_model=list[UserOut])
def list_users(_: Annotated[User, RequireAdmin], db: Annotated[Session, Depends(get_db)]):
    return list(db.execute(select(User).order_by(User.id)).scalars())


@router.patch("/users/{user_id}/role", response_model=UserOut)
def update_role(user_id: int, body: RoleUpdate, admin: Annotated[User, RequireAdmin],
                db: Annotated[Session, Depends(get_db)]):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(404, "User not found")
    if target.id == admin.id and body.role != "administrator":
        raise HTTPException(400, "Administrators cannot demote themselves")
    previous = target.role
    target.role = body.role
    audit.record(db, "user_role_changed", user=admin, resource=f"user:{target.email}",
                 severity="medium", details={"from": previous, "to": body.role})
    db.commit()
    db.refresh(target)
    return target


@router.patch("/users/{user_id}/status", response_model=UserOut)
def toggle_active(user_id: int, admin: Annotated[User, RequireAdmin],
                  db: Annotated[Session, Depends(get_db)]):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(404, "User not found")
    if target.id == admin.id:
        raise HTTPException(400, "Administrators cannot disable their own account")
    target.is_active = not target.is_active
    audit.record(db, "user_status_toggled", user=admin, resource=f"user:{target.email}",
                 severity="medium", details={"active": target.is_active})
    db.commit()
    db.refresh(target)
    return target
