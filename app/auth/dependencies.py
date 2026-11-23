from __future__ import annotations

from hmac import compare_digest

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.config import get_settings
from app.database import SessionLocal, get_db
from app.models import Session as SessionRow
from app.models import User
from app.security.session import find_session, hash_token, utcnow

settings = get_settings()
SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}


def get_current_user(request: Request, db: DBSession = Depends(get_db)) -> User:
    session_row = find_session(db, request.cookies.get(settings.session_cookie))
    if session_row is None:
        raise HTTPException(status_code=401, detail="Please log in")
    user = db.get(User, session_row.user_id)
    if user is None:
        raise HTTPException(status_code=401, detail="Please log in")
    return user


def current_user_or_none(request: Request, db: DBSession) -> User | None:
    session_row = find_session(db, request.cookies.get(settings.session_cookie))
    if session_row is None:
        return None
    return db.get(User, session_row.user_id)


async def csrf_check(request: Request) -> None:
    if request.method in SAFE_METHODS:
        return

    cookie_token = request.cookies.get(settings.csrf_cookie)
    if not cookie_token:
        raise HTTPException(status_code=403, detail="CSRF token missing")

    content_type = request.headers.get("content-type", "")
    if content_type.startswith("application/x-www-form-urlencoded") or content_type.startswith(
        "multipart/form-data"
    ):
        submitted = (await request.form()).get("csrf_token")
    else:
        submitted = request.headers.get("X-CSRF-Token")

    if not isinstance(submitted, str) or not compare_digest(submitted, cookie_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")

    session_token = request.cookies.get(settings.session_cookie)
    if session_token:
        with SessionLocal() as db:
            session_row = db.execute(
                select(SessionRow).where(
                    SessionRow.token_hash == hash_token(session_token),
                    SessionRow.expires_at > utcnow(),
                )
            ).scalar_one_or_none()
            if session_row is not None and not compare_digest(
                submitted, session_row.csrf_token
            ):
                raise HTTPException(status_code=403, detail="CSRF check failed")
