from __future__ import annotations

import hashlib
import os
import secrets
from base64 import urlsafe_b64decode
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.config import get_settings
from app.models import Session as SessionRow
from app.models import User

SESSION_KEK_AAD = b"sdms-session-kek"
_NONCE_BYTES = 12

settings = get_settings()


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


def _server_key() -> bytes:
    return urlsafe_b64decode(settings.session_key.encode("ascii"))


def wrap_kek(kek: bytes) -> bytes:
    nonce = os.urandom(_NONCE_BYTES)
    return nonce + AESGCM(_server_key()).encrypt(nonce, kek, SESSION_KEK_AAD)


def unwrap_kek(blob: bytes) -> bytes:
    return AESGCM(_server_key()).decrypt(
        blob[:_NONCE_BYTES], blob[_NONCE_BYTES:], SESSION_KEK_AAD
    )


def create_session(db: DBSession, user: User, kek: bytes) -> tuple[str, str]:
    token = new_token()
    csrf_token = new_token()
    row = SessionRow(
        token_hash=hash_token(token),
        user_id=user.id,
        wrapped_kek=wrap_kek(kek),
        csrf_token=csrf_token,
        expires_at=utcnow() + timedelta(minutes=settings.session_ttl_minutes),
    )
    db.add(row)
    db.commit()
    return token, csrf_token


def find_session(db: DBSession, token: str | None) -> SessionRow | None:
    if not token:
        return None
    return db.execute(
        select(SessionRow).where(
            SessionRow.token_hash == hash_token(token),
            SessionRow.expires_at > utcnow(),
        )
    ).scalar_one_or_none()


def delete_session(db: DBSession, token: str | None) -> None:
    row = find_session(db, token)
    if row is not None:
        db.delete(row)
        db.commit()
