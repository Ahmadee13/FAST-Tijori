from __future__ import annotations

import hashlib
import threading
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.models import AuditLog, User
from app.security.session import utcnow

GENESIS_HASH = "0" * 64

EVENT_TYPES = {
    "login_success",
    "login_failure",
    "logout",
    "register",
    "upload",
    "download",
    "replace",
    "share",
    "revoke",
    "delete",
    "access_denied",
    "integrity_failure",
}

_APPEND_LOCK = threading.Lock()


def _text(value: object) -> str:
    return "" if value is None else str(value)


def canonical_string(
    entry_id: int,
    timestamp: datetime,
    event_type: str,
    actor_id: int | None,
    actor_username: str | None,
    document_id: int | None,
    details: str | None,
) -> str:
    return "|".join(
        [
            str(entry_id),
            timestamp.isoformat(sep=" ", timespec="microseconds"),
            event_type,
            _text(actor_id),
            _text(actor_username),
            _text(document_id),
            _text(details),
        ]
    )


def entry_hash_for(
    prev_hash: str,
    entry_id: int,
    timestamp: datetime,
    event_type: str,
    actor_id: int | None,
    actor_username: str | None,
    document_id: int | None,
    details: str | None,
) -> str:
    payload = prev_hash + "|" + canonical_string(
        entry_id,
        timestamp,
        event_type,
        actor_id,
        actor_username,
        document_id,
        details,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def hash_for_row(row: AuditLog) -> str:
    return entry_hash_for(
        row.prev_hash,
        row.id,
        row.timestamp,
        row.event_type,
        row.actor_id,
        row.actor_username,
        row.document_id,
        row.details,
    )


def log_event(
    db: DBSession,
    event_type: str,
    actor: User | None = None,
    document_id: int | None = None,
    details: str | None = None,
    actor_username: str | None = None,
    commit: bool = False,
) -> AuditLog:
    if event_type not in EVENT_TYPES:
        raise ValueError(f"unknown audit event type: {event_type}")

    with _APPEND_LOCK:
        last = db.execute(
            select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
        ).scalar_one_or_none()
        prev_hash = last.entry_hash if last is not None else GENESIS_HASH

        if actor is not None:
            actor_id = actor.id
            actor_username = actor.username
        else:
            actor_id = None
        if actor_username is not None:
            actor_username = actor_username[:64]

        row = AuditLog(
            timestamp=utcnow(),
            event_type=event_type,
            actor_id=actor_id,
            actor_username=actor_username,
            document_id=document_id,
            details=details,
            prev_hash=prev_hash,
            entry_hash="",
        )
        db.add(row)
        db.flush()
        row.entry_hash = hash_for_row(row)
        db.flush()
        if commit:
            db.commit()
        return row


def verify_chain(db: DBSession) -> tuple[bool, int | None, str]:
    rows = db.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all()
    previous = GENESIS_HASH
    for row in rows:
        if row.prev_hash != previous:
            return False, row.id, "prev_hash mismatch"
        if row.entry_hash != hash_for_row(row):
            return False, row.id, "entry_hash mismatch"
        previous = row.entry_hash
    return True, None, "ok"
