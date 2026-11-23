from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DBSession

from app.auth.dependencies import current_user_or_none
from app.database import get_db
from app.models import AuditLog
from app.security.audit import verify_chain
from app.web import render

router = APIRouter(prefix="/admin")


@router.get("/audit")
def audit_page(request: Request, db: DBSession = Depends(get_db)) -> Response:
    user = current_user_or_none(request, db)
    if user is None or user.global_role != "admin":
        raise HTTPException(status_code=404, detail="Not found")

    total = db.execute(select(func.count()).select_from(AuditLog)).scalar_one()
    rows = db.execute(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(200)
    ).scalars().all()
    ok, broken_id, reason = verify_chain(db)

    entries = [
        {
            "id": row.id,
            "timestamp": row.timestamp.isoformat(sep=" ", timespec="microseconds"),
            "event_type": row.event_type,
            "actor": row.actor_username
            or (str(row.actor_id) if row.actor_id is not None else "system"),
            "document_id": row.document_id,
            "details": row.details or "",
            "prev_hash": row.prev_hash,
            "entry_hash": row.entry_hash,
        }
        for row in rows
    ]

    return render(
        request,
        "admin_audit.html",
        {
            "user": user,
            "entries": entries,
            "total": total,
            "chain_ok": ok,
            "broken_id": broken_id,
            "chain_reason": reason,
        },
    )
