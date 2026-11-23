from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.auth.dependencies import current_user_or_none
from app.database import get_db
from app.documents import service
from app.models import Document, DocumentAccess, User
from app.security.audit import log_event
from app.web import render

router = APIRouter(prefix="/documents")


def _require_user(request: Request, db: DBSession) -> User:
    user = current_user_or_none(request, db)
    if user is None:
        raise HTTPException(status_code=404, detail="Not found")
    return user


def _documents_view(
    request: Request,
    db: DBSession,
    user: User,
    message: str | None = None,
    is_error: bool = False,
    status_code: int = 200,
) -> Response:
    rows = db.execute(
        select(Document, DocumentAccess.role)
        .join(DocumentAccess, DocumentAccess.document_id == Document.id)
        .where(DocumentAccess.user_id == user.id)
        .order_by(Document.created_at.desc(), Document.id.desc())
    ).all()

    documents = []
    for document, role in rows:
        shared_rows = db.execute(
            select(User.username, DocumentAccess.user_id, DocumentAccess.role)
            .join(User, User.id == DocumentAccess.user_id)
            .where(DocumentAccess.document_id == document.id)
            .order_by(DocumentAccess.role, User.username)
        ).all()
        documents.append(
            {
                "id": document.id,
                "filename": document.filename,
                "size": document.size,
                "role": role,
                "shared_with": [
                    {"user_id": user_id, "username": username, "role": shared_role}
                    for username, user_id, shared_role in shared_rows
                ],
            }
        )

    return render(
        request,
        "documents.html",
        {
            "user": user,
            "documents": documents,
            "message": message,
            "is_error": is_error,
        },
        status_code=status_code,
    )


@router.get("")
def list_documents(request: Request, db: DBSession = Depends(get_db)) -> Response:
    user = current_user_or_none(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=303)
    return _documents_view(request, db, user)


@router.post("/upload")
def upload_document(
    request: Request,
    csrf_token: str = Form(...),
    file: UploadFile = File(...),
    db: DBSession = Depends(get_db),
) -> Response:
    user = _require_user(request, db)
    plaintext = file.file.read(service.MAX_UPLOAD_BYTES + 1)
    service.create_document(db, user, file.filename or "document", plaintext)
    return RedirectResponse(url="/documents", status_code=303)


@router.get("/{document_id}/download")
def download_document(
    document_id: int,
    request: Request,
    db: DBSession = Depends(get_db),
) -> Response:
    user = _require_user(request, db)
    document, access = service.require_access(db, document_id, user)
    plaintext = service.load_plaintext(request, db, user, document, access)
    log_event(db, "download", actor=user, document_id=document.id, commit=True)
    return Response(
        content=plaintext,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{document.filename}"'},
    )


@router.post("/{document_id}/delete")
def delete_document(
    document_id: int,
    request: Request,
    csrf_token: str = Form(...),
    db: DBSession = Depends(get_db),
) -> Response:
    user = _require_user(request, db)
    document, _ = service.require_access(db, document_id, user, owner_only=True)
    service.remove_document(db, document, user)
    return RedirectResponse(url="/documents", status_code=303)


@router.post("/{document_id}/share")
def share_document(
    document_id: int,
    request: Request,
    username: str = Form(...),
    role: str = Form(...),
    csrf_token: str = Form(...),
    db: DBSession = Depends(get_db),
) -> Response:
    user = _require_user(request, db)
    document, owner_access = service.require_access(
        db, document_id, user, owner_only=True
    )

    if role not in ("editor", "viewer"):
        return _documents_view(
            request, db, user, "Invalid role.", True, status_code=400
        )

    target = db.execute(
        select(User).where(User.username == username.strip())
    ).scalar_one_or_none()
    if target is None:
        return _documents_view(
            request, db, user, "Unknown username.", True, status_code=404
        )
    if target.id == user.id:
        return _documents_view(
            request,
            db,
            user,
            "You already have access to this document.",
            True,
            status_code=400,
        )
    if service.access_for(db, document_id, target.id) is not None:
        return _documents_view(
            request,
            db,
            user,
            "That user already has access to this document.",
            True,
            status_code=409,
        )

    dek = service.dek_for_user(request, db, user, document, owner_access)
    db.add(
        DocumentAccess(
            document_id=document_id,
            user_id=target.id,
            role=role,
            wrapped_dek=service.wrap_dek(dek, target.rsa_public_key),
        )
    )
    log_event(
        db,
        "share",
        actor=user,
        document_id=document.id,
        details=f"target={target.username};role={role}",
        commit=False,
    )
    db.commit()
    return RedirectResponse(url="/documents", status_code=303)


@router.post("/{document_id}/replace")
def replace_document(
    document_id: int,
    request: Request,
    csrf_token: str = Form(...),
    file: UploadFile = File(...),
    db: DBSession = Depends(get_db),
) -> Response:
    user = _require_user(request, db)
    document, _ = service.require_access(
        db, document_id, user, allowed_roles=("owner", "editor")
    )

    plaintext = file.file.read(service.MAX_UPLOAD_BYTES + 1)
    service.replace_document(request, db, user, document, plaintext)
    return RedirectResponse(url="/documents", status_code=303)


@router.post("/{document_id}/revoke")
def revoke_document_access(
    document_id: int,
    request: Request,
    user_id: int = Form(...),
    csrf_token: str = Form(...),
    db: DBSession = Depends(get_db),
) -> Response:
    user = _require_user(request, db)
    document, _ = service.require_access(db, document_id, user, owner_only=True)
    service.revoke_access(request, db, user, document, user_id)
    return RedirectResponse(url="/documents", status_code=303)
