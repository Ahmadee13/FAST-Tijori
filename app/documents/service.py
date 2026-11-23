from __future__ import annotations

import hashlib
import os
import re
import uuid
from pathlib import Path
from typing import NoReturn

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, Request
from sqlalchemy import delete, select
from sqlalchemy.orm import Session as DBSession

from app.config import get_settings
from app.models import Document, DocumentAccess, User
from app.security.audit import log_event
from app.security.rsa_keys import decrypt_private_key
from app.security.session import find_session, unwrap_kek

settings = get_settings()

DEK_BYTES = 32
NONCE_BYTES = 12
MAX_UPLOAD_BYTES = 10 * 1024 * 1024


def document_aad(document_id: int) -> bytes:
    return f"sdms-document:{document_id}".encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sanitize_filename(name: str) -> str:
    base = Path(name or "document").name
    base = "".join(char for char in base if char.isprintable())
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return (base or "document")[:255]


def new_dek() -> bytes:
    return os.urandom(DEK_BYTES)


def encrypt_document(dek: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(dek).encrypt(nonce, plaintext, aad)


def decrypt_document(dek: bytes, blob: bytes, aad: bytes) -> bytes:
    return AESGCM(dek).decrypt(
        blob[:NONCE_BYTES], blob[NONCE_BYTES:], aad
    )


def _oaep() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def wrap_dek(dek: bytes, public_key_der: bytes) -> bytes:
    public_key = serialization.load_der_public_key(public_key_der)
    return public_key.encrypt(dek, _oaep())


def unwrap_dek(wrapped_dek: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.decrypt(wrapped_dek, _oaep())


def access_for(
    db: DBSession, document_id: int, user_id: int
) -> DocumentAccess | None:
    return db.execute(
        select(DocumentAccess).where(
            DocumentAccess.document_id == document_id,
            DocumentAccess.user_id == user_id,
        )
    ).scalar_one_or_none()


def _deny(db: DBSession, actor: User, document_id: int, reason: str) -> NoReturn:
    log_event(
        db,
        "access_denied",
        actor=actor,
        document_id=document_id,
        details=reason,
        commit=True,
    )
    raise HTTPException(status_code=404, detail="Not found")


def _integrity_failure(db: DBSession, actor: User, document_id: int) -> NoReturn:
    log_event(
        db,
        "integrity_failure",
        actor=actor,
        document_id=document_id,
        commit=True,
    )
    raise HTTPException(status_code=500, detail="Integrity check failed")


def require_access(
    db: DBSession,
    document_id: int,
    actor: User,
    owner_only: bool = False,
    allowed_roles: tuple[str, ...] | None = None,
) -> tuple[Document, DocumentAccess]:
    access = access_for(db, document_id, actor.id)
    if access is None:
        _deny(db, actor, document_id, "missing access")
    if owner_only and access.role != "owner":
        _deny(db, actor, document_id, "insufficient role")
    if allowed_roles is not None and access.role not in allowed_roles:
        _deny(db, actor, document_id, "insufficient role")
    document = db.get(Document, document_id)
    if document is None:
        _deny(db, actor, document_id, "missing document")
    return document, access


def _private_key_for_request(request: Request, db: DBSession, user: User):
    session_row = find_session(db, request.cookies.get(settings.session_cookie))
    if session_row is None:
        raise HTTPException(status_code=404, detail="Not found")
    kek = unwrap_kek(session_row.wrapped_kek)
    return decrypt_private_key(user.encrypted_private_key, kek)


def create_document(db: DBSession, user: User, filename: str, plaintext: bytes) -> Document:
    if len(plaintext) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File is too large")

    dek = new_dek()
    stored_name = f"{uuid.uuid4().hex}.bin"
    document = Document(
        owner_id=user.id,
        filename=sanitize_filename(filename),
        stored_path=stored_name,
        plaintext_sha256=sha256_hex(plaintext),
        stored_sha256="",
        size=len(plaintext),
    )
    db.add(document)
    db.flush()

    blob = encrypt_document(dek, plaintext, document_aad(document.id))
    document.stored_sha256 = sha256_hex(blob)
    db.add(
        DocumentAccess(
            document_id=document.id,
            user_id=user.id,
            role="owner",
            wrapped_dek=wrap_dek(dek, user.rsa_public_key),
        )
    )

    settings.storage_dir.mkdir(parents=True, exist_ok=True)
    path = settings.storage_dir / stored_name
    try:
        path.write_bytes(blob)
        log_event(db, "upload", actor=user, document_id=document.id, commit=False)
        db.commit()
    except Exception as exc:
        db.rollback()
        path.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail="Upload failed") from exc
    return document


def load_plaintext(
    request: Request,
    db: DBSession,
    user: User,
    document: Document,
    access: DocumentAccess,
) -> bytes:
    path = settings.storage_dir / document.stored_path
    try:
        blob = path.read_bytes()
    except OSError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc

    if sha256_hex(blob) != document.stored_sha256:
        _integrity_failure(db, user, document.id)

    try:
        private_key = _private_key_for_request(request, db, user)
        dek = unwrap_dek(access.wrapped_dek, private_key)
        plaintext = decrypt_document(dek, blob, document_aad(document.id))
    except (InvalidTag, ValueError, TypeError):
        _integrity_failure(db, user, document.id)

    if sha256_hex(plaintext) != document.plaintext_sha256:
        _integrity_failure(db, user, document.id)
    return plaintext


def dek_for_user(
    request: Request,
    db: DBSession,
    user: User,
    document: Document,
    access: DocumentAccess,
) -> bytes:
    try:
        private_key = _private_key_for_request(request, db, user)
        return unwrap_dek(access.wrapped_dek, private_key)
    except (InvalidTag, ValueError, TypeError):
        _integrity_failure(db, user, document.id)


def _rotate_dek(
    db: DBSession,
    document: Document,
    plaintext: bytes,
    access_rows: list[DocumentAccess],
    audit_actor: User | None = None,
    audit_event: str | None = None,
    audit_details: str | None = None,
) -> None:
    path = settings.storage_dir / document.stored_path
    try:
        old_blob = path.read_bytes()
    except OSError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc

    rotated_dek = new_dek()
    new_blob = encrypt_document(rotated_dek, plaintext, document_aad(document.id))
    user_ids = [row.user_id for row in access_rows]
    users = {
        user.id: user
        for user in db.execute(select(User).where(User.id.in_(user_ids))).scalars().all()
    }

    try:
        for row in access_rows:
            target = users.get(row.user_id)
            if target is None:
                raise HTTPException(status_code=500, detail="Cannot rotate keys")
            row.wrapped_dek = wrap_dek(rotated_dek, target.rsa_public_key)
        document.stored_sha256 = sha256_hex(new_blob)
        document.plaintext_sha256 = sha256_hex(plaintext)
        document.size = len(plaintext)
        path.write_bytes(new_blob)
        if audit_event is not None and audit_actor is not None:
            log_event(
                db,
                audit_event,
                actor=audit_actor,
                document_id=document.id,
                details=audit_details,
                commit=False,
            )
        db.commit()
    except Exception as exc:
        db.rollback()
        path.write_bytes(old_blob)
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=500, detail="Update failed") from exc


def replace_document(
    request: Request,
    db: DBSession,
    user: User,
    document: Document,
    plaintext: bytes,
) -> None:
    if len(plaintext) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File is too large")
    access_rows = (
        db.execute(select(DocumentAccess).where(DocumentAccess.document_id == document.id))
        .scalars()
        .all()
    )
    _rotate_dek(
        db,
        document,
        plaintext,
        access_rows,
        audit_actor=user,
        audit_event="replace",
    )


def revoke_access(
    request: Request,
    db: DBSession,
    owner: User,
    document: Document,
    target_user_id: int,
) -> None:
    if target_user_id == owner.id:
        _deny(db, owner, document.id, "missing access")

    target = access_for(db, document.id, target_user_id)
    if target is None:
        _deny(db, owner, document.id, "missing access")
    if target.role == "owner":
        _deny(db, owner, document.id, "insufficient role")

    owner_access = access_for(db, document.id, owner.id)
    if owner_access is None or owner_access.role != "owner":
        _deny(db, owner, document.id, "insufficient role")

    target_user = db.get(User, target_user_id)
    if target_user is None:
        _deny(db, owner, document.id, "missing access")

    dek = dek_for_user(request, db, owner, document, owner_access)
    path = settings.storage_dir / document.stored_path
    try:
        blob = path.read_bytes()
        plaintext = decrypt_document(dek, blob, document_aad(document.id))
    except (InvalidTag, ValueError, TypeError, OSError):
        _integrity_failure(db, owner, document.id)
    if sha256_hex(plaintext) != document.plaintext_sha256:
        _integrity_failure(db, owner, document.id)

    db.delete(target)
    db.flush()
    remaining = (
        db.execute(select(DocumentAccess).where(DocumentAccess.document_id == document.id))
        .scalars()
        .all()
    )
    _rotate_dek(
        db,
        document,
        plaintext,
        remaining,
        audit_actor=owner,
        audit_event="revoke",
        audit_details=f"target={target_user.username};role={target.role}",
    )


def remove_document(db: DBSession, document: Document, actor: User) -> None:
    path = settings.storage_dir / document.stored_path
    db.execute(delete(DocumentAccess).where(DocumentAccess.document_id == document.id))
    db.delete(document)
    log_event(db, "delete", actor=actor, document_id=document.id, commit=False)
    db.commit()
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
