from __future__ import annotations

import hashlib
import uuid

import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import get_settings
from app.database import SessionLocal
from app.documents import service
from app.main import app
from app.models import Document, DocumentAccess, User
from app.security.passwords import derive_kek
from app.security.rsa_keys import decrypt_private_key

settings = get_settings()
PASSWORD = "correct-horse-battery"


def unique(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def csrf(client: TestClient, path: str) -> str:
    response = client.get(path)
    assert response.status_code == 200, response.text
    return client.cookies[settings.csrf_cookie]


def register(client: TestClient, username: str) -> None:
    token = csrf(client, "/register")
    response = client.post(
        "/register",
        data={
            "username": username,
            "email": f"{username}@example.edu",
            "password": PASSWORD,
            "confirm_password": PASSWORD,
            "csrf_token": token,
        },
    )
    assert response.status_code == 303, response.text


def upload(client: TestClient, name: str, payload: bytes) -> None:
    token = csrf(client, "/documents")
    response = client.post(
        "/documents/upload",
        data={"csrf_token": token},
        files={"file": (name, payload, "text/plain")},
    )
    assert response.status_code == 303, response.text


def share(client: TestClient, document_id: int, username: str, role: str):
    token = csrf(client, "/documents")
    return client.post(
        f"/documents/{document_id}/share",
        data={"csrf_token": token, "username": username, "role": role},
    )


def replace(client: TestClient, document_id: int, payload: bytes):
    token = csrf(client, "/documents")
    return client.post(
        f"/documents/{document_id}/replace",
        data={"csrf_token": token},
        files={"file": ("new_version.txt", payload, "text/plain")},
    )


def revoke(client: TestClient, document_id: int, user_id: int):
    token = csrf(client, "/documents")
    return client.post(
        f"/documents/{document_id}/revoke",
        data={"csrf_token": token, "user_id": user_id},
    )


def latest_document_for(username: str) -> Document:
    with SessionLocal() as db:
        user = db.execute(select(User).where(User.username == username)).scalar_one()
        document = (
            db.execute(
                select(Document)
                .where(Document.owner_id == user.id)
                .order_by(Document.id.desc())
            )
            .scalars()
            .first()
        )
        assert document is not None
        return document


def test_share_then_viewer_can_download_but_cannot_modify() -> None:
    owner_client = TestClient(app, follow_redirects=False)
    viewer_client = TestClient(app, follow_redirects=False)
    owner = unique("share_owner")
    viewer = unique("share_viewer")
    register(owner_client, owner)
    register(viewer_client, viewer)

    payload = b"shared viewing content"
    upload(owner_client, "view.txt", payload)
    document = latest_document_for(owner)
    assert share(owner_client, document.id, viewer, "viewer").status_code == 303

    listing = viewer_client.get("/documents")
    assert "view.txt" in listing.text
    download = viewer_client.get(f"/documents/{document.id}/download")
    assert download.status_code == 200
    assert download.content == payload

    token = csrf(viewer_client, "/documents")
    denied_share = viewer_client.post(
        f"/documents/{document.id}/share",
        data={"csrf_token": token, "username": owner, "role": "viewer"},
    )
    assert denied_share.status_code == 404
    assert (
        viewer_client.post(
            f"/documents/{document.id}/delete", data={"csrf_token": token}
        ).status_code
        == 404
    )
    denied_replace = viewer_client.post(
        f"/documents/{document.id}/replace",
        data={"csrf_token": token},
        files={"file": ("hack.txt", b"tampered", "text/plain")},
    )
    assert denied_replace.status_code == 404


def test_editor_can_replace_and_keys_are_rewrapped() -> None:
    owner_client = TestClient(app, follow_redirects=False)
    editor_client = TestClient(app, follow_redirects=False)
    owner = unique("edit_owner")
    editor = unique("editor")
    register(owner_client, owner)
    register(editor_client, editor)

    upload(owner_client, "editable.txt", b"first version")
    document = latest_document_for(owner)
    assert share(owner_client, document.id, editor, "editor").status_code == 303

    with SessionLocal() as db:
        rows = db.execute(
            select(DocumentAccess).where(DocumentAccess.document_id == document.id)
        ).scalars().all()
        old_wrapped = {row.user_id: row.wrapped_dek for row in rows}
        assert len(old_wrapped) == 2

    replacement = b"second version written by the editor"
    assert replace(editor_client, document.id, replacement).status_code == 303

    updated = latest_document_for(owner)
    assert updated.plaintext_sha256 == hashlib.sha256(replacement).hexdigest()
    blob = (settings.storage_dir / updated.stored_path).read_bytes()
    assert updated.stored_sha256 == hashlib.sha256(blob).hexdigest()
    assert owner_client.get(f"/documents/{document.id}/download").content == replacement
    assert editor_client.get(f"/documents/{document.id}/download").content == replacement

    with SessionLocal() as db:
        rows = db.execute(
            select(DocumentAccess).where(DocumentAccess.document_id == document.id)
        ).scalars().all()
        assert len(rows) == 2
        for row in rows:
            assert row.wrapped_dek != old_wrapped[row.user_id]


def test_revoke_blocks_user_and_rotates_dek() -> None:
    owner_client = TestClient(app, follow_redirects=False)
    viewer_client = TestClient(app, follow_redirects=False)
    owner = unique("revoke_owner")
    viewer = unique("revoked_viewer")
    register(owner_client, owner)
    register(viewer_client, viewer)

    upload(owner_client, "revoked.txt", b"secret before revocation")
    document = latest_document_for(owner)
    assert share(owner_client, document.id, viewer, "viewer").status_code == 303

    with SessionLocal() as db:
        viewer_user = db.execute(select(User).where(User.username == viewer)).scalar_one()
        viewer_id = viewer_user.id
        old_wrapped = db.execute(
            select(DocumentAccess.wrapped_dek).where(
                DocumentAccess.document_id == document.id,
                DocumentAccess.user_id == viewer_id,
            )
        ).scalar_one()
        old_blob = (settings.storage_dir / document.stored_path).read_bytes()

    assert revoke(owner_client, document.id, viewer_id).status_code == 303
    assert viewer_client.get(f"/documents/{document.id}/download").status_code == 404
    assert "revoked.txt" not in viewer_client.get("/documents").text
    assert owner_client.get(f"/documents/{document.id}/download").status_code == 200

    with SessionLocal() as db:
        assert service.access_for(db, document.id, viewer_id) is None
        updated = db.get(Document, document.id)
        new_blob = (settings.storage_dir / updated.stored_path).read_bytes()
        viewer_user = db.get(User, viewer_id)
        kek = derive_kek(PASSWORD, viewer_user.kek_salt)
        private_key = decrypt_private_key(viewer_user.encrypted_private_key, kek)

    assert new_blob != old_blob
    old_dek = service.unwrap_dek(old_wrapped, private_key)
    with pytest.raises(InvalidTag):
        service.decrypt_document(old_dek, new_blob, service.document_aad(document.id))


def test_share_validation_and_non_owner_cannot_share() -> None:
    owner_client = TestClient(app, follow_redirects=False)
    stranger_client = TestClient(app, follow_redirects=False)
    owner = unique("valid_owner")
    stranger = unique("stranger")
    register(owner_client, owner)
    register(stranger_client, stranger)

    upload(owner_client, "valid.txt", b"validation")
    document = latest_document_for(owner)

    token = csrf(stranger_client, "/documents")
    denied = stranger_client.post(
        f"/documents/{document.id}/share",
        data={"csrf_token": token, "username": owner, "role": "viewer"},
    )
    assert denied.status_code == 404

    no_csrf = owner_client.post(
        f"/documents/{document.id}/share",
        data={"username": "ghost", "role": "viewer"},
    )
    assert no_csrf.status_code == 403

    unknown = share(owner_client, document.id, "ghost_" + uuid.uuid4().hex[:8], "viewer")
    assert unknown.status_code == 404
    assert "Unknown username" in unknown.text

    self_share = share(owner_client, document.id, owner, "viewer")
    assert self_share.status_code == 400
    assert "already have access" in self_share.text

    assert share(owner_client, document.id, stranger, "editor").status_code == 303
    duplicate = share(owner_client, document.id, stranger, "viewer")
    assert duplicate.status_code == 409
    assert "already has access" in duplicate.text

    role_client = TestClient(app, follow_redirects=False)
    other = unique("role_user")
    register(role_client, other)
    invalid_role = share(owner_client, document.id, other, "admin")
    assert invalid_role.status_code == 400
    assert "Invalid role" in invalid_role.text
