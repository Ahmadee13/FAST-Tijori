from __future__ import annotations

import hashlib
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import get_settings
from app.database import SessionLocal
from app.main import app
from app.models import Document, DocumentAccess, User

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


def test_upload_download_roundtrip() -> None:
    client = TestClient(app, follow_redirects=False)
    username = unique("owner")
    register(client, username)

    payload = b"confidential notes\nsecond line\n" * 4
    upload(client, "notes.txt", payload)

    assert "notes.txt" in client.get("/documents").text
    document = latest_document_for(username)

    with SessionLocal() as db:
        access = db.execute(
            select(DocumentAccess).where(DocumentAccess.document_id == document.id)
        ).scalar_one()
        assert access.user_id == document.owner_id
        assert access.role == "owner"
        assert len(access.wrapped_dek) > 100
        assert document.plaintext_sha256 == hashlib.sha256(payload).hexdigest()
        stored = (settings.storage_dir / document.stored_path).read_bytes()
        assert document.stored_sha256 == hashlib.sha256(stored).hexdigest()
        assert payload not in stored

    download = client.get(f"/documents/{document.id}/download")
    assert download.status_code == 200
    assert download.content == payload
    assert "notes.txt" in download.headers["content-disposition"]


def test_other_user_cannot_access_document() -> None:
    client = TestClient(app, follow_redirects=False)
    owner = unique("private_owner")
    register(client, owner)
    upload(client, "private.txt", b"only for the owner")
    document = latest_document_for(owner)

    register(client, unique("intruder"))
    listing = client.get("/documents")
    assert listing.status_code == 200
    assert "private.txt" not in listing.text
    assert client.get(f"/documents/{document.id}/download").status_code == 404

    token = csrf(client, "/documents")
    denied = client.post(
        f"/documents/{document.id}/delete", data={"csrf_token": token}
    )
    assert denied.status_code == 404
    with SessionLocal() as db:
        assert db.get(Document, document.id) is not None


def test_modified_stored_file_is_detected() -> None:
    client = TestClient(app, follow_redirects=False)
    username = unique("tamper")
    register(client, username)
    upload(client, "check.txt", b"integrity matters")
    document = latest_document_for(username)

    path = settings.storage_dir / document.stored_path
    original = path.read_bytes()
    changed = bytearray(original)
    changed[12] ^= 0xFF
    try:
        path.write_bytes(changed)
        response = client.get(f"/documents/{document.id}/download")
        assert response.status_code == 500
        assert "Integrity check failed" in response.text
    finally:
        path.write_bytes(original)


def test_csrf_required_on_document_posts() -> None:
    client = TestClient(app, follow_redirects=False)
    username = unique("csrfdoc")
    register(client, username)

    no_token_upload = client.post(
        "/documents/upload",
        files={"file": ("x.txt", b"data", "text/plain")},
    )
    assert no_token_upload.status_code == 403

    upload(client, "allowed.txt", b"data")
    document = latest_document_for(username)

    no_token_delete = client.post(f"/documents/{document.id}/delete")
    assert no_token_delete.status_code == 403
    with SessionLocal() as db:
        assert db.get(Document, document.id) is not None
