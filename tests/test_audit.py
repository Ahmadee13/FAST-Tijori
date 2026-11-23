from __future__ import annotations

import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import get_settings
from app.database import SessionLocal
from app.main import app
from app.models import AuditLog, Document, Session as SessionRow, User
from app.security.audit import verify_chain
from scripts.create_admin import promote
from scripts.verify_audit import main as verify_audit_main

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


def share(client: TestClient, document_id: int, username: str, role: str) -> None:
    token = csrf(client, "/documents")
    response = client.post(
        f"/documents/{document_id}/share",
        data={"csrf_token": token, "username": username, "role": role},
    )
    assert response.status_code == 303, response.text


def replace(client: TestClient, document_id: int, payload: bytes) -> None:
    token = csrf(client, "/documents")
    response = client.post(
        f"/documents/{document_id}/replace",
        data={"csrf_token": token},
        files={"file": ("replacement.txt", payload, "text/plain")},
    )
    assert response.status_code == 303, response.text


def revoke(client: TestClient, document_id: int, user_id: int) -> None:
    token = csrf(client, "/documents")
    response = client.post(
        f"/documents/{document_id}/revoke",
        data={"csrf_token": token, "user_id": user_id},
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


def user_id_for(username: str) -> int:
    with SessionLocal() as db:
        return db.execute(select(User.id).where(User.username == username)).scalar_one()


def rows_for_document(document_id: int) -> list[AuditLog]:
    with SessionLocal() as db:
        return list(
            db.execute(
                select(AuditLog)
                .where(AuditLog.document_id == document_id)
                .order_by(AuditLog.id)
            )
            .scalars()
            .all()
        )


def chain_status() -> tuple[bool, int | None, str]:
    with SessionLocal() as db:
        return verify_chain(db)


def audit_snapshot(row: AuditLog) -> dict:
    return {
        "id": row.id,
        "timestamp": row.timestamp,
        "event_type": row.event_type,
        "actor_id": row.actor_id,
        "actor_username": row.actor_username,
        "document_id": row.document_id,
        "details": row.details,
        "prev_hash": row.prev_hash,
        "entry_hash": row.entry_hash,
    }


def restore_entry(data: dict) -> None:
    with SessionLocal() as db:
        row = db.get(AuditLog, data["id"])
        if row is None:
            db.add(AuditLog(**data))
        else:
            for key, value in data.items():
                setattr(row, key, value)
        db.commit()


def audit_text(rows: list[AuditLog]) -> str:
    return "\n".join(
        "|".join(
            str(value)
            for value in (
                row.id,
                row.timestamp,
                row.event_type,
                row.actor_id,
                row.actor_username,
                row.document_id,
                row.details,
                row.prev_hash,
                row.entry_hash,
            )
        )
        for row in rows
    )


def test_auth_events_recorded_without_secrets() -> None:
    client = TestClient(app, follow_redirects=False)
    username = unique("audit_auth")
    register(client, username)

    registration_csrf = client.cookies[settings.csrf_cookie]
    registration_session = client.cookies[settings.session_cookie]
    with SessionLocal() as db:
        user = db.execute(select(User).where(User.username == username)).scalar_one()
        user_id = user.id
        password_hash = user.password_hash
        token_hash = db.execute(
            select(SessionRow.token_hash).where(SessionRow.user_id == user_id)
        ).scalar_one()

    logout_token = csrf(client, "/")
    assert client.post("/logout", data={"csrf_token": logout_token}).status_code == 303

    login_csrf = csrf(client, "/login")
    bad_password = "wrong-" + PASSWORD
    bad = client.post(
        "/login",
        data={"username": username, "password": bad_password, "csrf_token": login_csrf},
    )
    assert bad.status_code == 401
    good = client.post(
        "/login",
        data={"username": username, "password": PASSWORD, "csrf_token": login_csrf},
    )
    assert good.status_code == 303
    login_session = client.cookies[settings.session_cookie]

    with SessionLocal() as db:
        rows = (
            db.execute(
                select(AuditLog).where(AuditLog.actor_id == user_id).order_by(AuditLog.id)
            )
            .scalars()
            .all()
        )
    events = {row.event_type for row in rows}
    assert {"register", "logout", "login_failure", "login_success"} <= events

    text = audit_text(list(rows))
    for secret in (
        PASSWORD,
        bad_password,
        password_hash,
        token_hash,
        registration_csrf,
        registration_session,
        login_csrf,
        login_session,
    ):
        assert secret not in text


def test_document_events_recorded_without_content() -> None:
    owner_client = TestClient(app, follow_redirects=False)
    viewer_client = TestClient(app, follow_redirects=False)
    stranger_client = TestClient(app, follow_redirects=False)
    owner = unique("audit_owner")
    viewer = unique("audit_viewer")
    stranger = unique("audit_stranger")
    register(owner_client, owner)
    register(viewer_client, viewer)
    register(stranger_client, stranger)

    payload = b"audit secret payload"
    replacement = b"audit replacement content"
    upload(owner_client, "audit.txt", payload)
    document = latest_document_for(owner)

    download = owner_client.get(f"/documents/{document.id}/download")
    assert download.status_code == 200
    assert download.content == payload

    share(owner_client, document.id, viewer, "viewer")
    assert viewer_client.get(f"/documents/{document.id}/download").content == payload
    assert stranger_client.get(f"/documents/{document.id}/download").status_code == 404

    revoke(owner_client, document.id, user_id_for(viewer))
    assert viewer_client.get(f"/documents/{document.id}/download").status_code == 404

    replace(owner_client, document.id, replacement)
    delete_token = csrf(owner_client, "/documents")
    deleted = owner_client.post(
        f"/documents/{document.id}/delete", data={"csrf_token": delete_token}
    )
    assert deleted.status_code == 303

    rows = rows_for_document(document.id)
    events = {row.event_type for row in rows}
    assert {
        "upload",
        "download",
        "share",
        "revoke",
        "replace",
        "delete",
        "access_denied",
    } <= events
    assert any(
        row.event_type == "access_denied" and row.actor_username == stranger
        for row in rows
    )

    text = audit_text(rows)
    assert payload.decode() not in text
    assert replacement.decode() not in text
    assert chain_status()[0]


def test_integrity_failure_is_logged() -> None:
    client = TestClient(app, follow_redirects=False)
    username = unique("audit_integrity")
    register(client, username)
    upload(client, "integrity.txt", b"integrity audit payload")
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

    rows = rows_for_document(document.id)
    assert any(
        row.event_type == "integrity_failure" and row.actor_username == username
        for row in rows
    )
    assert chain_status()[0]


def test_tampered_details_break_chain_and_script_exits_nonzero() -> None:
    assert verify_audit_main() == 0
    with SessionLocal() as db:
        row = db.execute(
            select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
        ).scalar_one()
        original = audit_snapshot(row)

    try:
        with SessionLocal() as db:
            target = db.get(AuditLog, original["id"])
            target.details = (target.details or "") + "tampered"
            db.commit()

        ok, broken_id, reason = chain_status()
        assert not ok
        assert broken_id == original["id"]
        assert reason == "entry_hash mismatch"
        assert verify_audit_main() == 1
    finally:
        restore_entry(original)

    assert chain_status()[0]


def test_deleted_middle_entry_breaks_chain() -> None:
    with SessionLocal() as db:
        rows = (
            db.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all()
        )
    assert len(rows) >= 3
    target = rows[1]
    original = audit_snapshot(target)
    successor_id = rows[2].id

    try:
        with SessionLocal() as db:
            db.delete(db.get(AuditLog, original["id"]))
            db.commit()

        ok, broken_id, reason = chain_status()
        assert not ok
        assert broken_id == successor_id
        assert reason == "prev_hash mismatch"
    finally:
        restore_entry(original)

    assert chain_status()[0]


def test_admin_audit_page_metadata_only_and_requires_admin() -> None:
    admin_client = TestClient(app, follow_redirects=False)
    user_client = TestClient(app, follow_redirects=False)
    admin = unique("audit_admin")
    user = unique("audit_user")
    register(admin_client, admin)
    register(user_client, user)

    payload = b"admin must never read this document"
    upload(user_client, "admin_secret.txt", payload)
    document = latest_document_for(user)

    assert admin_client.get("/admin/audit").status_code == 404
    assert user_client.get("/admin/audit").status_code == 404
    assert promote("missing_" + uuid.uuid4().hex[:8]) is False
    assert promote(admin) is True

    page = admin_client.get("/admin/audit")
    assert page.status_code == 200
    assert "Audit log" in page.text
    assert "Chain verified" in page.text
    assert payload.decode() not in page.text
    assert "admin_secret.txt" not in page.text

    denied = admin_client.get(f"/documents/{document.id}/download")
    assert denied.status_code == 404
