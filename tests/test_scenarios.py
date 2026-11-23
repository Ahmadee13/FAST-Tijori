from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.config import get_settings
from app.database import SessionLocal
from app.documents import service
from app.main import app
from app.models import AuditLog, Document, DocumentAccess, User
from app.security.audit import verify_chain
from app.security.passwords import derive_kek
from app.security.rsa_keys import decrypt_private_key

settings = get_settings()
PASSWORD = "correct-horse-battery"

BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = BASE_DIR / "evidence"
EVIDENCE_PATH = EVIDENCE_DIR / "scenario_results.md"
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
EVIDENCE_PATH.write_text("# Security Scenario Results\n\n", encoding="utf-8")


def unique(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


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


def user_id_for(username: str) -> int:
    with SessionLocal() as db:
        return db.execute(select(User.id).where(User.username == username)).scalar_one()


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


def record(scenario: str, steps: list[str], expected: str, actual: str) -> None:
    step_lines = "\n".join(f"- {step}" for step in steps)
    block = (
        f"## {scenario}\n\n"
        f"**Steps taken**\n{step_lines}\n\n"
        f"**Expected result**\n{expected}\n\n"
        f"**Actual result**\n{actual}\n\n"
    )
    with EVIDENCE_PATH.open("a", encoding="utf-8") as handle:
        handle.write(block)


def test_s1() -> None:
    a_client = TestClient(app, follow_redirects=False)
    b_client = TestClient(app, follow_redirects=False)
    owner = unique("s1_owner")
    other = unique("s1_other")
    register(a_client, owner)
    register(b_client, other)

    upload(a_client, "s1_private.txt", b"S1-CONFIDENTIAL-MARKER")
    document = latest_document_for(owner)
    response = b_client.get(f"/documents/{document.id}/download")

    record(
        "S1 - Unauthorized document access",
        [
            f"Registered controlled accounts {owner} (A) and {other} (B).",
            f"A uploaded a private document (id {document.id}).",
            "B requested the document download endpoint directly with A's id.",
        ],
        "B receives HTTP 404 and no document content.",
        f"HTTP {response.status_code}; generic 404 body: {'Not found' in response.text}.",
    )

    assert response.status_code == 404
    assert "Not found" in response.text
    assert b"S1-CONFIDENTIAL-MARKER" not in response.content


def test_s2() -> None:
    a_client = TestClient(app, follow_redirects=False)
    b_client = TestClient(app, follow_redirects=False)
    owner = unique("s2_owner")
    other = unique("s2_other")
    register(a_client, owner)
    register(b_client, other)

    upload(a_client, "s2_a.txt", b"S2-A-CONTENT")
    upload(b_client, "s2_b.txt", b"S2-B-CONTENT")
    a_document = latest_document_for(owner)
    b_document = latest_document_for(other)
    b_id = user_id_for(other)
    token = csrf(b_client, "/documents")

    download = b_client.get(f"/documents/{a_document.id}/download")
    delete = b_client.post(
        f"/documents/{a_document.id}/delete", data={"csrf_token": token}
    )
    share = b_client.post(
        f"/documents/{a_document.id}/share",
        data={"csrf_token": token, "username": owner, "role": "viewer"},
    )
    replace = b_client.post(
        f"/documents/{a_document.id}/replace",
        data={"csrf_token": token},
        files={"file": ("hijack.txt", b"S2-HIJACK", "text/plain")},
    )
    revoke = b_client.post(
        f"/documents/{a_document.id}/revoke",
        data={"csrf_token": token, "user_id": b_id},
    )
    statuses = {
        "download": download.status_code,
        "delete": delete.status_code,
        "share": share.status_code,
        "replace": replace.status_code,
        "revoke": revoke.status_code,
    }

    record(
        "S2 - Identifier manipulation",
        [
            f"B owned document id {b_document.id}; A owned document id {a_document.id}.",
            "B substituted A's id in download, delete, share, replace and revoke requests.",
            "All POST requests carried B's valid CSRF token.",
        ],
        "Every substituted-id request is refused with HTTP 404.",
        "Statuses: " + ", ".join(f"{name}={code}" for name, code in statuses.items()) + ".",
    )

    assert all(code == 404 for code in statuses.values())


def test_s3() -> None:
    client = TestClient(app, follow_redirects=False)
    username = unique("s3_owner")
    register(client, username)
    filename = "S3_Project_Budget_2026.txt"
    payload = b"S3-PLAINTEXT-MARKER-DO-NOT-APPEAR"
    upload(client, filename, payload)
    document = latest_document_for(username)

    with SessionLocal() as db:
        row = db.get(Document, document.id)
        stored_filename = row.filename
    blob = (settings.storage_dir / document.stored_path).read_bytes()
    filename_markers = [
        stored_filename.encode("utf-8"),
        Path(stored_filename).stem.encode("utf-8"),
    ]
    plaintext_absent = payload not in blob
    filename_absent = all(marker not in blob for marker in filename_markers)

    record(
        "S3 - Storage exposure",
        [
            f"Uploaded a file named {stored_filename} with a controlled plaintext marker.",
            "Read the stored .bin blob and the documents table row directly.",
            "Searched the raw blob for the plaintext and filename-derived markers.",
        ],
        "The blob contains neither the plaintext marker nor filename-derived content.",
        (
            f"Blob length={len(blob)}; plaintext absent={plaintext_absent}; "
            f"filename-derived markers absent={filename_absent}."
        ),
    )

    assert plaintext_absent
    assert filename_absent
    assert blob != payload
    assert len(blob) > len(payload)


def test_s4() -> None:
    client = TestClient(app, follow_redirects=False)
    username = unique("s4_owner")
    register(client, username)
    upload(client, "s4_integrity.txt", b"S4-INTEGRITY-CONTENT")
    document = latest_document_for(username)

    path = settings.storage_dir / document.stored_path
    original = path.read_bytes()
    changed = bytearray(original)
    changed[12] ^= 0xFF
    try:
        path.write_bytes(changed)
        response = client.get(f"/documents/{document.id}/download")
    finally:
        path.write_bytes(original)

    with SessionLocal() as db:
        failures = db.execute(
            select(func.count())
            .select_from(AuditLog)
            .where(
                AuditLog.event_type == "integrity_failure",
                AuditLog.document_id == document.id,
            )
        ).scalar_one()

    record(
        "S4 - Document modification",
        [
            f"Flipped a byte in the stored blob for document id {document.id}.",
            "Requested a download of the modified document.",
            "Queried the audit log for integrity_failure entries for that document.",
        ],
        "Download is refused with HTTP 500 and an integrity_failure entry is recorded.",
        (
            f"HTTP {response.status_code}; integrity_failure rows={failures}; "
            f"integrity message shown={'Integrity check failed' in response.text}."
        ),
    )

    assert response.status_code == 500
    assert "Integrity check failed" in response.text
    assert failures >= 1


def test_s5() -> None:
    owner_client = TestClient(app, follow_redirects=False)
    viewer_client = TestClient(app, follow_redirects=False)
    editor_client = TestClient(app, follow_redirects=False)
    owner = unique("s5_owner")
    viewer = unique("s5_viewer")
    editor = unique("s5_editor")
    register(owner_client, owner)
    register(viewer_client, viewer)
    register(editor_client, editor)

    upload(owner_client, "s5_roles.txt", b"S5-ROLE-CONTENT")
    document = latest_document_for(owner)
    owner_token = csrf(owner_client, "/documents")
    for target, role in ((viewer, "viewer"), (editor, "editor")):
        response = owner_client.post(
            f"/documents/{document.id}/share",
            data={"csrf_token": owner_token, "username": target, "role": role},
        )
        assert response.status_code == 303, response.text

    viewer_id = user_id_for(viewer)
    editor_id = user_id_for(editor)
    viewer_token = csrf(viewer_client, "/documents")
    editor_token = csrf(editor_client, "/documents")

    viewer_share = viewer_client.post(
        f"/documents/{document.id}/share",
        data={"csrf_token": viewer_token, "username": owner, "role": "viewer"},
    )
    viewer_replace = viewer_client.post(
        f"/documents/{document.id}/replace",
        data={"csrf_token": viewer_token},
        files={"file": ("viewer.txt", b"S5-VIEWER-HIJACK", "text/plain")},
    )
    viewer_delete = viewer_client.post(
        f"/documents/{document.id}/delete", data={"csrf_token": viewer_token}
    )
    viewer_revoke = viewer_client.post(
        f"/documents/{document.id}/revoke",
        data={"csrf_token": viewer_token, "user_id": editor_id},
    )

    editor_share = editor_client.post(
        f"/documents/{document.id}/share",
        data={"csrf_token": editor_token, "username": viewer, "role": "viewer"},
    )
    editor_revoke = editor_client.post(
        f"/documents/{document.id}/revoke",
        data={"csrf_token": editor_token, "user_id": viewer_id},
    )
    editor_delete = editor_client.post(
        f"/documents/{document.id}/delete", data={"csrf_token": editor_token}
    )

    statuses = {
        "viewer_share": viewer_share.status_code,
        "viewer_replace": viewer_replace.status_code,
        "viewer_delete": viewer_delete.status_code,
        "viewer_revoke": viewer_revoke.status_code,
        "editor_share": editor_share.status_code,
        "editor_revoke": editor_revoke.status_code,
        "editor_delete": editor_delete.status_code,
    }

    record(
        "S5 - Privilege misuse",
        [
            f"Owner {owner} shared document {document.id} with viewer {viewer} and editor {editor}.",
            "Viewer attempted share, replace, delete and revoke.",
            "Editor attempted share, revoke and delete.",
        ],
        "All role-inappropriate actions are refused with HTTP 404.",
        "Statuses: " + ", ".join(f"{name}={code}" for name, code in statuses.items()) + ".",
    )

    assert all(code == 404 for code in statuses.values())


def test_s6() -> None:
    owner_client = TestClient(app, follow_redirects=False)
    b_client = TestClient(app, follow_redirects=False)
    owner = unique("s6_owner")
    other = unique("s6_viewer")
    register(owner_client, owner)
    register(b_client, other)

    payload = b"S6-REVOCATION-CONTENT"
    upload(owner_client, "s6_revoke.txt", payload)
    document = latest_document_for(owner)
    other_id = user_id_for(other)
    owner_token = csrf(owner_client, "/documents")
    shared = owner_client.post(
        f"/documents/{document.id}/share",
        data={"csrf_token": owner_token, "username": other, "role": "viewer"},
    )
    assert shared.status_code == 303, shared.text

    before = b_client.get(f"/documents/{document.id}/download")
    with SessionLocal() as db:
        access = db.execute(
            select(DocumentAccess).where(
                DocumentAccess.document_id == document.id,
                DocumentAccess.user_id == other_id,
            )
        ).scalar_one()
        old_wrapped = bytes(access.wrapped_dek)
        revoked_user = db.get(User, other_id)
        salt = revoked_user.kek_salt
        encrypted_private_key = revoked_user.encrypted_private_key

    path = settings.storage_dir / document.stored_path
    old_blob = path.read_bytes()
    revoke_token = csrf(owner_client, "/documents")
    revoked = owner_client.post(
        f"/documents/{document.id}/revoke",
        data={"csrf_token": revoke_token, "user_id": other_id},
    )
    after = b_client.get(f"/documents/{document.id}/download")
    new_blob = path.read_bytes()

    private_key = decrypt_private_key(encrypted_private_key, derive_kek(PASSWORD, salt))
    old_dek = service.unwrap_dek(old_wrapped, private_key)
    try:
        service.decrypt_document(old_dek, new_blob, service.document_aad(document.id))
        old_key_worked = True
    except InvalidTag:
        old_key_worked = False

    record(
        "S6 - Permission revocation",
        [
            f"B ({other}) could download document {document.id} while shared.",
            f"Owner {owner} revoked B and stored B's previous wrapped DEK.",
            "Tried B's old DEK against the newly rotated stored blob.",
        ],
        "B gets HTTP 404 after revocation and the old DEK cannot decrypt the new blob.",
        (
            f"B before={before.status_code}; after={after.status_code}; "
            f"blob changed={new_blob != old_blob}; old DEK decrypts new blob={old_key_worked}."
        ),
    )

    assert before.status_code == 200
    assert before.content == payload
    assert revoked.status_code == 303
    assert after.status_code == 404
    assert new_blob != old_blob
    assert old_key_worked is False


def test_s7() -> None:
    """S7 - Audit tampering.

    Known limitation: deleting the LAST audit row is NOT detected. The chain walk
    only compares each row to its predecessor, so removing the final row leaves
    no successor whose prev_hash can expose the gap.
    """
    for _ in range(3):
        client = TestClient(app, follow_redirects=False)
        register(client, unique("s7_actor"))

    with SessionLocal() as db:
        rows = list(db.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all())
    assert len(rows) >= 3
    first = audit_snapshot(rows[0])
    middle = audit_snapshot(rows[1])
    last = audit_snapshot(rows[-1])
    successor_id = rows[2].id

    try:
        with SessionLocal() as db:
            row = db.get(AuditLog, first["id"])
            row.details = (row.details or "") + "X"
            db.commit()
        tampered = chain_status()
    finally:
        restore_entry(first)

    try:
        with SessionLocal() as db:
            db.delete(db.get(AuditLog, middle["id"]))
            db.commit()
        middle_deleted = chain_status()
    finally:
        restore_entry(middle)

    try:
        with SessionLocal() as db:
            db.delete(db.get(AuditLog, last["id"]))
            db.commit()
        last_deleted = chain_status()
    finally:
        restore_entry(last)

    final = chain_status()
    record(
        "S7 - Audit tampering",
        [
            "Modified the details field of an early audit row, then restored it.",
            f"Deleted middle row {middle['id']} (successor {successor_id}), then restored it.",
            f"Deleted the last row {last['id']}, then restored it.",
        ],
        (
            "Details change breaks the chain, middle deletion breaks the chain, "
            "and last-row deletion is NOT detected (documented limitation)."
        ),
        (
            f"details tamper -> ok={tampered[0]}, row={tampered[1]}, reason={tampered[2]}; "
            f"middle delete -> ok={middle_deleted[0]}, row={middle_deleted[1]}, "
            f"reason={middle_deleted[2]}; last delete -> ok={last_deleted[0]}; "
            f"final chain ok={final[0]}."
        ),
    )

    assert tampered[0] is False
    assert tampered[1] == first["id"]
    assert tampered[2] == "entry_hash mismatch"
    assert middle_deleted[0] is False
    assert middle_deleted[1] == successor_id
    assert middle_deleted[2] == "prev_hash mismatch"
    assert last_deleted[0] is True
    assert final[0] is True
