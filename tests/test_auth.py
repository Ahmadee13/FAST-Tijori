from __future__ import annotations

import hashlib
import secrets
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import get_settings
from app.database import SessionLocal
from app.main import app
from app.models import Session as SessionRow
from app.models import User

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


def logout(client: TestClient) -> None:
    token = csrf(client, "/")
    response = client.post("/logout", data={"csrf_token": token})
    assert response.status_code == 303, response.text


def test_registration_hashes_and_session_token() -> None:
    client = TestClient(app, follow_redirects=False)
    username = unique("alice")
    register(client, username)

    raw_token = client.cookies[settings.session_cookie]
    assert raw_token
    with SessionLocal() as db:
        session_row = db.execute(
            select(SessionRow).join(User).where(User.username == username)
        ).scalar_one()
        user = db.execute(select(User).where(User.username == username)).scalar_one()
        assert session_row.token_hash == hashlib.sha256(raw_token.encode()).hexdigest()
        assert session_row.token_hash != raw_token
        assert user.password_hash.startswith("$argon2id$")
        assert PASSWORD not in user.password_hash
        assert len(user.kek_salt) == 16
        assert len(user.encrypted_private_key) > 300

    page = client.get("/")
    assert page.status_code == 200
    assert username in page.text

    logout(client)
    landing = client.get("/")
    assert landing.status_code == 200
    assert "Aap ke documents ki digital tijori" in landing.text
    assert username not in landing.text
    assert 'href="/login"' in landing.text
    assert 'href="/register"' in landing.text


def test_login_failure_then_success() -> None:
    client = TestClient(app, follow_redirects=False)
    username = unique("bob")
    register(client, username)
    logout(client)

    token = csrf(client, "/login")
    bad = client.post(
        "/login",
        data={"username": username, "password": "wrong-password", "csrf_token": token},
    )
    assert bad.status_code == 401
    assert "Invalid username or password" in bad.text

    good = client.post(
        "/login",
        data={"username": username, "password": PASSWORD, "csrf_token": token},
    )
    assert good.status_code == 303
    assert username in client.get("/").text


def test_csrf_required_on_every_post() -> None:
    anonymous = TestClient(app, follow_redirects=False)
    missing = anonymous.post(
        "/login", data={"username": "nobody", "password": "whatever"}
    )
    assert missing.status_code == 403

    token = csrf(anonymous, "/register")
    tampered = anonymous.post(
        "/register",
        data={
            "username": unique("carol"),
            "email": "carol@example.edu",
            "password": PASSWORD,
            "confirm_password": PASSWORD,
            "csrf_token": token + "x",
        },
    )
    assert tampered.status_code == 403

    client = TestClient(app, follow_redirects=False)
    username = unique("dave")
    register(client, username)
    wrong_session_csrf = client.post(
        "/logout", data={"csrf_token": secrets.token_urlsafe(32)}
    )
    assert wrong_session_csrf.status_code == 403


def test_login_rate_limit_locks_account() -> None:
    client = TestClient(app, follow_redirects=False)
    username = unique("eve")
    register(client, username)
    logout(client)

    token = csrf(client, "/login")
    for _ in range(settings.login_max_attempts):
        response = client.post(
            "/login",
            data={"username": username, "password": "wrong", "csrf_token": token},
        )
    assert response.status_code == 429
    assert "Too many failed attempts" in response.text

    locked = client.post(
        "/login",
        data={"username": username, "password": PASSWORD, "csrf_token": token},
    )
    assert locked.status_code == 429

    with SessionLocal() as db:
        user = db.execute(select(User).where(User.username == username)).scalar_one()
        assert user.failed_logins == settings.login_max_attempts
        assert user.locked_until is not None
