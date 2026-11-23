from __future__ import annotations

import re
from datetime import timedelta

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DBSession

from app.auth.dependencies import current_user_or_none
from app.auth.rate_limit import limiter
from app.config import get_settings
from app.database import get_db
from app.models import User
from app.security.audit import log_event
from app.security.passwords import (
    derive_kek,
    hash_password,
    new_kek_salt,
    needs_rehash,
    verify_password,
)
from app.security.rsa_keys import (
    encrypt_private_key,
    generate_rsa_private_key,
    public_key_der,
)
from app.security.session import create_session, delete_session, utcnow
from app.web import render

router = APIRouter()
settings = get_settings()

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD_LENGTH = 10
GENERIC_LOGIN_ERROR = "Invalid username or password"


def _client_key(request: Request, username: str) -> tuple[str, str]:
    host = request.client.host if request.client else "unknown"
    return username.strip().lower(), host


def _locked_message(seconds: int) -> str:
    minutes = max(1, (seconds + 59) // 60)
    return f"Too many failed attempts. Try again in about {minutes} minute(s)."


def _authenticated_redirect(token: str, csrf_token: str) -> RedirectResponse:
    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(
        key=settings.session_cookie,
        value=token,
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )
    response.set_cookie(
        key=settings.csrf_cookie,
        value=csrf_token,
        max_age=settings.session_ttl_minutes * 60,
        httponly=False,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )
    return response


@router.get("/")
def home(request: Request, db: DBSession = Depends(get_db)) -> Response:
    user = current_user_or_none(request, db)
    if user is None:
        return RedirectResponse(url="/login", status_code=303)
    return render(request, "home.html", {"user": user})


@router.get("/register")
def register_page(request: Request) -> Response:
    return render(request, "register.html", {"errors": []})


@router.post("/register")
def register(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    db: DBSession = Depends(get_db),
) -> Response:
    username = username.strip()
    email = email.strip().lower()
    errors: list[str] = []

    if not USERNAME_RE.fullmatch(username):
        errors.append("Username must be 3-64 characters: letters, numbers, dot, dash or underscore.")
    if not EMAIL_RE.fullmatch(email):
        errors.append("Enter a valid email address.")
    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if password != confirm_password:
        errors.append("Passwords do not match.")

    if errors:
        return render(
            request,
            "register.html",
            {"errors": errors, "username": username, "email": email},
            status_code=400,
        )

    duplicate = db.execute(
        select(User.id).where(or_(User.username == username, User.email == email))
    ).first()
    if duplicate is not None:
        return render(
            request,
            "register.html",
            {
                "errors": ["That username or email is already registered."],
                "username": username,
                "email": email,
            },
            status_code=409,
        )

    password_hash = hash_password(password)
    kek_salt = new_kek_salt()
    kek = derive_kek(password, kek_salt)
    private_key = generate_rsa_private_key()

    user = User(
        username=username,
        email=email,
        password_hash=password_hash,
        kek_salt=kek_salt,
        rsa_public_key=public_key_der(private_key),
        encrypted_private_key=encrypt_private_key(private_key, kek),
        global_role="user",
        failed_logins=0,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return render(
            request,
            "register.html",
            {
                "errors": ["That username or email is already registered."],
                "username": username,
                "email": email,
            },
            status_code=409,
        )
    db.refresh(user)

    token, csrf_token = create_session(db, user, kek)
    log_event(db, "register", actor=user, commit=True)
    return _authenticated_redirect(token, csrf_token)


@router.get("/login")
def login_page(request: Request) -> Response:
    return render(request, "login.html", {"error": None, "username": ""})


@router.post("/login")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: DBSession = Depends(get_db),
) -> Response:
    username = username.strip()
    key = _client_key(request, username)

    locked_for = limiter.locked_for(key)
    if locked_for:
        log_event(
            db,
            "login_failure",
            actor_username=username,
            commit=True,
        )
        return render(
            request,
            "login.html",
            {"error": _locked_message(locked_for), "username": username},
            status_code=429,
        )

    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()

    if user is None:
        limiter.record_failure(key)
        log_event(
            db,
            "login_failure",
            actor_username=username,
            commit=True,
        )
        return render(
            request,
            "login.html",
            {"error": GENERIC_LOGIN_ERROR, "username": username},
            status_code=401,
        )

    if not verify_password(user.password_hash, password):
        count, newly_locked = limiter.record_failure(key)
        user.failed_logins = count
        if newly_locked:
            user.locked_until = utcnow() + timedelta(
                minutes=settings.login_lock_minutes
            )
        db.commit()
        log_event(db, "login_failure", actor=user, commit=True)
        if newly_locked:
            return render(
                request,
                "login.html",
                {
                    "error": _locked_message(settings.login_lock_minutes * 60),
                    "username": username,
                },
                status_code=429,
            )
        return render(
            request,
            "login.html",
            {"error": GENERIC_LOGIN_ERROR, "username": username},
            status_code=401,
        )

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.failed_logins = 0
    user.locked_until = None
    db.commit()
    limiter.clear(key)

    kek = derive_kek(password, user.kek_salt)
    token, csrf_token = create_session(db, user, kek)
    log_event(db, "login_success", actor=user, commit=True)
    return _authenticated_redirect(token, csrf_token)


@router.post("/logout")
def logout(request: Request, db: DBSession = Depends(get_db)) -> Response:
    user = current_user_or_none(request, db)
    delete_session(db, request.cookies.get(settings.session_cookie))
    if user is not None:
        log_event(db, "logout", actor=user, commit=True)
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(key=settings.session_cookie, path="/")
    response.delete_cookie(key=settings.csrf_cookie, path="/")
    return response
