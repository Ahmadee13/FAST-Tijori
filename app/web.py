from __future__ import annotations

import secrets

from fastapi import Request
from fastapi.responses import Response
from fastapi.templating import Jinja2Templates

from app.config import BASE_DIR, get_settings

templates = Jinja2Templates(directory=str(BASE_DIR / "app" / "templates"))
settings = get_settings()


def render(
    request: Request,
    name: str,
    context: dict | None = None,
    status_code: int = 200,
) -> Response:
    values = dict(context or {})
    token = request.cookies.get(settings.csrf_cookie) or secrets.token_urlsafe(32)
    values.setdefault("csrf_token", token)
    values.setdefault("user", None)

    response = templates.TemplateResponse(
        request=request,
        name=name,
        context=values,
        status_code=status_code,
    )
    if settings.csrf_cookie not in request.cookies:
        response.set_cookie(
            key=settings.csrf_cookie,
            value=token,
            max_age=settings.session_ttl_minutes * 60,
            httponly=False,
            samesite="lax",
            secure=settings.cookie_secure,
            path="/",
        )
    return response
