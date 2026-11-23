from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "dev"
    database_url: str = "sqlite:///./sdms.db"
    session_key: str = Field(min_length=32)
    cookie_secure: bool = False
    session_cookie: str = "sdms_session"
    csrf_cookie: str = "sdms_csrf"
    session_ttl_minutes: int = 480
    login_max_attempts: int = 5
    login_lock_minutes: int = 15

    @field_validator("session_key")
    @classmethod
    def validate_session_key(cls, value: str) -> str:
        try:
            raw = base64.urlsafe_b64decode(value.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise ValueError("SESSION_KEY must be base64url encoded") from exc
        if len(raw) != 32:
            raise ValueError("SESSION_KEY must decode to exactly 32 bytes")
        return value

    @property
    def storage_dir(self) -> Path:
        return BASE_DIR / "storage"


@lru_cache
def get_settings() -> Settings:
    return Settings()
