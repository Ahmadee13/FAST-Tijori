from __future__ import annotations

import secrets

from argon2 import PasswordHasher, low_level
from argon2.exceptions import Argon2Error
from argon2.low_level import Type

_PASSWORD_HASHER = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

ARGON_TIME_COST = 2
ARGON_MEMORY_COST = 65536
ARGON_PARALLELISM = 1
ARGON_KEY_LEN = 32
KEK_SALT_BYTES = 16


def hash_password(password: str) -> str:
    return _PASSWORD_HASHER.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _PASSWORD_HASHER.verify(stored_hash, password)
    except Argon2Error:
        return False


def needs_rehash(stored_hash: str) -> bool:
    return _PASSWORD_HASHER.check_needs_rehash(stored_hash)


def new_kek_salt() -> bytes:
    return secrets.token_bytes(KEK_SALT_BYTES)


def derive_kek(password: str, salt: bytes) -> bytes:
    return low_level.hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON_TIME_COST,
        memory_cost=ARGON_MEMORY_COST,
        parallelism=ARGON_PARALLELISM,
        hash_len=ARGON_KEY_LEN,
        type=Type.ID,
    )
