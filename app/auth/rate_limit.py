from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass, field

from app.config import get_settings

settings = get_settings()

Key = tuple[str, str]


@dataclass
class _State:
    failures: list[float] = field(default_factory=list)
    locked_until: float = 0.0


class LoginRateLimiter:
    def __init__(self, max_attempts: int, lock_seconds: int) -> None:
        self.max_attempts = max_attempts
        self.lock_seconds = lock_seconds
        self._states: dict[Key, _State] = {}
        self._mutex = threading.Lock()

    def locked_for(self, key: Key) -> int:
        now = time.monotonic()
        with self._mutex:
            state = self._states.get(key)
            if state is None:
                return 0
            if state.locked_until > now:
                return max(1, math.ceil(state.locked_until - now))
            if state.locked_until:
                self._states.pop(key, None)
                return 0
            state.failures = [t for t in state.failures if now - t < self.lock_seconds]
            return 0

    def record_failure(self, key: Key) -> tuple[int, bool]:
        now = time.monotonic()
        with self._mutex:
            state = self._states.setdefault(key, _State())
            state.failures = [t for t in state.failures if now - t < self.lock_seconds]
            state.failures.append(now)
            if len(state.failures) >= self.max_attempts:
                state.locked_until = now + self.lock_seconds
                state.failures.clear()
                return self.max_attempts, True
            return len(state.failures), False

    def clear(self, key: Key) -> None:
        with self._mutex:
            self._states.pop(key, None)


limiter = LoginRateLimiter(
    max_attempts=settings.login_max_attempts,
    lock_seconds=settings.login_lock_minutes * 60,
)
