"""API key authentication and in-memory rate limiting."""
import hmac
import os
import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
MIN_KEY_LENGTH = 24


def load_api_keys() -> dict[str, str]:
    """Parse API_KEYS="alice:key1,bob:key2" into {owner: key}."""
    keys = {}
    for item in os.getenv("API_KEYS", "").split(","):
        owner, _, key = item.strip().partition(":")
        if owner and len(key) >= MIN_KEY_LENGTH:
            keys[owner] = key
    return keys


class RateLimiter:
    """Sliding window. Per process: use Redis if you run several workers."""

    def __init__(self, limit: int, window: int = 60):
        self.limit, self.window = limit, window
        self.hits = defaultdict(deque)
        self.lock = Lock()

    def check(self, key: str) -> None:
        now = time.monotonic()
        with self.lock:
            hits = self.hits[key]
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                retry = int(self.window - (now - hits[0])) + 1
                raise HTTPException(429, "Too many requests.", {"Retry-After": str(retry)})
            hits.append(now)


auth_failures = RateLimiter(limit=10)
ask_limiter = RateLimiter(limit=10)
upload_limiter = RateLimiter(limit=5)


def current_user(request: Request, key: str | None = Security(api_key_header)) -> str:
    keys = load_api_keys()
    if not keys:
        raise HTTPException(503, "Authentication is not configured.")
    if key:
        for owner, expected in keys.items():
            if hmac.compare_digest(key.encode(), expected.encode()):
                return owner
    auth_failures.check(request.client.host if request.client else "unknown")
    raise HTTPException(401, "Missing or invalid API key.")


def is_admin(user: str) -> bool:
    admins = os.getenv("ADMIN_USERS", "").split(",")
    return user in {a.strip() for a in admins if a.strip()}


def ask_user(user: str = Depends(current_user)) -> str:
    ask_limiter.check(user)
    return user


def upload_user(user: str = Depends(current_user)) -> str:
    upload_limiter.check(user)
    return user
