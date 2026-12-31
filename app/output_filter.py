"""Hides links and email addresses whose domain is not approved."""
import os
import re
from urllib.parse import urlparse

PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>()\[\]\"'`*]+"
    r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)+",
    re.IGNORECASE,
)


def _check(match: re.Match) -> str:
    text = match.group().rstrip(".,;:!?")
    tail = match.group()[len(text):]
    if text.lower().startswith(("http", "www.")):
        url = text if "://" in text else "http://" + text
        host = urlparse(url).hostname or ""
    else:
        host = text.rsplit("@", 1)[1]
    host = host.lower()
    allowed = os.getenv("ALLOWED_DOMAINS", "").lower().split(",")
    ok = any(d and (host == d or host.endswith("." + d)) for d in map(str.strip, allowed))
    return (text if ok else "[unapproved address removed]") + tail


def redact(answer: str) -> str:
    return PATTERN.sub(_check, answer)
