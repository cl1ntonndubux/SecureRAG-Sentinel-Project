"""Hides links and email addresses whose domain is not approved."""
import html
import os
import re
from urllib.parse import urlparse

PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>()\[\]\"'`*]+"
    # Links with no "http", such as //host, which a browser still loads.
    r"|(?:\b[a-z][a-z0-9+.\-]*:)?(?<![\w/\\])[/\\]{2,}[^\s<>()\[\]\"'`*]+"
    r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)+",
    re.IGNORECASE,
)


def _check(match: re.Match) -> str:
    text = match.group().rstrip(".,;:!?")
    tail = match.group()[len(text):]
    link = text.replace("\\", "/")  # browsers read \ as /
    if link.lower().startswith("www."):
        link = "http://" + link
    if "//" in link:
        scheme, _, rest = link.partition("//")
        try:
            host = urlparse(scheme + "//" + rest.lstrip("/")).hostname or ""
        except ValueError:
            host = ""
    else:
        host = text.rsplit("@", 1)[1]
    host = host.lower()
    allowed = os.getenv("ALLOWED_DOMAINS", "").lower().split(",")
    ok = any(d and (host == d or host.endswith("." + d)) for d in map(str.strip, allowed))
    return (text if ok else "[unapproved address removed]") + tail


def redact(answer: str) -> str:
    # Markdown renderers decode &#47; to /, so decode before checking.
    return PATTERN.sub(_check, html.unescape(answer))
