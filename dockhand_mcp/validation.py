"""Input validation, path encoding, URL checks, and time/memory parsers."""

import re
import time
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any
from urllib.parse import quote, urlparse

_CONTROL_CHARS_RE = re.compile(r"[\r\n\x00]")
_SCP_GIT_URL_RE = re.compile(r"^[a-zA-Z0-9._][a-zA-Z0-9._-]*@[a-zA-Z0-9._][a-zA-Z0-9._-]*:.+$")


def get_client(ctx: Any) -> Any:
    """Extract the DockhandClient from a FastMCP Context."""
    return ctx.request_context.lifespan_context["dockhand"]


def encode_path(value: str) -> str:
    """
    URI-encode a path parameter value.

    Container IDs, stack names, and other identifiers can contain characters
    that are not safe in URL path segments (e.g. '/', '+', spaces).
    Rejects empty values and RFC 3986 dot-segments ('.', '..') to prevent
    URL path traversal.
    """
    raw = str(value)
    if not raw or raw in (".", ".."):
        raise ValueError(f"Invalid path segment: {value!r}")
    return quote(raw, safe="")


def validate_repo_url(url: str) -> str:
    """Validate that a Git repository URL uses a safe scheme (http, https, ssh, or SCP-style git@host:path)."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Repository URL must be a non-empty string.")
    if _CONTROL_CHARS_RE.search(url):
        raise ValueError("Repository URL must not contain control characters.")
    cleaned = url.strip()
    lowered = cleaned.lower()
    if lowered.startswith(("ext::", "fd::")):
        raise ValueError(f"Unsupported or unsafe Git transport in repository URL: {url!r}")
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https", "ssh") or not parsed.netloc:
            raise ValueError(
                f"Invalid repository URL scheme {parsed.scheme!r}; expected http://, https://, or ssh://."
            )
        if scheme == "ssh":
            host = parsed.hostname or ""
            user = parsed.username or ""
            if not host or host.startswith("-") or user.startswith("-"):
                raise ValueError(f"Invalid SSH repository host/username in URL: {url!r}")
        return cleaned
    if _SCP_GIT_URL_RE.match(cleaned):
        return cleaned
    raise ValueError(
        f"Invalid repository URL {url!r}; expected http://, https://, ssh://, or git@host:path."
    )


def validate_http_url(url: str, label: str = "URL") -> str:
    """Validate that a URL uses http:// or https:// and includes a host."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{label} must be a non-empty string.")
    if _CONTROL_CHARS_RE.search(url):
        raise ValueError(f"{label} must not contain control characters.")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid {label} {url!r}; expected http:// or https:// with a host.")
    return cleaned


def validate_positive_int(
    value: Any,
    name: str,
    max_value: int | None = None,
) -> int:
    """Validate that a parameter is a strict positive integer (>= 1 and <= max_value)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"Invalid '{name}' value {value!r}: must be a positive integer (>= 1).")
    if max_value is not None and value > max_value:
        raise ValueError(f"Invalid '{name}' value {value}: must be <= {max_value}.")
    return value


def validate_non_negative_int(value: Any, name: str) -> int:
    """Validate that a parameter is a strict non-negative integer (>= 0)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"Invalid '{name}' value {value!r}: must be a non-negative integer.")
    return value


def safe_glob_match(text: str, pattern: str) -> bool:
    """Polynomial-time glob matcher supporting '*' and '?' without regex backtracking."""
    ti = pi = 0
    star_idx = -1
    match_idx = 0
    t_len, p_len = len(text), len(pattern)
    while ti < t_len:
        if pi < p_len and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            ti += 1
            pi += 1
        elif pi < p_len and pattern[pi] == "*":
            star_idx = pi
            match_idx = ti
            pi += 1
        elif star_idx != -1:
            pi = star_idx + 1
            match_idx += 1
            ti = match_idx
        else:
            return False
    while pi < p_len and pattern[pi] == "*":
        pi += 1
    return pi == p_len


_DURATION_RE = re.compile(r"^(\d+)\s*([smhdw])$", re.IGNORECASE)
_DURATION_MULTIPLIERS = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
    "w": 604800,
}


def parse_since_to_epoch(since: str | int | None, now_epoch: int | None = None) -> int | None:
    """
    Parse a 'since' filter value into an integer Unix epoch timestamp (seconds).

    Supports:
    - None -> None
    - int (e.g. 1714400000) -> 1714400000
    - Numeric string (e.g. '1714400000') -> 1714400000
    - Relative duration (e.g. '30s', '10m', '1h', '24h', '7d', '2w') -> calculated epoch from now
    - ISO 8601 timestamp (e.g. '2026-10-31T00:00:00Z') -> parsed epoch seconds
    """
    if since is None:
        return None
    if isinstance(since, bool):
        raise ValueError("Invalid type for 'since': expected str or int, got bool")
    if isinstance(since, int):
        return since
    if not isinstance(since, str):
        raise ValueError(f"Invalid type for 'since': expected str or int, got {type(since).__name__}")

    s = since.strip()
    if not s:
        return None

    if s.isdigit():
        return int(s)

    m = _DURATION_RE.match(s)
    if m:
        val = int(m.group(1))
        unit = m.group(2).lower()
        multiplier = _DURATION_MULTIPLIERS[unit]
        base_now = int(time.time()) if now_epoch is None else now_epoch
        return base_now - (val * multiplier)

    try:
        iso_str = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return int(dt.timestamp())
    except (ValueError, TypeError):
        pass

    raise ValueError(
        f"Invalid 'since' value '{since}'. Expected an integer Unix epoch (e.g. 1714400000), "
        "a relative duration (e.g. '30m', '1h', '24h', '7d'), or an ISO 8601 timestamp."
    )


_MEMORY_RE = re.compile(
    r"^\s*(\d+(?:\.\d+)?)\s*(b|k|kb|ki|kib|m|mb|mi|mib|g|gb|gi|gib|t|tb|ti|tib)?\s*$",
    re.IGNORECASE | re.ASCII,
)
_MEMORY_MULTIPLIERS = {
    "": 1,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "ki": 1024,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1024**2,
    "mi": 1024**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1024**3,
    "gi": 1024**3,
    "gib": 1024**3,
    "t": 1024**4,
    "tb": 1024**4,
    "ti": 1024**4,
    "tib": 1024**4,
}
_INT64_MAX = (1 << 63) - 1


def parse_memory_bytes(
    value: int | str,
    allow_negative_one: bool = False,
    allow_zero: bool = True,
) -> int:
    """Parse an integer byte count or human-readable memory size (e.g. '512m', '2g') into bytes."""
    if isinstance(value, bool):
        raise ValueError(f"Invalid memory value {value!r}: expected int or size string (e.g. '512m', '2g').")
    if isinstance(value, int):
        if allow_negative_one and value == -1:
            return -1
        min_val = 0 if allow_zero else 1
        if value < min_val or value > _INT64_MAX:
            raise ValueError(
                f"Invalid memory value {value}: must be between {min_val} and {_INT64_MAX}"
                + (" (or -1 for unlimited)." if allow_negative_one else ".")
            )
        return value
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Invalid memory value {value!r}: expected int or size string (e.g. '512m', '2g').")

    cleaned = value.strip()
    if allow_negative_one and cleaned == "-1":
        return -1

    m = _MEMORY_RE.match(cleaned)
    if not m:
        raise ValueError(
            f"Invalid memory value {value!r}: expected positive bytes or size string like '512m' or '2g'."
        )
    try:
        scaled = Decimal(m.group(1)) * _MEMORY_MULTIPLIERS[(m.group(2) or "").lower()]
        result = int(scaled.to_integral_value(rounding=ROUND_HALF_UP))
    except (InvalidOperation, ValueError, OverflowError) as exc:
        raise ValueError(f"Invalid memory value {value!r}: {exc}") from exc

    min_val = 0 if allow_zero else 1
    if result < min_val or result > _INT64_MAX:
        raise ValueError(
            f"Invalid memory value {value!r}: resolved byte count {result} must be between {min_val} and {_INT64_MAX}."
        )
    return result
