"""Sync pacing: minimum interval, exponential backoff and a "needs login" stop.

Unattended syncs (timers, the browser host, a desktop shell) must never hammer Apple: every sync
re-mints a CloudKit token and fetches ~20 zones, and a failing auth path can mean repeated
password sign-ins - which risks rate limits, 2FA pushes to the user's devices or an account lock.

State lives in ~/.config/icp/state.json (0600, no secrets):
  last_attempt / last_success  unix seconds
  failures                     consecutive failed syncs (reset on success)
  next_allowed                 unix seconds before which a sync is refused (unless forced)
  needs_login                  auth is gone; background syncs stop until `icp login`
  last_error                   sanitized short message for status displays (never contains secrets)
"""

from __future__ import annotations

import json
import math
import os
import time

from . import paths

_FLOOR_INTERVAL = 300


def _parse_min_interval() -> int:
    raw = os.environ.get("ICP_MIN_SYNC_INTERVAL", str(_FLOOR_INTERVAL))
    try:
        val = int(raw)
    except ValueError:
        val = _FLOOR_INTERVAL
    return max(val, _FLOOR_INTERVAL)


MIN_INTERVAL = _parse_min_interval()
BACKOFF_BASE = 300                                                    # first failure: 5 min
BACKOFF_MAX = 6 * 3600                                                # cap: 6 h
HME_INTERVAL = 24 * 3600            # Hide My Email web sign-in at most once a day from `sync`


def _file():
    return paths.config_dir() / "state.json"


def _sanitize_error(message: str) -> str:
    cleaned = "".join(ch if ch.isprintable() and ord(ch) >= 0x20 else " " for ch in str(message))
    return " ".join(cleaned.split())[:200]


def _finite_float(value, default: float = 0.0) -> float:
    try:
        v = float(value)
        return v if math.isfinite(v) and v >= 0 else default
    except (TypeError, ValueError):
        return default


def load() -> dict:
    f = _file()
    if not f.exists():
        return {}
    try:
        raw = paths.read_private_bytes(f, max_bytes=64 * 1024)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save(state: dict) -> None:
    paths.write_private_atomic(_file(), json.dumps(state).encode("utf-8"))


def may_sync(state: dict, *, force: bool, background: bool, now: float | None = None
             ) -> tuple[bool, str]:
    """(allowed, reason). `force` skips the interval/backoff but never the login stop for
    background runs - only an interactive run may try to repair auth."""
    now = time.time() if now is None else now
    if state.get("needs_login") and background:
        return False, "iCloud login needed - run `icp login`"
    if force:
        return True, ""
    interval = max(MIN_INTERVAL, _FLOOR_INTERVAL)
    last_attempt = _finite_float(state.get("last_attempt"), 0.0)
    next_allowed = _finite_float(state.get("next_allowed"), 0.0)
    wait_until = max(next_allowed, last_attempt + interval)
    if now < wait_until:
        return False, f"too early - next sync allowed in {int(wait_until - now)} s"
    return True, ""


def record_attempt(state: dict, now: float | None = None) -> None:
    state["last_attempt"] = time.time() if now is None else now
    save(state)


def record_success(state: dict, now: float | None = None) -> None:
    now = time.time() if now is None else now
    interval = max(MIN_INTERVAL, _FLOOR_INTERVAL)
    state.update(last_success=now, failures=0, next_allowed=now + interval,
                 needs_login=False, last_error="")
    save(state)


def record_failure(state: dict, message: str, *, auth: bool = False,
                   retry_after: float | None = None, now: float | None = None) -> None:
    """Exponential backoff (5 min, 10, 20 ... 6 h), at least Apple's Retry-After."""
    now = time.time() if now is None else now
    try:
        prev = max(0, int(state.get("failures", 0)))
    except (TypeError, ValueError):
        prev = 0
    failures = min(prev + 1, 1000)
    delay = min(BACKOFF_BASE * (2 ** min(failures - 1, 10)), BACKOFF_MAX)
    if retry_after is not None:
        ra = _finite_float(retry_after, 0.0)
        if ra > 0:
            delay = max(delay, min(ra, BACKOFF_MAX))
    state.update(failures=failures, next_allowed=now + delay,
                 last_error=_sanitize_error(message))
    if auth:
        state["needs_login"] = True
    save(state)


def clear_login_block() -> None:
    """After a successful interactive `icp login`."""
    state = load()
    state.update(needs_login=False, failures=0, next_allowed=0, last_error="")
    save(state)


def hme_due(state: dict, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return now - _finite_float(state.get("hme_attempt"), 0.0) >= HME_INTERVAL


def mark_hme(state: dict, now: float | None = None) -> None:
    state["hme_attempt"] = time.time() if now is None else now
    save(state)


def retry_after_seconds(resp) -> float | None:
    """Retry-After as seconds (numeric form only; ignores NaN/Inf/negative)."""
    value = getattr(resp, "headers", {}).get("Retry-After") if resp is not None else None
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(v) or v <= 0:
        return None
    return min(v, float(BACKOFF_MAX))
