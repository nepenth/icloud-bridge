"""Hide My Email (iCloud+ alias) client - a thin read-only JSON REST layer authed purely by
the web session's cookies. See RESEARCH.md "Hide My Email"."""

from __future__ import annotations

import dataclasses
from urllib.parse import urlsplit

import requests

from ..errors import AppleError

_MAX_HME_RESPONSE_BYTES = 4 * 1024 * 1024
_ALLOWED_SUFFIXES = (".icloud.com", ".icloud.com.cn")


class HmeError(AppleError):
    pass


# Origin/Referer of the icloud.com page that normally makes this XHR call.
_HEADERS = {"Accept": "application/json", "Origin": "https://www.icloud.com",
            "Referer": "https://www.icloud.com/"}


def _validate_base_url(base_url: str) -> str:
    if not isinstance(base_url, str) or not base_url.strip():
        raise HmeError("missing Hide My Email service URL")
    parts = urlsplit(base_url.strip())
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme != "https" or not host or not any(
        host == s.lstrip(".") or host.endswith(s) for s in _ALLOWED_SUFFIXES
    ):
        raise HmeError("refusing non-iCloud Hide My Email service URL")
    return base_url.strip().rstrip("/")


def _sanitize_error(text: str) -> str:
    cleaned = "".join(ch if ch.isprintable() and ord(ch) >= 0x20 else " " for ch in str(text))
    return " ".join(cleaned.split())[:200]


def _error_detail(data: dict) -> str:
    """Apple's `error` field shape varies (dict, bare int, or absent)."""
    if not isinstance(data, dict):
        return "unexpected error response"
    err = data.get("error")
    if isinstance(err, dict):
        return _sanitize_error(err.get("errorMessage") or err.get("message") or "service error")
    if err is not None:
        return _sanitize_error(str(err))
    return _sanitize_error(data.get("errorMessage") or data.get("message") or "service error")


@dataclasses.dataclass(frozen=True)
class HmeAlias:
    anonymous_id: str
    address: str
    label: str
    note: str
    forward_to: str
    is_active: bool
    domain: str
    created_at: float  # unix epoch seconds

    def public_dict(self) -> dict:
        return {"address": self.address, "label": self.label, "domain": self.domain}


class HmeClient:
    def __init__(self, base_url: str, http: requests.Session):
        self._v2 = _validate_base_url(base_url) + "/v2"
        self.http = http

    def list(self) -> list[HmeAlias]:
        resp = self.http.get(
            f"{self._v2}/hme/list",
            headers=_HEADERS,
            timeout=20,
            allow_redirects=False,
        )
        content = getattr(resp, "content", None)
        if isinstance(content, (bytes, bytearray)) and len(content) > _MAX_HME_RESPONSE_BYTES:
            raise HmeError("hme/list response exceeded maximum allowed size")
        try:
            data = resp.json()
        except ValueError as e:
            raise HmeError(f"non-JSON response from hme/list (HTTP {resp.status_code})") from e
        if not isinstance(data, dict) or not resp.ok or not data.get("success"):
            raise HmeError(f"hme/list failed (HTTP {resp.status_code}): {_error_detail(data)}")
        result = data.get("result") or {}
        if not isinstance(result, dict):
            return []
        raw_list = result.get("hmeEmails")
        if not isinstance(raw_list, list):
            return []
        return [_parse(e) for e in raw_list if isinstance(e, dict)]


def _parse(e: dict) -> HmeAlias:
    ts = e.get("createTimestamp")
    created_at = float(ts) / 1000.0 if isinstance(ts, (int, float)) and not isinstance(ts, bool) else 0.0
    return HmeAlias(
        anonymous_id=str(e.get("anonymousId") or ""),
        address=str(e.get("hme") or ""),
        label=str(e.get("label") or ""),
        note=str(e.get("note") or ""),
        forward_to=str(e.get("forwardToEmail") or ""),
        is_active=e.get("isActive") is True,
        domain=str(e.get("domain") or ""),
        created_at=created_at,
    )
