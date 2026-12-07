"""Anisette client."""

from __future__ import annotations

import ipaddress
import os
import threading
import time
from urllib.parse import urlsplit

import requests

from .. import paths
from ..errors import AppleError

_MAX_RESPONSE_BYTES = 64 * 1024
_MAX_HEADER_VALUE_LEN = 512


class AnisetteError(AppleError):
    pass


def _is_loopback_host(host: str) -> bool:
    h = host.strip("[]").lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _is_safe_header_value(value) -> bool:
    if not isinstance(value, str) or not value or len(value) > _MAX_HEADER_VALUE_LEN:
        return False
    # Printable ASCII only (no CR, LF, NUL, or control chars -> blocks HTTP header injection).
    return all(0x20 <= ord(ch) <= 0x7E for ch in value)


class Anisette:
    _KEYS = (
        "X-Apple-I-MD",
        "X-Apple-I-MD-M",
        "X-Apple-I-MD-RINFO",
        "X-Apple-I-MD-LU",
        "X-Apple-I-SRL-NO",
        "X-Mme-Device-Id",
        "X-Apple-I-Client-Time",
        "X-Apple-I-TimeZone",
        "X-Apple-Locale",
    )
    _REUSE_SECONDS = 20.0

    def __init__(self, url: str | None = None, *, timeout: int = 20):
        configured = (
            url
            or os.environ.get("ICP_ANISETTE_URL")
            or paths.load_config().get("anisette_url")
            or ""
        ).strip().rstrip("/")
        if not configured:
            raise AnisetteError(
                "no anisette server URL configured; pass --anisette URL, set "
                "ICP_ANISETTE_URL, or configure anisette_url in ~/.config/icp/config.json"
            )
        parts = urlsplit(configured)
        if parts.scheme not in ("http", "https") or not parts.netloc or not parts.hostname:
            raise AnisetteError(f"invalid anisette server URL: {configured}")
        if parts.scheme == "http" and not _is_loopback_host(parts.hostname):
            raise AnisetteError(
                f"refusing unencrypted http:// for non-loopback anisette server: {configured}"
            )
        self.url = configured
        self.timeout = timeout
        self._lock = threading.Lock()
        self._client_info: dict[str, str] | None = None
        self._headers: dict[str, str] | None = None
        self._headers_at = 0.0

    @property
    def client_info(self) -> str:
        return self._identity()["client_info"]

    @property
    def user_agent(self) -> str:
        return self._identity()["user_agent"]

    @property
    def platform(self) -> str:
        platform, marker, _ = self.client_info.partition(" <com.apple.")
        if not marker:
            raise AnisetteError("anisette client info has no service identity")
        return platform

    def _get_json(self, url: str, what: str) -> dict:
        try:
            response = requests.get(url, timeout=self.timeout, allow_redirects=False)
            if 300 <= getattr(response, "status_code", 200) < 400:
                raise AnisetteError(f"anisette server redirected unexpectedly ({url})")
            response.raise_for_status()
            content = getattr(response, "content", None)
            if isinstance(content, (bytes, bytearray)) and len(content) > _MAX_RESPONSE_BYTES:
                raise AnisetteError(f"anisette {what} response too large")
            data = response.json()
        except AnisetteError:
            raise
        except (requests.RequestException, ValueError) as e:
            raise AnisetteError(f"could not fetch anisette {what} from {url}: {e}") from e
        if not isinstance(data, dict):
            raise AnisetteError(f"anisette server at {url} returned invalid JSON")
        return data

    def _identity(self) -> dict[str, str]:
        with self._lock:
            if self._client_info is not None:
                return self._client_info
        url = f"{self.url}/v3/client_info"
        data = self._get_json(url, "client info")
        if any(not _is_safe_header_value(data.get(key)) for key in ("client_info", "user_agent")):
            raise AnisetteError(f"anisette server at {url} returned invalid client info")
        identity = {
            "client_info": data["client_info"],
            "user_agent": data["user_agent"],
        }
        with self._lock:
            self._client_info = identity
            return self._client_info

    def headers(self) -> dict:
        with self._lock:
            if self._headers is not None and time.monotonic() - self._headers_at < self._REUSE_SECONDS:
                return dict(self._headers)
        data = self._get_json(self.url, "data")
        headers = {key: data[key] for key in self._KEYS if key in data}
        if any(not _is_safe_header_value(value) for value in headers.values()):
            raise AnisetteError(f"anisette server at {self.url} returned invalid header values")
        if "X-Apple-I-MD" not in headers or "X-Apple-I-MD-M" not in headers:
            raise AnisetteError(
                f"anisette server at {self.url} did not return X-Apple-I-MD / X-Apple-I-MD-M"
            )
        with self._lock:
            self._headers, self._headers_at = headers, time.monotonic()
            return dict(headers)
