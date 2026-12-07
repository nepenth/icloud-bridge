"""Reach iCloud services with the long-lived mmeAuthToken (no password, no 2FA): loginDelegates
mints it from a fresh PET, get_account_settings returns the service-URL map. See RESEARCH.md."""

from __future__ import annotations

import base64
import logging
import plistlib as plist
from urllib.parse import urlsplit

import requests

from ..errors import AppleError
from .anisette import Anisette
from .device import Device
from .headers import identity_headers, service_client_info

logger = logging.getLogger(__name__)

LOGIN_DELEGATES_URL = "https://setup.icloud.com/setup/iosbuddy/loginDelegates"
ACCOUNT_SETTINGS_URL = "https://setup.icloud.com/setup/get_account_settings"

ICLOUD_USER_AGENT = "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0"
ICLOUD_SERVICE_IDENTITY = "com.apple.AOSKit/282 (com.apple.accountsd/113)"

_APPLE_HOST_SUFFIXES = (".icloud.com", ".icloud.com.cn", ".apple.com", ".apple-cloudkit.com")


class ICloudError(AppleError):
    def __init__(self, message: str = "", *, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class ICloudAuthExpired(ICloudError):
    """The mmeAuthToken itself is no longer accepted (HTTP 401) - only a sign-in repairs it."""


def is_trusted_apple_url(url: str) -> bool:
    """True only for HTTPS URLs hosted under Apple's official service suffixes."""
    if not isinstance(url, str) or not url.strip():
        return False
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme != "https" or not host or parts.username or parts.password:
        return False
    return any(host == s.lstrip(".") or host.endswith(s) for s in _APPLE_HOST_SUFFIXES)


def _require_apple_url(url: str, what: str) -> str:
    if not is_trusted_apple_url(url):
        raise ICloudError(f"refusing untrusted {what} URL")
    return url


def _basic(user: str, secret: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode()


def login_mobileme(username: str, pet: str, adsid: str, client_id: str,
                   device: Device, anisette: Anisette,
                   url: str = LOGIN_DELEGATES_URL) -> tuple[str, str, dict, dict]:
    """Exchange the fresh PET for the persistent mmeAuthToken.
    Returns (dsid, mme_auth_token, service_data, raw_response)."""
    _require_apple_url(url, "loginDelegates")
    body = plist.dumps({
        "apple-id": username,
        "delegates": {"com.apple.mobileme": {}},
        "password": pet,
        "client-id": client_id,
    })
    # Same device identity as GSA, so loginDelegates sees the device that just passed 2FA.
    headers = {
        "X-Apple-ADSID": adsid,
        "User-Agent": ICLOUD_USER_AGENT,
        "X-Mme-Client-Info": service_client_info(anisette, ICLOUD_SERVICE_IDENTITY),
        "Accept": "*/*",
    }
    headers.update(identity_headers(device, anisette))
    headers["Authorization"] = _basic(username, pet)  # apple-id:PET (NOT dsid:PET)

    try:
        resp = requests.post(url, headers=headers, data=body, timeout=20, allow_redirects=False)
    except requests.RequestException as e:
        raise ICloudError(f"network error talking to loginDelegates: {e}") from e
    logger.debug("loginDelegates -> HTTP %s (%d bytes)", resp.status_code, len(resp.content))
    if not resp.ok:
        raise ICloudError(f"loginDelegates failed: HTTP {resp.status_code}")
    try:
        data = plist.loads(resp.content)
    except Exception as e:
        raise ICloudError(f"unreadable loginDelegates response (HTTP {resp.status_code})") from e

    if not isinstance(data, dict):
        raise ICloudError("loginDelegates returned a non-dictionary plist")
    mm = data.get("delegates", {}).get("com.apple.mobileme", {})
    if not isinstance(mm, dict):
        mm = {}
    status = mm.get("status", data.get("status"))
    if status != 0:
        msg = mm.get("status-message") or data.get("status-message") or "unknown error"
        raise ICloudError(f"loginDelegates status {status}: {msg}")

    service_data = mm.get("service-data", {})
    if not isinstance(service_data, dict):
        service_data = {}
    dsid = data.get("dsid") or service_data.get("appleAccountInfo", {}).get("dsid")
    token = service_data.get("tokens", {}).get("mmeAuthToken")
    if not dsid or not isinstance(token, str) or not token:
        raise ICloudError("loginDelegates succeeded without returning dsid and mmeAuthToken")
    return str(dsid), token, service_data, data


def fetch_account_settings(record: dict, device: Device, anisette: Anisette,
                           url: str = ACCOUNT_SETTINGS_URL) -> tuple[int, dict]:
    """With the stored mmeAuthToken, fetch the account/webservices settings. Auth is
    `Basic base64(dsid:mmeAuthToken)`. Returns (http_status, parsed_plist)."""
    _require_apple_url(url, "account settings")
    mme = record.get("mme") or {}
    dsid = mme.get("dsid")
    token = mme.get("mmeAuthToken")
    if not token or not dsid:
        raise ICloudError("no mmeAuthToken stored; run `login` to mint one")

    headers = {
        "Authorization": _basic(str(dsid), token),
        "X-Mme-Client-Info": service_client_info(anisette, ICLOUD_SERVICE_IDENTITY),
        "User-Agent": ICLOUD_USER_AGENT,
        "Accept": "*/*",
    }
    headers.update(identity_headers(device, anisette))

    try:
        resp = requests.post(url, headers=headers, data="", timeout=20, allow_redirects=False)
    except requests.RequestException as e:
        raise ICloudError(f"network error talking to account settings: {e}") from e
    logger.debug("get_account_settings -> HTTP %s (%d bytes)",
                 resp.status_code, len(resp.content))
    if resp.status_code == 429 or resp.status_code >= 500:
        from ..ratelimit import retry_after_seconds
        raise ICloudError(f"account settings: HTTP {resp.status_code} (throttled or unavailable)",
                          retry_after=retry_after_seconds(resp))
    try:
        return resp.status_code, plist.loads(resp.content)
    except Exception as e:
        if resp.status_code == 401:
            return 401, {}
        raise ICloudError(f"unreadable account settings response (HTTP {resp.status_code})") from e


def extract_webservices(settings: dict) -> dict:
    """Flatten the service-URL map from get_account_settings, keeping only trusted HTTPS Apple
    service URLs."""
    out: dict = {}
    ws = settings.get("webservices")
    if isinstance(ws, dict):
        for name, v in ws.items():
            if isinstance(v, dict) and is_trusted_apple_url(v.get("url")):
                out[name] = {"url": v["url"], "status": v.get("status")}

    # Some services carry their endpoint under a non-"url" key (KeychainSync -> escrowProxyUrl,
    # KeyValue -> configURL, Ubiquity -> wsUrl); capture those too.
    _alt_url_keys = ("url", "escrowProxyUrl", "configURL", "wsUrl")
    mm = settings.get("com.apple.mobileme")
    if isinstance(mm, dict):
        for name, v in mm.items():
            if not isinstance(v, dict):
                continue
            url = next((v[k] for k in _alt_url_keys if is_trusted_apple_url(v.get(k))), None)
            if not url:
                continue
            entry = {"url": url, "status": v.get("status")}
            if is_trusted_apple_url(v.get("escrowProxyUrl")):
                entry["escrowProxyUrl"] = v["escrowProxyUrl"]
            # Normalise "com.apple.Dataclass.Foo" -> "foo" alongside the raw key.
            out.setdefault(name, entry)
            out.setdefault(name.rsplit(".", 1)[-1].lower(), entry)

    return out
