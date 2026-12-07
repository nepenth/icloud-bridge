"""One-time codes (RFC 6238) for the `totp` block iCloud Keychain stores in a login's metadata
sidecar - see RESEARCH.md. The secret stays here and in the vault; only generated codes are
handed to the browser extension on demand."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import math
import struct
import time
import urllib.parse

_ALGORITHMS = {0: "SHA1", 1: "SHA256", 2: "SHA512"}
_HASHES = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
_MIN_DIGITS, _MAX_DIGITS = 6, 10
_MIN_PERIOD, _MAX_PERIOD = 1, 120


def _int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _clamp_digits(value) -> int:
    return min(max(_int(value, 6), _MIN_DIGITS), _MAX_DIGITS)


def _clamp_period(value) -> int:
    return min(max(_int(value, 30), _MIN_PERIOD), _MAX_PERIOD)


def uri_from_sidecar(block) -> str:
    """An `otpauth://totp` URI for a sidecar's `totp` dict, or "" when it holds no usable secret.

    The sidecar also keeps the scanned `originalURL` verbatim, but an enrolment typed in as a
    setup key has none, so the URI is rebuilt from the structured fields instead.
    """
    if not isinstance(block, dict):
        return ""
    secret = block.get("secret")
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        return ""
    alg_id = block.get("algorithm")
    if alg_id is None:
        algorithm = "SHA1"
    else:
        algorithm = _ALGORITHMS.get(alg_id)
        if algorithm is None:
            return ""
    issuer, account = str(block.get("issuer") or ""), str(block.get("accountName") or "")
    label = ":".join(p for p in (issuer, account) if p) or "icloud"
    params = {
        "secret": base64.b32encode(bytes(secret)).decode().rstrip("="),
        "algorithm": algorithm,
        "digits": _clamp_digits(block.get("digits")),
        "period": _clamp_period(block.get("period")),
    }
    if issuer:
        params["issuer"] = issuer
    return f"otpauth://totp/{urllib.parse.quote(label)}?{urllib.parse.urlencode(params)}"


def generate(uri: str, at: float | None = None) -> dict:
    """-> {"code", "expires", "period"} for an `otpauth://totp` URI, or {} if it is unusable.
    `expires` is the unix second the code rolls over, so a caller can show a countdown."""
    if not isinstance(uri, str) or not uri:
        return {}
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme.lower() != "otpauth" or parsed.netloc.lower() != "totp":
        return {}
    query = urllib.parse.parse_qs(parsed.query)

    def param(name, default=""):
        return (query.get(name) or [default])[0]

    raw = param("secret").replace(" ", "").upper()
    if not raw:
        return {}
    try:
        key = base64.b32decode(raw + "=" * (-len(raw) % 8))
    except binascii.Error:
        return {}
    digest = _HASHES.get(param("algorithm", "SHA1").upper())
    if not key or digest is None:
        return {}

    digits = _clamp_digits(param("digits", "6"))
    period_raw = _int(param("period", "30"), 30)
    if period_raw < _MIN_PERIOD or period_raw > _MAX_PERIOD:
        return {}
    period = period_raw

    ts = time.time() if at is None else at
    if not isinstance(ts, (int, float)) or not math.isfinite(ts) or ts < 0:
        return {}
    counter = int(ts // period)
    try:
        msg = struct.pack(">Q", counter)
    except struct.error:
        return {}
    mac = hmac.new(key, msg, digest).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return {"code": f"{code:0{digits}d}", "expires": (counter + 1) * period, "period": period}
