"""GrandSlam (GSA) SRP-6a authentication.

Takes an explicit Device + Anisette instead of module globals. Produces the decrypted
server provisioning data (spd), which contains the account DSID and the PET
(password-equivalent token).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import plistlib as plist
import re

import requests
from . import _pysrp as srp
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .. import const
from . import apple_tls
from .anisette import Anisette
from .device import Device
from .headers import identity_headers
from ..errors import AppleError

# Apple's SRP variant.
srp.rfc5054_enable()
srp.no_username_in_x()
logger = logging.getLogger(__name__)

MIN_SRP_ITERATIONS = 10_000
MAX_SRP_ITERATIONS = 1_000_000
_TWOFA_CODE_RE = re.compile(r"^\d{6}$")


class GSAError(AppleError):
    pass


class GSAServiceError(GSAError):
    pass


def _sanitize_msg(value) -> str:
    s = str(value or "")
    cleaned = "".join(ch if ch.isprintable() and ord(ch) >= 0x20 else " " for ch in s)
    return " ".join(cleaned.split())[:200]


def _validate_twofa_code(code: str) -> str:
    if (not isinstance(code, str) or "\r" in code or "\n" in code
            or not _TWOFA_CODE_RE.fullmatch(code.strip())):
        raise GSAError("invalid 2FA code format (expected 6 digits)")
    return code.strip()


class GSAClient:
    def __init__(self, device: Device, anisette: Anisette):
        self.device = device
        self.anisette = anisette
        # Stashed for diagnostics (set by authenticate()).
        self.last_init_response: dict | None = None
        self.last_complete_response: dict | None = None
        self.last_session_key: bytes | None = None

    def _cpd(self, anisette_headers: dict) -> dict:
        cpd = {
            "bootstrap": True,
            "icscrec": True,
            "pbe": False,
            "prkgen": True,
            "svct": "iCloud",
        }
        cpd.update(self.device.meta_headers())
        cpd.update(anisette_headers)
        return cpd

    def _request(self, parameters: dict, *, anisette_headers: dict) -> dict:
        anisette_headers = dict(anisette_headers)
        anisette_headers["X-Mme-Client-Info"] = self.anisette.client_info
        body = {
            "Header": {"Version": "1.0.1"},
            "Request": {"cpd": self._cpd(anisette_headers)},
        }
        body["Request"].update(parameters)
        operation = parameters.get("o", "request")
        headers = {
            "Content-Type": "text/x-xml-plist",
            "Accept": "*/*",
            "Connection": "close",
            "User-Agent": self.anisette.user_agent,
            "X-MMe-Client-Info": self.anisette.client_info,
        }
        try:
            resp = apple_tls.request_once(
                "POST", const.GSA_ENDPOINT,
                headers=headers, data=plist.dumps(body), timeout=10,
                allow_redirects=False,
            )
        except (requests.ConnectionError, requests.Timeout) as e:
            raise GSAServiceError(f"GSA {operation} request failed: {e}") from e
        except requests.RequestException as e:
            raise GSAError(f"GSA {operation} request failed: {e}") from e

        try:
            payload = plist.loads(resp.content)
        except (plist.InvalidFileException, ValueError, TypeError) as e:
            content_type = _sanitize_msg(resp.headers.get("Content-Type", "unknown content type"))
            retry_after = _sanitize_msg(resp.headers.get("Retry-After"))
            retry_hint = f", Retry-After {retry_after}" if retry_after else ""
            error_type = GSAServiceError if resp.status_code >= 500 else GSAError
            raise error_type(
                f"GSA {operation} returned HTTP {resp.status_code}; expected a plist, "
                f"got {content_type} ({len(resp.content)} bytes{retry_hint})"
            ) from e
        response = payload.get("Response") if isinstance(payload, dict) else None
        if not isinstance(response, dict):
            raise GSAError(
                f"GSA {operation} returned HTTP {resp.status_code} without a Response dictionary"
            )

        if not resp.ok:
            error_type = GSAServiceError if resp.status_code >= 500 else GSAError
            raise error_type(
                f"GSA {operation} failed: HTTP {resp.status_code}: {_status(response)}"
            )
        return response

    def authenticate(self, username: str, password: str, stage: str) -> tuple[dict, dict]:
        usr = srp.User(username, bytes(), hash_alg=srp.SHA256, ng_type=srp.NG_2048)
        _, A = usr.start_authentication()

        init_parameters = {"A2k": A, "ps": ["s2k", "s2k_fo"], "u": username, "o": "init"}
        # Machine validation must remain stable across both SRP requests.
        anisette_headers = self.anisette.headers()
        init = self._request(init_parameters, anisette_headers=anisette_headers)
        self.last_init_response = init
        logger.debug("GSA init response keys: %s", list(init))
        if "sp" not in init:
            raise GSAError(f"{stage}: init failed: {_status(init)}")
        if init["sp"] not in ("s2k", "s2k_fo"):
            raise GSAError(f"unsupported protocol {_sanitize_msg(init['sp'])}")
        iterations = init.get("i")
        if (not isinstance(iterations, int) or isinstance(iterations, bool)
                or iterations < MIN_SRP_ITERATIONS or iterations > MAX_SRP_ITERATIONS):
            raise GSAError(f"rejected SRP iteration count: {iterations!r}")
        salt = init.get("s")
        b_val = init.get("B")
        if not isinstance(salt, (bytes, bytearray)) or not isinstance(b_val, (bytes, bytearray)):
            raise GSAError("GSA init returned invalid salt or public B")

        # We could not derive the password without the salt, so inject it now.
        usr.p = _encrypt_password(password, bytes(salt), iterations, init["sp"])
        M = usr.process_challenge(bytes(salt), bytes(b_val))
        if M is None:
            raise GSAError("failed to process SRP challenge (invalid server parameter B)")

        complete = self._request(
            {"c": init["c"], "M1": M, "u": username, "o": "complete"},
            anisette_headers=anisette_headers,
        )
        self.last_complete_response = complete
        logger.debug("GSA complete response keys: %s", list(complete))
        if "M2" not in complete:
            raise GSAError(f"{stage}: complete failed: {_status(complete)}")
        usr.verify_session(complete["M2"])
        if not usr.authenticated():
            raise GSAError("server session verification failed (imposter?)")

        self.last_session_key = usr.get_session_key()
        try:
            spd_raw = _decrypt_cbc(usr, complete["spd"])
            spd = plist.loads(spd_raw, fmt=plist.FMT_XML)
            if not isinstance(spd, dict):
                raise ValueError("spd is not a dict")
        except Exception as e:
            self.last_session_key = None
            raise GSAError("failed to decrypt or parse GSA provisioning data") from e
        logger.debug("GSA spd top-level keys: %s", list(spd))
        return complete, spd

    def trigger_trusted_factor(self, dsid: str, idms_token: str) -> None:
        resp = apple_tls.get(
            "https://gsa.apple.com/auth/verify/trusteddevice",
            headers=self._twofa_headers(dsid, idms_token),
            timeout=10,
            allow_redirects=False,
        )
        if resp is not None and not resp.ok:
            raise GSAError(f"trusted-device 2FA trigger failed (HTTP {resp.status_code})")

    def submit_trusted_factor(self, code: str, dsid: str, idms_token: str) -> None:
        clean_code = _validate_twofa_code(code)
        h = self._twofa_headers(dsid, idms_token)
        h["security-code"] = clean_code
        resp = apple_tls.get(
            "https://gsa.apple.com/grandslam/GsService2/validate",
            headers=h, timeout=10, allow_redirects=False,
        )
        _check_code(resp, "trusted-device")

    def trigger_sms_factor(self, dsid: str, idms_token: str, phone_id: int = 1) -> None:
        resp = apple_tls.put(
            "https://gsa.apple.com/auth/verify/phone/",
            json={"phoneNumber": {"id": phone_id}, "mode": "sms"},
            headers=self._twofa_headers(dsid, idms_token),
            timeout=10,
            allow_redirects=False,
        )
        if resp is not None and not resp.ok:
            raise GSAError(f"SMS 2FA trigger failed (HTTP {resp.status_code})")

    def submit_sms_factor(self, code: str, dsid: str, idms_token: str, phone_id: int = 1) -> None:
        clean_code = _validate_twofa_code(code)
        body = {
            "phoneNumber": {"id": phone_id},
            "mode": "sms",
            "securityCode": {"code": clean_code},
        }
        resp = apple_tls.post(
            "https://gsa.apple.com/auth/verify/phone/securitycode",
            json=body, headers=self._twofa_headers(dsid, idms_token),
            timeout=10, allow_redirects=False,
        )
        _check_code(resp, "SMS")

    def _twofa_headers(self, dsid: str, idms_token: str) -> dict:
        identity_token = base64.b64encode(f"{dsid}:{idms_token}".encode()).decode()
        h = {
            "Content-Type": "text/x-xml-plist",
            "User-Agent": self.anisette.user_agent,
            "Accept": "text/x-xml-plist",
            "Accept-Language": "en-us",
            "X-Apple-Identity-Token": identity_token,
            "X-Apple-App-Info": "com.apple.gs.xcode.auth",
            "X-Xcode-Version": const.XCODE_VERSION,
            "X-Mme-Client-Info": self.anisette.client_info,
        }
        h.update(identity_headers(self.device, self.anisette))
        return h


def _encrypt_password(password: str, salt: bytes, iterations: int, protocol: str) -> bytes:
    p = hashlib.sha256(password.encode("utf-8")).digest()
    if protocol == "s2k_fo":
        p = p.hex().encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", p, salt, iterations, 32)


def _session_key(usr, name: str) -> bytes:
    k = usr.get_session_key()
    if k is None:
        raise GSAError("no SRP session key")
    return hmac.new(k, name.encode(), hashlib.sha256).digest()


def _decrypt_cbc(usr, data: bytes) -> bytes:
    key = _session_key(usr, "extra data key:")
    iv = _session_key(usr, "extra data iv:")[:16]
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    data = dec.update(data) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(data) + unpadder.finalize()


def _status(r: dict) -> str:
    s = r.get("Status", r)
    if not isinstance(s, dict):
        return "unknown status"
    return f"ec={s.get('ec')} em={_sanitize_msg(s.get('em'))!r} au={_sanitize_msg(s.get('au'))!r}"


def _check_code(resp, kind: str) -> None:
    """A rejected code comes back as HTTP 200 with a bare plist; fail closed on invalid replies."""
    if not resp.ok:
        raise GSAError(f"{kind} 2FA code rejected: HTTP {resp.status_code}")
    raw = resp.content or b""
    if not raw.strip():
        return
    try:
        body = plist.loads(raw)
    except Exception as e:
        raise GSAError(f"{kind} 2FA validation returned unreadable response") from e
    if not isinstance(body, dict) or body.get("ec"):
        msg = _sanitize_msg(body.get("em")) if isinstance(body, dict) else "invalid response"
        raise GSAError(f"{kind} 2FA code rejected: {msg or resp.status_code}")
