"""Persistent local device identity - generated once, reused forever, so a stable
X-Mme-Device-Id lets Apple remember the 2FA approval and stop re-prompting. Anisette supplies
the volatile X-Apple-I-MD* machine data and may override these values."""

from __future__ import annotations

import base64
import json
import locale
import os
import re
import uuid
from datetime import datetime, timezone

from .. import paths
from ..errors import AppleError

_UUID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")
_SERIAL_RE = re.compile(r"^[A-Za-z0-9-]{4,32}$")


class DeviceError(AppleError):
    pass


def _validate_uuid(value: str, field: str) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value.strip()):
        raise DeviceError(f"invalid {field} in device identity")
    return value.strip().upper()


def _validate_serial(value: str) -> str:
    if not isinstance(value, str) or not _SERIAL_RE.fullmatch(value.strip()):
        raise DeviceError("invalid serial in device identity")
    return value.strip().upper()


def _system_locale() -> str:
    """Resolve locale without deprecated `locale.getdefaultlocale()` (removed in Python 3.15)."""
    try:
        loc = locale.getlocale()[0]
        if loc and re.fullmatch(r"[A-Za-z]{2,3}(_[A-Za-z0-9]{2,8})?", loc):
            return loc
    except ValueError:
        pass
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = (os.environ.get(var) or "").split(".", 1)[0].split("@", 1)[0]
        if val and val not in ("C", "POSIX") and re.fullmatch(r"[A-Za-z]{2,3}(_[A-Za-z0-9]{2,8})?", val):
            return val
    return "en_US"


class Device:
    def __init__(self, device_id: str, serial: str, local_user_uuid: str):
        self.device_id = _validate_uuid(device_id, "device_id")
        self.serial = _validate_serial(serial)
        self.local_user_uuid = _validate_uuid(local_user_uuid, "local_user_uuid")

    @classmethod
    def load_or_create(cls) -> "Device":
        f = paths.device_file()
        if f.exists():
            raw = paths.read_private_bytes(f, max_bytes=16 * 1024)
            try:
                data = json.loads(raw.decode("utf-8"))
            except ValueError as e:
                raise DeviceError(f"corrupt device identity file: {f}") from e
            if not isinstance(data, dict):
                raise DeviceError(f"corrupt device identity file: {f}")
            return cls(data.get("device_id", ""), data.get("serial", ""),
                       data.get("local_user_uuid", ""))
        dev = cls(
            device_id=str(uuid.uuid4()).upper(),
            # Mac-like 12-char serial; replaced by anisette's if it provides one.
            serial="C02" + uuid.uuid4().hex[:9].upper(),
            local_user_uuid=str(uuid.uuid4()).upper(),
        )
        dev.save()
        return dev

    def save(self) -> None:
        payload = json.dumps(
            {
                "device_id": self.device_id,
                "serial": self.serial,
                "local_user_uuid": self.local_user_uuid,
            },
            indent=2,
        ).encode("utf-8")
        paths.write_private_atomic(paths.device_file(), payload)

    def meta_headers(self) -> dict:
        """Fallback identity headers; anisette values override the X-Apple-I-MD* ones."""
        now = datetime.now(timezone.utc).replace(microsecond=0)
        loc = _system_locale()
        return {
            "X-Apple-I-Client-Time": now.isoformat().replace("+00:00", "Z"),
            "X-Apple-I-TimeZone": "UTC",
            "loc": loc,
            "X-Apple-Locale": loc,
            "X-Apple-I-MD-RINFO": "17106176",
            "X-Apple-I-MD-LU": base64.b64encode(
                self.local_user_uuid.upper().encode()
            ).decode(),
            "X-Mme-Device-Id": self.device_id.upper(),
            "X-Apple-I-SRL-NO": self.serial,
        }
