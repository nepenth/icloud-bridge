"""Encrypted session & local-store key management: persistent artifacts encrypted with libsodium
SecretBox using domain-separated HKDF subkeys derived from a master key held in the desktop
Secret Service keyring (or a 0600 fallback file only when keyring enforcement is disabled)."""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os

import nacl.exceptions
import nacl.secret
import nacl.utils
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .. import paths
from ..errors import AppleError

logger = logging.getLogger(__name__)

_ATTRS = {"application": "icp", "type": "master-key"}
_LABEL = "ApplePasswords-Linux master key"
_KEY_SIZE = nacl.secret.SecretBox.KEY_SIZE

# Versioned header prefix for domain-separated boxes so legacy raw-key boxes still decrypt cleanly.
_BOX_MAGIC = b"ICP2"
_MAX_SESSION_BYTES = 2 * 1024 * 1024


class SessionError(AppleError):
    """The stored session or encrypted store cannot be read with the current master key."""


def _require_keyring() -> bool:
    env = os.environ.get("ICP_REQUIRE_KEYRING", "").strip().lower()
    if env in ("1", "true", "yes", "on"):
        return True
    if env in ("0", "false", "no", "off"):
        return False
    return bool(paths.load_config().get("require_keyring", False))


def _decode_key(stored: bytes | str | None) -> bytes | None:
    if stored is None:
        return None
    raw = stored.encode() if isinstance(stored, str) else bytes(stored)
    if len(raw) == _KEY_SIZE:
        return raw
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except (binascii.Error, ValueError):
        return None
    return key if len(key) == _KEY_SIZE else None


def _key_from_secret_service(*, create: bool, allow_unlock: bool = True) -> bytes | None:
    try:
        import secretstorage
    except Exception:
        return None
    try:
        conn = secretstorage.dbus_init()
        coll = secretstorage.get_default_collection(conn)
        if coll.is_locked():
            if not allow_unlock:
                raise SessionError("desktop keyring is locked")
            if coll.unlock():
                logger.warning("keyring unlock dismissed")
                return None
        matches: list[bytes] = []
        unusable = False
        for item in coll.search_items(_ATTRS):
            key = _decode_key(item.get_secret())
            if key is not None:
                matches.append(key)
            else:
                unusable = True
        if len(matches) > 1 and len(set(matches)) > 1:
            raise SessionError(
                "multiple conflicting ICP master keys found in keyring; "
                "remove duplicates or run `icp logout --wipe-key` and `icp login`"
            )
        if matches:
            return matches[0]
        if unusable:
            logger.warning("keyring returned an unusable ICP master key")
        if unusable or not create:
            return None
        key = nacl.utils.random(_KEY_SIZE)
        coll.create_item(_LABEL, _ATTRS, base64.b64encode(key), replace=False)
        return key
    except SessionError:
        raise
    except Exception as e:  # dbus not running, no keyring, etc.
        logger.warning("Secret Service unavailable (%s)", e)
        return None


def _key_from_file(*, create: bool) -> bytes:
    if _require_keyring():
        raise SessionError(
            "Desktop keyring (Secret Service) is required (require_keyring enabled) "
            "but unavailable or locked. Unlock your login keyring and retry."
        )
    f = paths.fallback_key_file()
    if f.exists():
        raw = paths.read_private_bytes(f, max_bytes=256)
        key = _decode_key(raw)
        if key is not None:
            return key
    if not create:
        raise SessionError(
            "The existing ICP master key is unavailable. If the key is lost, "
            "run `icp logout --wipe-key`, then `icp login` to sign in again."
        )
    key = nacl.utils.random(_KEY_SIZE)
    paths.write_private_atomic(f, base64.b64encode(key))
    logger.warning("Stored master key at %s (0600) - less safe than the desktop keyring", f)
    return key


def _master_key(*, create: bool = True, allow_unlock: bool = True) -> bytes:
    if create:
        create = not any(f.exists() for f in (
            paths.session_file(), paths.vault_file(), paths.aliases_file(),
        ))
    key = _key_from_secret_service(create=create, allow_unlock=allow_unlock)
    return key if key is not None else _key_from_file(create=create)


def _derive_subkey(master: bytes, purpose: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_SIZE,
        salt=b"icp-local-store-v2",
        info=f"icp:{purpose}".encode("ascii"),
    ).derive(master)


def encrypt_blob(purpose: str, plaintext: bytes) -> bytes:
    """Encrypt `plaintext` under a purpose-separated subkey derived from the master key."""
    master = _master_key(create=True)
    subkey = _derive_subkey(master, purpose)
    return _BOX_MAGIC + bytes(nacl.secret.SecretBox(subkey).encrypt(plaintext))


def decrypt_blob(purpose: str, ciphertext: bytes, *, allow_unlock: bool = True) -> bytes:
    """Decrypt a blob for `purpose`. Accepts both v2 purpose-separated boxes and legacy v1 boxes."""
    master = _master_key(create=False, allow_unlock=allow_unlock)
    if ciphertext.startswith(_BOX_MAGIC):
        subkey = _derive_subkey(master, purpose)
        return nacl.secret.SecretBox(subkey).decrypt(ciphertext[len(_BOX_MAGIC):])
    # Legacy v1 SecretBox encrypted directly with the master key.
    return nacl.secret.SecretBox(master).decrypt(ciphertext)


def _write_private(f, data: bytes) -> None:
    paths.write_private_atomic(f, data)


def save(data: dict) -> None:
    blob = encrypt_blob("session", json.dumps(data).encode("utf-8"))
    paths.write_private_atomic(paths.session_file(), blob)


def load(*, allow_unlock: bool = True) -> dict | None:
    f = paths.session_file()
    if not f.exists():
        return None
    raw = paths.read_private_bytes(f, max_bytes=_MAX_SESSION_BYTES)
    try:
        data = json.loads(decrypt_blob("session", raw, allow_unlock=allow_unlock).decode("utf-8"))
    except (nacl.exceptions.CryptoError, ValueError) as e:
        raise SessionError(
            f"cannot decrypt {f} - the master key no longer matches it (the keyring entry was "
            "lost or replaced). Run `icp logout --wipe-key`, then `icp login` to sign in again."
        ) from e
    if not isinstance(data, dict):
        raise SessionError(f"corrupt session data in {f}")
    return data


def clear() -> None:
    paths.shred_and_unlink(paths.session_file())


def wipe_master_key() -> tuple[bool, str]:
    """Delete the ICP master key from Secret Service and shred any fallback file.
    Returns (keyring_cleared_or_absent, detail_message)."""
    paths.shred_and_unlink(paths.fallback_key_file())
    try:
        import secretstorage
    except Exception:
        return True, "local key file wiped (Secret Service library unavailable)"
    try:
        conn = secretstorage.dbus_init()
        coll = secretstorage.get_default_collection(conn)
        if coll.is_locked() and coll.unlock():
            return False, "desktop keyring remained locked; ICP master key was NOT deleted from keyring"
        for item in list(coll.search_items(_ATTRS)):
            item.delete()
        if list(coll.search_items(_ATTRS)):
            return False, "ICP master key still present in desktop keyring after delete"
        return True, "master key wiped from keyring and disk"
    except Exception as e:
        if os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
            return False, f"could not delete master key from desktop keyring ({e})"
        return True, "local key file wiped (no active desktop keyring session)"
