"""Encrypted local vault of decrypted credentials (read by the native host). Persisted with a
domain-separated libsodium SecretBox subkey derived from the master key, written atomically 0600."""

from __future__ import annotations

import json
import logging

import nacl.exceptions

from .. import paths
from ..auth.session import SessionError, decrypt_blob, encrypt_blob
from .host import Credential, CredentialStore

_MAX_VAULT_BYTES = 16 * 1024 * 1024
_MAX_CREDENTIALS = 50_000


def save_vault(store: CredentialStore) -> None:
    creds = [c.public_dict() for c in store.all()]
    blob = encrypt_blob("vault", json.dumps({"credentials": creds}).encode("utf-8"))
    paths.write_private_atomic(paths.vault_file(), blob)


def _str(v) -> str:
    return v if isinstance(v, str) else ""


def _num(v) -> float:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0.0


def load_vault(*, strict: bool = False) -> CredentialStore:
    f = paths.vault_file()
    if not f.exists():
        return CredentialStore([])
    raw = paths.read_private_bytes(f, max_bytes=_MAX_VAULT_BYTES)
    try:
        data = json.loads(decrypt_blob("vault", raw).decode("utf-8"))
    except (nacl.exceptions.CryptoError, ValueError) as e:
        if strict:
            raise
        logging.getLogger(__name__).warning(
            "cannot decrypt %s with the current master key (file kept intact; "
            "run `icp logout --wipe-key` and `icp login` to rebuild)", f
        )
        raise SessionError(
            f"cannot decrypt {f} with the current master key; run `icp sync` or `icp login`"
        ) from e
    if not isinstance(data, dict) or not isinstance(data.get("credentials"), list):
        raise SessionError(f"corrupt vault payload in {f}")
    raw_creds = data["credentials"][:_MAX_CREDENTIALS]
    creds = [
        Credential(
            domain=_str(c.get("domain")),
            username=_str(c.get("username")),
            password=_str(c.get("password")),
            title=_str(c.get("title")),
            mdat=_num(c.get("mdat")),
            notes=_str(c.get("notes")),
            last_used=_num(c.get("last_used")),
            totp=_str(c.get("totp")),
            group=_str(c.get("group")),
        )
        for c in raw_creds
        if isinstance(c, dict)
    ]
    return CredentialStore(creds)
