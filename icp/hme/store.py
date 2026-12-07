"""Encrypted local cache of Hide My Email aliases (read by the native host). Uses a
domain-separated libsodium SecretBox subkey and atomic 0600 writes."""

from __future__ import annotations

import dataclasses
import json
import logging

import nacl.exceptions

from .. import paths
from ..auth.session import SessionError, decrypt_blob, encrypt_blob
from .client import HmeAlias

_MAX_ALIASES_BYTES = 4 * 1024 * 1024
_MAX_ALIASES = 10_000


def save_aliases(aliases: list[HmeAlias]) -> None:
    payload = json.dumps({"aliases": [dataclasses.asdict(a) for a in aliases]}).encode("utf-8")
    blob = encrypt_blob("aliases", payload)
    paths.write_private_atomic(paths.aliases_file(), blob)


def _str(v) -> str:
    return v if isinstance(v, str) else ""


def _num(v) -> float:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0.0


def load_aliases(*, strict: bool = False) -> list[HmeAlias]:
    f = paths.aliases_file()
    if not f.exists():
        return []
    raw = paths.read_private_bytes(f, max_bytes=_MAX_ALIASES_BYTES)
    try:
        data = json.loads(decrypt_blob("aliases", raw).decode("utf-8"))
    except (nacl.exceptions.CryptoError, ValueError) as e:
        if strict:
            raise
        logging.getLogger(__name__).warning(
            "cannot decrypt %s with the current master key (file kept intact)", f
        )
        raise SessionError(f"cannot decrypt {f} with the current master key") from e
    if not isinstance(data, dict) or not isinstance(data.get("aliases"), list):
        raise SessionError(f"corrupt alias cache in {f}")
    out = []
    for a in data["aliases"][:_MAX_ALIASES]:
        if not isinstance(a, dict):
            continue
        out.append(HmeAlias(
            anonymous_id=_str(a.get("anonymous_id")),
            address=_str(a.get("address")),
            label=_str(a.get("label")),
            note=_str(a.get("note")),
            forward_to=_str(a.get("forward_to")),
            is_active=a.get("is_active") is True,
            domain=_str(a.get("domain")),
            created_at=_num(a.get("created_at")),
        ))
    return out
