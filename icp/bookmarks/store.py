"""Encrypted local cache of decrypted Safari iCloud Bookmarks.

Uses a domain-separated libsodium SecretBox subkey (`bookmarks`) and atomic 0600 writes,
matching `icp/vault/store.py` and `icp/hme/store.py`.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import time

import nacl.exceptions

from .. import paths
from ..auth.session import SessionError, decrypt_blob, encrypt_blob
from .client import BookmarkNode

_MAX_BOOKMARKS_BYTES = 16 * 1024 * 1024
_MAX_NODES = 50_000


def save_bookmarks(nodes: list[BookmarkNode]) -> None:
    payload = json.dumps({
        "synced_at": time.time(),
        "nodes": [dataclasses.asdict(n) for n in nodes[:_MAX_NODES]],
    }).encode("utf-8")
    blob = encrypt_blob("bookmarks", payload)
    paths.write_private_atomic(paths.bookmarks_file(), blob)


def _str(v) -> str:
    return v if isinstance(v, str) else ""


def _num(v) -> float:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0.0


def _pos(v) -> list[list]:
    if not isinstance(v, list):
        return []
    out: list[list] = []
    for item in v[:64]:
        if isinstance(item, list) and len(item) >= 3:
            sv, dev, cid = item[0], item[1], item[2]
            if (isinstance(sv, int) and not isinstance(sv, bool)
                    and isinstance(dev, str)
                    and isinstance(cid, int) and not isinstance(cid, bool)):
                out.append([sv, dev, cid])
    return out


def _int(v, default: int = 1) -> int:
    return int(v) if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else default


def load_bookmarks_with_meta(*, strict: bool = False) -> tuple[list[BookmarkNode], float]:
    f = paths.bookmarks_file()
    if not f.exists():
        return [], 0.0
    raw = paths.read_private_bytes(f, max_bytes=_MAX_BOOKMARKS_BYTES)
    try:
        data = json.loads(decrypt_blob("bookmarks", raw).decode("utf-8"))
    except (nacl.exceptions.CryptoError, ValueError) as e:
        if strict:
            raise
        logging.getLogger(__name__).warning(
            "cannot decrypt %s with the current master key (file kept intact)", f
        )
        raise SessionError(f"cannot decrypt {f} with the current master key") from e
    if not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
        raise SessionError(f"corrupt bookmarks cache in {f}")
    synced_at = _num(data.get("synced_at"))
    out: list[BookmarkNode] = []
    for item in data["nodes"][:_MAX_NODES]:
        if not isinstance(item, dict):
            continue
        kind = _str(item.get("kind"))
        if kind not in ("folder", "bookmark"):
            continue
        out.append(BookmarkNode(
            id=_str(item.get("id")),
            kind=kind,
            title=_str(item.get("title")),
            url=_str(item.get("url")),
            parent_id=_str(item.get("parent_id")),
            position=_pos(item.get("position")),
            date_added=_num(item.get("date_added")),
            is_tab_group=item.get("is_tab_group") is True,
            etag=_str(item.get("etag")),
            protection_tag=_str(item.get("protection_tag")),
            title_gen=_int(item.get("title_gen"), 1),
            parent_gen=_int(item.get("parent_gen"), 1),
        ))
    return out, synced_at


def load_bookmarks(*, strict: bool = False) -> list[BookmarkNode]:
    nodes, _ = load_bookmarks_with_meta(strict=strict)
    return nodes
