"""Minimal NSKeyedArchiver expander: resolve the `plistlib.UID` object graph Apple uses for
the per-TLKShare `IESCiphertext` into plain Python, with strict binary-plist, size, depth,
node-count, and cycle guards."""

from __future__ import annotations

import plistlib

_MAX_ARCHIVE_BYTES = 4 * 1024 * 1024
_MAX_DEPTH = 32
_MAX_VISITS = 10_000


def expand(data: bytes):
    """Expand an NSKeyedArchiver binary plist into plain Python (dicts/lists/bytes/str/None)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > _MAX_ARCHIVE_BYTES:
        raise ValueError("NSKeyedArchiver payload missing or too large")
    if not bytes(data).startswith(b"bplist00"):
        raise ValueError("NSKeyedArchiver payload must be a binary plist")

    plist = plistlib.loads(bytes(data), fmt=plistlib.FMT_BINARY)
    if not isinstance(plist, dict):
        raise ValueError("NSKeyedArchiver root is not a dict")
    objects = plist.get("$objects")
    if not isinstance(objects, list):
        raise ValueError("NSKeyedArchiver missing $objects list")

    visits = 0
    active: set[int] = set()

    def resolve(node, depth: int = 0):
        nonlocal visits
        if depth > _MAX_DEPTH:
            raise ValueError("NSKeyedArchiver exceeded maximum nesting depth")
        visits += 1
        if visits > _MAX_VISITS:
            raise ValueError("NSKeyedArchiver exceeded maximum object expansion count")

        if isinstance(node, plistlib.UID):
            idx = node.data
            if idx < 0 or idx >= len(objects):
                raise ValueError(f"NSKeyedArchiver UID out of range: {idx}")
            if idx in active:
                raise ValueError(f"NSKeyedArchiver cycle detected at UID {idx}")
            active.add(idx)
            try:
                return resolve(objects[idx], depth + 1)
            finally:
                active.discard(idx)
        if node == "$null":
            return None
        if isinstance(node, dict):
            is_object = "$class" in node
            out = {k: resolve(v, depth + 1) for k, v in node.items() if not k.startswith("$")}
            if is_object:
                if "NS.data" in out:
                    return out["NS.data"]
                if "NS.string" in out:
                    return out["NS.string"]
                if "NS.objects" in out:
                    return out["NS.objects"]
            return out
        if isinstance(node, list):
            return [resolve(v, depth + 1) for v in node]
        return node

    top = plist.get("$top")
    if isinstance(top, dict) and "root" in top:
        return resolve(top["root"])
    return resolve(top)
