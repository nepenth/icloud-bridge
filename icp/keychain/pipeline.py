"""Decryption pipeline: composes the primitives into the unwrap chain
tlkshare -> TLK -> class key -> item key -> item plist -> credential. See RESEARCH.md."""

from __future__ import annotations

import base64
import binascii
import hmac
import logging
import math
import plistlib
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import ec

from ..proto.codec import decode_fields, first, first_str
from ..transport import ckks
from . import crypto as kc, nska
from ..vault.host import CredentialStore

log = logging.getLogger(__name__)

# item-record fields that are NOT part of the per-item authenticated data (everything else is)
_AAD_EXCLUDED = {"gen", "pcspublickey", "UUID", "data", "pcsservice", "pcspublicidentity",
                 "parentkeyref", "uploadver", "wrappedkey", "encver"}


def _b64decode_strict(raw: str) -> bytes:
    cleaned = "".join(raw.split())
    return base64.b64decode(cleaned, validate=True)


def _le8(n: int) -> bytes:
    """64-bit two's-complement little-endian (Rust i64/u64 `.to_le_bytes`). Masks to 64 bits so
    proto int64 negatives (which arrive as large unsigned varints) don't raise OverflowError."""
    return (int(n) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")


def authenticated_data_v2(uuid: str, fields: dict, *, encver: int, gen: int,
                          parent_key_id: str) -> list[bytes]:
    """Build the AES-SIV associated-data values for an `item` record (encver 2): the item's
    authenticated metadata as a by-key-sorted map, values in key order (after the leading IV)."""
    aad = {
        "UUID": uuid.encode(),
        "encver": _le8(encver),
        "gen": _le8(gen),
        "wrappedkey": parent_key_id.encode(),  # the parent class key's id, not the wrappedkey field
    }
    if fields.get("pcsservice") is not None:
        aad["pcsservice"] = _le8(fields["pcsservice"])
    for _pcs in ("pcspublicidentity", "pcspublickey"):
        v = fields.get(_pcs)
        if isinstance(v, (bytes, bytearray)):
            aad[_pcs] = bytes(v)
    for name, val in fields.items():
        if name in _AAD_EXCLUDED or name.startswith("server_"):
            continue
        if isinstance(val, str):
            aad[name] = val.encode()
        elif isinstance(val, (bytes, bytearray)):
            aad[name] = bytes(val)
        elif isinstance(val, ckks.CKDate):               # RFC3339 seconds, 'Z' suffix
            if not math.isfinite(val.time):
                raise ValueError("non-finite CKDate timestamp")
            dt = datetime.fromtimestamp(int(val.time), tz=timezone.utc)
            aad[name] = dt.strftime("%Y-%m-%dT%H:%M:%SZ").encode()
        elif isinstance(val, bool):                      # before int - bool is an int subclass
            aad[name] = _le8(1 if val else 0)
        elif isinstance(val, float):                     # (value as u64).to_le_bytes()
            if not math.isfinite(val):
                raise ValueError("non-finite float in item AAD")
            aad[name] = (int(val) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        elif isinstance(val, int):                       # signedValue: i64 little-endian
            aad[name] = _le8(val)
    return [aad[k] for k in sorted(aad)]


def unwrap_tlkshares(tlkshares, our_peer_id: str,
                     our_encryption_key: ec.EllipticCurvePrivateKey) -> dict:
    """Return {tlkUuid: TLK key bytes} for every valid TLKShare addressed to us.

    Rejects poisoned shares, invalid key lengths, malformed base64/NSKA blobs, and drops any
    TLK UUID that has conflicting key bytes within the same share set.
    """
    tlks: dict[str, bytes] = {}
    conflicted: set[str] = set()
    for share in tlkshares:
        if share.get_str("receiver") != our_peer_id:
            continue
        poisoned = share.fields.get("poisoned")
        if poisoned not in (None, 0, False, "0"):
            continue
        wrapped = share.get_str("wrappedkey")
        if not wrapped:
            continue
        try:
            ies = nska.expand(_b64decode_strict(wrapped))
            serialized = kc.ecies_decrypt_sf(our_encryption_key, ies)
            f = decode_fields(serialized)
            key_id, tlk = first_str(f, 1), first(f, 4)
        except Exception:
            continue                           # skip a poisoned/foreign share, keep the rest
        if not key_id or not isinstance(tlk, (bytes, bytearray)) or len(tlk) != 64:
            continue
        if key_id in conflicted:
            continue
        tlk_bytes = bytes(tlk)
        existing = tlks.get(key_id)
        if existing is not None and not hmac.compare_digest(existing, tlk_bytes):
            log.warning("conflicting TLK bytes for uuid %s; dropping conflicted uuid", key_id)
            tlks.pop(key_id, None)
            conflicted.add(key_id)
            continue
        tlks[key_id] = tlk_bytes
    return tlks


def unwrap_class_keys(synckeys, tlks: dict) -> dict:
    """Return {keyId: class-key (64B SIV)} by unwrapping each synckey with its parent TLK.
    One malformed or tampered synckey is skipped rather than aborting the entire sync."""
    keys: dict[str, bytes] = {}
    for sk in synckeys:
        parent = sk.get_str("parentkeyref")
        tlk = tlks.get(parent)
        if tlk is None:
            continue
        wrapped = sk.get_str("wrappedkey")
        if not wrapped:
            continue
        try:
            key = kc.siv_unwrap(tlk, _b64decode_strict(wrapped))
        except (Exception, binascii.Error):
            log.debug("skipped unreadable synckey %s", sk.record_name)
            continue
        if len(key) != 64:
            continue
        keys[sk.record_name] = key
    return keys


def decrypt_items(items, class_keys: dict) -> list[dict]:
    """Decrypt each `item` record whose parent class key we hold -> the item plist dict.
    Per-record errors are isolated so one bad record cannot abort vault decryption."""
    out = []
    for it in items:
        parent = it.get_str("parentkeyref")
        ck = class_keys.get(parent)
        data = it.get_bytes("data")
        wrapped = it.get_str("wrappedkey")
        if ck is None or data is None or not wrapped:
            continue
        try:
            item_key = kc.siv_unwrap(ck, _b64decode_strict(wrapped))
            encver = it.fields.get("encver", 2)
            gen = it.fields.get("gen", 0)
            aad = authenticated_data_v2(it.record_name, it.fields, encver=encver, gen=gen,
                                        parent_key_id=parent)
            plaintext = kc.decrypt_item(item_key, data, aad)
            parsed = plistlib.loads(plaintext)
            if isinstance(parsed, dict):
                out.append(parsed)
        except Exception:
            continue  # skip an item we can't decrypt, keep the rest
    return out


def build_credential_store(records_by_type: dict, our_peer_id: str,
                           our_encryption_key: ec.EllipticCurvePrivateKey,
                           tlks: dict | None = None) -> CredentialStore:
    """Full pipeline: grouped CKKS records -> decrypted CredentialStore."""
    return CredentialStore.from_items(
        decrypt_all(records_by_type, our_peer_id, our_encryption_key, tlks))


def decrypt_all(records_by_type: dict, our_peer_id: str,
                our_encryption_key: ec.EllipticCurvePrivateKey, tlks: dict | None = None) -> list[dict]:
    """Decrypt all keychain items, including service keys used by shared groups.
    Recoverable TLKs (from fetchRecoverableTLKShares) take precedence over zone tlkshares."""
    plain_tlks = unwrap_tlkshares(records_by_type.get("tlkshare", []), our_peer_id,
                                  our_encryption_key)
    merged_tlks = dict(plain_tlks)
    if tlks:
        for key_id, tlk in tlks.items():
            if isinstance(tlk, (bytes, bytearray)) and len(tlk) == 64:
                merged_tlks[key_id] = bytes(tlk)
    class_keys = unwrap_class_keys(records_by_type.get("synckey", []), merged_tlks)
    return decrypt_items(records_by_type.get("item", []), class_keys)
