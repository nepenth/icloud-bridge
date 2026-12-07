"""Redacted diagnostic logging."""

from __future__ import annotations

from collections import Counter
import json
import logging
import os
import plistlib
import time
import unicodedata
from pathlib import Path

from . import paths
from .keychain import pipeline
from .octagon.client import load_peer_keys
from .sharing import groups as sharing
from .transport import ckks, cloudkit
from .vault.host import CredentialStore, classify_item

_SECRET_HINTS = (
    "token", "pet", "sk", "spd", "m1", "m2", "a2k", "secret", "password", "passwd",
    "passcode", "passphrase", "pwd", "pin", "otp", "totp", "bearer", "hmac",
    "cookie", "auth", "prk", "et", "key", "salt", "challenge", "session", "credential",
    "dsid", "dsprsid", "idms", "email", "phone", "name", "alias", "address",
    "appleid", "user", "serial",
)
_SECRET_KEYS = {"fn", "ln", "c", "s", "b", "u", "p"}


def _sanitize_text(value: str) -> str:
    out = []
    for ch in str(value):
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf") or ord(ch) == 0x7F:
            out.append(" ")
        else:
            out.append(ch)
    return " ".join("".join(out).split())


def _is_sensitive_key(key: str) -> bool:
    low = key.lower()
    return low in _SECRET_KEYS or any(hint in low for hint in _SECRET_HINTS)


def _looks_like_secret_value(value: str) -> bool:
    low = value.lower()
    return low.startswith("otpauth://") or value.startswith("eyJ")


def redact(value, key: str = "", *, _sensitive_parent: bool = False):
    sensitive = _sensitive_parent or _is_sensitive_key(key)
    if isinstance(value, (bytes, bytearray)):
        return f"<bytes:{len(value)}>"
    if isinstance(value, dict):
        return {k: redact(v, str(k), _sensitive_parent=sensitive) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v, key, _sensitive_parent=sensitive) for v in value]
    if isinstance(value, str):
        if sensitive or _looks_like_secret_value(value):
            return f"<redacted:{len(value)}>"
        if len(value) > 80:
            return f"<str:{len(value)}>"
        return value
    if sensitive and value is not None:
        return f"<redacted:{type(value).__name__}>"
    return value


def start() -> Path:
    """Attach a 0600-from-creation DEBUG file handler scoped to `icp.login`; return log path."""
    path = paths.config_dir() / f"debug-{int(time.time())}-{os.getpid()}.log"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, 0o600)
    stream = os.fdopen(fd, "w", encoding="utf-8")
    handler = logging.StreamHandler(stream)
    handler.setLevel(logging.DEBUG)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger = logging.getLogger("icp.login")
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    return path


def dump(logger: logging.Logger, label: str, obj) -> None:
    logger.debug("%s (redacted):\n%s", label, json.dumps(redact(obj), indent=2, default=str))


def dump_token_dict(logger: logging.Logger, spd: dict) -> None:
    """Log the available app tokens by name + expiry - the most useful single artifact."""
    t = spd.get("t") or {}
    logger.debug("spd contains %d app token(s):", len(t))
    for name, entry in t.items():
        if isinstance(entry, dict):
            logger.debug("  token %r -> fields=%s expiry=%s",
                         name, list(entry.keys()), entry.get("expiry"))
        else:
            logger.debug("  token %r -> %s", name, type(entry).__name__)
    logger.debug("spd top-level keys: %s", list(spd.keys()))
    logger.debug("ids present: adsid=%s DsPrsId=%s GsIdmsToken=%s",
                 bool(spd.get("adsid")), bool(spd.get("DsPrsId")), bool(spd.get("GsIdmsToken")))


def zone_report(client, out) -> None:
    """Report record and decryption counts without exposing credential values."""
    tlks, view_synckeys = client.fetch_recoverable_tlks()
    out(f"TLKs via fetchRecoverableTLKShares: {len(tlks)}")

    per_zone: dict[str, dict] = {}
    all_records: dict[str, list] = {"synckey": list(view_synckeys)}
    for zone in ckks.KEYCHAIN_ZONES:
        zid = ckks.record_zone_identifier(zone, client.user_id)
        types: Counter = Counter()
        items, continuation, err = [], None, ""
        try:
            while True:
                page = ckks.parse_retrieve_changes_response(client.transport.fetch_records(
                    ckks.build_retrieve_changes_request(zid, continuation)))
                for r in page["records"]:
                    types[r.type] += 1
                    all_records.setdefault(r.type, []).append(r)
                    if r.type == "item":
                        items.append(r)
                continuation = page.get("continuation_token")
                if page.get("status") != 1 or not continuation:
                    break
        except cloudkit.CloudKitError as e:
            err = f"error {getattr(e, 'code', '')}".strip()
        per_zone[zone] = {"types": types, "items": items, "err": err}

    keys = load_peer_keys(client.record["octagon"])
    plain = pipeline.unwrap_tlkshares(all_records.get("tlkshare", []),
                                      client.record["octagon"]["peer_id"],
                                      keys.encryption.private_key)
    class_keys = pipeline.unwrap_class_keys(all_records.get("synckey", []), {**plain, **tlks})

    out("")
    out(f"{'zone':<24} {'records':>8} {'items':>6} {'decrypted':>9}  types / status")
    agrps: Counter = Counter()
    kinds: dict[str, Counter] = {}
    for zone, z in per_zone.items():
        dec = pipeline.decrypt_items(z["items"], class_keys)
        for it in dec:
            g = _sanitize_text(str(it.get("agrp") or "?"))
            agrps[(zone, g)] += 1
            kind = classify_item(it)[0]
            kinds.setdefault(f"{zone} {g}", Counter())[kind] += 1
            shape = kinds[f"{zone} {g}"]
            shape["+srvr"] += bool(it.get("srvr"))
            shape["+acct"] += bool(it.get("acct"))
            raw = it.get("v_Data") or b""
            if isinstance(raw, (bytes, bytearray)) and raw[:6] == b"bplist":
                shape["+v_plist"] += 1
                try:
                    pl = plistlib.loads(bytes(raw), fmt=plistlib.FMT_BINARY)
                    if isinstance(pl, dict):
                        for k in pl:
                            shape[f"key:{_sanitize_text(str(k))}"] += 1
                except Exception:
                    pass
            elif raw:
                shape["+v_other"] += 1
        status = z["err"] or ", ".join(f"{t}={n}" for t, n in sorted(z["types"].items())) or "empty"
        out(f"{zone:<24} {sum(z['types'].values()):>8} {len(z['items']):>6} {len(dec):>9}  {_sanitize_text(status)}")

    out("")
    out("decrypted items by zone + access group (kind as icp classifies it):")
    for (zone, g), n in sorted(agrps.items()):
        k = ", ".join(f"{kd}={c}" for kd, c in kinds[f"{zone} {g}"].most_common())
        out(f"  {zone:<14} {g:<55} {n:>5}  {k}")


def _probe_scope(transport, bundle, scope, dbnum, out) -> None:
    out("")
    out(f"  [{scope} DB] enumerating zones (RetrieveZoneChanges)...")
    zones, continuation = [], None
    try:
        for _ in range(25):
            page = ckks.parse_zone_changes_response(transport.fetch_zone_changes(
                continuation, bundle=bundle, database_scope=scope, database=dbnum))
            zones.extend(page["zones"])
            continuation = page.get("continuation_token")
            if page.get("status") == 2 or not continuation:
                break
            time.sleep(0.3)
    except cloudkit.CloudKitError as e:
        out(f"    zone list FAILED code={getattr(e, 'code', '')} "
            f"http={getattr(e, 'http_status', '')}")
        return
    except Exception as e:  # noqa: BLE001 - diagnostics must not crash
        out(f"    zone list error: {type(e).__name__}")
        return

    live = [z for z in zones if z.get("change_type") != 2]
    out(f"    zones returned: {len(zones)} ({len(live)} live, rest deleted)")
    for z in live:
        out(f"      zone {_sanitize_text(z['name'])!r}  owner={_sanitize_text(z['owner'])!r}  "
            f"changeType={z['change_type']}")

    group_zones = [z for z in live if str(z["name"]).startswith("group-")]
    for z in group_zones:
        time.sleep(0.3)
        types: Counter = Counter()
        continuation = None
        try:
            for _ in range(10):
                raw = transport.fetch_records(
                    ckks.build_retrieve_changes_request(z["raw"], continuation),
                    bundle=bundle, database_scope=scope, database=dbnum)
                page = ckks.parse_retrieve_changes_response(raw)
                for r in page["records"]:
                    types[r.type] += 1
                continuation = page.get("continuation_token")
                if page.get("status") != 1 or not continuation:
                    break
            summary = ", ".join(f"{t}={n}" for t, n in sorted(types.items())) or "empty"
            out(f"      records in {_sanitize_text(z['name'])!r}: {sum(types.values())}  ({summary})")
        except cloudkit.CloudKitError as e:
            out(f"      records in {_sanitize_text(z['name'])!r}: FAILED code={getattr(e, 'code', '')}")
        except Exception as e:  # noqa: BLE001 - diagnostics must not crash
            out(f"      records in {_sanitize_text(z['name'])!r}: error {type(e).__name__}")


def sharing_report(record: dict, device, anisette, out, *,
                   container: str | None = None, bundle: str | None = None) -> None:
    """Report shared-group zones and record counts without writing to CloudKit."""
    container = container or cloudkit.KCSHARING_CONTAINER
    bundle = bundle or cloudkit.KCSHARING_BUNDLE

    mme = record.get("mme") or {}
    tokens = mme.get("tokens") or {}
    ck_token = tokens.get("cloudKitToken")
    mme_dsid = str(mme.get("dsid") or record.get("dsid_numeric") or "")
    mme_token = mme.get("mmeAuthToken")
    if not ck_token or not mme_token:
        out("no cloudKitToken/mmeAuthToken in session - run `icp sync` once, then retry")
        return

    out(f"container {_sanitize_text(container)}  (bundle {_sanitize_text(bundle)})")
    try:
        user_id = cloudkit.ck_app_init(container, bundle, mme_dsid, mme_token, anisette)
    except cloudkit.CloudKitError as e:
        out(f"  ckAppInit FAILED (http={getattr(e, 'http_status', '')})")
        out("  -> this account/token cannot open the container (or it does not exist).")
        return
    out("  ckAppInit ok - per-container cloudKitUserId resolved (container is reachable)")

    dev = cloudkit.DeviceConfig(
        device_uuid=getattr(device, "device_id", ""),
        serial=getattr(device, "serial", "") or "0000000000",
        name=getattr(device, "name", "") or "Mac")
    transport = cloudkit.CloudKitTransport(ck_token, user_id, dev, anisette, container=container)

    for scope, dbnum in (("Private", cloudkit.DB_PRIVATE), ("Shared", cloudkit.DB_SHARED)):
        _probe_scope(transport, bundle, scope, dbnum, out)


def groups_report(client, out) -> None:
    """Report decryptable groups and item counts without exposing credential values."""
    tlks, view_synckeys = client.fetch_recoverable_tlks()
    records = client.sync_keychain()
    records.setdefault("synckey", []).extend(view_synckeys)
    keys = load_peer_keys(client.record["octagon"])
    items = pipeline.decrypt_all(records, client.record["octagon"]["peer_id"],
                                 keys.encryption.private_key, tlks)
    groups = sharing.fetch_groups(client.record, client.device, client.anisette, items)
    out(f"shared groups opened: {len(groups)}")
    for g in groups:
        kinds = Counter(classify_item(it)[0] for it in g["items"])
        agrps = Counter(_sanitize_text(str(it.get("agrp") or "?")) for it in g["items"])
        logins = len(CredentialStore.from_items(g["items"]))
        gname = _sanitize_text(g["name"] or "(no name)")
        out(f"  {gname!r:<24} items={len(g['items']):>3}  logins={logins:>3}  "
            + ", ".join(f"{k}={n}" for k, n in kinds.most_common()))
        for a, n in agrps.most_common():
            out(f"      {a:<50} {n:>3}")
