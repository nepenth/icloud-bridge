"""Safari CloudKit Bookmarks write operations (create / update / move / delete).

Uses the empirically verified CloudKit protocol for `com.apple.SafariShared.WBSCloudBookmarksStore`:
- `RecordSaveRequest` (op 210 on `/ckdatabase/api/client/record/modify`) with
  `zoneProtectionInfoTag` (field 7) and, on updates, `merge=True` + `etag` (field 4) +
  `recordProtectionInfoTag` (field 8).
- `RecordDeleteRequest` (op 214 on `/ckdatabase/api/client/record/modify`) with `etag` (field 2).
- `IdentityHash`: `HMAC-SHA256(EncryptionInfo.Key, "<Title>/<URL>") || KeyID[-4:]` for
  `BookmarkLeaf`, and `HMAC-SHA256(EncryptionInfo.Key, "<Title>") || KeyID[-4:]` for
  `BookmarkList`.
- `MinimumAPIVersion = 1`, `ShowIconOnly = NSKeyedArchiver(False)`, `DateAdded = NSDate`,
  `WBSCRDTPosition` zlib-compressed JSON (`changeID = 0`), and Apple-signed `PCSShareProtection`
  with fresh random 12-byte AES-GCM IVs per encrypted field.

Hard safety guardrails:
- Never modifies or deletes built-in Safari system records (`TopBookmark`, `Favorites Bar`,
  `Bookmarks Menu`, `Reading List`, `EncryptionInfo`, `MigrationState`).
- Refuses non-http/https URLs.
- Caps batch size and refuses bulk deletions (> 10 deletes) unless explicitly confirmed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import plistlib
import time
import uuid
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ..proto.codec import ProtoError, Writer, decode_fields, first, first_str
from ..sharing import groups, pcs
from ..transport import ckks, cloudkit
from . import client as bm
from .client import BookmarkError, TOP_BOOKMARK_ID, is_safe_bookmark_url

CKDATABASE_RECORD_MODIFY_URL = "https://gateway.icloud.com/ckdatabase/api/client/record/modify"
OP_TYPE_RECORD_SAVE = 210
FIELD_RECORD_SAVE = 210
OP_TYPE_RECORD_DELETE = 214
FIELD_RECORD_DELETE = 214

MAX_OPS_PER_BATCH = 250
MAX_UNCONFIRMED_DELETES = 10

PROTECTED_RECORD_IDS = frozenset({
    TOP_BOOKMARK_ID,
    "EncryptionInfo",
    "MigrationState",
    *bm._BUILTIN_FOLDER_TITLES.keys(),
})

_SHOW_ICON_ONLY_FALSE_BPLIST = plistlib.dumps({
    "$version": 100000,
    "$archiver": "NSKeyedArchiver",
    "$top": {"root": plistlib.UID(1)},
    "$objects": ["$null", False],
}, fmt=plistlib.FMT_BINARY)


def pcs_encrypt_v3(key: pcs.PCSKey, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt `plaintext` into PCS v3 AES-128-GCM ciphertext with a fresh 96-bit random IV."""
    kid = key.key_id()
    hdr = b"\x03" + kid[0:2] + b"\x02" + kid[2:4]
    iv = os.urandom(12)
    enc = Cipher(algorithms.AES(key._derive(b"encryption key key m")), modes.GCM(iv)).encryptor()
    enc.authenticate_additional_data(hdr + aad)
    ct = enc.update(plaintext) + enc.finalize()
    return hdr + iv + enc.tag[:12] + ct


def compute_identity_hash(enc_key: bytes, enc_key_id: bytes, *,
                          kind: str, title: str, url: str = "") -> bytes:
    """Compute Safari's 36-byte `IdentityHash` (`HMAC-SHA256 || KeyID[-4:]`)."""
    if len(enc_key) < 16 or len(enc_key_id) < 4:
        raise BookmarkError("invalid Safari EncryptionInfo key material")
    msg = f"{title}/{url}".encode("utf-8") if kind == "bookmark" else title.encode("utf-8")
    return hmac.new(enc_key, msg, hashlib.sha256).digest() + enc_key_id[-4:]


def encode_position(sort_value: int, device_id: str, change_id: int = 0) -> bytes:
    """Encode a Safari `WBSCRDTPosition` JSON object as zlib bytes."""
    payload = json.dumps({
        "default": {
            "sortValues": [{
                "sortValue": int(sort_value),
                "deviceIdentifier": str(device_id),
                "changeID": int(change_id),
            }]
        }
    }, separators=(",", ":")).encode("utf-8")
    return zlib.compress(payload)


def encode_date_added(unix_ts: float | None = None) -> bytes:
    """Encode a UNIX timestamp as an `NSKeyedArchiver` `NSDate` binary plist."""
    ts = time.time() if unix_ts is None else float(unix_ts)
    return plistlib.dumps({
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {"root": plistlib.UID(1)},
        "$objects": [
            "$null",
            {"NS.time": ts - bm._APPLE_EPOCH_OFFSET, "$class": plistlib.UID(2)},
            {"$classname": "NSDate", "$classes": ["NSDate", "NSObject"]},
        ],
    }, fmt=plistlib.FMT_BINARY)


def _rf_bytes(name: str, data: bytes) -> bytes:
    val = Writer().uint64(1, 1).bytes(2, data).finish()
    return Writer().message(1, Writer().string(1, name).finish()).message(2, val).finish()


def _rf_str(name: str, s: str) -> bytes:
    val = Writer().uint64(1, 3).string(7, s).finish()
    return Writer().message(1, Writer().string(1, name).finish()).message(2, val).finish()


def _rf_int(name: str, n: int) -> bytes:
    val = Writer().uint64(1, 7).uint64(4, int(n)).finish()
    return Writer().message(1, Writer().string(1, name).finish()).message(2, val).finish()


def _rf_ref(name: str, target_id: str, zone_raw: bytes) -> bytes:
    rec_id = (
        Writer()
        .message(1, Writer().string(1, target_id).uint64(2, 1).finish())
        .message(2, zone_raw)
        .finish()
    )
    ref = Writer().uint64(1, 2).message(2, rec_id).finish()
    val = Writer().uint64(1, 5).message(9, ref).finish()
    return Writer().message(1, Writer().string(1, name).finish()).message(2, val).finish()


def _rf_enc(name: str, key: pcs.PCSKey, plaintext: bytes) -> bytes:
    ct = pcs_encrypt_v3(key, plaintext, name.encode("utf-8"))
    val = Writer().uint64(1, 20).bytes(2, ct).uint64(13, 1).finish()
    return Writer().message(1, Writer().string(1, name).finish()).message(2, val).finish()


def _record_identifier(record_id: str, zone_raw: bytes) -> bytes:
    return (
        Writer()
        .message(1, Writer().string(1, record_id).uint64(2, 1).finish())
        .message(2, zone_raw)
        .finish()
    )


class SafariBookmarkWriter:
    """Transactional writer for Safari CloudKit Bookmarks (`Bookmarks` zone)."""

    def __init__(
        self,
        *,
        transport,
        zone_raw: bytes,
        zone_prot_tag: str,
        idents: list,
        default_keys: list[pcs.PCSKey],
        enc_key: bytes,
        enc_key_id: bytes,
        device_id: str,
        parsed_records: dict[str, dict],
    ):
        self.transport = transport
        self.zone_raw = zone_raw
        self.zone_prot_tag = zone_prot_tag
        self.idents = idents
        self.default_keys = default_keys
        self.enc_key = enc_key
        self.enc_key_id = enc_key_id
        self.device_id = (device_id or str(uuid.uuid4())).upper()
        self.parsed = parsed_records

    @classmethod
    def open_live(cls, record: dict, device, anisette, keychain_items: list[dict]) -> "SafariBookmarkWriter":
        """Authenticate, open the `Bookmarks` zone PCS keys, and fetch a complete live snapshot."""
        mme = record.get("mme") or {}
        tokens = mme.get("tokens") or {}
        ck_token, mme_token = tokens.get("cloudKitToken"), mme.get("mmeAuthToken")
        dsid = str(mme.get("dsid") or record.get("dsid_numeric") or "")
        if not ck_token or not mme_token:
            raise BookmarkError("no CloudKit token in session")

        user_id = mme.get("safariBookmarksUserId")
        if not user_id:
            user_id = cloudkit.ck_app_init(
                cloudkit.SAFARI_BOOKMARKS_CONTAINER,
                cloudkit.SAFARI_BOOKMARKS_BUNDLE,
                dsid,
                mme_token,
                anisette,
            )
            mme["safariBookmarksUserId"] = user_id
            record["mme"] = mme

        dev = cloudkit.DeviceConfig(
            device_uuid=getattr(device, "device_id", ""),
            serial=getattr(device, "serial", "") or "0000000000",
            name=getattr(device, "name", "") or "Mac",
        )
        tr = cloudkit.CloudKitTransport(
            ck_token, user_id, dev, anisette, container=cloudkit.SAFARI_BOOKMARKS_CONTAINER,
        )

        zones, cont = [], None
        zones_complete = False
        for _ in range(25):
            page = ckks.parse_zone_changes_response(
                tr.fetch_zone_changes(cont, bundle=cloudkit.SAFARI_BOOKMARKS_BUNDLE)
            )
            zones.extend(page["zones"])
            cont = page.get("continuation_token")
            if page.get("status") == 2 or not cont:
                zones_complete = True
                break

        bzone = None
        for z in zones:
            if z.get("name") == bm.BOOKMARKS_ZONE:
                bzone = None if z.get("change_type") == 2 else z
        if bzone is None:
            if not zones_complete:
                raise BookmarkError("Safari zone listing truncated before Bookmarks zone was found")
            raise BookmarkError("Safari Bookmarks zone not found")

        zres = tr._perform(
            groups.CKDATABASE_ZONE_RETRIEVE_URL,
            groups.OP_TYPE_ZONE_RETRIEVE,
            groups.FIELD_ZONE_RETRIEVE,
            Writer().bytes(1, bzone["raw"]).finish(),
            bundle=cloudkit.SAFARI_BOOKMARKS_BUNDLE,
        )
        z_summary = first(decode_fields(zres.field(groups.FIELD_ZONE_RETRIEVE) or b""), 1)
        z_zone = first(decode_fields(z_summary), 1) if z_summary else None
        zf = decode_fields(z_zone) if z_zone else {}
        zprot_msg = decode_fields(first(zf, 3)) if first(zf, 3) else {}
        zprot_blob = first(zprot_msg, 1)
        zone_prot_tag = first_str(zprot_msg, 2, "") or ""
        if not zprot_blob or not zone_prot_tag:
            raise BookmarkError("Safari Bookmarks zone missing PCS protection info or tag")

        keychain_keys = pcs.keychain_key_index(keychain_items)
        zprot = pcs.ShareProtection.parse(zprot_blob)
        privs = [pcs.private_key_from_der(keychain_keys[x]) for x in zprot.public_keys() if x in keychain_keys]
        if not privs:
            raise BookmarkError("no matching PCS service key in iCloud Keychain for Safari Bookmarks")
        symm, idents = zprot.open(privs)
        default_keys = symm
        zrec_prot = first(decode_fields(first(zf, 6)), 1) if first(zf, 6) else None
        if zrec_prot:
            default_keys, _ = pcs.ShareProtection.parse(zrec_prot).open(idents)

        live: dict[str, dict] = {}
        cont = None
        records_complete = False
        for _ in range(bm._MAX_BOOKMARK_PAGES):
            raw = tr.fetch_records(
                ckks.build_retrieve_changes_request(bzone["raw"], cont, max_changes=200),
                bundle=cloudkit.SAFARI_BOOKMARKS_BUNDLE,
            )
            rf = decode_fields(raw)
            for ch in rf.get(1, []):
                cf = decode_fields(ch)
                rr = first(cf, 5)
                if rr is not None:
                    try:
                        rec = bm._parse_safari_record(rr)
                    except (ProtoError, ValueError, UnicodeDecodeError):
                        continue
                    if rec["name"]:
                        live[rec["name"]] = rec
                else:
                    did = bm._parse_change_record_id(cf)
                    if did:
                        live.pop(did, None)
                if len(live) > bm._MAX_BOOKMARK_RECORDS:
                    raise BookmarkError("Safari Bookmarks exceeded safety record cap")
            cont = first(rf, 2)
            if first(rf, 4) != 1 or not cont:
                records_complete = True
                break
        if not records_complete:
            raise BookmarkError("Safari Bookmarks fetch truncated; refusing to write against partial state")

        enc_rec = next((r for r in live.values() if r.get("type") == "EncryptionInfo"), None)
        if enc_rec is None or not enc_rec.get("protection"):
            raise BookmarkError("Safari Bookmarks EncryptionInfo record not found")
        enc_rkeys, _ = pcs.ShareProtection.parse(enc_rec["protection"]).open(idents)
        enc_key = bm._decrypt_encrypted_field(enc_rec, "Key", enc_rkeys)
        enc_key_id = first(enc_rec["fields"].get("KeyID", (0, {}))[1], 2)
        if not isinstance(enc_key, (bytes, bytearray)) or not isinstance(enc_key_id, (bytes, bytearray)):
            raise BookmarkError("unable to decrypt Safari EncryptionInfo key")

        return cls(
            transport=tr,
            zone_raw=bzone["raw"],
            zone_prot_tag=zone_prot_tag,
            idents=idents,
            default_keys=default_keys,
            enc_key=bytes(enc_key),
            enc_key_id=bytes(enc_key_id),
            device_id=getattr(device, "device_id", ""),
            parsed_records=live,
        )

    def _template_protection(self, parent_id: str) -> tuple[pcs.PCSKey, bytes]:
        """Borrow an Apple-signed PCSShareProtection blob (and its unwrapped PCSKey) from the
        target parent folder or a built-in Safari folder; each field still gets a fresh random IV."""
        for cid in (parent_id, "Favorites Bar", "Bookmarks Menu", "Reading List"):
            rec = self.parsed.get(cid)
            if rec and rec.get("protection") and rec.get("protection_raw"):
                keys, _ = pcs.ShareProtection.parse(rec["protection"]).open(self.idents)
                if keys:
                    return keys[0], rec["protection_raw"]
        for rec in self.parsed.values():
            if rec.get("type") in ("BookmarkList", "BookmarkLeaf") and rec.get("protection") and rec.get("protection_raw"):
                keys, _ = pcs.ShareProtection.parse(rec["protection"]).open(self.idents)
                if keys:
                    return keys[0], rec["protection_raw"]
        raise BookmarkError("no Apple-signed PCSShareProtection template found in Bookmarks zone")

    def _record_key(self, rec: dict) -> pcs.PCSKey:
        if rec.get("protection"):
            keys, _ = pcs.ShareProtection.parse(rec["protection"]).open(self.idents)
            if keys:
                return keys[0]
        if self.default_keys:
            return self.default_keys[0]
        raise BookmarkError(f"cannot unwrap PCS key for record {rec.get('name')}")

    def _next_sort_value(self, parent_id: str) -> int:
        max_sv = 0
        for rec in self.parsed.values():
            if rec.get("type") not in ("BookmarkLeaf", "BookmarkList"):
                continue
            fields = rec.get("fields") or {}
            if "ParentFolder" not in fields:
                continue
            if bm._parse_reference(fields["ParentFolder"][1]) == parent_id:
                if "Position" in fields:
                    pos = bm.decode_position(first(fields["Position"][1], 2))
                    if pos:
                        max_sv = max(max_sv, pos[0][0])
        return max_sv + 1000

    def _gen(self, rec: dict, fname: str) -> int:
        entry = (rec.get("fields") or {}).get(fname)
        if entry is None:
            return 1
        v = first(entry[1], 4, 1)
        return int(v) if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 1

    def _save_record(self, rec_bytes: bytes, *, merge: bool, etag: str = "",
                     record_prot_tag: str = "") -> str:
        w = Writer().message(1, rec_bytes).bool(2, merge)
        if etag:
            w.string(4, etag)
            w.uint64(6, 1)  # saveSemantics = failIfOutdated (optimistic locking)
        w.string(7, self.zone_prot_tag)
        if record_prot_tag:
            w.string(8, record_prot_tag)
        res = self.transport._perform(
            CKDATABASE_RECORD_MODIFY_URL,
            OP_TYPE_RECORD_SAVE,
            FIELD_RECORD_SAVE,
            w.finish(),
            bundle=cloudkit.SAFARI_BOOKMARKS_BUNDLE,
        )
        resp_blob = res.field(FIELD_RECORD_SAVE) or b""
        resp_f = decode_fields(resp_blob) if resp_blob else {}
        # CKDPRecordSaveResponse.etag is field 2 (fallback to field 1 only if absent).
        return first_str(resp_f, 2, "") or first_str(resp_f, 1, "") or ""

    def create_bookmark(self, parent_id: str, title: str, url: str, *,
                        sort_value: int | None = None) -> dict:
        if not is_safe_bookmark_url(url):
            raise BookmarkError("refusing to create Safari bookmark with unsafe URL scheme")
        if parent_id not in self.parsed:
            raise BookmarkError(f"target Safari parent folder does not exist: {parent_id}")
        clean_title = (title or url).strip()[:512]
        clean_url = url.strip()[:8192]
        rec_id = str(uuid.uuid4()).upper()
        sv = self._next_sort_value(parent_id) if sort_value is None else int(sort_value)
        pos_blob = encode_position(sv, self.device_id, 0)
        id_hash = compute_identity_hash(
            self.enc_key, self.enc_key_id, kind="bookmark", title=clean_title, url=clean_url
        )
        rec_key, prot_raw = self._template_protection(parent_id)

        rec_bytes = (
            Writer()
            .message(2, _record_identifier(rec_id, self.zone_raw))
            .message(3, Writer().string(1, "BookmarkLeaf").finish())
            .message(7, _rf_enc("Title", rec_key, clean_title.encode("utf-8")))
            .message(7, _rf_enc("URL", rec_key, clean_url.encode("utf-8")))
            .message(7, _rf_enc("DateAdded", rec_key, encode_date_added()))
            .message(7, _rf_enc("ShowIconOnly", rec_key, _SHOW_ICON_ONLY_FALSE_BPLIST))
            .message(7, _rf_bytes("IdentityHash", id_hash))
            .message(7, _rf_ref("ParentFolder", parent_id, self.zone_raw))
            .message(7, _rf_bytes("Position", pos_blob))
            .message(7, _rf_int("MinimumAPIVersion", 1))
            .message(7, _rf_str("MinimumAPIVersion_deviceIdentifier", self.device_id))
            .message(7, _rf_int("MinimumAPIVersion_generation", 1))
            .message(7, _rf_str("DateAdded_deviceIdentifier", self.device_id))
            .message(7, _rf_int("DateAdded_generation", 1))
            .message(7, _rf_str("ShowIconOnly_deviceIdentifier", self.device_id))
            .message(7, _rf_int("ShowIconOnly_generation", 1))
            .message(7, _rf_str("ParentAndPosition_deviceIdentifier", self.device_id))
            .message(7, _rf_int("ParentAndPosition_generation", 1))
            .message(7, _rf_str("TitleURLAndIdentityHash_deviceIdentifier", self.device_id))
            .message(7, _rf_int("TitleURLAndIdentityHash_generation", 1))
            .message(13, prot_raw)
            .finish()
        )
        new_etag = self._save_record(rec_bytes, merge=False)
        parsed = bm._parse_safari_record(rec_bytes)
        if new_etag:
            parsed["etag"] = new_etag
        self.parsed[rec_id] = parsed
        return {"id": rec_id, "etag": new_etag, "sort_value": sv}

    def create_folder(self, parent_id: str, title: str, *, sort_value: int | None = None) -> dict:
        if parent_id not in self.parsed:
            raise BookmarkError(f"target Safari parent folder does not exist: {parent_id}")
        clean_title = (title or "New Folder").strip()[:256]
        rec_id = str(uuid.uuid4()).upper()
        sv = self._next_sort_value(parent_id) if sort_value is None else int(sort_value)
        pos_blob = encode_position(sv, self.device_id, 0)
        id_hash = compute_identity_hash(
            self.enc_key, self.enc_key_id, kind="folder", title=clean_title
        )
        rec_key, prot_raw = self._template_protection(parent_id)

        rec_bytes = (
            Writer()
            .message(2, _record_identifier(rec_id, self.zone_raw))
            .message(3, Writer().string(1, "BookmarkList").finish())
            .message(7, _rf_enc("Title", rec_key, clean_title.encode("utf-8")))
            .message(7, _rf_enc("DateAdded", rec_key, encode_date_added()))
            .message(7, _rf_enc("ShowIconOnly", rec_key, _SHOW_ICON_ONLY_FALSE_BPLIST))
            .message(7, _rf_bytes("IdentityHash", id_hash))
            .message(7, _rf_ref("ParentFolder", parent_id, self.zone_raw))
            .message(7, _rf_bytes("Position", pos_blob))
            .message(7, _rf_int("IsTabGroup", 0))
            .message(7, _rf_str("IsTabGroup_deviceIdentifier", self.device_id))
            .message(7, _rf_int("IsTabGroup_generation", 1))
            .message(7, _rf_int("MinimumAPIVersion", 1))
            .message(7, _rf_str("MinimumAPIVersion_deviceIdentifier", self.device_id))
            .message(7, _rf_int("MinimumAPIVersion_generation", 1))
            .message(7, _rf_str("DateAdded_deviceIdentifier", self.device_id))
            .message(7, _rf_int("DateAdded_generation", 1))
            .message(7, _rf_str("ShowIconOnly_deviceIdentifier", self.device_id))
            .message(7, _rf_int("ShowIconOnly_generation", 1))
            .message(7, _rf_str("ParentAndPosition_deviceIdentifier", self.device_id))
            .message(7, _rf_int("ParentAndPosition_generation", 1))
            .message(7, _rf_str("TitleAndIdentityHash_deviceIdentifier", self.device_id))
            .message(7, _rf_int("TitleAndIdentityHash_generation", 1))
            .message(13, prot_raw)
            .finish()
        )
        new_etag = self._save_record(rec_bytes, merge=False)
        parsed = bm._parse_safari_record(rec_bytes)
        if new_etag:
            parsed["etag"] = new_etag
        self.parsed[rec_id] = parsed
        return {"id": rec_id, "etag": new_etag, "sort_value": sv}

    def update_bookmark(self, record_id: str, *, title: str | None = None,
                        url: str | None = None, parent_id: str | None = None,
                        sort_value: int | None = None,
                        expected_etag: str | None = None) -> dict:
        if record_id in PROTECTED_RECORD_IDS:
            raise BookmarkError(f"refusing to modify protected Safari record {record_id}")
        rec = self.parsed.get(record_id)
        if rec is None or rec.get("type") != "BookmarkLeaf":
            raise BookmarkError(f"Safari bookmark not found: {record_id}")
        etag = rec.get("etag") or ""
        prot_tag = rec.get("protection_tag") or ""
        if not etag or not prot_tag:
            raise BookmarkError(f"Safari bookmark missing etag/protection tag: {record_id}")
        if expected_etag and etag != expected_etag:
            raise BookmarkError(
                f"concurrent Safari edit detected on {record_id} (etag changed from {expected_etag} to {etag}); re-analyze before applying"
            )
        rec_key = self._record_key(rec)

        cur_title = (bm._decrypt_encrypted_field(rec, "Title", [rec_key]) or b"").decode("utf-8", "replace")
        cur_url = (bm._decrypt_encrypted_field(rec, "URL", [rec_key]) or b"").decode("utf-8", "replace")
        new_title = cur_title if title is None else title.strip()[:512]
        new_url = cur_url if url is None else url.strip()[:8192]
        if not is_safe_bookmark_url(new_url):
            raise BookmarkError("refusing to update Safari bookmark with unsafe URL scheme")

        w = (
            Writer()
            .string(1, etag)
            .message(2, _record_identifier(record_id, self.zone_raw))
            .message(3, Writer().string(1, "BookmarkLeaf").finish())
        )
        changed = False
        next_tgen = None
        next_pgen = None
        if title is not None or url is not None:
            id_hash = compute_identity_hash(
                self.enc_key, self.enc_key_id, kind="bookmark", title=new_title, url=new_url
            )
            next_tgen = self._gen(rec, "TitleURLAndIdentityHash_generation") + 1
            w.message(7, _rf_enc("Title", rec_key, new_title.encode("utf-8")))
            w.message(7, _rf_enc("URL", rec_key, new_url.encode("utf-8")))
            w.message(7, _rf_bytes("IdentityHash", id_hash))
            w.message(7, _rf_str("TitleURLAndIdentityHash_deviceIdentifier", self.device_id))
            w.message(7, _rf_int("TitleURLAndIdentityHash_generation", next_tgen))
            changed = True
        if parent_id is not None:
            if parent_id not in self.parsed:
                raise BookmarkError(f"target Safari parent folder does not exist: {parent_id}")
            sv = self._next_sort_value(parent_id) if sort_value is None else int(sort_value)
            next_pgen = self._gen(rec, "ParentAndPosition_generation") + 1
            w.message(7, _rf_ref("ParentFolder", parent_id, self.zone_raw))
            w.message(7, _rf_bytes("Position", encode_position(sv, self.device_id, 0)))
            w.message(7, _rf_str("ParentAndPosition_deviceIdentifier", self.device_id))
            w.message(7, _rf_int("ParentAndPosition_generation", next_pgen))
            changed = True
        if not changed:
            return {"id": record_id, "etag": etag}

        new_etag = self._save_record(
            w.finish(), merge=True, etag=etag, record_prot_tag=prot_tag
        )
        if new_etag:
            rec["etag"] = new_etag
        if next_tgen is not None:
            rec.setdefault("fields", {})["TitleURLAndIdentityHash_generation"] = (7, {1: [7], 4: [next_tgen]})
        if next_pgen is not None:
            rec.setdefault("fields", {})["ParentAndPosition_generation"] = (7, {1: [7], 4: [next_pgen]})
        return {"id": record_id, "etag": new_etag or etag}

    def update_folder(self, record_id: str, *, title: str | None = None,
                      parent_id: str | None = None, sort_value: int | None = None,
                      expected_etag: str | None = None) -> dict:
        if record_id in PROTECTED_RECORD_IDS:
            raise BookmarkError(f"refusing to modify protected Safari folder {record_id}")
        rec = self.parsed.get(record_id)
        if rec is None or rec.get("type") != "BookmarkList":
            raise BookmarkError(f"Safari folder not found: {record_id}")
        etag = rec.get("etag") or ""
        prot_tag = rec.get("protection_tag") or ""
        if not etag or not prot_tag:
            raise BookmarkError(f"Safari folder missing etag/protection tag: {record_id}")
        if expected_etag and etag != expected_etag:
            raise BookmarkError(
                f"concurrent Safari edit detected on folder {record_id} (etag changed); re-analyze before applying"
            )
        rec_key = self._record_key(rec)

        w = (
            Writer()
            .string(1, etag)
            .message(2, _record_identifier(record_id, self.zone_raw))
            .message(3, Writer().string(1, "BookmarkList").finish())
        )
        changed = False
        next_tgen = None
        next_pgen = None
        if title is not None:
            new_title = title.strip()[:256]
            id_hash = compute_identity_hash(
                self.enc_key, self.enc_key_id, kind="folder", title=new_title
            )
            next_tgen = self._gen(rec, "TitleAndIdentityHash_generation") + 1
            w.message(7, _rf_enc("Title", rec_key, new_title.encode("utf-8")))
            w.message(7, _rf_bytes("IdentityHash", id_hash))
            w.message(7, _rf_str("TitleAndIdentityHash_deviceIdentifier", self.device_id))
            w.message(7, _rf_int("TitleAndIdentityHash_generation", next_tgen))
            changed = True
        if parent_id is not None:
            if parent_id not in self.parsed or parent_id == record_id:
                raise BookmarkError(f"invalid target Safari parent folder: {parent_id}")
            sv = self._next_sort_value(parent_id) if sort_value is None else int(sort_value)
            next_pgen = self._gen(rec, "ParentAndPosition_generation") + 1
            w.message(7, _rf_ref("ParentFolder", parent_id, self.zone_raw))
            w.message(7, _rf_bytes("Position", encode_position(sv, self.device_id, 0)))
            w.message(7, _rf_str("ParentAndPosition_deviceIdentifier", self.device_id))
            w.message(7, _rf_int("ParentAndPosition_generation", next_pgen))
            changed = True
        if not changed:
            return {"id": record_id, "etag": etag}

        new_etag = self._save_record(
            w.finish(), merge=True, etag=etag, record_prot_tag=prot_tag
        )
        if new_etag:
            rec["etag"] = new_etag
        if next_tgen is not None:
            rec.setdefault("fields", {})["TitleAndIdentityHash_generation"] = (7, {1: [7], 4: [next_tgen]})
        if next_pgen is not None:
            rec.setdefault("fields", {})["ParentAndPosition_generation"] = (7, {1: [7], 4: [next_pgen]})
        return {"id": record_id, "etag": new_etag or etag}

    def delete_record(self, record_id: str, *, expected_etag: str | None = None) -> dict:
        if record_id in PROTECTED_RECORD_IDS:
            raise BookmarkError(f"refusing to delete protected Safari record {record_id}")
        rec = self.parsed.get(record_id)
        if rec is None:
            return {"id": record_id, "deleted": False, "reason": "already_absent"}
        if rec.get("type") not in ("BookmarkLeaf", "BookmarkList"):
            raise BookmarkError(f"refusing to delete non-bookmark record type {rec.get('type')}")
        etag = rec.get("etag") or ""
        if not etag:
            raise BookmarkError(f"Safari record missing etag: {record_id}")
        if expected_etag and etag != expected_etag:
            raise BookmarkError(
                f"concurrent Safari edit detected before delete on {record_id} (etag changed); re-analyze before applying"
            )
        del_req = Writer().message(1, _record_identifier(record_id, self.zone_raw)).string(2, etag).finish()
        self.transport._perform(
            CKDATABASE_RECORD_MODIFY_URL,
            OP_TYPE_RECORD_DELETE,
            FIELD_RECORD_DELETE,
            del_req,
            bundle=cloudkit.SAFARI_BOOKMARKS_BUNDLE,
        )
        self.parsed.pop(record_id, None)
        return {"id": record_id, "deleted": True}

    def apply_operations(self, ops: list[dict], *, allow_bulk_delete: bool = False) -> dict:
        """Execute a validated batch of Safari CloudKit bookmark operations safely (fail-fast).

        Stops on the first error so a failed parent folder creation or concurrent edit never
        cascades into stale child operations. Supports `temp_id` references across operations.
        """
        if not isinstance(ops, list):
            raise BookmarkError("operations must be a list")
        if len(ops) > MAX_OPS_PER_BATCH:
            raise BookmarkError(f"refusing batch of {len(ops)} operations (cap {MAX_OPS_PER_BATCH})")
        delete_count = sum(1 for op in ops if isinstance(op, dict) and op.get("op") == "delete")
        if delete_count > MAX_UNCONFIRMED_DELETES and not allow_bulk_delete:
            raise BookmarkError(
                f"refusing {delete_count} Safari deletions without explicit allow_bulk_delete=True"
            )

        temp_to_safari: dict[str, str] = {}
        results: list[dict] = []
        errors: list[dict] = []

        def _resolve_parent(pid: str) -> str:
            return temp_to_safari.get(pid, pid)

        for idx, raw_op in enumerate(ops):
            if not isinstance(raw_op, dict):
                errors.append({"index": idx, "error": "invalid operation entry"})
                break
            kind = raw_op.get("op")
            temp_id = str(raw_op.get("temp_id") or "")
            exp_etag = raw_op.get("expected_etag")
            exp_etag_str = exp_etag if isinstance(exp_etag, str) and exp_etag else None
            try:
                if kind == "create_folder":
                    parent_id = _resolve_parent(str(raw_op.get("parent_id") or ""))
                    res = self.create_folder(parent_id, str(raw_op.get("title") or ""))
                    if temp_id:
                        temp_to_safari[temp_id] = res["id"]
                    results.append({"index": idx, "op": kind, "temp_id": temp_id, **res})
                elif kind == "create_bookmark":
                    parent_id = _resolve_parent(str(raw_op.get("parent_id") or ""))
                    res = self.create_bookmark(
                        parent_id,
                        str(raw_op.get("title") or ""),
                        str(raw_op.get("url") or ""),
                    )
                    if temp_id:
                        temp_to_safari[temp_id] = res["id"]
                    results.append({"index": idx, "op": kind, "temp_id": temp_id, **res})
                elif kind == "update_bookmark":
                    parent_raw = raw_op.get("parent_id")
                    parent_id = _resolve_parent(str(parent_raw)) if parent_raw is not None else None
                    res = self.update_bookmark(
                        str(raw_op.get("id") or ""),
                        title=raw_op.get("title") if isinstance(raw_op.get("title"), str) else None,
                        url=raw_op.get("url") if isinstance(raw_op.get("url"), str) else None,
                        parent_id=parent_id,
                        expected_etag=exp_etag_str,
                    )
                    results.append({"index": idx, "op": kind, **res})
                elif kind == "update_folder":
                    parent_raw = raw_op.get("parent_id")
                    parent_id = _resolve_parent(str(parent_raw)) if parent_raw is not None else None
                    res = self.update_folder(
                        str(raw_op.get("id") or ""),
                        title=raw_op.get("title") if isinstance(raw_op.get("title"), str) else None,
                        parent_id=parent_id,
                        expected_etag=exp_etag_str,
                    )
                    results.append({"index": idx, "op": kind, **res})
                elif kind == "delete":
                    res = self.delete_record(str(raw_op.get("id") or ""), expected_etag=exp_etag_str)
                    results.append({"index": idx, "op": kind, **res})
                else:
                    errors.append({"index": idx, "op": kind, "error": f"unknown op {kind!r}"})
                    break
            except (BookmarkError, cloudkit.CloudKitError, pcs.PCSError, ValueError) as e:
                errors.append({"index": idx, "op": kind, "temp_id": temp_id, "error": str(e)})
                break

        return {
            "results": results,
            "created_ids": temp_to_safari,
            "errors": errors,
        }
