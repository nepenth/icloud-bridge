"""Read-only Safari CloudKit Bookmarks client and PCS decryptor.

Connects to `com.apple.SafariShared.WBSCloudBookmarksStore` (`com.apple.SafariBookmarksSyncAgent`),
unwraps the `Bookmarks` zone's `PCSShareProtection` using service keys already decrypted from the
iCloud Keychain `ProtectedCloudStorage` zone, and decrypts `BookmarkList` and `BookmarkLeaf`
records' `encryptedValues` fields (`Title`, `URL`, `DateAdded`, etc.) using PCS v3 AES-GCM with
the CloudKit private-zone AAD (`field_name.encode("utf-8")`).

Strictly read-only: performs only `ckAppInit`, `zone/sync`, `zone/retrieve`, and `record/sync`.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import math
import plistlib
import urllib.parse
import zlib

from ..errors import AppleError
from ..proto.codec import ProtoError, Writer, decode_fields, first, first_str
from ..sharing import groups, pcs
from ..transport import ckks, cloudkit

log = logging.getLogger(__name__)

TOP_BOOKMARK_ID = "com.apple.Safari.TopBookmark"
BOOKMARKS_ZONE = "Bookmarks"
_APPLE_EPOCH_OFFSET = 978307200.0
_MAX_POSITION_BYTES = 64 * 1024
_MAX_DATE_BYTES = 16 * 1024
_MAX_BOOKMARK_PAGES = 100
_MAX_BOOKMARK_RECORDS = 50_000
_MAX_TREE_DEPTH = 32
_BUILTIN_FOLDER_TITLES = {
    "Favorites Bar": "Favorites Bar",
    "BookmarksBar": "Favorites Bar",
    "Bookmarks Menu": "Bookmarks Menu",
    "BookmarksMenu": "Bookmarks Menu",
    "Reading List": "Reading List",
    "com.apple.ReadingList": "Reading List",
}


class BookmarkError(AppleError):
    """Raised when Safari CloudKit bookmarks cannot be fetched or opened."""


@dataclasses.dataclass
class BookmarkNode:
    """A single decrypted Safari bookmark leaf or folder."""
    id: str
    kind: str                                  # "folder" | "bookmark"
    title: str = ""
    url: str = ""
    parent_id: str = ""
    position: list[list] = dataclasses.field(default_factory=list)
    date_added: float = 0.0
    is_tab_group: bool = False
    etag: str = ""
    protection_tag: str = ""
    title_gen: int = 1
    parent_gen: int = 1

    def position_sort_key(self) -> tuple:
        """Exact Safari WBSCRDTPosition lexicographical sort key."""
        parts = []
        for entry in self.position:
            if isinstance(entry, (list, tuple)) and len(entry) >= 3:
                sv = entry[0] if isinstance(entry[0], int) and not isinstance(entry[0], bool) else 0
                dev = entry[1] if isinstance(entry[1], str) else ""
                cid = entry[2] if isinstance(entry[2], int) and not isinstance(entry[2], bool) else 0
                parts.append((sv, dev, cid))
        return (0 if parts else 1, tuple(parts), self.title.lower(), self.id)


def is_safe_bookmark_url(url: str) -> bool:
    """Only allow http/https URLs with a non-empty host (never javascript:/file:/data:/chrome:)."""
    if not isinstance(url, str):
        return False
    u = url.strip()
    if not u or len(u) > 8192 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in u):
        return False
    try:
        parts = urllib.parse.urlsplit(u)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.hostname)


def decode_position(blob: bytes) -> list[list]:
    """Decode Safari's zlib-compressed JSON `WBSCRDTPosition` with a strict output cap."""
    if not isinstance(blob, (bytes, bytearray)) or not blob or len(blob) > _MAX_POSITION_BYTES:
        return []
    try:
        decomp = zlib.decompressobj()
        raw = decomp.decompress(bytes(blob), _MAX_POSITION_BYTES + 1)
        if len(raw) > _MAX_POSITION_BYTES or decomp.unconsumed_tail:
            return []
        tail = decomp.flush(_MAX_POSITION_BYTES - len(raw) + 1)
        if len(raw) + len(tail) > _MAX_POSITION_BYTES:
            return []
        obj = json.loads((raw + tail).decode("utf-8"))
    except (zlib.error, UnicodeDecodeError, ValueError):
        return []
    if not isinstance(obj, dict):
        return []
    default = obj.get("default")
    sort_values = default.get("sortValues") if isinstance(default, dict) else obj.get("sortValues")
    if not isinstance(sort_values, list):
        return []
    out: list[list] = []
    for item in sort_values[:64]:
        if not isinstance(item, dict):
            continue
        sv = item.get("sortValue", 0)
        dev = item.get("deviceIdentifier", "")
        cid = item.get("changeID", 0)
        if isinstance(sv, int) and not isinstance(sv, bool) and isinstance(dev, str) and isinstance(cid, int) and not isinstance(cid, bool):
            out.append([sv, dev, cid])
    return out


def decode_date_added(blob: bytes) -> float:
    """Decode Safari's `NSKeyedArchiver` `NSDate` bplist into a UNIX timestamp."""
    if not isinstance(blob, (bytes, bytearray)) or not blob or len(blob) > _MAX_DATE_BYTES:
        return 0.0
    if not bytes(blob).startswith(b"bplist00"):
        return 0.0
    try:
        pl = plistlib.loads(bytes(blob), fmt=plistlib.FMT_BINARY)
    except Exception:  # noqa: BLE001
        return 0.0
    if not isinstance(pl, dict):
        return 0.0
    objects = pl.get("$objects")
    if not isinstance(objects, list):
        return 0.0
    for obj in objects:
        if isinstance(obj, dict) and "NS.time" in obj:
            val = obj["NS.time"]
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
                return float(val) + _APPLE_EPOCH_OFFSET
    return 0.0


def _parse_reference(vf: dict) -> str:
    ref_raw = first(vf, 9)
    if not isinstance(ref_raw, (bytes, bytearray)):
        return ""
    ref = decode_fields(bytes(ref_raw))
    rid = first(ref, 2)
    if not isinstance(rid, (bytes, bytearray)):
        return ""
    idval = first(decode_fields(bytes(rid)), 1)
    if not isinstance(idval, (bytes, bytearray)):
        return ""
    return first_str(decode_fields(bytes(idval)), 1, "") or ""


def _parse_change_record_id(cf: dict) -> str:
    rid = first(cf, 2)
    if not isinstance(rid, (bytes, bytearray)):
        return ""
    idval = first(decode_fields(bytes(rid)), 1)
    if not isinstance(idval, (bytes, bytearray)):
        return ""
    return first_str(decode_fields(bytes(idval)), 1, "") or ""


def _parse_safari_record(raw: bytes) -> dict:
    f = decode_fields(raw)
    rid = first(f, 2)
    name = ""
    if rid is not None:
        idval = first(decode_fields(rid), 1)
        name = first_str(decode_fields(idval), 1, "") if idval is not None else ""
    tblob = first(f, 3)
    rtype = first_str(decode_fields(tblob), 1, "") if tblob is not None else ""
    fields: dict[str, tuple[int, dict]] = {}
    for fld in f.get(7, []):
        ff = decode_fields(fld)
        ident, val = first(ff, 1), first(ff, 2)
        if ident is None or val is None:
            continue
        fname = first_str(decode_fields(ident), 1, "")
        if not fname:
            continue
        vf = decode_fields(val)
        fields[fname] = (first(vf, 1, 0), vf)
    prot = first(f, 13)
    prot_fields = decode_fields(prot) if prot else {}
    return {
        "name": name,
        "type": rtype,
        "etag": first_str(f, 1, "") or "",
        "fields": fields,
        "protection": first(prot_fields, 1) if prot else None,
        "protection_tag": first_str(prot_fields, 2, "") if prot else "",
        "protection_raw": prot,
    }


def _fetch_zone_protection(transport, zone_raw: bytes) -> dict:
    result = transport._perform(
        groups.CKDATABASE_ZONE_RETRIEVE_URL,
        groups.OP_TYPE_ZONE_RETRIEVE,
        groups.FIELD_ZONE_RETRIEVE,
        Writer().bytes(1, zone_raw).finish(),
        bundle=cloudkit.SAFARI_BOOKMARKS_BUNDLE,
    )
    resp = result.field(groups.FIELD_ZONE_RETRIEVE) or b""
    summary = first(decode_fields(resp), 1)
    zone = first(decode_fields(summary), 1) if summary else None
    zf = decode_fields(zone) if zone else {}

    def blob(n: int) -> bytes | None:
        info = first(zf, n)
        return first(decode_fields(info), 1) if info else None

    return {"protection": blob(3), "record_protection": blob(6)}


def _decrypt_encrypted_field(rec: dict, fname: str, rkeys: list[pcs.PCSKey]) -> bytes | None:
    entry = rec["fields"].get(fname)
    if entry is None:
        return None
    ftype, vf = entry
    blob = first(vf, 2)
    if ftype == groups.FIELD_TYPE_ENCRYPTED_BYTES and isinstance(blob, (bytes, bytearray)):
        return pcs.decrypt_with_any(rkeys, bytes(blob), fname.encode("utf-8"))
    if isinstance(blob, (bytes, bytearray)):
        return bytes(blob)
    s = first_str(vf, 7)
    return s.encode("utf-8") if s is not None else None


def decrypt_bookmark_records(records: list[dict], idents, default_keys) -> list[BookmarkNode]:
    """Decrypt raw Safari CloudKit records into `BookmarkNode` entries (per-record error isolation)."""
    nodes: list[BookmarkNode] = []
    for rec in records:
        rtype = rec.get("type")
        rname = rec.get("name") or ""
        if not rname or rtype not in ("BookmarkLeaf", "BookmarkList"):
            continue
        if rname == TOP_BOOKMARK_ID and not rec.get("fields"):
            nodes.append(BookmarkNode(id=rname, kind="folder", title="Bookmarks"))
            continue

        try:
            rkeys = (
                pcs.ShareProtection.parse(rec["protection"]).open(idents)[0]
                if rec.get("protection") and idents
                else default_keys
            )
            fields = rec.get("fields") or {}
            parent_id = _parse_reference(fields["ParentFolder"][1]) if "ParentFolder" in fields else ""
            pos_raw = first(fields["Position"][1], 2) if "Position" in fields else None
            position = decode_position(bytes(pos_raw)) if isinstance(pos_raw, (bytes, bytearray)) else []

            title_raw = _decrypt_encrypted_field(rec, "Title", rkeys)
            title = title_raw.decode("utf-8", "replace") if title_raw is not None else ""
            if not title and rtype == "BookmarkList" and rname in _BUILTIN_FOLDER_TITLES:
                title = _BUILTIN_FOLDER_TITLES[rname]

            def _gen(fname: str) -> int:
                entry = fields.get(fname)
                if entry is None:
                    return 1
                v = first(entry[1], 4, 1)
                return int(v) if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 1

            etag = str(rec.get("etag") or "")
            prot_tag = str(rec.get("protection_tag") or "")
            parent_gen = _gen("ParentAndPosition_generation")

            if rtype == "BookmarkList":
                is_tg = bool(first(fields["IsTabGroup"][1], 4, 0)) if "IsTabGroup" in fields else False
                nodes.append(BookmarkNode(
                    id=rname,
                    kind="folder",
                    title=title,
                    parent_id=parent_id,
                    position=position,
                    is_tab_group=is_tg,
                    etag=etag,
                    protection_tag=prot_tag,
                    title_gen=_gen("TitleAndIdentityHash_generation"),
                    parent_gen=parent_gen,
                ))
            else:
                url_raw = _decrypt_encrypted_field(rec, "URL", rkeys)
                url = url_raw.decode("utf-8", "replace") if url_raw is not None else ""
                date_raw = _decrypt_encrypted_field(rec, "DateAdded", rkeys)
                date_added = decode_date_added(date_raw) if date_raw is not None else 0.0
                nodes.append(BookmarkNode(
                    id=rname,
                    kind="bookmark",
                    title=title or url,
                    url=url,
                    parent_id=parent_id,
                    position=position,
                    date_added=date_added,
                    etag=etag,
                    protection_tag=prot_tag,
                    title_gen=_gen("TitleURLAndIdentityHash_generation"),
                    parent_gen=parent_gen,
                ))
        except (pcs.PCSError, ProtoError, ValueError, IndexError, KeyError,
                RecursionError, OverflowError, UnicodeDecodeError) as e:
            log.warning("safari bookmarks: skipped unreadable %s record (%s)", rtype, type(e).__name__)
            continue
    return nodes


def fetch_bookmarks(record: dict, device, anisette, keychain_items: list[dict]) -> list[BookmarkNode]:
    """Read-only fetch and PCS decryption of all Safari iCloud Bookmarks."""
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
    transport = cloudkit.CloudKitTransport(
        ck_token, user_id, dev, anisette, container=cloudkit.SAFARI_BOOKMARKS_CONTAINER,
    )

    zones, continuation = [], None
    zones_complete = False
    for _ in range(25):
        page = ckks.parse_zone_changes_response(
            transport.fetch_zone_changes(continuation, bundle=cloudkit.SAFARI_BOOKMARKS_BUNDLE)
        )
        zones.extend(page["zones"])
        continuation = page.get("continuation_token")
        if page.get("status") == 2 or not continuation:
            zones_complete = True
            break

    bzone = None
    for z in zones:
        if z.get("name") == BOOKMARKS_ZONE:
            bzone = None if z.get("change_type") == 2 else z
    if bzone is None:
        if not zones_complete:
            raise BookmarkError("Safari zone listing truncated before Bookmarks zone was found")
        raise BookmarkError("Safari Bookmarks zone not found in this iCloud account")

    keychain_keys = pcs.keychain_key_index(keychain_items)
    zinfo = _fetch_zone_protection(transport, bzone["raw"])
    if not zinfo["protection"]:
        raise BookmarkError("Safari Bookmarks zone has no PCS protection info")
    zprot = pcs.ShareProtection.parse(zinfo["protection"])
    privs = [pcs.private_key_from_der(keychain_keys[x]) for x in zprot.public_keys() if x in keychain_keys]
    if not privs:
        raise BookmarkError("no matching PCS service key in iCloud Keychain for Safari Bookmarks")
    symm, idents = zprot.open(privs)
    default_keys = symm
    if zinfo["record_protection"]:
        default_keys, _ = pcs.ShareProtection.parse(zinfo["record_protection"]).open(idents)

    live: dict[str, dict] = {}
    continuation = None
    records_complete = False
    for _ in range(_MAX_BOOKMARK_PAGES):
        raw = transport.fetch_records(
            ckks.build_retrieve_changes_request(bzone["raw"], continuation, max_changes=200),
            bundle=cloudkit.SAFARI_BOOKMARKS_BUNDLE,
        )
        rf = decode_fields(raw)
        for change in rf.get(1, []):
            cf = decode_fields(change)
            rec_raw = first(cf, 5)
            if rec_raw is not None:
                try:
                    rec = _parse_safari_record(rec_raw)
                except (ProtoError, ValueError, UnicodeDecodeError):
                    continue
                if rec["name"]:
                    live[rec["name"]] = rec
            else:
                del_id = _parse_change_record_id(cf)
                if del_id:
                    live.pop(del_id, None)
            if len(live) > _MAX_BOOKMARK_RECORDS:
                raise BookmarkError(
                    f"Safari Bookmarks exceeded safety limit ({_MAX_BOOKMARK_RECORDS} records)"
                )
        continuation = first(rf, 2)
        if first(rf, 4) != 1 or not continuation:
            records_complete = True
            break

    if not records_complete:
        raise BookmarkError(
            f"Safari Bookmarks sync truncated after {_MAX_BOOKMARK_PAGES} pages; refusing partial snapshot"
        )

    return decrypt_bookmark_records(list(live.values()), idents, default_keys)


def build_tree(nodes: list[BookmarkNode], *, include_tab_groups: bool = False,
               safe_urls_only: bool = False) -> list[dict]:
    """Assemble decrypted `BookmarkNode`s into a Safari-ordered hierarchical JSON tree.

    Returns the top-level children under `com.apple.Safari.TopBookmark` (typically
    `Favorites Bar`, `Bookmarks Menu`, `Reading List`, plus any custom top-level folders).
    """
    by_id_all = {n.id: n for n in nodes if n.id}
    excluded_ids: set[str] = set()
    if not include_tab_groups:
        def _in_tab_group(node: BookmarkNode) -> bool:
            seen: set[str] = set()
            cur: BookmarkNode | None = node
            while cur is not None and cur.id not in seen and len(seen) <= _MAX_TREE_DEPTH:
                seen.add(cur.id)
                if cur.is_tab_group:
                    return True
                cur = by_id_all.get(cur.parent_id)
            return False

        for n in by_id_all.values():
            if _in_tab_group(n):
                excluded_ids.add(n.id)

    filtered: dict[str, BookmarkNode] = {}
    for n in nodes:
        if not n.id or n.id in excluded_ids:
            continue
        if n.kind == "bookmark" and safe_urls_only and not is_safe_bookmark_url(n.url):
            continue
        filtered[n.id] = n

    children_by_parent: dict[str, list[BookmarkNode]] = {}
    for n in filtered.values():
        if n.id == TOP_BOOKMARK_ID:
            continue
        pid = n.parent_id or TOP_BOOKMARK_ID
        children_by_parent.setdefault(pid, []).append(n)

    for lst in children_by_parent.values():
        lst.sort(key=lambda x: x.position_sort_key())

    visited: set[str] = {TOP_BOOKMARK_ID}

    def materialize(node: BookmarkNode, depth: int) -> dict | None:
        if depth > _MAX_TREE_DEPTH or node.id in visited:
            return None
        visited.add(node.id)
        if node.kind == "folder":
            kids = []
            for ch in children_by_parent.get(node.id, []):
                m = materialize(ch, depth + 1)
                if m is not None:
                    kids.append(m)
            raw_title = node.title or _BUILTIN_FOLDER_TITLES.get(node.id, "Untitled Folder")
            display_title = _BUILTIN_FOLDER_TITLES.get(raw_title, raw_title)
            return {
                "id": node.id,
                "kind": "folder",
                "title": display_title,
                "children": kids,
            }
        return {
            "id": node.id,
            "kind": "bookmark",
            "title": node.title or node.url,
            "url": node.url,
            "date_added": node.date_added,
        }

    roots: list[dict] = []
    for top in children_by_parent.get(TOP_BOOKMARK_ID, []):
        m = materialize(top, 0)
        if m is not None:
            roots.append(m)

    # Preserve any disconnected orphans whose parent was omitted/tab-group/deleted.
    orphans = []
    for n in sorted(filtered.values(), key=lambda x: x.position_sort_key()):
        if n.id not in visited and n.kind == "bookmark":
            orphans.append({
                "id": n.id,
                "kind": "bookmark",
                "title": n.title or n.url,
                "url": n.url,
                "date_added": n.date_added,
            })
            visited.add(n.id)
    if orphans:
        roots.append({
            "id": "__orphans__",
            "kind": "folder",
            "title": "Other Bookmarks",
            "children": orphans,
        })
    return roots


def search_bookmarks(nodes: list[BookmarkNode], query: str, *,
                     safe_urls_only: bool = False, limit: int = 100) -> list[dict]:
    """Return matching bookmarks in exact Safari tree order with their folder path breadcrumb."""
    tree = build_tree(nodes, include_tab_groups=False, safe_urls_only=safe_urls_only)
    q = (query or "").strip().lower()[:128]
    tokens = [t for t in q.split() if t]
    cap = max(1, min(int(limit), 500))
    out: list[dict] = []

    def walk(items: list[dict], path: list[str]) -> None:
        if len(out) >= cap:
            return
        for it in items:
            if len(out) >= cap:
                return
            if it["kind"] == "folder":
                walk(it.get("children") or [], path + [it["title"]])
            else:
                fpath = " / ".join(p for p in path if p)
                hay = f"{it['title']} {it['url']} {fpath}".lower()
                if tokens and not all(t in hay for t in tokens):
                    continue
                out.append({
                    "id": it["id"],
                    "title": it["title"],
                    "url": it["url"],
                    "folder": fpath,
                    "date_added": it.get("date_added", 0.0),
                })

    walk(tree, [])
    return out
