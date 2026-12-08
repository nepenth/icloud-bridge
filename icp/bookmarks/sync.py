"""3-way Safari <-> Chrome bookmark reconciliation, encrypted baseline state, and backups.

All planning functions are pure and read-only; mutations happen only after explicit user
confirmation in the Chrome Sync Wizard or CLI.
"""

from __future__ import annotations

import datetime
import json
import logging
import time
import urllib.parse
import uuid
from pathlib import Path

import nacl.exceptions

from .. import paths
from ..auth.session import SessionError, decrypt_blob, encrypt_blob
from .client import BookmarkNode, build_tree, is_safe_bookmark_url

_MAX_STATE_BYTES = 16 * 1024 * 1024
_MAX_BACKUP_BYTES = 16 * 1024 * 1024
_MAX_BACKUPS_KEPT = 20
_MAX_CHROME_NODES = 50_000
_MAX_TREE_DEPTH = 32

VALID_READING_LIST_MODES = ("exclude", "chrome_reading_list", "subfolder")
VALID_CONFLICT_POLICIES = ("prefer_safari", "prefer_chrome", "skip")

# Canonical root IDs in Safari
SAFARI_ROOT_FOR_KEY = {
    "bar": "Favorites Bar",
    "other": "Bookmarks Menu",
    "reading_list": "Reading List",
}


def normalize_url(url: str) -> str:
    """Normalize an http/https URL for intelligent cross-browser matching."""
    if not isinstance(url, str):
        return ""
    u = url.strip()
    if not u:
        return ""
    try:
        p = urllib.parse.urlsplit(u)
    except ValueError:
        return u.lower()
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    try:
        port_num = p.port
    except ValueError:
        port_num = None
    port = ""
    if port_num and not ((scheme == "http" and port_num == 80) or (scheme == "https" and port_num == 443)):
        port = f":{port_num}"
    path = p.path.rstrip("/") or "/"
    query = f"?{p.query}" if p.query else ""
    frag = f"#{p.fragment}" if p.fragment else ""
    return f"{host}{port}{path}{query}{frag}"


def _safari_root_key(folder_id: str, folder_title: str) -> str:
    if folder_id == "Favorites Bar" or folder_title in ("Favorites Bar", "BookmarksBar"):
        return "bar"
    if folder_id == "Reading List" or folder_title in ("Reading List", "com.apple.ReadingList"):
        return "reading_list"
    return "other"


def flatten_safari_bookmarks(nodes: list[BookmarkNode]) -> dict:
    """Flatten decrypted Safari `BookmarkNode`s into canonical root-relative items.

    Returns `{bookmarks, folders, reading_list}` where every bookmark URL is guaranteed safe
    (`http://` / `https://`) and Safari Tab Groups are excluded.
    """
    tree = build_tree(nodes, include_tab_groups=False, safe_urls_only=True)
    node_by_id = {n.id: n for n in nodes if n.id}
    bookmarks: list[dict] = []
    folders: list[dict] = []
    reading_list: list[dict] = []

    def walk(items: list[dict], root_key: str, path: list[str], parent_id: str) -> None:
        for it in items:
            if it.get("kind") == "folder":
                title = str(it.get("title") or "Untitled Folder")
                fid = str(it.get("id") or "")
                sub_path = path + [title]
                folders.append({
                    "id": fid,
                    "title": title,
                    "root": root_key,
                    "folder_path": sub_path,
                    "parent_id": parent_id,
                })
                walk(it.get("children") or [], root_key, sub_path, fid)
            elif it.get("kind") == "bookmark":
                url = str(it.get("url") or "")
                if not is_safe_bookmark_url(url):
                    continue
                bid = str(it.get("id") or "")
                title = str(it.get("title") or url)
                raw_node = node_by_id.get(bid)
                entry = {
                    "id": bid,
                    "title": title,
                    "url": url,
                    "norm_url": normalize_url(url),
                    "root": root_key,
                    "folder_path": list(path),
                    "folder_label": " / ".join([_root_label(root_key), *path]),
                    "parent_id": parent_id,
                    "etag": raw_node.etag if raw_node else "",
                    "date_added": float(it.get("date_added") or 0.0),
                }
                if root_key == "reading_list":
                    reading_list.append(entry)
                else:
                    bookmarks.append(entry)

    for top in tree:
        if top.get("kind") == "folder":
            fid = str(top.get("id") or "")
            ftitle = str(top.get("title") or "")
            rkey = _safari_root_key(fid, ftitle)
            if fid in ("Favorites Bar", "Bookmarks Menu", "Reading List"):
                walk(top.get("children") or [], rkey, [], fid)
            else:
                # Custom top-level folder under TopBookmark -> treat under 'other'
                folders.append({
                    "id": fid,
                    "title": ftitle,
                    "root": "other",
                    "folder_path": [ftitle],
                    "parent_id": "Bookmarks Menu",
                })
                walk(top.get("children") or [], "other", [ftitle], fid)
        elif top.get("kind") == "bookmark":
            url = str(top.get("url") or "")
            if is_safe_bookmark_url(url):
                bid = str(top.get("id") or "")
                raw_node = node_by_id.get(bid)
                bookmarks.append({
                    "id": bid,
                    "title": str(top.get("title") or url),
                    "url": url,
                    "norm_url": normalize_url(url),
                    "root": "other",
                    "folder_path": [],
                    "folder_label": _root_label("other"),
                    "parent_id": "Bookmarks Menu",
                    "etag": raw_node.etag if raw_node else "",
                    "date_added": float(top.get("date_added") or 0.0),
                })

    return {"bookmarks": bookmarks, "folders": folders, "reading_list": reading_list}


def _root_label(root_key: str) -> str:
    if root_key == "bar":
        return "Bookmarks Bar"
    if root_key == "reading_list":
        return "Reading List"
    return "Other Bookmarks"


def flatten_chrome_tree(chrome_tree: list[dict]) -> dict:
    """Flatten Chrome's `chrome.bookmarks.getTree()` response into canonical items.

    Safely bounds depth and total nodes, skipping unsafe URL schemes.
    """
    bookmarks: list[dict] = []
    folders: list[dict] = []
    root_ids: dict[str, str] = {"bar": "1", "other": "2"}
    seen_count = 0

    if not isinstance(chrome_tree, list) or not chrome_tree:
        return {"bookmarks": bookmarks, "folders": folders, "root_ids": root_ids}

    top_children = (chrome_tree[0].get("children") if isinstance(chrome_tree[0], dict) else None) or []

    def walk(items: list, root_key: str, path: list[str], parent_id: str, depth: int) -> None:
        nonlocal seen_count
        if depth > _MAX_TREE_DEPTH or not isinstance(items, list):
            return
        for node in items:
            if seen_count >= _MAX_CHROME_NODES:
                return
            if not isinstance(node, dict):
                continue
            seen_count += 1
            nid = str(node.get("id") or "")
            title = str(node.get("title") or "")
            url = node.get("url")
            if isinstance(url, str) and url:
                if not is_safe_bookmark_url(url):
                    continue
                bookmarks.append({
                    "id": nid,
                    "title": title or url,
                    "url": url,
                    "norm_url": normalize_url(url),
                    "root": root_key,
                    "folder_path": list(path),
                    "folder_label": " / ".join([_root_label(root_key), *path]),
                    "parent_id": parent_id,
                })
            else:
                sub_path = path + [title or "Untitled Folder"]
                folders.append({
                    "id": nid,
                    "title": title or "Untitled Folder",
                    "root": root_key,
                    "folder_path": sub_path,
                    "parent_id": parent_id,
                })
                walk(node.get("children") or [], root_key, sub_path, nid, depth + 1)

    for root in top_children:
        if not isinstance(root, dict):
            continue
        rid = str(root.get("id") or "")
        ftype = str(root.get("folderType") or "")
        if ftype == "bookmarks-bar" or rid == "1":
            root_ids["bar"] = rid or "1"
            walk(root.get("children") or [], "bar", [], root_ids["bar"], 0)
        elif ftype == "other" or rid == "2":
            root_ids["other"] = rid or "2"
            walk(root.get("children") or [], "other", [], root_ids["other"], 0)
        elif ftype == "mobile" or rid == "3":
            # Include mobile bookmarks under 'other' if non-empty
            kids = root.get("children") or []
            if kids:
                walk(kids, "other", ["Mobile Bookmarks"], rid, 0)

    return {"bookmarks": bookmarks, "folders": folders, "root_ids": root_ids}


def default_sync_state() -> dict:
    return {
        "version": 1,
        "initialized": False,
        "last_sync_at": 0.0,
        "reading_list_mode": "exclude",
        "links": {},
        "reading_list_links": {},
    }


def save_sync_state(state: dict) -> None:
    clean = {
        "version": 1,
        "initialized": bool(state.get("initialized")),
        "last_sync_at": float(state.get("last_sync_at") or time.time()),
        "reading_list_mode": (
            state.get("reading_list_mode")
            if state.get("reading_list_mode") in VALID_READING_LIST_MODES
            else "exclude"
        ),
        "links": state.get("links") if isinstance(state.get("links"), dict) else {},
        "reading_list_links": (
            state.get("reading_list_links")
            if isinstance(state.get("reading_list_links"), dict)
            else {}
        ),
    }
    blob = encrypt_blob("bookmark-sync", json.dumps(clean).encode("utf-8"))
    paths.write_private_atomic(paths.bookmark_sync_state_file(), blob)


def load_sync_state(*, strict: bool = False) -> dict:
    f = paths.bookmark_sync_state_file()
    if not f.exists():
        return default_sync_state()
    raw = paths.read_private_bytes(f, max_bytes=_MAX_STATE_BYTES)
    try:
        data = json.loads(decrypt_blob("bookmark-sync", raw).decode("utf-8"))
    except (nacl.exceptions.CryptoError, ValueError) as e:
        if strict:
            raise
        logging.getLogger(__name__).warning("cannot decrypt %s (file kept intact)", f)
        raise SessionError(f"cannot decrypt {f} with the current master key") from e
    if not isinstance(data, dict):
        raise SessionError(f"corrupt bookmark sync state in {f}")
    out = default_sync_state()
    out["initialized"] = bool(data.get("initialized"))
    out["last_sync_at"] = float(data.get("last_sync_at") or 0.0)
    if data.get("reading_list_mode") in VALID_READING_LIST_MODES:
        out["reading_list_mode"] = data["reading_list_mode"]
    if isinstance(data.get("links"), dict):
        out["links"] = data["links"]
    if isinstance(data.get("reading_list_links"), dict):
        out["reading_list_links"] = data["reading_list_links"]
    return out


def save_chrome_backup(chrome_tree: list[dict]) -> Path:
    """Save a private 0600 timestamped backup of Chrome's bookmark tree before applying changes."""
    payload = json.dumps(
        {
            "backed_up_at": time.time(),
            "tree": chrome_tree,
        },
        indent=2,
    ).encode("utf-8")
    if len(payload) > _MAX_BACKUP_BYTES:
        raise ValueError("Chrome bookmark tree backup exceeds safety size limit")
    bdir = paths.backup_dir()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    target = bdir / f"chrome-bookmarks-{stamp}-{uuid.uuid4().hex[:6]}.json"
    paths.write_private_atomic(target, payload)

    # Keep only the most recent backups to avoid unbounded growth.
    existing = sorted(
        (p for p in bdir.glob("chrome-bookmarks-*.json") if p.is_file() and not p.is_symlink()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for old in existing[_MAX_BACKUPS_KEPT:]:
        try:
            old.unlink()
        except OSError:
            pass
    return target


def _folder_key(root: str, folder_path: list[str]) -> tuple[str, tuple[str, ...]]:
    return (root, tuple(p.strip().lower() for p in folder_path))


def _pair_unlinked(
    safari_items: list[dict],
    chrome_items: list[dict],
    conflict_policy: str,
) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
    """Greedy 1-to-1 matching by normalized URL with tie-breaking on exact title & folder path."""
    s_by_norm: dict[str, list[dict]] = {}
    for s in safari_items:
        s_by_norm.setdefault(s["norm_url"], []).append(s)
    c_by_norm: dict[str, list[dict]] = {}
    for c in chrome_items:
        c_by_norm.setdefault(c["norm_url"], []).append(c)

    exact_matches: list[dict] = []
    soft_matches: list[dict] = []
    matched_s: set[str] = set()
    matched_c: set[str] = set()

    for norm_url, s_list in s_by_norm.items():
        c_list = c_by_norm.get(norm_url)
        if not c_list:
            continue
        rem_s = list(s_list)
        rem_c = list(c_list)

        # Pass 1: exact title + exact canonical folder path
        for s in list(rem_s):
            match = next(
                (c for c in rem_c
                 if s["title"].strip() == c["title"].strip()
                 and _folder_key(s["root"], s["folder_path"]) == _folder_key(c["root"], c["folder_path"])),
                None,
            )
            if match is not None:
                rem_s.remove(s)
                rem_c.remove(match)
                matched_s.add(s["id"])
                matched_c.add(match["id"])
                exact_matches.append({
                    "id": f"exact:{s['id']}:{match['id']}",
                    "safari": s,
                    "chrome": match,
                    "action": "link",
                })

        # Pass 2: exact title, different folder
        for s in list(rem_s):
            match = next((c for c in rem_c if s["title"].strip() == c["title"].strip()), None)
            if match is not None:
                rem_s.remove(s)
                rem_c.remove(match)
                matched_s.add(s["id"])
                matched_c.add(match["id"])
                soft_matches.append({
                    "id": f"soft:{s['id']}:{match['id']}",
                    "safari": s,
                    "chrome": match,
                    "diff_title": False,
                    "diff_folder": True,
                    "default_action": conflict_policy,
                })

        # Pass 3: same folder, different title
        for s in list(rem_s):
            match = next(
                (c for c in rem_c
                 if _folder_key(s["root"], s["folder_path"]) == _folder_key(c["root"], c["folder_path"])),
                None,
            )
            if match is not None:
                rem_s.remove(s)
                rem_c.remove(match)
                matched_s.add(s["id"])
                matched_c.add(match["id"])
                soft_matches.append({
                    "id": f"soft:{s['id']}:{match['id']}",
                    "safari": s,
                    "chrome": match,
                    "diff_title": s["title"].strip() != match["title"].strip(),
                    "diff_folder": False,
                    "default_action": conflict_policy,
                })

        # Pass 4: remaining pairs with same normalized URL (different title & folder)
        while rem_s and rem_c:
            s = rem_s.pop(0)
            c = rem_c.pop(0)
            matched_s.add(s["id"])
            matched_c.add(c["id"])
            soft_matches.append({
                "id": f"soft:{s['id']}:{c['id']}",
                "safari": s,
                "chrome": c,
                "diff_title": s["title"].strip() != c["title"].strip(),
                "diff_folder": _folder_key(s["root"], s["folder_path"]) != _folder_key(c["root"], c["folder_path"]),
                "default_action": conflict_policy,
            })

    safari_only = [s for s in safari_items if s["id"] not in matched_s]
    chrome_only = [c for c in chrome_items if c["id"] not in matched_c]
    return exact_matches, soft_matches, safari_only, chrome_only


def plan_initial_reconciliation(
    safari_nodes: list[BookmarkNode],
    chrome_tree: list[dict],
    *,
    reading_list_mode: str = "exclude",
    conflict_policy: str = "prefer_safari",
) -> dict:
    """Build a read-only initial reconciliation plan aligning Safari and Chrome bookmarks."""
    rl_mode = reading_list_mode if reading_list_mode in VALID_READING_LIST_MODES else "exclude"
    policy = conflict_policy if conflict_policy in VALID_CONFLICT_POLICIES else "prefer_safari"

    sf = flatten_safari_bookmarks(safari_nodes)
    ch = flatten_chrome_tree(chrome_tree)

    exact, soft, s_only, c_only = _pair_unlinked(sf["bookmarks"], ch["bookmarks"], policy)

    return {
        "mode": "initial",
        "reading_list_mode": rl_mode,
        "conflict_policy": policy,
        "chrome_root_ids": ch["root_ids"],
        "safari_folders": sf["folders"],
        "chrome_folders": ch["folders"],
        "counts": {
            "safari_total": len(sf["bookmarks"]),
            "chrome_total": len(ch["bookmarks"]),
            "exact_matches": len(exact),
            "soft_matches": len(soft),
            "safari_only": len(s_only),
            "chrome_only": len(c_only),
            "reading_list": len(sf["reading_list"]),
            "conflicts": 0,
            "safari_to_chrome_updates": 0,
            "chrome_to_safari_updates": 0,
        },
        "exact_matches": exact,
        "soft_matches": soft,
        "safari_only": s_only,
        "chrome_only": c_only,
        "reading_list": sf["reading_list"],
        "safari_to_chrome_updates": [],
        "chrome_to_safari_updates": [],
        "conflicts": [],
        "unchanged_links": [],
        "dropped_link_ids": [],
    }


def _item_sig(item: dict) -> tuple:
    return (
        item["title"].strip(),
        item["norm_url"],
        item["root"],
        tuple(item["folder_path"]),
    )


def _link_sig(link: dict) -> tuple:
    return (
        str(link.get("title") or "").strip(),
        str(link.get("norm_url") or normalize_url(str(link.get("url") or ""))),
        str(link.get("root") or "other"),
        tuple(link.get("folder_path") or []),
    )


def plan_incremental_sync(
    safari_nodes: list[BookmarkNode],
    chrome_tree: list[dict],
    state: dict,
    *,
    reading_list_mode: str | None = None,
    conflict_policy: str = "prefer_safari",
) -> dict:
    """Build a 3-way incremental sync plan using the saved baseline `state`."""
    if not state.get("initialized"):
        return plan_initial_reconciliation(
            safari_nodes,
            chrome_tree,
            reading_list_mode=reading_list_mode or state.get("reading_list_mode", "exclude"),
            conflict_policy=conflict_policy,
        )

    rl_mode = (
        reading_list_mode
        if reading_list_mode in VALID_READING_LIST_MODES
        else state.get("reading_list_mode", "exclude")
    )
    policy = conflict_policy if conflict_policy in VALID_CONFLICT_POLICIES else "prefer_safari"

    sf = flatten_safari_bookmarks(safari_nodes)
    ch = flatten_chrome_tree(chrome_tree)
    s_by_id = {b["id"]: b for b in sf["bookmarks"]}
    c_by_id = {b["id"]: b for b in ch["bookmarks"]}

    links = state.get("links") or {}
    linked_s: set[str] = set()
    linked_c: set[str] = set()

    unchanged_links: list[dict] = []
    dropped_link_ids: list[str] = []
    safari_to_chrome_updates: list[dict] = []
    chrome_to_safari_updates: list[dict] = []
    conflicts: list[dict] = []

    for lid, link in links.items():
        if not isinstance(link, dict) or link.get("kind") != "bookmark":
            continue
        sid = str(link.get("safari_id") or "")
        cid = str(link.get("chrome_id") or "")
        s_cur = s_by_id.get(sid)
        c_cur = c_by_id.get(cid)
        if s_cur:
            linked_s.add(sid)
        if c_cur:
            linked_c.add(cid)

        base_sig = _link_sig(link)
        s_state = "deleted" if s_cur is None else ("unchanged" if _item_sig(s_cur) == base_sig else "modified")
        c_state = "deleted" if c_cur is None else ("unchanged" if _item_sig(c_cur) == base_sig else "modified")

        if s_state == "unchanged" and c_state == "unchanged":
            unchanged_links.append({"link_id": lid, **link})
        elif s_state == "deleted" and c_state == "deleted":
            dropped_link_ids.append(lid)
        elif s_state == "modified" and c_state == "modified" and _item_sig(s_cur) == _item_sig(c_cur):
            # Both sides converged to the exact same title/url/folder.
            unchanged_links.append({
                "link_id": lid,
                "kind": "bookmark",
                "safari_id": sid,
                "chrome_id": cid,
                "title": s_cur["title"],
                "url": s_cur["url"],
                "norm_url": s_cur["norm_url"],
                "root": s_cur["root"],
                "folder_path": s_cur["folder_path"],
            })
        elif c_state == "unchanged" and s_state in ("modified", "deleted"):
            safari_to_chrome_updates.append({
                "link_id": lid,
                "change": s_state,
                "safari": s_cur,
                "chrome": c_cur,
                "baseline": link,
            })
        elif s_state == "unchanged" and c_state in ("modified", "deleted"):
            chrome_to_safari_updates.append({
                "link_id": lid,
                "change": c_state,
                "safari": s_cur,
                "chrome": c_cur,
                "baseline": link,
            })
        else:
            conflicts.append({
                "link_id": lid,
                "safari_change": s_state,
                "chrome_change": c_state,
                "safari": s_cur,
                "chrome": c_cur,
                "baseline": link,
                "default_action": policy,
            })

    # Unlinked items added on either side since the last sync.
    unlinked_s = [b for b in sf["bookmarks"] if b["id"] not in linked_s]
    unlinked_c = [b for b in ch["bookmarks"] if b["id"] not in linked_c]
    exact, soft, s_only, c_only = _pair_unlinked(unlinked_s, unlinked_c, policy)

    return {
        "mode": "incremental",
        "reading_list_mode": rl_mode,
        "conflict_policy": policy,
        "chrome_root_ids": ch["root_ids"],
        "safari_folders": sf["folders"],
        "chrome_folders": ch["folders"],
        "counts": {
            "safari_total": len(sf["bookmarks"]),
            "chrome_total": len(ch["bookmarks"]),
            "exact_matches": len(exact),
            "soft_matches": len(soft),
            "safari_only": len(s_only),
            "chrome_only": len(c_only),
            "reading_list": len(sf["reading_list"]),
            "conflicts": len(conflicts),
            "safari_to_chrome_updates": len(safari_to_chrome_updates),
            "chrome_to_safari_updates": len(chrome_to_safari_updates),
            "unchanged": len(unchanged_links),
        },
        "exact_matches": exact,
        "soft_matches": soft,
        "safari_only": s_only,
        "chrome_only": c_only,
        "reading_list": sf["reading_list"],
        "safari_to_chrome_updates": safari_to_chrome_updates,
        "chrome_to_safari_updates": chrome_to_safari_updates,
        "conflicts": conflicts,
        "unchanged_links": unchanged_links,
        "dropped_link_ids": dropped_link_ids,
    }
