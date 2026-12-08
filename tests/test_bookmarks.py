"""Offline unit tests for Safari CloudKit Bookmarks decryption, position ordering,
tree construction, URL sanitization, encrypted cache storage, and native host dispatch."""

from __future__ import annotations

import json
import os
import plistlib
import tempfile
import unittest
import zlib

from unittest import mock

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from icp.bookmarks import client as bm, store as bm_store
from icp.bookmarks.client import BookmarkError, BookmarkNode, TOP_BOOKMARK_ID
from icp.octagon import client as octagon
from icp.proto.codec import Writer
from icp.sharing import pcs
from icp.transport import ckks, cloudkit
from icp.vault import host
from icp.vault.host import CredentialStore


def _pcs_encrypt_v3(key: pcs.PCSKey, plaintext: bytes, aad: bytes, *, iv: bytes | None = None) -> bytes:
    """Build a valid PCS v3 ciphertext (0x03 || kid[:2] || 0x00 || iv(12) || tag(12) || ct)."""
    kid = key.key_id()
    hdr = bytes([3]) + kid[:2] + bytes([0])
    nonce = iv or b"\x11" * 12
    enc = Cipher(algorithms.AES(key._derive(b"encryption key key m")), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(hdr + aad)
    ct = enc.update(plaintext) + enc.finalize()
    return hdr + nonce + enc.tag[:12] + ct


def _make_position(sort_value: int, dev: str = "dev-a", change_id: int = 1) -> bytes:
    payload = json.dumps({
        "default": {"sortValues": [{"sortValue": sort_value, "deviceIdentifier": dev, "changeID": change_id}]}
    }).encode("utf-8")
    return zlib.compress(payload)


def _make_nsdate_bplist(apple_time: float) -> bytes:
    return plistlib.dumps({
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {"root": plistlib.UID(1)},
        "$objects": [
            "$null",
            {"NS.time": apple_time, "$class": plistlib.UID(2)},
            {"$classname": "NSDate", "$classes": ["NSDate", "NSObject"]},
        ],
    }, fmt=plistlib.FMT_BINARY)


class BookmarkCryptoAndParsingTests(unittest.TestCase):
    def test_url_safety_blocks_dangerous_schemes(self):
        self.assertTrue(bm.is_safe_bookmark_url("https://example.com/path?a=1"))
        self.assertTrue(bm.is_safe_bookmark_url("http://docs.example.org"))
        for bad in (
            "",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "chrome://settings",
            "https://example.com/\x00evil",
            "https://",
            "ftp://example.com/file",
        ):
            self.assertFalse(bm.is_safe_bookmark_url(bad), bad)

    def test_decode_position_and_zip_bomb_protection(self):
        blob = _make_position(108561, "dev-1", 17)
        self.assertEqual(bm.decode_position(blob), [[108561, "dev-1", 17]])

        # A zlib stream expanding past 64 KiB must be rejected cleanly.
        bomb = zlib.compress(b" " * (128 * 1024))
        self.assertEqual(bm.decode_position(bomb), [])
        self.assertEqual(bm.decode_position(b"not-zlib"), [])

    def test_decode_date_added(self):
        blob = _make_nsdate_bplist(700_000_000.5)
        self.assertAlmostEqual(bm.decode_date_added(blob), 700_000_000.5 + 978307200.0)
        self.assertEqual(bm.decode_date_added(b"not-a-plist"), 0.0)

    def test_decrypt_bookmark_records_with_pcs_field_name_aad(self):
        key = pcs.PCSKey(b"\x22" * 32)
        title_ct = _pcs_encrypt_v3(key, b"Example Docs", b"Title")
        url_ct = _pcs_encrypt_v3(key, b"https://docs.example.com", b"URL")
        date_ct = _pcs_encrypt_v3(key, _make_nsdate_bplist(1000.0), b"DateAdded")
        folder_title_ct = _pcs_encrypt_v3(key, b"Work", b"Title")
        bad_aad_ct = _pcs_encrypt_v3(key, b"Tampered", b"WrongField")

        # Build synthetic parsed records matching _parse_safari_record output.
        from icp.proto.codec import Writer
        def _ref_vf(target_name: str) -> dict:
            rid = Writer().message(1, Writer().string(1, target_name).uint64(2, 1).finish()).finish()
            ref = Writer().uint64(1, 1).message(2, rid).finish()
            return {1: [5], 9: [ref]}

        records = [
            {"name": TOP_BOOKMARK_ID, "type": "BookmarkList", "fields": {}, "protection": None},
            {
                "name": "folder-1",
                "type": "BookmarkList",
                "fields": {
                    "Title": (20, {1: [20], 2: [folder_title_ct]}),
                    "ParentFolder": (5, _ref_vf(TOP_BOOKMARK_ID)),
                    "Position": (1, {1: [1], 2: [_make_position(10)]}),
                    "IsTabGroup": (7, {1: [7], 4: [0]}),
                },
                "protection": None,
            },
            {
                "name": "leaf-1",
                "type": "BookmarkLeaf",
                "fields": {
                    "Title": (20, {1: [20], 2: [title_ct]}),
                    "URL": (20, {1: [20], 2: [url_ct]}),
                    "DateAdded": (20, {1: [20], 2: [date_ct]}),
                    "ParentFolder": (5, _ref_vf("folder-1")),
                    "Position": (1, {1: [1], 2: [_make_position(50)]}),
                },
                "protection": None,
            },
            {
                # Bad AAD on one record must be skipped without aborting valid records.
                "name": "leaf-bad",
                "type": "BookmarkLeaf",
                "fields": {
                    "Title": (20, {1: [20], 2: [bad_aad_ct]}),
                    "URL": (20, {1: [20], 2: [url_ct]}),
                },
                "protection": None,
            },
        ]

        nodes = bm.decrypt_bookmark_records(records, [], [key])
        by_id = {n.id: n for n in nodes}
        self.assertIn("folder-1", by_id)
        self.assertIn("leaf-1", by_id)
        self.assertNotIn("leaf-bad", by_id)
        self.assertEqual(by_id["folder-1"].title, "Work")
        self.assertEqual(by_id["leaf-1"].title, "Example Docs")
        self.assertEqual(by_id["leaf-1"].url, "https://docs.example.com")
        self.assertEqual(by_id["leaf-1"].parent_id, "folder-1")
        self.assertEqual(by_id["leaf-1"].position, [[50, "dev-a", 1]])
        self.assertAlmostEqual(by_id["leaf-1"].date_added, 1000.0 + 978307200.0)


class BookmarkTreeAndStoreTests(unittest.TestCase):
    def setUp(self):
        self.nodes = [
            BookmarkNode(id=TOP_BOOKMARK_ID, kind="folder", title="Bookmarks"),
            BookmarkNode(id="Favorites Bar", kind="folder", title="Favorites Bar",
                         parent_id=TOP_BOOKMARK_ID, position=[[10, "d", 1]]),
            BookmarkNode(id="Bookmarks Menu", kind="folder", title="Bookmarks Menu",
                         parent_id=TOP_BOOKMARK_ID, position=[[20, "d", 1]]),
            BookmarkNode(id="tab-grp", kind="folder", title="My Tabs",
                         parent_id=TOP_BOOKMARK_ID, position=[[30, "d", 1]], is_tab_group=True),
            BookmarkNode(id="b2", kind="bookmark", title="Second", url="https://second.example",
                         parent_id="Favorites Bar", position=[[200, "d", 1]]),
            BookmarkNode(id="b1", kind="bookmark", title="First", url="https://first.example",
                         parent_id="Favorites Bar", position=[[100, "d", 1]]),
            BookmarkNode(id="b-js", kind="bookmark", title="Bad JS", url="javascript:alert(1)",
                         parent_id="Favorites Bar", position=[[150, "d", 1]]),
            BookmarkNode(id="b-tab", kind="bookmark", title="Tab Item", url="https://tab.example",
                         parent_id="tab-grp", position=[[10, "d", 1]]),
            BookmarkNode(id="b-menu", kind="bookmark", title="Menu Item", url="https://menu.example",
                         parent_id="Bookmarks Menu", position=[[10, "d", 1]]),
        ]

    def test_build_tree_orders_by_position_filters_unsafe_and_excludes_tab_groups(self):
        tree = bm.build_tree(self.nodes, safe_urls_only=True)
        self.assertEqual([f["title"] for f in tree], ["Favorites Bar", "Bookmarks Menu"])
        favs = tree[0]["children"]
        self.assertEqual([b["title"] for b in favs], ["First", "Second"])
        # Tab-group bookmark must NOT leak into Other Bookmarks.
        all_titles = json.dumps(tree)
        self.assertNotIn("Tab Item", all_titles)
        self.assertNotIn("Bad JS", all_titles)

    def test_build_tree_normalizes_safari_builtin_folder_titles(self):
        nodes = [
            BookmarkNode(id=TOP_BOOKMARK_ID, kind="folder", title="Bookmarks"),
            BookmarkNode(id="Favorites Bar", kind="folder", title="BookmarksBar",
                         parent_id=TOP_BOOKMARK_ID, position=[[1, "d", 1]]),
            BookmarkNode(id="Reading List", kind="folder", title="com.apple.ReadingList",
                         parent_id=TOP_BOOKMARK_ID, position=[[2, "d", 1]]),
            BookmarkNode(id="Bookmarks Menu", kind="folder", title="BookmarksMenu",
                         parent_id=TOP_BOOKMARK_ID, position=[[3, "d", 1]]),
        ]
        tree = bm.build_tree(nodes)
        self.assertEqual([f["title"] for f in tree], ["Favorites Bar", "Reading List", "Bookmarks Menu"])

    def test_build_tree_handles_parent_cycle_safely(self):
        cyclic = [
            BookmarkNode(id="f1", kind="folder", title="F1", parent_id="f2"),
            BookmarkNode(id="f2", kind="folder", title="F2", parent_id="f1"),
            BookmarkNode(id="leaf", kind="bookmark", title="Leaf", url="https://leaf.example", parent_id="f1"),
        ]
        tree = bm.build_tree(cyclic, safe_urls_only=True)
        self.assertIn("Leaf", json.dumps(tree))

    def test_search_bookmarks_preserves_tree_order_and_folder_breadcrumb(self):
        all_hits = bm.search_bookmarks(self.nodes, "", safe_urls_only=True)
        self.assertEqual([(h["title"], h["folder"]) for h in all_hits], [
            ("First", "Favorites Bar"),
            ("Second", "Favorites Bar"),
            ("Menu Item", "Bookmarks Menu"),
        ])
        hits = bm.search_bookmarks(self.nodes, "favorites second", safe_urls_only=True)
        self.assertEqual([h["title"] for h in hits], ["Second"])

    def test_encrypted_store_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            os.environ["XDG_CONFIG_HOME"] = tmp
            os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            try:
                bm_store.save_bookmarks(self.nodes)
                loaded, synced_at = bm_store.load_bookmarks_with_meta(strict=True)
                self.assertGreater(synced_at, 0.0)
                self.assertEqual(len(loaded), len(self.nodes))
                self.assertEqual(loaded[4].title, "Second")
                self.assertEqual(loaded[4].position, [[200, "d", 1]])
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg
                if old_dbus is not None:
                    os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus

    def test_host_dispatch_bookmarks_tree_and_search(self):
        store = CredentialStore([])
        p = host.handle({"cmd": "ping"}, store, [], self.nodes)
        self.assertTrue(p["ok"])
        self.assertEqual(p["bookmark_count"], 3)

        tr = host.handle({"cmd": "bookmarks_tree"}, store, [], self.nodes)
        self.assertTrue(tr["ok"])
        self.assertEqual(tr["bookmark_count"], 3)
        self.assertEqual([f["title"] for f in tr["tree"]], ["Favorites Bar", "Bookmarks Menu"])
        self.assertNotIn("javascript:", json.dumps(tr))

        sr = host.handle({"cmd": "bookmarks_search", "query": "first"}, store, [], self.nodes)
        self.assertTrue(sr["ok"])
        self.assertEqual([b["title"] for b in sr["bookmarks"]], ["First"])
        self.assertFalse(host.handle({"cmd": "bookmarks_search", "query": "x" * 200}, store, [], self.nodes)["ok"])

    def test_fetch_bookmarks_fails_closed_on_missing_zone_or_truncated_pages(self):
        fake_record = {
            "mme": {"tokens": {"cloudKitToken": "tok"}, "mmeAuthToken": "mme", "dsid": "123",
                    "safariBookmarksUserId": "uid-1"}
        }
        fake_dev = mock.MagicMock(device_id="dev", serial="ser", name="Mac")
        fake_anisette = mock.MagicMock()

        # 1. Missing Bookmarks zone must raise BookmarkError (not silently return []).
        with mock.patch.object(cloudkit, "CloudKitTransport") as tr_cls:
            tr = tr_cls.return_value
            # status=2 (done), empty zone list
            tr.fetch_zone_changes.return_value = Writer().uint64(3, 2).finish()
            with self.assertRaises(BookmarkError):
                bm.fetch_bookmarks(fake_record, fake_dev, fake_anisette, [])

        # 2. Truncated record pagination (always status=1 with continuation) must raise BookmarkError.
        bzone_raw = ckks.record_zone_identifier("Bookmarks", "uid-1")
        zone_change = Writer().bytes(1, bzone_raw).uint64(2, 1).finish()
        zone_resp = Writer().bytes(1, zone_change).uint64(3, 2).finish()
        page_more = Writer().bytes(2, b"next-tok").uint64(4, 1).finish()

        with (
            mock.patch.object(cloudkit, "CloudKitTransport") as tr_cls,
            mock.patch.object(bm, "_fetch_zone_protection", return_value={"protection": b"p", "record_protection": None}),
            mock.patch.object(pcs.ShareProtection, "parse") as parse_mock,
            mock.patch.object(pcs, "keychain_key_index", return_value={b"x" * 32: b"der"}),
            mock.patch.object(pcs, "private_key_from_der", return_value="priv"),
            mock.patch.object(bm, "_MAX_BOOKMARK_PAGES", 2),
        ):
            tr = tr_cls.return_value
            tr.fetch_zone_changes.return_value = zone_resp
            tr.fetch_records.return_value = page_more
            prot_inst = parse_mock.return_value
            prot_inst.public_keys.return_value = [b"x" * 32]
            prot_inst.open.return_value = ([pcs.PCSKey(b"\x11" * 32)], ["ident"])
            with self.assertRaises(BookmarkError):
                bm.fetch_bookmarks(fake_record, fake_dev, fake_anisette, [])

    def test_decrypt_to_vault_persists_empty_snapshot_but_preserves_cache_on_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            os.environ["XDG_CONFIG_HOME"] = tmp
            os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            try:
                bm_store.save_bookmarks(self.nodes)
                self.assertEqual(len(bm_store.load_bookmarks(strict=True)), len(self.nodes))

                with (
                    mock.patch.object(octagon, "load_peer_keys"),
                    mock.patch.object(octagon.pipeline, "decrypt_all", return_value=[]),
                    mock.patch.object(octagon.vault, "save_vault"),
                ):
                    # Error in bookmarks_cb must keep prior bookmarks.enc intact.
                    def _boom(_items):
                        raise BookmarkError("zone absent")
                    octagon.decrypt_to_vault({}, {"peer_id": "p"}, bookmarks_cb=_boom)
                    self.assertEqual(len(bm_store.load_bookmarks(strict=True)), len(self.nodes))

                    # Authoritative empty list must overwrite bookmarks.enc with [].
                    octagon.decrypt_to_vault({}, {"peer_id": "p"}, bookmarks_cb=lambda _items: [])
                    self.assertEqual(bm_store.load_bookmarks(strict=True), [])
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg
                if old_dbus is not None:
                    os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus


if __name__ == "__main__":
    unittest.main()
