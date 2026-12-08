"""Offline tests for Safari CloudKit Bookmarks writer, 3-way reconciliation engine,
backups, encrypted sync state, and native messaging wizard endpoints."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
import unittest
from unittest import mock

from icp.bookmarks import client as bm, sync as bm_sync, writer as bm_writer
from icp.bookmarks.client import BookmarkError, BookmarkNode, TOP_BOOKMARK_ID
from icp.proto.codec import Writer
from icp.sharing import pcs
from icp.vault import host
from icp.vault.host import CredentialStore


class WriterUnitTests(unittest.TestCase):
    def _make_writer(self):
        enc_key = b"\x33" * 16
        enc_key_id = b"\x44" * 28 + b"\xaa\xbb\xcc\xdd"
        rec_key = pcs.PCSKey(b"\x55" * 32)
        fake_prot_raw = Writer().bytes(1, b"fake-prot").string(2, "PTAG-1").finish()

        fav_rec = {
            "name": "Favorites Bar",
            "type": "BookmarkList",
            "etag": "e-fav",
            "protection": b"fake-prot",
            "protection_tag": "PTAG-1",
            "protection_raw": fake_prot_raw,
            "fields": {},
        }
        leaf_rec = {
            "name": "LEAF-1",
            "type": "BookmarkLeaf",
            "etag": "e-leaf1",
            "protection": b"fake-prot",
            "protection_tag": "PTAG-LEAF1",
            "protection_raw": fake_prot_raw,
            "fields": {
                "Title": (20, {1: [20], 2: [bm_writer.pcs_encrypt_v3(rec_key, b"Old Title", b"Title")]}),
                "URL": (20, {1: [20], 2: [bm_writer.pcs_encrypt_v3(rec_key, b"https://old.example", b"URL")]}),
                "TitleURLAndIdentityHash_generation": (7, {1: [7], 4: [2]}),
                "ParentAndPosition_generation": (7, {1: [7], 4: [1]}),
            },
        }
        transport = mock.MagicMock()
        res_mock = mock.MagicMock()
        res_mock.field.return_value = Writer().string(2, "new-etag").finish()
        transport._perform.return_value = res_mock

        w = bm_writer.SafariBookmarkWriter(
            transport=transport,
            zone_raw=b"zone-raw",
            zone_prot_tag="ZTAG-1",
            idents=["ident"],
            default_keys=[rec_key],
            enc_key=enc_key,
            enc_key_id=enc_key_id,
            device_id="DEV-UUID-1",
            parsed_records={"Favorites Bar": fav_rec, "LEAF-1": leaf_rec},
        )
        return w, rec_key, transport

    def test_identity_hash_matches_verified_safari_formula(self):
        k = b"\x01" * 16
        kid = b"\x02" * 28 + b"\x18\xe2\x71\xe6"
        h_folder = bm_writer.compute_identity_hash(k, kid, kind="folder", title="Test Bookmarks")
        self.assertEqual(len(h_folder), 36)
        self.assertEqual(h_folder[:32], hmac.new(k, b"Test Bookmarks", hashlib.sha256).digest())
        self.assertEqual(h_folder[32:], b"\x18\xe2\x71\xe6")

        h_leaf = bm_writer.compute_identity_hash(
            k, kid, kind="bookmark", title="Docs", url="https://example.com/docs"
        )
        self.assertEqual(h_leaf[:32], hmac.new(k, b"Docs/https://example.com/docs", hashlib.sha256).digest())
        self.assertEqual(h_leaf[32:], b"\x18\xe2\x71\xe6")

    def test_writer_blocks_protected_records_unsafe_urls_and_bulk_deletes(self):
        w, rec_key, _ = self._make_writer()
        for protected in (
            "Favorites Bar", "BookmarksBar", "Bookmarks Menu", "BookmarksMenu",
            "Reading List", "com.apple.ReadingList", TOP_BOOKMARK_ID, "EncryptionInfo",
        ):
            with self.assertRaises(BookmarkError):
                w.delete_record(protected)
            with self.assertRaises(BookmarkError):
                w.update_folder(protected, title="Hacked")

        with mock.patch.object(pcs.ShareProtection, "parse") as p_mock:
            p_mock.return_value.open.return_value = ([rec_key], [])
            with self.assertRaises(BookmarkError):
                w.create_bookmark("Favorites Bar", "Bad", "javascript:alert(1)")

            # Bulk delete > 10 without allow_bulk_delete must fail closed.
            ops = [{"op": "delete", "id": f"ID-{i}"} for i in range(11)]
            with self.assertRaises(BookmarkError):
                w.apply_operations(ops, allow_bulk_delete=False)

    def test_writer_apply_operations_resolves_temp_folder_ids_and_updates_leaf(self):
        w, rec_key, tr = self._make_writer()
        with mock.patch.object(pcs.ShareProtection, "parse") as p_mock:
            p_mock.return_value.open.return_value = ([rec_key], [])
            outcome = w.apply_operations([
                {"op": "create_folder", "temp_id": "tmp-f1", "parent_id": "Favorites Bar", "title": "Dev"},
                {"op": "create_bookmark", "temp_id": "tmp-b1", "parent_id": "tmp-f1",
                 "title": "GitHub", "url": "https://github.com"},
                {"op": "update_bookmark", "id": "LEAF-1", "title": "New Title"},
                {"op": "delete", "id": "LEAF-1"},
            ])
        self.assertEqual(outcome["errors"], [])
        self.assertIn("tmp-f1", outcome["created_ids"])
        self.assertIn("tmp-b1", outcome["created_ids"])
        self.assertEqual(len(outcome["results"]), 4)
        self.assertEqual(tr._perform.call_count, 4)

    def test_writer_aborts_on_concurrent_etag_mismatch_and_fails_fast(self):
        w, rec_key, tr = self._make_writer()
        with mock.patch.object(pcs.ShareProtection, "parse") as p_mock:
            p_mock.return_value.open.return_value = ([rec_key], [])
            outcome = w.apply_operations([
                {"op": "update_bookmark", "id": "LEAF-1", "title": "Stale Edit", "expected_etag": "stale-etag"},
                # Must NOT execute after the first op fails!
                {"op": "create_bookmark", "parent_id": "Favorites Bar", "title": "Never", "url": "https://never.example"},
            ])
        self.assertEqual(len(outcome["errors"]), 1)
        self.assertIn("concurrent Safari edit", outcome["errors"][0]["error"])
        self.assertEqual(outcome["results"], [])
        self.assertEqual(tr._perform.call_count, 0)

    def test_writer_updates_in_memory_etag_and_generation_for_chained_ops(self):
        w, rec_key, tr = self._make_writer()
        with mock.patch.object(pcs.ShareProtection, "parse") as p_mock:
            p_mock.return_value.open.return_value = ([rec_key], [])
            r1 = w.update_bookmark("LEAF-1", title="Title A", expected_etag="e-leaf1")
            self.assertEqual(r1["etag"], "new-etag")
            self.assertEqual(w.parsed["LEAF-1"]["etag"], "new-etag")
            self.assertEqual(w._gen(w.parsed["LEAF-1"], "TitleURLAndIdentityHash_generation"), 3)
            # Second update expecting the new etag succeeds cleanly.
            r2 = w.update_bookmark("LEAF-1", title="Title B", expected_etag="new-etag")
            self.assertEqual(r2["etag"], "new-etag")
            self.assertEqual(w._gen(w.parsed["LEAF-1"], "TitleURLAndIdentityHash_generation"), 4)

    def test_write_message_caps_oversized_response(self):
        import io
        buf = io.BytesIO()
        host.write_message({"ok": True, "blob": "x" * (host.MAX_MESSAGE_BYTES + 100)}, buf)
        buf.seek(0)
        msg = host.read_message(buf)
        self.assertFalse(msg["ok"])
        self.assertIn("1 MiB", msg["error"])


class ThreeWaySyncEngineTests(unittest.TestCase):
    def setUp(self):
        self.safari_nodes = [
            BookmarkNode(id=TOP_BOOKMARK_ID, kind="folder", title="Bookmarks"),
            BookmarkNode(id="Favorites Bar", kind="folder", title="BookmarksBar",
                         parent_id=TOP_BOOKMARK_ID, position=[[1, "d", 0]]),
            BookmarkNode(id="Bookmarks Menu", kind="folder", title="BookmarksMenu",
                         parent_id=TOP_BOOKMARK_ID, position=[[2, "d", 0]]),
            BookmarkNode(id="Reading List", kind="folder", title="com.apple.ReadingList",
                         parent_id=TOP_BOOKMARK_ID, position=[[3, "d", 0]]),
            BookmarkNode(id="s-work", kind="folder", title="Work",
                         parent_id="Favorites Bar", position=[[10, "d", 0]]),
            BookmarkNode(id="s-exact", kind="bookmark", title="Docs", url="https://docs.example.com/",
                         parent_id="s-work", position=[[10, "d", 0]]),
            BookmarkNode(id="s-soft", kind="bookmark", title="Safari Title", url="https://www.soft.example/page",
                         parent_id="Favorites Bar", position=[[20, "d", 0]]),
            BookmarkNode(id="s-only", kind="bookmark", title="Safari Only", url="https://safari-only.example",
                         parent_id="Favorites Bar", position=[[30, "d", 0]]),
            BookmarkNode(id="s-rl", kind="bookmark", title="Read Later", url="https://readlater.example",
                         parent_id="Reading List", position=[[10, "d", 0]]),
        ]
        self.chrome_tree = [{
            "id": "0",
            "title": "",
            "children": [
                {
                    "id": "1",
                    "title": "Bookmarks bar",
                    "folderType": "bookmarks-bar",
                    "children": [
                        {
                            "id": "10",
                            "title": "Work",
                            "children": [
                                {"id": "11", "title": "Docs", "url": "https://docs.example.com"},
                            ],
                        },
                        {"id": "12", "title": "Chrome Title", "url": "https://soft.example/page/"},
                        {"id": "13", "title": "Chrome Only", "url": "https://chrome-only.example"},
                        {"id": "14", "title": "Bad JS", "url": "javascript:alert(1)"},
                    ],
                },
                {"id": "2", "title": "Other bookmarks", "folderType": "other", "children": []},
            ],
        }]

    def test_initial_reconciliation_classifies_exact_soft_one_side_and_reading_list(self):
        plan = bm_sync.plan_initial_reconciliation(
            self.safari_nodes, self.chrome_tree, reading_list_mode="exclude"
        )
        self.assertEqual(plan["mode"], "initial")
        self.assertEqual(plan["reading_list_mode"], "exclude")
        self.assertEqual(plan["counts"]["exact_matches"], 1)
        self.assertEqual(plan["exact_matches"][0]["safari"]["id"], "s-exact")
        self.assertEqual(plan["exact_matches"][0]["chrome"]["id"], "11")

        self.assertEqual(plan["counts"]["soft_matches"], 1)
        self.assertTrue(plan["soft_matches"][0]["diff_title"])
        self.assertFalse(plan["soft_matches"][0]["diff_folder"])

        self.assertEqual([s["id"] for s in plan["safari_only"]], ["s-only"])
        self.assertEqual([c["id"] for c in plan["chrome_only"]], ["13"])  # javascript: excluded!
        self.assertEqual([r["id"] for r in plan["reading_list"]], ["s-rl"])

    def test_incremental_3way_detects_single_side_edits_deletes_and_true_conflicts(self):
        baseline = {
            "initialized": True,
            "reading_list_mode": "exclude",
            "links": {
                "l-unchanged": {
                    "kind": "bookmark", "safari_id": "s-exact", "chrome_id": "11",
                    "title": "Docs", "url": "https://docs.example.com/",
                    "norm_url": "docs.example.com/", "root": "bar", "folder_path": ["Work"],
                },
                "l-conflict": {
                    "kind": "bookmark", "safari_id": "s-soft", "chrome_id": "12",
                    "title": "Original Title", "url": "https://soft.example/page",
                    "norm_url": "soft.example/page", "root": "bar", "folder_path": [],
                },
                "l-chrome-del": {
                    "kind": "bookmark", "safari_id": "s-only", "chrome_id": "999",
                    "title": "Safari Only", "url": "https://safari-only.example",
                    "norm_url": "safari-only.example/", "root": "bar", "folder_path": [],
                },
            },
        }
        plan = bm_sync.plan_incremental_sync(self.safari_nodes, self.chrome_tree, baseline)
        self.assertEqual(plan["mode"], "incremental")
        self.assertEqual(len(plan["unchanged_links"]), 1)
        self.assertEqual(len(plan["conflicts"]), 1)
        self.assertEqual(plan["conflicts"][0]["link_id"], "l-conflict")
        self.assertEqual(len(plan["chrome_to_safari_updates"]), 1)
        self.assertEqual(plan["chrome_to_safari_updates"][0]["change"], "deleted")
        self.assertEqual([c["id"] for c in plan["chrome_only"]], ["13"])

    def test_encrypted_state_backup_and_host_wizard_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cfg = os.environ.get("XDG_CONFIG_HOME")
            old_state = os.environ.get("XDG_STATE_HOME")
            old_dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            os.environ["XDG_CONFIG_HOME"] = os.path.join(tmp, "cfg")
            os.environ["XDG_STATE_HOME"] = os.path.join(tmp, "state")
            os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            try:
                store = CredentialStore([])
                st0 = host.handle({"cmd": "bookmarks_sync_status"}, store, [], self.safari_nodes)
                self.assertTrue(st0["ok"])
                self.assertFalse(st0["initialized"])
                self.assertEqual(st0["safari_count"], 3)
                self.assertEqual(st0["reading_list_count"], 1)

                bk = host.handle({"cmd": "bookmarks_backup_chrome", "chrome_tree": self.chrome_tree}, store)
                self.assertTrue(bk["ok"])
                self.assertTrue(os.path.isfile(bk["backup_path"]))
                self.assertEqual(os.stat(bk["backup_path"]).st_mode & 0o777, 0o600)

                plan_resp = host.handle(
                    {"cmd": "bookmarks_plan", "chrome_tree": self.chrome_tree, "reading_list_mode": "exclude"},
                    store, [], self.safari_nodes,
                )
                self.assertTrue(plan_resp["ok"])
                self.assertEqual(plan_resp["plan"]["counts"]["exact_matches"], 1)

                commit = host.handle(
                    {
                        "cmd": "bookmarks_commit_state",
                        "state": {
                            "initialized": True,
                            "reading_list_mode": "chrome_reading_list",
                            "links": {"k1": {"kind": "bookmark", "safari_id": "s-exact", "chrome_id": "11"}},
                        },
                    },
                    store,
                )
                self.assertTrue(commit["ok"])
                self.assertEqual(commit["link_count"], 1)

                st1 = host.handle({"cmd": "bookmarks_sync_status"}, store, [], self.safari_nodes)
                self.assertTrue(st1["initialized"])
                self.assertEqual(st1["reading_list_mode"], "chrome_reading_list")
                self.assertEqual(st1["link_count"], 1)
            finally:
                for k, v in (
                    ("XDG_CONFIG_HOME", old_cfg),
                    ("XDG_STATE_HOME", old_state),
                    ("DBUS_SESSION_BUS_ADDRESS", old_dbus),
                ):
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
