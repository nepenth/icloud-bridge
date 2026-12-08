"""Offline tests for the native-messaging host: framing, domain matching, dispatch.

Run: .venv/bin/python -m unittest tests.test_host
"""

import datetime
import io
import json
import plistlib
import struct
import unittest
from unittest import mock

from icp.hme.client import HmeAlias
from icp.vault import host
from icp.vault.host import Credential, CredentialStore


class DomainMatchTests(unittest.TestCase):
    def test_exact(self):
        self.assertTrue(host.domains_match("example.com", "example.com"))

    def test_www_normalized(self):
        self.assertTrue(host.domains_match("www.example.com", "example.com"))

    def test_subdomain_either_way(self):
        self.assertTrue(host.domains_match("login.example.com", "example.com"))
        self.assertTrue(host.domains_match("example.com", "accounts.example.com"))

    def test_url_input_normalized(self):
        self.assertTrue(host.domains_match("https://login.example.com/path?x=1", "example.com"))

    def test_no_false_suffix(self):
        self.assertFalse(host.domains_match("notexample.com", "example.com"))
        self.assertFalse(host.domains_match("example.com.evil.com", "example.com"))

    def test_empty(self):
        self.assertFalse(host.domains_match("", "example.com"))

    def test_public_suffix_and_multitenant_isolation(self):
        self.assertFalse(host.domains_match("evil.github.io", "github.io"))
        self.assertFalse(host.domains_match("alice.github.io", "bob.github.io"))
        self.assertFalse(host.domains_match("bank.com", "com"))
        self.assertFalse(host.domains_match("bank.co.uk", "co.uk"))
        self.assertFalse(host.domains_match("a.co.uk", "b.co.uk"))
        self.assertTrue(host.domains_match("login.bank.co.uk", "bank.co.uk"))
        self.assertTrue(host.domains_match("sub.alice.github.io", "alice.github.io"))

    def test_ip_hosts_only_match_exact(self):
        self.assertFalse(host.domains_match("10.0.0.1", "1"))
        self.assertFalse(host.domains_match("1.2.3.4", "2.3.4"))
        self.assertTrue(host.domains_match("10.0.0.1", "10.0.0.1"))

    def test_userinfo_port_and_scheme_enforcement(self):
        self.assertFalse(host.domains_match("evil.com", "https://bank.com@evil.com"))
        self.assertFalse(host.domains_match("https://bank.com@evil.com", "evil.com"))
        self.assertFalse(host.domains_match("http://bank.com", "https://bank.com"))
        self.assertFalse(host.domains_match("https://admin.example.com", "https://admin.example.com:8443"))
        self.assertFalse(host.domains_match("https://admin.example.com:8443", "https://admin.example.com"))
        self.assertTrue(host.domains_match("https://admin.example.com:8443", "https://admin.example.com:8443"))

    def test_label_fallback_blocks_phishing_subdomains(self):
        store = CredentialStore([
            Credential("", "me@example.com", "pw", "Cloudflare"),
            Credential("", "me@bank.com", "pw2", "Chase Bank"),
        ])
        self.assertEqual(store.match("cloudflare.evil-phisher.com"), [])
        self.assertEqual(store.match("paypal.attacker.tld"), [])
        self.assertEqual(store.match("bank.com"), [])
        self.assertEqual(len(store.match("dash.cloudflare.com")), 1)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.store = CredentialStore([
            Credential("example.com", "alice", "pw1", "Example"),
            Credential("login.example.com", "bob", "pw2", "Example Login"),
            Credential("other.org", "carol", "pw3", "Other"),
        ])

    def test_match_returns_relevant(self):
        hits = self.store.match("www.example.com")
        self.assertEqual({c.username for c in hits}, {"alice", "bob"})

    def test_exact_host_first(self):
        hits = self.store.match("example.com")
        self.assertEqual(hits[0].username, "alice")  # exact host sorts before subdomain

    def test_no_match(self):
        self.assertEqual(self.store.match("nowhere.test"), [])

    def test_label_only_item_matches_hostname_label(self):
        store = CredentialStore([Credential("", "me@example.com", "pw", "Cloudflare")])
        hits = store.match("dash.cloudflare.com")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].username, "me@example.com")

    def test_generic_label_only_item_does_not_match(self):
        store = CredentialStore([Credential("", "me@example.com", "pw", "Login")])
        self.assertEqual(store.match("login.example.com"), [])


def _alias(domain, address="quiet-otter@icloud.com", label="Claude"):
    return HmeAlias(anonymous_id="a1", address=address, label=label, note="",
                    forward_to="me@example.com", is_active=True, domain=domain,
                    created_at=0.0)


class MatchAliasesTests(unittest.TestCase):
    def test_matches_same_domains_match_rule_as_credentials(self):
        aliases = [_alias("claude.ai"), _alias("other.org", address="x@icloud.com")]
        hits = host.match_aliases("www.claude.ai", aliases)
        self.assertEqual([a.address for a in hits], ["quiet-otter@icloud.com"])

    def test_no_domain_never_matches(self):
        aliases = [_alias("")]
        self.assertEqual(host.match_aliases("claude.ai", aliases), [])

    def test_no_match(self):
        self.assertEqual(host.match_aliases("nowhere.test", [_alias("claude.ai")]), [])

    def test_service_field_can_act_as_label_only_domain(self):
        store = CredentialStore.from_items([
            {"svce": "Cloudflare", "acct": "me@example.com", "v_Data": b"pw",
             "labl": "Cloudflare"},
        ])
        self.assertEqual(store.match("dash.cloudflare.com")[0].password, "pw")

    def test_wifi_passwords_never_match_a_page(self):
        store = CredentialStore.from_items([
            {"svce": "AirPort", "acct": "Home-WiFi", "v_Data": b"wifi-pw", "labl": "Home-WiFi"},
            {"svce": "AirPort", "acct": "Office Guest", "v_Data": b"guest-pw",
             "labl": "Office Guest"},
        ])
        self.assertEqual(len(store), 2)  # still in the vault, e.g. for `icp show`
        for page in ("wifi.example.com", "home.example.com", "guest.example.com",
                     "office.com", "airport", "airport.example.com"):
            self.assertEqual(store.match(page), [], page)

    def test_from_items_drops_internal_records(self):
        # PCS service blobs and per-site "Website Metadata" sync alongside real logins but are
        # not credentials.
        store = CredentialStore.from_items([
            {"srvr": "idmsa.apple.com", "acct": "me@gmail.com", "v_Data": b"pw",
             "labl": "idmsa.apple.com", "class": "inet"},
            {"acct": "0Z825FXfO144", "labl": "PCS com.apple.Accessibility - 0Z825FXf",
             "svce": "com.apple.Accessibility"},
            {"srvr": "apple.com", "labl": "Website Metadata for apple.com"},  # no user/pw
        ])
        self.assertEqual(len(store), 1)  # only the real login survives ingest
        self.assertEqual(store.match("idmsa.apple.com")[0].username, "me@gmail.com")
        # the page still matches just the one real login - no PCS/metadata noise
        self.assertEqual([c.username for c in store.match("apple.com")], ["me@gmail.com"])

    def test_match_sorts_recent_first_within_tier(self):
        store = CredentialStore([
            Credential("example.com", "old", "p", "Example", mdat=1000),
            Credential("example.com", "new", "p", "Example", mdat=2000),
        ])
        self.assertEqual([c.username for c in store.match("example.com")], ["new", "old"])

    def test_from_items_carries_mdat(self):
        import datetime
        when = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
        store = CredentialStore.from_items([
            {"srvr": "ex.com", "acct": "a", "v_Data": b"p", "mdat": when},
        ])
        self.assertEqual(store.all()[0].mdat, when.timestamp())

    def test_from_items_apple_fields(self):
        store = CredentialStore.from_items([
            # the real iCloud web-login shape: an `inet` item uses `srvr`, not `server`.
            {"srvr": "accounts.google.com", "acct": "me@gmail.com", "v_Data": b"hunter2",
             "labl": "Google", "class": "inet", "agrp": "com.apple.cfnetwork"},
            {"server": "apple.com", "acct": "me@icloud.com", "v_Data": b"secret", "labl": "Apple"},
            {"domain": "git.example", "username": "dev", "password": "hunter2"},
            {"acct": "noserver"},  # kept (has username)
            {},                    # dropped (no domain/username)
        ])
        self.assertEqual(len(store), 4)
        g = store.match("accounts.google.com")[0]
        self.assertEqual((g.domain, g.username, g.password),
                         ("accounts.google.com", "me@gmail.com", "hunter2"))
        apple = store.match("apple.com")[0]
        self.assertEqual(apple.username, "me@icloud.com")
        self.assertEqual(apple.password, "secret")


class FramingTests(unittest.TestCase):
    def _encode(self, obj):
        data = json.dumps(obj).encode()
        return struct.pack("<I", len(data)) + data

    def test_read_write_round_trip(self):
        buf_in = io.BytesIO(self._encode({"cmd": "ping"}))
        self.assertEqual(host.read_message(buf_in), {"cmd": "ping"})
        buf_out = io.BytesIO()
        host.write_message({"ok": True, "count": 2}, buf_out)
        buf_out.seek(0)
        self.assertEqual(host.read_message(buf_out), {"ok": True, "count": 2})

    def test_read_eof_returns_none(self):
        self.assertIsNone(host.read_message(io.BytesIO(b"")))

    def test_partial_length_returns_none(self):
        self.assertIsNone(host.read_message(io.BytesIO(b"\x01\x02")))


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.store = CredentialStore([Credential("example.com", "alice", "pw1")])

    def test_ping(self):
        self.assertEqual(
            host.handle({"cmd": "ping"}, self.store),
            {"ok": True, "count": 1, "alias_count": 0, "bookmark_count": 0},
        )

    def test_match(self):
        r = host.handle({"cmd": "match", "domain": "https://example.com"}, self.store)
        self.assertTrue(r["ok"])
        cred = r["credentials"][0]
        self.assertEqual(cred["username"], "alice")
        self.assertNotIn("password", cred)
        self.assertNotIn("notes", cred)
        self.assertNotIn("totp", cred)
        self.assertIn("id", cred)

        got = host.handle({"cmd": "get_credential", "domain": "https://example.com",
                           "id": cred["id"]}, self.store)
        self.assertTrue(got["ok"])
        self.assertEqual(got["credential"]["password"], "pw1")
        self.assertNotIn("notes", got["credential"])

    def test_get_credential_rejects_cross_domain_id(self):
        r = host.handle({"cmd": "match", "domain": "https://example.com"}, self.store)
        cid = r["credentials"][0]["id"]
        other = host.handle({"cmd": "get_credential", "domain": "https://evil.com", "id": cid},
                            self.store)
        self.assertFalse(other["ok"])

    def test_http_page_rejected_by_host(self):
        r = host.handle({"cmd": "match", "domain": "http://example.com"}, self.store)
        self.assertFalse(r["ok"])

    def test_oversized_and_malformed_frame_rejected(self):
        huge = struct.pack("<I", host.MAX_MESSAGE_BYTES + 1) + b"{}"
        with self.assertRaises(host.FramingError):
            host.read_message(io.BytesIO(huge))
        bad_json = struct.pack("<I", 3) + b"{no"
        with self.assertRaises(host.FramingError):
            host.read_message(io.BytesIO(bad_json))

    def test_match_with_no_aliases_arg_returns_empty_alias_list(self):
        r = host.handle({"cmd": "match", "domain": "example.com"}, self.store)
        self.assertEqual(r["aliases"], [])

    def test_match_includes_matching_aliases(self):
        r = host.handle({"cmd": "match", "domain": "claude.ai"}, self.store,
                        [_alias("claude.ai")])
        self.assertEqual(r["aliases"], [{"address": "quiet-otter@icloud.com",
                                        "label": "Claude", "domain": "claude.ai"}])

    def test_match_excludes_non_matching_aliases(self):
        r = host.handle({"cmd": "match", "domain": "other.org"}, self.store,
                        [_alias("claude.ai")])
        self.assertEqual(r["aliases"], [])

    def test_match_missing_domain(self):
        self.assertFalse(host.handle({"cmd": "match"}, self.store)["ok"])

    def test_unknown_cmd(self):
        self.assertFalse(host.handle({"cmd": "frobnicate"}, self.store)["ok"])

    def test_search_returns_metadata_only_and_copy_commands_fetch_on_demand(self):
        totp_uri = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example"
        store = CredentialStore([
            Credential("example.com", "alice", "s3cr3t!", title="Example", notes="private-note",
                       totp=totp_uri),
            Credential("other.org", "bob", "hunter2", title="Other"),
        ])
        r = host.handle({"cmd": "search", "query": "exam"}, store)
        self.assertTrue(r["ok"])
        self.assertEqual(len(r["credentials"]), 1)
        meta = r["credentials"][0]
        self.assertEqual(meta["username"], "alice")
        self.assertNotIn("password", meta)
        self.assertNotIn("notes", meta)
        self.assertNotIn("totp", meta)
        self.assertTrue(meta["has_totp"])

        with mock.patch("icp.clipboard.copy_to_clipboard", return_value=True) as copy_mock:
            pw = host.handle({"cmd": "copy_password", "id": meta["id"]}, store)
            self.assertEqual(pw, {"ok": True, "copied": True, "clear_seconds": 30})
            self.assertNotIn("password", pw)
            self.assertNotIn("notes", pw)
            copy_mock.assert_called_once_with("s3cr3t!", sensitive=True)

            copy_mock.reset_mock()
            code = host.handle({"cmd": "copy_totp", "id": meta["id"]}, store)
            self.assertTrue(code["ok"])
            self.assertTrue(code["copied"])
            self.assertEqual(len(code["totp"]["code"]), 6)
            copy_mock.assert_called_once_with(code["totp"]["code"], sensitive=True)

        with mock.patch("icp.clipboard.copy_to_clipboard", return_value=False):
            fail = host.handle({"cmd": "copy_password", "id": meta["id"]}, store)
            self.assertFalse(fail["ok"])

        self.assertFalse(host.handle({"cmd": "copy_password", "id": "nonexistent"}, store)["ok"])
        self.assertFalse(host.handle({"cmd": "search", "query": "a" * 200}, store)["ok"])

    def test_wifi_passwords_excluded_from_search_and_copy(self):
        store = CredentialStore.from_items([
            {"svce": "AirPort", "acct": "Home-WiFi", "v_Data": b"wifi-secret", "labl": "Home-WiFi"},
            {"srvr": "example.com", "acct": "alice", "v_Data": b"web-secret", "labl": "Example"},
        ])
        res = host.handle({"cmd": "search", "query": ""}, store)
        self.assertTrue(res["ok"])
        self.assertEqual([c["username"] for c in res["credentials"]], ["alice"])
        self.assertEqual(host.handle({"cmd": "search", "query": "Home-WiFi"}, store)["credentials"], [])
        # Even if a caller guesses the Wi-Fi item's opaque ID, get_by_id/copy_password refuses it.
        wifi_id = store._ids[0]
        self.assertIsNone(store.get_by_id(wifi_id))
        with mock.patch("icp.clipboard.copy_to_clipboard", return_value=True) as copy_mock:
            r = host.handle({"cmd": "copy_password", "id": wifi_id}, store)
            self.assertFalse(r["ok"])
            copy_mock.assert_not_called()

    def test_hme_list_filters_active_aliases(self):
        aliases = [
            _alias("claude.ai"),
            HmeAlias(anonymous_id="a2", address="off@icloud.com", label="Off", note="",
                     forward_to="me@example.com", is_active=False, domain="off.example",
                     created_at=0.0),
        ]
        r = host.handle({"cmd": "hme_list", "query": "claude"}, self.store, aliases)
        self.assertTrue(r["ok"])
        self.assertEqual(len(r["aliases"]), 1)
        self.assertEqual(r["aliases"][0]["address"], "quiet-otter@icloud.com")
        r_all = host.handle({"cmd": "hme_list", "query": ""}, self.store, aliases)
        self.assertEqual(len(r_all["aliases"]), 1)  # inactive excluded

    def test_serve_loop_processes_until_eof(self):
        msgs = self._stream([{"cmd": "ping"}, {"cmd": "match", "domain": "example.com"}])
        out = io.BytesIO()
        host.serve(self.store, instream=msgs, outstream=out)
        out.seek(0)
        r1 = host.read_message(out)
        r2 = host.read_message(out)
        self.assertEqual(r1["count"], 1)
        self.assertEqual(r2["credentials"][0]["username"], "alice")
        self.assertIsNone(host.read_message(out))  # nothing more

    def _stream(self, objs):
        b = io.BytesIO()
        for o in objs:
            host.write_message(o, b)
        b.seek(0)
        return b


def _bplist(obj) -> bytes:
    return plistlib.dumps(obj, fmt=plistlib.FMT_BINARY)


class RecordClassificationTests(unittest.TestCase):
    """Several record types share the keychain item schema; only some are logins."""

    def test_agrp_routes_each_record_type(self):
        card = _bplist({"CardNumber": "4111111111111111"})
        cases = [
            ("com.apple.cfnetwork", b"hunter2", "password"),
            ("apple", b"wifi-pw", "password"),
            ("com.apple.password-manager", _bplist({"notes": "n"}), "sidecar"),
            ("com.apple.password-manager.website-metadata", _bplist({}), "sidecar"),
            ("com.apple.safari.credit-cards", card, "card"),
            # A card record's v_Data can be plain text; the group still decides.
            ("com.apple.safari.credit-cards", b"1234", "card"),
            ("com.apple.webkit.webauthn", b"\x04key", "passkey"),
            ("com.apple.ProtectedCloudStorage", b"blob", "subsystem"),
            ("com.apple.hap.pairing", b"text", "subsystem"),
            ("com.thirdparty.app", b"hunter2", "password"),  # unknown group -> payload fallback
            ("", b"hunter2", "password"),
        ]
        for agrp, data, expected in cases:
            with self.subTest(agrp=agrp):
                self.assertEqual(host.classify_item({"agrp": agrp, "v_Data": data})[0], expected)

    def test_non_text_payload_is_never_decoded_lossily(self):
        # Key material is not UTF-8; some protobufs are, but carry C0 control bytes.
        for blob in (b"\x04\xd0\x9f\xff\xfe key \x80\x81", b"\x08\x01\x12n\x1a\x02GB"):
            self.assertEqual(host.classify_payload(blob), ("binary", None))
        self.assertEqual(host.classify_payload(b"line1\nline2"), ("password", "line1\nline2"))

    def test_only_logins_reach_the_vault(self):
        cred_id = "AAAAAAAAAAAAAAAAAAAAAA=="
        items = [
            {"agrp": "com.apple.cfnetwork", "srvr": "ex.com", "acct": "a", "v_Data": b"real"},
            {"agrp": "com.apple.webkit.webauthn", "srvr": "ex.com", "acct": cred_id,
             "v_Data": b"\x04key"},
            {"agrp": "com.apple.safari.credit-cards", "srvr": "cards", "acct": "u",
             "v_Data": _bplist({"CardNumber": "4111111111111111"})},
            {"agrp": "com.apple.ProtectedCloudStorage", "srvr": "pcs", "acct": "k",
             "v_Data": b"\x80\x81"},
            # An orphan sidecar (a passkey's) must not appear as an entry of its own.
            {"agrp": "com.apple.password-manager", "srvr": "other.test", "acct": cred_id,
             "v_Data": _bplist({"ctxt": {"": {"lUsed": 780_000_000.0}}})},
        ]
        self.assertEqual([c.password for c in CredentialStore.from_items(items).all()], ["real"])
        self.assertEqual(host.decode_payment_cards(items)[0]["CardNumber"], "4111111111111111")


class SidecarMergeTests(unittest.TestCase):
    """A login and its sidecar are two items joined on (srvr, acct); the sidecar must fold into
    the login, never become an entry of its own."""

    def _items(self, sidecar):
        return [
            {"agrp": "com.apple.cfnetwork", "srvr": "ex.com", "acct": "a@b.c",
             "v_Data": b"hunter2", "labl": "ex.com (a@b.c)", "mdat": 1_600_000_000.0},
            {"agrp": "com.apple.password-manager", "srvr": "ex.com", "acct": "a@b.c",
             "v_Data": _bplist(sidecar)},
        ]

    def test_sidecar_folds_into_the_login(self):
        # lUsed is nested under ctxt, keyed by browser profile, in Apple absolute time.
        store = CredentialStore.from_items(self._items(
            {"notes": b"my note", "title": b"My Bank",
             "ctxt": {"": {"lUsed": 700_000_000.0},
                      "Profile2": {"lUsed": 750_000_000.0}}}))
        self.assertEqual(len(store), 1)
        c = store.all()[0]
        self.assertEqual((c.password, c.notes, c.title), ("hunter2", "my note", "My Bank"))
        self.assertEqual(c.last_used, 750_000_000.0 + 978307200)

    def test_only_allowlisted_sidecar_keys_are_kept(self):
        # s_hi is password history: {d, p, id, t} where `p` is a previous password in cleartext.
        store = CredentialStore.from_items(self._items({
            "notes": "keep",
            "s_hi": [{"d": datetime.datetime(2025, 12, 27), "p": "old-password-1",
                      "id": "00000000-0000-0000-0000-000000000000", "t": "pwcr"}],
            "notPrompted": True, "s_as": [], "wn_dm": datetime.datetime(2025, 6, 18),
            "supportsPasskey": True, "enrollPasskeyURL": "https://x/enroll",
        }))
        blob = json.dumps(store.all()[0].public_dict())
        self.assertIn("keep", blob)
        for dropped in ("old-password-1", "s_hi", "notPrompted", "s_as", "wn_dm",
                        "supportsPasskey", "enrollPasskeyURL"):
            self.assertNotIn(dropped, blob)

    def test_last_used_drives_ordering(self):
        # mdat is unix seconds; the sidecar's lUsed is Apple absolute time (+978307200), so
        # 780_000_000 resolves later than stale's mdat.
        store = CredentialStore.from_items([
            {"agrp": "com.apple.cfnetwork", "srvr": "ex.com", "acct": "stale",
             "v_Data": b"p", "mdat": 1_500_000_000.0},
            {"agrp": "com.apple.cfnetwork", "srvr": "ex.com", "acct": "fresh",
             "v_Data": b"p", "mdat": 1_000_000_000.0},
            {"agrp": "com.apple.password-manager", "srvr": "ex.com", "acct": "fresh",
             "v_Data": _bplist({"ctxt": {"": {"lUsed": 780_000_000.0}}})},
        ])
        self.assertEqual([c.username for c in store.match("ex.com")], ["fresh", "stale"])


if __name__ == "__main__":
    unittest.main()
