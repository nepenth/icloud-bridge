"""Security regression tests covering extension/host protocol, domain matching, local secret
storage, auth/SRP/escrow checks, Octagon/PCS/CloudKit/NSKA parsing, and CLI sanitization."""

from __future__ import annotations

import base64
import gzip
import os
import plistlib
import tempfile
import unittest
from unittest import mock

import pytest
import requests

from icp import diag, paths, ratelimit, totp
from icp.auth import anisette, device, gsa, icloud, session, webauth
from icp.cli import app, ui
from icp.escrow import bottle as escrow_bottle, srp as escrow_srp
from icp.keychain import crypto as kc, nska, pipeline
from icp.octagon import client as octagon, keys as ok
from icp.proto import codec, cuttlefish as cf
from icp.sharing import pcs
from icp.transport import ckks, cloudkit


class AnisetteSecurityTests(unittest.TestCase):
    def test_rejects_remote_http_allows_loopback_http(self):
        with self.assertRaises(anisette.AnisetteError):
            anisette.Anisette("http://anisette.example.com")
        a = anisette.Anisette("http://127.0.0.1:6969")
        self.assertEqual(a.url, "http://127.0.0.1:6969")
        b = anisette.Anisette("http://localhost:6969")
        self.assertEqual(b.url, "http://localhost:6969")

    def test_rejects_crlf_header_injection(self):
        class _Resp:
            status_code = 200
            content = b"{}"

            def raise_for_status(self):
                pass

            def json(self):
                return {"X-Apple-I-MD": "ok\r\nX-Injected: 1", "X-Apple-I-MD-M": "m"}

        with mock.patch.object(requests, "get", return_value=_Resp()):
            with self.assertRaises(anisette.AnisetteError):
                anisette.Anisette("https://anisette.example.invalid").headers()

    def test_reads_url_from_config_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            old_env = os.environ.pop("ICP_ANISETTE_URL", None)
            os.environ["XDG_CONFIG_HOME"] = tmp
            try:
                paths.save_config({"anisette_url": "http://127.0.0.1:6969"})
                a = anisette.Anisette()
                self.assertEqual(a.url, "http://127.0.0.1:6969")
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg
                if old_env is not None:
                    os.environ["ICP_ANISETTE_URL"] = old_env


class AuthAndEscrowSecurityTests(unittest.TestCase):
    def test_icloud_extract_webservices_drops_untrusted_urls(self):
        settings = {
            "webservices": {
                "good": {"url": "https://p183-ckdatabase.icloud.com:443"},
                "http_bad": {"url": "http://p183-ckdatabase.icloud.com"},
                "evil_host": {"url": "https://icloud.com.evil.example"},
            }
        }
        ws = icloud.extract_webservices(settings)
        self.assertIn("good", ws)
        self.assertNotIn("http_bad", ws)
        self.assertNotIn("evil_host", ws)

    def test_webauth_hsa_challenge_fails_closed_when_dsinfo_missing(self):
        self.assertTrue(webauth.hsa_challenge_required({}))
        self.assertTrue(webauth.hsa_challenge_required({"hsaChallengeRequired": True, "dsInfo": {}}))
        self.assertFalse(webauth.hsa_challenge_required(
            {"dsInfo": {"hsaVersion": 2}, "hsaTrustedBrowser": True, "hsaChallengeRequired": False}
        ))

    def test_webauth_rejects_low_and_high_srp_iterations(self):
        sess = webauth.WebAuthSession("auth-1234")
        for bad_iter in (1, 999, 10_000_000, "20000", True):
            init = {
                "iteration": bad_iter,
                "salt": base64.b64encode(b"salt").decode(),
                "protocol": "s2k",
                "b": base64.b64encode((7).to_bytes(256, "big")).decode(),
                "c": "c1",
            }
            with mock.patch.object(sess, "_auth_start"), \
                 mock.patch.object(sess, "_federate"), \
                 mock.patch.object(sess, "_srp_init", return_value=init):
                with self.assertRaises(webauth.WebAuthError):
                    sess.signin("u@example.com", "pw")

    def test_webauth_rejects_invalid_twofa_and_frame_tag(self):
        with self.assertRaises(webauth.WebAuthError):
            webauth.WebAuthSession("bad\r\ntag")
        sess = webauth.WebAuthSession("auth-1234")
        with self.assertRaises(webauth.WebAuthError):
            sess.submit_2fa("123456\r\nX-Evil: 1")

    def test_gsa_rejects_bad_twofa_code_format(self):
        with self.assertRaises(gsa.GSAError):
            gsa._validate_twofa_code("12345")
        with self.assertRaises(gsa.GSAError):
            gsa._validate_twofa_code("123456\r\n")
        self.assertEqual(gsa._validate_twofa_code("654321"), "654321")

    def test_escrow_srp_enforces_rfc5054_aborts(self):
        client = escrow_srp.SrpClient.new(os.urandom(32))
        for bad_b in (b"\x00", b"\x01", escrow_srp.N.to_bytes(256, "big")):
            with self.assertRaises(escrow_srp.EscrowGateError):
                client.process(b"dsid", b"123456", b"salt", bad_b)

    def test_escrow_cbc_rejects_invalid_pkcs7_padding(self):
        key = b"\x11" * 16
        iv = b"\x22" * 16
        with self.assertRaises(escrow_srp.EscrowGateError):
            escrow_srp._aes_cbc_decrypt(key, iv, b"\x33" * 16)

    def test_escrow_bottle_rejects_tampered_spki(self):
        from test_escrow import _build_bottle
        entropy = os.urandom(72)
        b = _build_bottle(entropy, "adsid-1", "SHA256:old", ok.generate_peer_key(), ok.generate_peer_key())
        b.escrowed_signing_key = b"tampered-spki"
        with self.assertRaises(escrow_bottle.EscrowError):
            escrow_bottle.recover_identity(b, entropy, "adsid-1")


class CryptoProtocolSecurityTests(unittest.TestCase):
    def test_octagon_trust_from_changes_verifies_sponsor_signature(self):
        sponsor_keys = ok.PeerKeySet.generate()
        other_keys = ok.PeerKeySet.generate()
        perm = ok.build_permanent_info(sponsor_keys, "m1", "MacBookPro18,3")
        si = ok.build_stable_info(sponsor_keys, 5, 5, "SHA256:f", 20, "SHA256:x", "d", "s", "o")
        # Tampered dynamic_info signed by the WRONG key must be rejected.
        bad_di = ok.build_dynamic_info(other_keys, 9, ["SHA256:attacker"])
        changes = {"sync_token": "t", "peers": [{
            "hash": perm.peer_id,
            "permanent_info": cf.SignedBlob(perm.data, perm.sig),
            "stable_info": cf.SignedBlob(si.data, si.sig),
            "dynamic_info": cf.SignedBlob(bad_di.data, bad_di.sig),
        }]}
        with self.assertRaises(octagon.OctagonError):
            octagon.trust_from_changes(
                changes, perm.peer_id, sponsor_signing_spki=sponsor_keys.signing.public_spki()
            )

    def test_sync_keychain_raises_when_passwords_zone_fails(self):
        client = octagon.OctagonClient.__new__(octagon.OctagonClient)
        client.user_id = "CKUSER"

        class _FailTransport:
            def fetch_records(self, req):
                raise cloudkit.CloudKitError("transient failure", http_status=503)

        client.transport = _FailTransport()
        with self.assertRaises(cloudkit.CloudKitError):
            client.sync_keychain(zones=("Passwords",))

    def test_nska_rejects_xml_and_uid_cycle(self):
        with self.assertRaises(ValueError):
            nska.expand(b"<?xml version='1.0'?><plist/>")
        cyclic = plistlib.dumps(
            {"$top": {"root": plistlib.UID(0)}, "$objects": [{"self": plistlib.UID(0)}]},
            fmt=plistlib.FMT_BINARY,
        )
        with self.assertRaises(ValueError):
            nska.expand(cyclic)

    def test_keychain_crypto_guards(self):
        with self.assertRaises(kc.KeychainCryptoError):
            kc.siv_unwrap(b"short-key", b"data")
        with self.assertRaises(kc.KeychainCryptoError):
            kc._strip_iso7816_padding(b"\x00" * 20)
        with self.assertRaises(kc.KeychainCryptoError):
            kc.ecies_decrypt_sf(ok.generate_peer_key().private_key, {
                "SFEphemeralSenderPublicKeyExternaRepresentation": 1000000,
                "SFCiphertext": b"x",
                "SFIESAuthenticationCode": b"y" * 16,
            })

    def test_pipeline_skips_poisoned_tlkshare_and_bad_synckey(self):
        bad_sk = ckks.CloudKitRecord("sk-bad", "synckey", {"parentkeyref": "tlk1", "wrappedkey": "not-valid-siv"})
        out = pipeline.unwrap_class_keys([bad_sk], {"tlk1": b"k" * 64})
        self.assertEqual(out, {})

    def test_pcs_der_depth_trailing_and_even_y_lift(self):
        # Deeply nested DER sequence (depth > 32) must raise PCSError, not RecursionError.
        blob = b"\x04\x00"
        for _ in range(40):
            blob = b"\x30" + bytes([len(blob)]) + blob if len(blob) < 128 else b"\x30\x81" + bytes([len(blob)]) + blob
        with self.assertRaises(pcs.PCSError):
            node = pcs.parse(blob)
            while True:
                kids = node.children()
                if not kids:
                    break
                node = kids[0]
        # Trailing garbage after valid TLV is rejected.
        with self.assertRaises(pcs.PCSError):
            pcs.parse(b"\x04\x01A\x00")
        # Both even and odd Y points must lift cleanly on P-256.
        for _ in range(8):
            k = pcs.private_from_compact(os.urandom(32))
            x = pcs.compact_x(k)
            pub = pcs._public_from_x(x)
            self.assertEqual(pub.public_numbers().x, k.public_key().public_numbers().x)

    def test_codec_and_cloudkit_bounds(self):
        with self.assertRaises(codec.ProtoError):
            codec.decode_fields(b"\x08" + b"\x80" * 11 + b"\x01")
        with self.assertRaises(codec.ProtoError):
            codec.decode_fields(b"\x09\x01\x02")  # truncated fixed64
        # Missing result block in CloudKit ResponseOperation must fail closed.
        self.assertFalse(cloudkit.parse_response_operation(b"").ok)
        self.assertFalse(cloudkit.parse_response_operation(codec.Writer().bytes(1, b"x").finish()).ok)
        # Gzip bomb is capped.
        bomb = gzip.compress(b"\x00" * (1024 * 1024))
        with mock.patch.object(cloudkit, "_MAX_DECOMPRESSED_BYTES", 4096):
            with self.assertRaises(cloudkit.CloudKitError):
                cloudkit.maybe_gunzip(bomb)


class TotpDiagRatelimitCliSecurityTests(unittest.TestCase):
    def test_totp_strict_validation(self):
        self.assertEqual(totp.generate("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP"), {})
        self.assertEqual(totp.generate("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=9999"), {})
        self.assertEqual(totp.generate("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", at=-10), {})
        self.assertEqual(totp.uri_from_sidecar({"secret": b"1234567890", "algorithm": 99}), "")

    def test_diag_redact_propagates_parent_and_detects_secret_values(self):
        nested = {
            "password": {"plain": "hunter2"},
            "note": "otpauth://totp/test?secret=ABCDEF",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "ok_field": 200,
        }
        r = diag.redact(nested)
        rendered = repr(r)
        self.assertNotIn("hunter2", rendered)
        self.assertNotIn("ABCDEF", rendered)
        self.assertNotIn("eyJhbGci", rendered)
        self.assertEqual(r["ok_field"], 200)

    def test_ratelimit_handles_nan_and_huge_failures(self):
        class _Resp:
            headers = {"Retry-After": "nan"}
        self.assertIsNone(ratelimit.retry_after_seconds(_Resp()))
        with tempfile.TemporaryDirectory() as tmp:
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = tmp
            try:
                st = {"failures": 10**6}
                ratelimit.record_failure(st, "bad \x1b[31merror\x1b[0m", now=1000.0)
                self.assertLessEqual(st["next_allowed"], 1000.0 + ratelimit.BACKOFF_MAX)
                self.assertNotIn("\x1b", st["last_error"])
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg

    def test_ui_sanitize_and_device_validation(self):
        cleaned = ui.sanitize("evil\x1b[2J\u202eheader")
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\u202e", cleaned)
        with self.assertRaises(device.DeviceError):
            device.Device("not-a-uuid\r\n", "C0212345", "11111111-1111-1111-1111-111111111111")

    def test_logout_shreds_vault_and_wipes_key(self):
        from icp.vault import store as vault
        from icp.vault.host import Credential, CredentialStore

        with tempfile.TemporaryDirectory() as tmp:
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            old_dbus = os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
            os.environ["XDG_CONFIG_HOME"] = tmp
            try:
                session.save({"username": "u@example.com"})
                vault.save_vault(CredentialStore([Credential("example.com", "u", "pw")]))
                self.assertTrue(paths.vault_file().exists())
                self.assertTrue(paths.fallback_key_file().exists())
                rc = app.main(["logout"])
                self.assertEqual(rc, 0)
                self.assertFalse(paths.session_file().exists())
                self.assertFalse(paths.vault_file().exists())
                self.assertFalse(paths.vault_file().with_suffix(".old.enc").exists())
                self.assertFalse(paths.fallback_key_file().exists())
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg
                if old_dbus is not None:
                    os.environ["DBUS_SESSION_BUS_ADDRESS"] = old_dbus


if __name__ == "__main__":
    unittest.main()
