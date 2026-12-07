"""Offline tests for one-time codes: RFC 6238 vectors, and the Apple sidecar block -> URI.

Run: .venv/bin/python -m unittest tests.test_totp
"""

import unittest

from icp import totp
from icp.vault.host import Credential, CredentialStore, handle

# RFC 6238 Appendix B: ASCII "12345678901234567890", 8 digits, 30s.
RFC_URI = "otpauth://totp/rfc?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"

APPLE_BLOCK = {"secret": bytes(range(1, 21)), "algorithm": 0, "digits": 6, "period": 30,
               "issuer": "Example", "accountName": "me@example.com"}


class GenerateTests(unittest.TestCase):
    def test_rfc6238_vectors(self):
        for at, expected in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924")):
            self.assertEqual(totp.generate(RFC_URI, at=at)["code"], expected)

    def test_expiry_is_the_next_period_boundary(self):
        self.assertEqual(totp.generate(RFC_URI, at=59)["expires"], 60)

    def test_unusable_uri(self):
        self.assertEqual(totp.generate("otpauth://totp/x?secret=not!base32"), {})
        self.assertEqual(totp.generate(""), {})


class SidecarTests(unittest.TestCase):
    def test_block_becomes_a_usable_uri(self):
        uri = totp.uri_from_sidecar(APPLE_BLOCK)
        self.assertIn("secret=AEBAGBAFAYDQQCIKBMGA2DQPCAIREEYU", uri)
        self.assertEqual(len(totp.generate(uri)["code"]), 6)

    def test_block_without_a_secret(self):
        self.assertEqual(totp.uri_from_sidecar({"digits": 6}), "")
        self.assertEqual(totp.uri_from_sidecar(None), "")


class WireTests(unittest.TestCase):
    """The secret must never reach the browser - only a generated code."""

    def setUp(self):
        self.store = CredentialStore([
            Credential("example.com", "alice", "pw", totp=totp.uri_from_sidecar(APPLE_BLOCK))])

    def test_match_omits_secret_and_live_code(self):
        sent = handle({"cmd": "match", "domain": "https://example.com"}, self.store)["credentials"][0]
        self.assertNotIn("AEBAGBAFAYDQQCIKBMGA2DQPCAIREEYU", repr(sent))
        self.assertNotIn("totp", sent)
        self.assertTrue(sent["has_totp"])
        by_id = handle({"cmd": "totp", "domain": "https://example.com", "id": sent["id"]}, self.store)
        self.assertTrue(by_id["ok"])
        self.assertEqual(len(by_id["totp"]["code"]), 6)

    def test_totp_command_requires_matched_id(self):
        sent = handle({"cmd": "match", "domain": "https://example.com"}, self.store)["credentials"][0]
        reply = handle({"cmd": "totp", "domain": "https://example.com", "id": sent["id"]}, self.store)
        self.assertTrue(reply["ok"])
        self.assertEqual(len(reply["totp"]["code"]), 6)
        # Bare username without id or wrong domain must be rejected.
        self.assertFalse(handle({"cmd": "totp", "domain": "https://example.com", "username": "alice"},
                                self.store)["ok"])
        self.assertFalse(handle({"cmd": "totp", "domain": "https://evil.com", "id": sent["id"]},
                                self.store)["ok"])


if __name__ == "__main__":
    unittest.main()
