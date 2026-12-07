"""Tests for Omarchy integration assets, installer argument validation, systemd sandboxing,
non-interactive keyring behavior, and `icp config`."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from icp import paths
from icp.auth import session
from icp.cli import app

REPO = Path(__file__).resolve().parent.parent


def _extract_text_blocks(qml: str) -> list[str]:
    """Extract every `Text { ... }` block with balanced brace counting."""
    blocks = []
    for m in re.finditer(r"\bText\s*\{", qml):
        depth = 0
        start = m.start()
        for i in range(m.end() - 1, len(qml)):
            ch = qml[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(qml[start:i + 1])
                    break
    return blocks


class OmarchyAssetsTests(unittest.TestCase):
    def test_plugin_manifest_and_i18n_are_valid_json(self):
        manifest = json.loads((REPO / "omarchy/plugin/manifest.json.template").read_text())
        self.assertEqual(manifest["schemaVersion"], 1)
        self.assertIn("bar-widget", manifest["kinds"])
        self.assertEqual(manifest["entryPoints"]["barWidget"], "BarWidget.qml")

        en = json.loads((REPO / "omarchy/plugin/i18n/en.json").read_text())
        for key in ("title", "status.signedIn", "status.keyringLocked",
                    "status.needsLogin", "status.unavailable", "action.open", "action.sync"):
            self.assertIn(key, en)

    def test_plugin_qml_enforces_plain_text_and_absolute_binary(self):
        qml = (REPO / "omarchy/plugin/BarWidget.qml").read_text()
        blocks = _extract_text_blocks(qml)
        self.assertGreaterEqual(len(blocks), 4)
        for block in blocks:
            self.assertIn("textFormat: Text.PlainText", block)
        self.assertIn("sanitizePlain", qml)
        self.assertIn("__ICP_BIN__", qml)
        self.assertIn("markStatusUnavailable", qml)

    def test_systemd_units_include_sandboxing_and_ordering(self):
        anisette_unit = (REPO / "omarchy/systemd/icp-anisette.service").read_text()
        for directive in ("ProtectSystem=strict", "PrivateDevices=yes", "NoNewPrivileges=yes",
                          "UnsetEnvironment=DBUS_SESSION_BUS_ADDRESS", "127.0.0.1"):
            self.assertIn(directive, anisette_unit)

        sync_unit = (REPO / "omarchy/systemd/icp-sync.service").read_text()
        for directive in ("TimeoutStartSec=15min", "icp-anisette.service",
                          "ProtectSystem=strict", "ReadWritePaths=%h/.config/icp"):
            self.assertIn(directive, sync_unit)

    def test_install_scripts_reject_malicious_extension_ids_and_remote_anisette(self):
        bad_ids = [
            'legit/", "chrome-extension://attacker',
            "not-32-chars",
            "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#e",
        ]
        for script, flag in (
            (REPO / "host/install.sh", []),
            (REPO / "omarchy/install-omarchy.sh", ["--chrome-ext-id"]),
        ):
            for bad in bad_ids:
                res = subprocess.run(
                    ["bash", str(script), *flag, bad],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertNotEqual(res.returncode, 0, f"{script.name} accepted {bad!r}")

        # Non-loopback anisette URL must be refused without --allow-remote-anisette.
        res = subprocess.run(
            ["bash", str(REPO / "omarchy/install-omarchy.sh"),
             "--anisette-url", "https://remote.example.com"],
            capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(res.returncode, 0)

    def test_status_never_prompts_locked_keyring(self):
        class _LockedColl:
            def __init__(self):
                self.unlock_called = False

            def is_locked(self):
                return True

            def unlock(self):
                self.unlock_called = True
                return True

        coll = _LockedColl()
        fake_ss = mock.MagicMock()
        fake_ss.dbus_init.return_value = object()
        fake_ss.get_default_collection.return_value = coll
        with mock.patch.dict("sys.modules", {"secretstorage": fake_ss}):
            with self.assertRaises(session.SessionError):
                session._key_from_secret_service(create=False, allow_unlock=False)
        self.assertFalse(coll.unlock_called)

    def test_icp_config_persists_and_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = tmp
            try:
                rc = app.main(["config", "--anisette-url", "http://127.0.0.1:6969",
                               "--require-keyring", "on"])
                self.assertEqual(rc, 0)
                cfg = paths.load_config()
                self.assertEqual(cfg["anisette_url"], "http://127.0.0.1:6969")
                self.assertTrue(cfg["require_keyring"])
                with self.assertRaises(Exception):
                    app.main(["config", "--anisette-url", "http://evil.example:6969"])
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg


if __name__ == "__main__":
    unittest.main()
