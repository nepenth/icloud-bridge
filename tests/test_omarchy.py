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
                          "UnsetEnvironment=DBUS_SESSION_BUS_ADDRESS", "127.0.0.1",
                          "AF_UNIX", "StartLimitBurst=", "StateDirectory=icp-anisette",
                          "XDG_CONFIG_HOME=%h/.local/state/icp-anisette"):
            self.assertIn(directive, anisette_unit)
        self.assertNotIn("ReadWritePaths=%h/.config", anisette_unit)

        for sync_path in (REPO / "omarchy/systemd/icp-sync.service",
                          REPO / "packaging/arch/icp-sync.service"):
            sync_unit = sync_path.read_text()
            for directive in ("TimeoutStartSec=15min", "ConditionPathExists=%h/.config/icp",
                              "ProtectSystem=strict", "ReadWritePaths=%h/.config/icp",
                              "SuccessExitStatus=0 75"):
                self.assertIn(directive, sync_unit)
        self.assertIn("ExecStart=/usr/bin/icp sync --background",
                      (REPO / "packaging/arch/icp-sync.service").read_text())

    def test_arch_packaging_assets_and_path_derived_extension_id(self):
        import hashlib

        pkgbuild = (REPO / "packaging/arch/PKGBUILD").read_text()
        self.assertIn("pkgname=icloud-bridge", pkgbuild)
        self.assertIn("replaces=('omarchy-icloud-passwords')", pkgbuild)
        self.assertIn("provides=('omarchy-icloud-passwords')", pkgbuild)
        self.assertIn("arch=('any')", pkgbuild)
        self.assertIn("org.icp.native.json", pkgbuild)
        self.assertNotIn("com.icloud.passwords.json", pkgbuild)
        self.assertNotIn("anisette-v3-server", pkgbuild)

        for launcher in (REPO / "packaging/arch/icp", REPO / "packaging/arch/icp-host"):
            body = launcher.read_text()
            self.assertIn("/usr/bin/python3 -I", body)
            self.assertIn("unset PYTHONPATH", body)
            self.assertIn("/usr/lib/icloud-bridge", body)

        desktop = (REPO / "packaging/arch/icloud-bridge.desktop").read_text()
        self.assertIn("Exec=xdg-terminal-exec --app-id=TUI.float -e /usr/bin/icloud-bridge show", desktop)

        # Deterministic path-derived ID for /usr/share/icloud-bridge/extension
        ext_path = "/usr/share/icloud-bridge/extension"
        digest = hashlib.sha256(ext_path.encode("utf-8")).hexdigest()[:32]
        ext_id = "".join(chr(ord("a") + int(c, 16)) for c in digest)
        self.assertEqual(ext_id, "bjdjhhckiephagmdhknfppialmgeeefg")
        # Ensure manifest.json does NOT embed a world-readable public "key" for unpacked installs.
        manifest = json.loads((REPO / "extension/manifest.json").read_text())
        self.assertNotIn("key", manifest)

    def test_vendored_pysrp_roundtrip_and_tamper_rejection(self):
        from icp.auth import _pysrp as srp

        orig_rfc = srp._rfc5054_compat
        orig_no_user = srp._no_username_in_x
        try:
            for no_user in (False, True):
                srp.rfc5054_enable(True)
                srp.no_username_in_x(no_user)
                salt, vkey = srp.create_salted_verification_key(
                    b"user@example.com", b"correct-horse-battery",
                    hash_alg=srp.SHA256, ng_type=srp.NG_2048,
                )
                usr = srp.User(b"user@example.com", b"correct-horse-battery",
                               hash_alg=srp.SHA256, ng_type=srp.NG_2048)
                uname, A = usr.start_authentication()
                ver = srp.Verifier(uname, salt, vkey, A, hash_alg=srp.SHA256, ng_type=srp.NG_2048)
                s, B = ver.get_challenge()
                M = usr.process_challenge(s, B)
                self.assertIsNotNone(M)
                HAMK = ver.verify_session(M)
                self.assertIsNotNone(HAMK)
                # Tampered HAMK must NOT authenticate
                usr.verify_session(b"\x00" * len(HAMK))
                self.assertFalse(usr.authenticated())
                usr.verify_session(HAMK)
                self.assertTrue(usr.authenticated())
                self.assertEqual(usr.get_session_key(), ver.get_session_key())

                # Zero shared secret attack: B == (k * v) % N must be rejected cleanly
                usr_zero = srp.User(b"user@example.com", b"correct-horse-battery",
                                    hash_alg=srp.SHA256, ng_type=srp.NG_2048)
                bad_B = srp.long_to_bytes((usr_zero.k * srp.bytes_to_long(vkey)) % usr_zero.N)
                self.assertIsNone(usr_zero.process_challenge(salt, bad_B))

                # Oversized B (257 bytes >= N) must return None instead of raising ValueError
                self.assertIsNone(usr_zero.process_challenge(salt, b"\x01" + b"\x00" * 256))
        finally:
            srp.rfc5054_enable(orig_rfc)
            srp.no_username_in_x(orig_no_user)

    def test_pacman_repo_script_fails_closed_and_blocks_traversal(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PACMAN_GPG_")}
        res = subprocess.run(
            ["bash", str(REPO / "scripts/build-pacman-repo.sh"),
             "packaging/arch", "dist/test-pacman-repo-unused"],
            capture_output=True, text=True, timeout=10, env=env,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("PACMAN_GPG_PRIVATE_KEY", res.stderr)

        # Path traversal outside repo must be rejected even with --unsigned-local
        res_trav = subprocess.run(
            ["bash", str(REPO / "scripts/build-pacman-repo.sh"),
             "--unsigned-local", "packaging/arch", "../../../tmp/icp-should-not-delete"],
            capture_output=True, text=True, timeout=10, env=env,
        )
        self.assertNotEqual(res_trav.returncode, 0)
        self.assertIn("outside repository root", res_trav.stderr)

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
            (REPO / "packaging/arch/icp-omarchy-setup", ["--chrome-ext-id"]),
        ):
            for bad in bad_ids:
                res = subprocess.run(
                    ["bash", str(script), *flag, bad],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertNotEqual(res.returncode, 0, f"{script.name} accepted {bad!r}")

        # Non-loopback anisette URL must be refused without --allow-remote-anisette.
        for script in (
            REPO / "omarchy/install-omarchy.sh",
            REPO / "packaging/arch/icp-omarchy-setup",
        ):
            res = subprocess.run(
                ["bash", str(script), "--anisette-url", "https://remote.example.com"],
                capture_output=True, text=True, timeout=5,
            )
            self.assertNotEqual(res.returncode, 0, f"{script.name} accepted remote URL without opt-in")

        # icp-anisette-setup must reject privileged/invalid ports cleanly.
        for bad_port in ("80", "0", "70000", "6969;id"):
            res = subprocess.run(
                ["bash", str(REPO / "packaging/arch/icp-anisette-setup"), "--port", bad_port],
                capture_output=True, text=True, timeout=5,
            )
            self.assertNotEqual(res.returncode, 0, f"icp-anisette-setup accepted port {bad_port!r}")

    def test_anisette_podman_assets_are_pinned_and_hardened(self):
        import importlib.util

        cf = (REPO / "omarchy/anisette-podman/Containerfile").read_text()
        self.assertIn("FROM docker.io/library/debian@sha256:", cf)
        self.assertIn("cfb858ce36e6c6a17e7230c89146deb4ff71a417", cf)
        self.assertIn("b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024", cf)

        quad = (REPO / "omarchy/anisette-podman/icp-anisette.container").read_text()
        for directive in ("DropCapability=ALL", "NoNewPrivileges=true", "ReadOnly=true",
                          "UserNS=keep-id", "--host 127.0.0.1", ":/icloud:ro,Z",
                          "Network=pasta:--host-lo-to-ns-lo,-T,none,-U,none,-t,127.0.0.1/6969:6969"):
            self.assertIn(directive, quad)
        self.assertNotIn("Network=host", quad)

        spec = importlib.util.spec_from_file_location(
            "fetch_icloud_msstore", REPO / "omarchy/anisette-podman/fetch_icloud_msstore.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        # Every supported PFN must have a pinned SHA-256 digest.
        self.assertTrue(mod.SUPPORTED_PFNS)
        for pfn in mod.SUPPORTED_PFNS:
            self.assertIn(pfn, mod.PINNED_PACKAGE_SHA256)
        self.assertTrue(mod._is_official_delivery_url("https://tlu.dl.delivery.mp.microsoft.com/file"))
        self.assertFalse(mod._is_official_delivery_url("https://evil.example/file"))
        self.assertFalse(mod._is_official_delivery_url("file:///etc/passwd"))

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
