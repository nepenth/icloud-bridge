"""Hardened desktop clipboard helper shared by CLI (`icp show`) and NativeMessagingHost.

On Wayland (Omarchy), copies sensitive secrets using `/usr/bin/wl-copy --sensitive --type text/plain`
in a detached session (`start_new_session=True`) so clipboard managers (like Omarchy Clipboard /
cliphist) exclude the secret via `x-kde-passwordManagerHint` and the clipboard survives native-host
or floating-terminal exit, backed by a detached 30-second SHA-256 clear timer.

Note: `--paste-once` is intentionally NOT used because Wayland clipboard watchers (`wl-paste --watch`)
and XWayland clipboard bridges immediately consume the single paste before the user can press Ctrl+V.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys

CLIPBOARD_CLEAR_SECONDS = 30

_TRUSTED_BIN_DIRS = ("/usr/bin", "/usr/local/bin")


def find_clipboard_binary(name: str) -> str | None:
    """Prefer fixed root-owned system binary paths over untrusted PATH entries."""
    for d in _TRUSTED_BIN_DIRS:
        candidate = os.path.join(d, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            try:
                if os.stat(candidate).st_uid == 0:
                    return candidate
            except OSError:
                pass
    return shutil.which(name)


def _schedule_clipboard_clear(clear_cmd: list[str], read_cmd: list[str],
                              digest_hex: str, delay: int = CLIPBOARD_CLEAR_SECONDS) -> None:
    """Best-effort clear clipboard after `delay`s if the copied secret is still on it.
    Passes the expected SHA-256 digest over stdin (never argv) so other local users cannot see it
    in process listings."""
    script = (
        "import hashlib, json, subprocess, sys, time; "
        "cfg = json.loads(sys.stdin.read()); "
        "time.sleep(cfg['delay']); "
        "p = subprocess.run(cfg['read'], capture_output=True, timeout=3); "
        "h = hashlib.sha256(p.stdout).hexdigest() if p.returncode == 0 else ''; "
        "h == cfg['digest'] and subprocess.run(cfg['clear'], input=b'', timeout=3)"
    )
    payload = json.dumps({
        "delay": delay,
        "read": read_cmd,
        "clear": clear_cmd,
        "digest": digest_hex,
    }).encode("utf-8")
    try:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", script],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        if proc.stdin is not None:
            proc.stdin.write(payload)
            proc.stdin.close()
    except OSError:
        pass


def copy_to_clipboard(text: str, *, sensitive: bool = False,
                      delay: int = CLIPBOARD_CLEAR_SECONDS) -> bool:
    """Copy `text` to the desktop clipboard safely."""
    payload = text.encode("utf-8")
    digest_hex = hashlib.sha256(payload).hexdigest()
    wl_copy = find_clipboard_binary("wl-copy")
    if wl_copy:
        variants = (
            (
                [wl_copy, "--sensitive", "--type", "text/plain"],
                [wl_copy, "--sensitive"],
                [wl_copy, "--type", "text/plain"],
                [wl_copy],
            )
            if sensitive
            else (
                [wl_copy, "--type", "text/plain"],
                [wl_copy],
            )
        )
        for cmd in variants:
            try:
                subprocess.run(
                    cmd,
                    input=payload,
                    check=True,
                    timeout=5,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                if sensitive:
                    wl_paste = find_clipboard_binary("wl-paste")
                    if wl_paste:
                        _schedule_clipboard_clear(
                            [wl_copy, "--clear"], [wl_paste, "--no-newline"], digest_hex, delay=delay
                        )
                return True
            except (OSError, subprocess.SubprocessError):
                continue

    xclip = find_clipboard_binary("xclip")
    if xclip:
        try:
            subprocess.run(
                [xclip, "-selection", "clipboard"],
                input=payload,
                check=True,
                timeout=5,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            if sensitive:
                _schedule_clipboard_clear(
                    [xclip, "-selection", "clipboard"],
                    [xclip, "-selection", "clipboard", "-o"],
                    digest_hex,
                    delay=delay,
                )
            return True
        except (OSError, subprocess.SubprocessError):
            pass
    return False
