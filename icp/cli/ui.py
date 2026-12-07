"""Terminal output and prompt helpers. Normal output goes to stdout; progress/warnings/errors
go to stderr so `icp ... > file` captures only the result."""

from __future__ import annotations

import getpass
import sys
import unicodedata


def sanitize(text: str) -> str:
    """Strip C0/C1 control characters, ANSI escape sequences, and Unicode format/bidi controls."""
    out = []
    for ch in str(text):
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf") or ord(ch) == 0x7F:
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def out(msg: str = "") -> None:
    print(msg)


def step(msg: str) -> None:
    print(msg, file=sys.stderr)


def warn(msg: str) -> None:
    print(f"warning: {sanitize(msg)}", file=sys.stderr)


def err(msg: str) -> None:
    print(f"error: {sanitize(msg)}", file=sys.stderr)


def ask(msg: str) -> str:
    return input(msg).strip()


def secret(msg: str) -> str:
    return getpass.getpass(msg)


def confirm_yn(msg: str) -> bool:
    """Yes/No prompt that defaults to No (empty or anything but y/yes)."""
    return input(msg).strip().lower() in ("y", "yes")
