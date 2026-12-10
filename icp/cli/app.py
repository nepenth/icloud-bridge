"""Command-line interface.

Interactive: the Apple ID password and 2FA code are read from the terminal via getpass.
Persistent tokens and local caches are encrypted with domain-separated libsodium SecretBox keys.

Commands: login, show, sync, status, config, diag, logout.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone

from . import ui
from .. import clipboard, diag, paths
from ..auth import grandslam as auth, icloud, session
from ..auth.anisette import Anisette, AnisetteError
from ..auth.device import Device
from ..auth.gsa import GSAClient, GSAError
from ..auth.session import SessionError
from ..clipboard import (
    CLIPBOARD_CLEAR_SECONDS,
    copy_to_clipboard as _copy_to_clipboard,
    find_clipboard_binary as _find_clipboard_binary,
)
from ..octagon import client as octagon
from ..octagon.client import OctagonError
from ..totp import generate as totp_generate
from ..transport.cloudkit import CloudKitError

ICLOUD_AUTH_TOKEN = "com.apple.gs.icloud.auth"


def _utc(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000, timezone.utc)


def _twofa_prompt(kind: str) -> str:
    where = "your trusted Apple devices" if kind == "trusted" else "SMS"
    ui.step(f"A 2FA code was sent to {where}.")
    return ui.secret("6-digit code (hidden): ").strip()


def _hme_twofa_prompt() -> str:
    ui.step("Hide My Email requires a separate Apple web-session verification.")
    ui.step("A 2FA code was sent to your trusted Apple devices for Hide My Email.")
    return ui.secret("6-digit Hide My Email code (hidden): ").strip()


def _mint_pet(device, anisette, username: str, password: str) -> str:
    """Mint a fresh GSA PET (password-equivalent token) for escrowproxy Basic auth. Silent on an
    already-trusted device (no 2FA re-prompt). Kept fresh per phase because the PET is short-lived."""
    gsa = GSAClient(device, anisette)
    spd = auth.authenticate(gsa, username, password, _twofa_prompt)
    _, pet, _ = auth.extract_pet(spd)
    return pet


def _describe_bottle(b: dict) -> str:
    """Sanitized device name + serial for an escrow bottle."""
    meta = b.get("meta") or {}
    cm = meta.get("ClientMetadata") or {}
    name = (cm.get("device_model") or cm.get("model") or cm.get("ProductType")
            or cm.get("device_name") or cm.get("deviceName") or "Unknown device")
    serial = meta.get("serial") or b.get("id", "unknown")[:12]
    return f"{ui.sanitize(str(name))} ({ui.sanitize(str(serial))})"


def _select_bottle(bottles: list[dict]) -> dict | None:
    """Let the user pick which device's escrow bottle to recover. Auto-selects a lone bottle.
    Returns the chosen `{id, otbottle, meta}` dict, or None to abort."""
    if len(bottles) == 1:
        ui.step(f"Using the only escrow bottle: {_describe_bottle(bottles[0])}")
        return bottles[0]
    ui.step("Multiple escrow bottles found. Pick the device you want to use:\n")
    for i, b in enumerate(bottles, 1):
        ui.step(f"  {i})  {_describe_bottle(b)}")
    ui.step("")
    while True:
        raw = ui.ask(f"Select 1-{len(bottles)} (blank to abort): ")
        if not raw:
            return None
        if len(raw) <= 6 and raw.isdigit() and 1 <= int(raw) <= len(bottles):
            return bottles[int(raw) - 1]
        ui.err("invalid selection")


def _refresh_webservices(s: dict, device, anisette, log=None, debug=False) -> int | None:
    """Fetch account settings and cache the webservices URL map + cloudKitToken. Returns the
    endpoint count, or None on failure."""
    status, data = icloud.fetch_account_settings(s, device, anisette)
    if debug and log is not None:
        diag.dump(log, "account-settings response", data)
    if status == 401 or data.get("ErrorID") == "UNAUTHORIZED":
        raise icloud.ICloudAuthExpired(
            f"iCloud credentials expired ({ui.sanitize(data.get('description') or 'unauthorized')}) - "
            "run `icp login` to re-authenticate")
    error_id = data.get("ErrorID")
    if error_id == "MOBILEME_TERMS_OF_SERVICE_UPDATE":
        raise icloud.ICloudError(
            "Apple requires you to accept the updated iCloud Terms of Service. "
            "Accept them on an Apple device or iCloud.com, then run `icp login` again."
        )
    if error_id:
        raise icloud.ICloudError(
            f"iCloud account settings failed: {ui.sanitize(error_id)}: "
            f"{ui.sanitize(data.get('description') or data.get('localizedError') or 'unknown error')}"
        )
    if data.get("status") not in (0, None):
        raise icloud.ICloudError(
            f"iCloud rejected the token: {ui.sanitize(data.get('status-message') or 'unknown')}"
        )
    ws = icloud.extract_webservices(data)
    if not ws:
        return None
    s["webservices"] = {k: (v.get("url") if isinstance(v, dict) else v) for k, v in ws.items()}
    tokens = data.get("tokens") or {}
    if tokens.get("cloudKitToken"):
        s.setdefault("mme", {}).setdefault("tokens", {}).update(tokens)
    return len(ws)


def _mint_tokens(record: dict, username: str, password: str, device, anisette,
                 *, twofa=_twofa_prompt, log=None, debug=False, interactive: bool = True) -> None:
    """SRP login with the password, then exchange the fresh 5-min PET for a new ~7-day
    mmeAuthToken; update `record`'s token fields in place."""
    gsa = GSAClient(device, anisette)
    spd = auth.authenticate(gsa, username, password, twofa, interactive=interactive)
    dsid, pet, pet_expiry = auth.extract_pet(spd)
    if debug and log is not None:
        diag.dump(log, "GSA init response", gsa.last_init_response)
        diag.dump(log, "GSA complete response", gsa.last_complete_response)
        diag.dump(log, "Full spd", spd)
        diag.dump_token_dict(log, spd)

    sk = gsa.last_session_key
    app_tokens = spd.get("t") or {}
    record.update({
        "username": username,
        "dsid": dsid,
        "dsid_numeric": spd.get("DsPrsId"),  # mobileme auth uses the numeric dsid
        "pet": pet,
        "pet_expiry": pet_expiry,
        "logged_in_at": int(time.time()),
        "gsidms": spd.get("GsIdmsToken"),
        "sk_b64": base64.b64encode(sk).decode() if sk else None,
        "app_tokens": {
            name: {"token": e.get("token"), "expiry": e.get("expiry"),
                   "duration": e.get("duration")}
            for name, e in app_tokens.items() if isinstance(e, dict)
        },
    })

    mme_dsid, mme_token, service_data, raw = icloud.login_mobileme(
        username, pet, dsid, device.local_user_uuid, device, anisette)
    if debug and log is not None:
        diag.dump(log, "loginDelegates response", raw if isinstance(raw, dict) else {})
    mme = record.setdefault("mme", {})
    ck_uid = mme.get("cloudKitUserId")   # keep the per-container id resolved by an earlier ckAppInit
    mme.update({
        "dsid": mme_dsid,
        "mmeAuthToken": mme_token,
        "tokens": service_data.get("tokens") or {},
        "minted_at": int(time.time()),
    })
    if ck_uid:
        mme["cloudKitUserId"] = ck_uid


def _noninteractive_twofa(kind: str) -> str:
    """2FA callback for the unattended sync path: never blocks on stdin."""
    raise GSAError(
        "Apple asked for a 2FA code during the automatic token refresh (the anisette machine "
        "identity likely changed) - run `icp login` once interactively to re-establish trust")


def _ensure_fresh_tokens(s: dict, device, anisette, *, interactive: bool,
                         allow_password: bool = True) -> None:
    """Make the cloudKitToken fresh before a sync. Re-mint it from the mmeAuthToken; only if
    Apple rejects that token itself (HTTP 401) re-authenticate with the saved password - and
    only when `allow_password` (never from background runs or diagnostics)."""
    try:
        _refresh_webservices(s, device, anisette)
        return
    except icloud.ICloudAuthExpired:
        password = s.get("password")
        username = s.get("username")
        if not allow_password or not password or not username:
            raise
    ui.step("iCloud token expired - re-authenticating with the saved password...")
    twofa = _twofa_prompt if interactive else _noninteractive_twofa
    _mint_tokens(s, username, password, device, anisette, twofa=twofa, interactive=interactive)
    _refresh_webservices(s, device, anisette)   # retry with the fresh mmeAuthToken


def cmd_login(args) -> int:
    """Sign in to Apple, cache the persistent tokens, then join the keychain and sync."""
    debug_path = diag.start() if args.debug else None
    log = logging.getLogger("icp.login")

    device = Device.load_or_create()
    try:
        anisette = Anisette(args.anisette)
        _ = anisette.client_info
        anisette.headers()
    except AnisetteError as e:
        ui.err(str(e))
        return 2

    prior = session.load() or {}
    saved_user = prior.get("username")
    username = args.username or ui.ask(
        f"Apple ID [{ui.sanitize(saved_user)}]: " if saved_user else "Apple ID: ") or saved_user
    if not username:
        ui.err("no Apple ID given")
        return 2
    password = ui.secret("Password: ")

    record: dict = {}
    # ONLY preserve the Octagon identity and cloudKitUserId when re-logging into the SAME Apple ID.
    same_account = bool(saved_user and saved_user.strip().lower() == username.strip().lower())
    if same_account:
        if prior.get("octagon", {}).get("peer_id"):
            record["octagon"] = prior["octagon"]
        if prior.get("mme", {}).get("cloudKitUserId"):
            record.setdefault("mme", {})["cloudKitUserId"] = prior["mme"]["cloudKitUserId"]
    elif saved_user:
        ui.step("Apple ID changed; starting a fresh Octagon identity and session.")

    if not args.no_save_password:
        record["password"] = password   # in the keyring-encrypted session; enables silent refresh

    # SRP login + mint the mmeAuthToken (the one hop that needs the password).
    mme_ok = False
    try:
        _mint_tokens(record, username, password, device, anisette, log=log, debug=args.debug)
        mme_ok = True
    except (GSAError, AnisetteError) as e:
        ui.err(f"sign-in failed: {e}")
        return 1
    except icloud.ICloudError as e:
        log.warning("loginDelegates failed: %s", e)
        ui.warn(f"could not mint the persistent mmeAuthToken: {e}")

    # With the fresh mmeAuthToken, fetch the iCloud service URLs (needed for join/sync).
    n_ws = None
    if mme_ok:
        try:
            n_ws = _refresh_webservices(record, device, anisette, log, args.debug)
        except (icloud.ICloudError, AnisetteError) as e:
            ui.warn(f"could not fetch iCloud service URLs: {e}")

    session.save(record)

    if not (mme_ok and n_ws):
        ui.err("Apple ID and 2FA were accepted, but iCloud service tokens are unavailable - "
               "cannot join the keychain")
        if debug_path:
            ui.out(f"Debug transcript (redacted): {debug_path}")
        return 1

    ui.out(f"Signed in as {ui.sanitize(username)}.")

    rc = _join_and_sync(record, device, anisette, username, password)
    if rc == 0:
        from .. import ratelimit
        ratelimit.clear_login_block()
    # Fetch Hide My Email here (interactive): its web session is a separate auth surface that may
    # need its own 2FA, so handle that during login rather than surprising a later `icp sync`.
    n_aliases = len(_fetch_aliases_best_effort(interactive=True))
    if n_aliases:
        ui.out(f"Cached {n_aliases} Hide My Email alias(es).")
    if debug_path:
        ui.out(f"Debug transcript (redacted): {debug_path}")
    return rc


def _status_fields() -> list[tuple[str, object]]:
    """The full account/session state as (label, value) rows - shown by `show`."""
    s = session.load()
    if not s:
        return [("Status", "not signed in - run: icp login")]
    rows = [("Apple ID", ui.sanitize(str(s.get("username") or ""))),
            ("DSID", ui.sanitize(str(s.get("dsid") or ""))),
            ("Signed in", _utc(s.get("logged_in_at", 0) * 1000).isoformat())]
    now = datetime.now(timezone.utc)
    app_tokens = s.get("app_tokens") or {}
    icloud_auth = app_tokens.get(ICLOUD_AUTH_TOKEN)
    if icloud_auth and icloud_auth.get("expiry"):
        exp = _utc(icloud_auth["expiry"])
        state = "valid" if exp > now else "EXPIRED"
        rows.append(("iCloud token", f"{state}, until {exp.date()} (~{(exp - now).days} days)"))
    rows.append(("App tokens", len(app_tokens)))
    mme = s.get("mme") or {}
    rows.append(("mmeAuthToken",
                 f"present (dsid {ui.sanitize(str(mme.get('dsid')))}) - persistent"
                 if mme.get("mmeAuthToken") else "none - run login"))
    ws = s.get("webservices") or {}
    rows.append(("Service URLs", f"{len(ws)} cached" if ws else "none - run login"))
    oct_state = s.get("octagon") or {}
    rows.append(("Octagon peer", ui.sanitize(str(oct_state.get("peer_id") or "not yet joined"))))
    rows.append(("Device ID", Device.load_or_create().device_id))
    return rows


def _status_summary() -> str:
    """One-line account state for the TUI header."""
    s = session.load()
    if not s:
        return "not signed in - run: icp login"
    joined = "joined" if octagon.is_joined(s) else "not joined"
    token = ""
    icloud_auth = (s.get("app_tokens") or {}).get(ICLOUD_AUTH_TOKEN) or {}
    if icloud_auth.get("expiry"):
        exp = _utc(icloud_auth["expiry"])
        valid = "valid" if exp > datetime.now(timezone.utc) else "EXPIRED"
        token = f"  |  token {valid} {exp.date()}"
    return f"{s.get('username')}  |  dsid {s.get('dsid')}  |  {joined}{token}"


def _match(c, q: str) -> bool:
    """Case-insensitive substring match (q already lowercased) across domain/title/username."""
    return (not q or q in c.domain.lower() or q in c.title.lower()
            or q in c.username.lower())


def _alias_match(a, q: str) -> bool:
    """Same idea as `_match`, over a Hide My Email alias's searchable fields."""
    return (not q or q in a.address.lower() or q in a.label.lower()
            or q in a.note.lower() or q in a.forward_to.lower())


def _fetch_aliases_best_effort(interactive: bool) -> list:
    """Hide My Email aliases for `show`, fetched via the web session (auth/webauth.py). Never
    fails `show`: no saved password skips silently, any other error warns and falls back to the
    cached aliases. On success, refreshes that cache (hme/store.py) for the native host."""
    from ..auth import webauth
    from ..hme.client import HmeClient, HmeError
    from ..hme.store import load_aliases, save_aliases

    s = session.load()
    if not s or not s.get("password"):
        return []
    try:
        sess, account_data = _ensure_web_session(s, interactive=interactive)
        session.save(s)
        base = webauth.extract_webservices(account_data).get("premiummailsettings")
        if not base:
            return load_aliases()
        aliases = HmeClient(base, sess.http).list()
        save_aliases(aliases)
        return aliases
    except (webauth.WebAuthError, HmeError) as e:
        ui.warn(f"Hide My Email unavailable: {e}")
        try:
            return load_aliases()
        except SessionError:
            return []


def cmd_show(args) -> int:
    """Browse/search stored credentials, Hide My Email aliases, and account status."""
    from ..vault.store import load_vault

    try:
        store = load_vault()
    except Exception as e:  # noqa: BLE001 - surface keyring/decrypt failures cleanly
        ui.err(f"could not open the vault: {e}")
        return 1

    use_tui = (not args.plain and not args.query and not args.show_passwords
               and sys.stdin.isatty() and sys.stdout.isatty())
    if use_tui:
        try:
            return _run_tui(store)
        except Exception as e:  # noqa: BLE001 - curses missing/unusable -> plain fallback
            ui.warn(f"TUI unavailable ({e}); showing plain output")
    return _show_plain(store, args)


def _show_plain(store, args) -> int:
    for label, value in _status_fields():
        ui.step(f"{label:<14}{value}")

    query = (args.query or "").strip().lower()
    creds = store.all()
    if query:
        creds = [c for c in creds if _match(c, query)]
    aliases = _fetch_aliases_best_effort(sys.stdin.isatty())
    if query:
        aliases = [a for a in aliases if _alias_match(a, query)]

    if query and not creds and not aliases:
        ui.err(f"no credentials or aliases match {ui.sanitize(args.query)!r}")
        return 1
    if not creds and not aliases:
        ui.step("vault is empty - run: icp login")
        return 0

    if creds:
        creds.sort(key=lambda c: (c.title.lower(), c.username.lower()))
        dom_w = min(max(len(ui.sanitize(c.domain)) for c in creds), 40)
        user_w = min(max(len(ui.sanitize(c.username)) for c in creds), 40)
        for c in creds:
            dom = ui.sanitize(c.domain)
            usr = ui.sanitize(c.username)
            pw = ui.sanitize(c.password) if args.show_passwords else "******"
            # Only emit live TOTP codes in plain output when secrets are explicitly requested.
            totp_col = _totp_suffix(c) if args.show_passwords else ("  [2FA]" if c.totp else "")
            ui.out(f"{dom:<{dom_w}}  {usr:<{user_w}}  {pw}{totp_col}")
        ui.step(f"{len(creds)} credential(s).")

    if aliases:
        aliases.sort(key=lambda a: a.label.lower())
        label_w = min(max(len(ui.sanitize(a.label)) for a in aliases), 32)
        ui.step("")
        ui.step("Hide My Email:")
        for a in aliases:
            state = "" if a.is_active else "  (inactive)"
            ui.out(f"{ui.sanitize(a.label):<{label_w}}  {ui.sanitize(a.address)}{state}")
        ui.step(f"{len(aliases)} alias(es).")
    return 0


def _totp_suffix(c) -> str:
    """The trailing `123456 (12s)` column for a credential carrying a verification code."""
    code = totp_generate(c.totp)
    if not code:
        return ""
    return f"  {code['code']} ({max(0, int(code['expires'] - time.time()))}s)"


def _printable(s: str) -> str:
    """Strip control/bidi chars so untrusted values cannot inject terminal escape sequences."""
    return ui.sanitize(s)


def _run_tui(store) -> int:
    """Full-screen password browser: live search, reveal password/TOTP on demand, sensitive copy."""
    import curses

    creds = sorted(store.all(), key=lambda c: (c.title.lower(), c.username.lower()))
    dom_w = min(max((len(_printable(c.domain)) for c in creds), default=6), 32)
    user_w = min(max((len(_printable(c.username)) for c in creds), default=4), 32)
    summary = _printable(f"{_status_summary()}  |  {len(creds)} credential(s)")
    footer = (
        "type search | Enter reveal | Ctrl+P copy pw | Ctrl+U copy user | "
        "Ctrl+T copy 2FA | Esc clear/quit"
    )

    def draw(stdscr):
        curses.curs_set(0)
        stdscr.keypad(True)
        stdscr.timeout(1000)

        def put(y, x, s, attr=curses.A_NORMAL):
            try:
                stdscr.addnstr(y, x, s, max(0, w - 1 - x), attr)
            except curses.error:
                pass

        query, sel, offset, revealed, msg = "", 0, 0, set(), ""
        while True:
            shown = [c for c in creds if _match(c, query.lower())]
            sel = max(0, min(sel, len(shown) - 1))
            h, w = stdscr.getmaxyx()
            view_h = max(1, h - 4)
            if sel < offset:
                offset = sel
            elif sel >= offset + view_h:
                offset = sel - view_h + 1

            stdscr.erase()
            put(0, 0, summary, curses.A_BOLD)
            put(1, 0, _printable(f"Search: {query}"))
            if not shown:
                put(3, 0, "(no matching credentials)", curses.A_DIM)
            for idx, c in enumerate(shown[offset:offset + view_h]):
                i = offset + idx
                is_rev = id(c) in revealed
                pw = c.password if is_rev else "******"
                totp_col = _totp_suffix(c) if is_rev else ("  [2FA]" if c.totp else "")
                line = _printable(
                    f"{_printable(c.domain):<{dom_w}}  {_printable(c.username):<{user_w}}  {pw}{totp_col}"
                )
                put(3 + idx, 0, line, curses.A_REVERSE if i == sel else curses.A_NORMAL)
            put(h - 1, 0, msg or footer, curses.A_BOLD if msg else curses.A_DIM)
            stdscr.refresh()

            ch = stdscr.getch()
            if ch == -1:
                continue
            msg = ""
            if ch in (16, 21, 20):  # Ctrl+P (pw) / Ctrl+U (user) / Ctrl+T (2FA)
                if shown:
                    c = shown[sel]
                    if ch == 16:
                        ok_copy = _copy_to_clipboard(c.password, sensitive=True)
                        msg = (f"password copied (sensitive, clears in {CLIPBOARD_CLEAR_SECONDS}s)"
                               if ok_copy else "copy failed (install wl-clipboard or xclip)")
                    elif ch == 21:
                        ok_copy = _copy_to_clipboard(c.username, sensitive=False)
                        msg = ("username copied"
                               if ok_copy else "copy failed (install wl-clipboard or xclip)")
                    elif ch == 20:
                        code = totp_generate(c.totp)
                        if not code:
                            msg = "no 2FA code for this login"
                        else:
                            ok_copy = _copy_to_clipboard(code["code"], sensitive=True)
                            msg = (f"2FA code copied (sensitive, clears in {CLIPBOARD_CLEAR_SECONDS}s)"
                                   if ok_copy else "copy failed (install wl-clipboard or xclip)")
                continue
            if ch == 27:
                if query:
                    query, sel, offset = "", 0, 0
                else:
                    return 0
            elif ch == curses.KEY_UP:
                sel = max(0, sel - 1)
            elif ch == curses.KEY_DOWN:
                sel = min(len(shown) - 1, sel + 1) if shown else 0
            elif ch in (curses.KEY_ENTER, 10, 13):
                if shown:
                    revealed ^= {id(shown[sel])}
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                query, sel, offset = query[:-1], 0, 0
            elif 32 <= ch < 127:
                query, sel, offset = query + chr(ch), 0, 0

    try:
        curses.wrapper(draw)
    except KeyboardInterrupt:
        pass
    return 0


def _join_and_sync(s: dict, device, anisette, username: str, password: str) -> int:
    """Join the iCloud Keychain Octagon trust via escrow recovery, then sync."""
    if octagon.is_joined(s):
        ui.step("Already joined; syncing...")
        try:
            client = octagon.OctagonClient(s, device, anisette)
            session.save(s)
            n = client.sync_and_decrypt()
            session.save(s)
        except (OctagonError, CloudKitError) as e:
            ui.err(f"sync failed: {e}")
            return 1
        from .. import ratelimit
        ratelimit.record_success(ratelimit.load())
        ui.out(f"Synced {n} credential(s) into the vault.")
        return 0

    escrow_host = (s.get("webservices") or {}).get("keychainsync")
    if not escrow_host:
        ui.err("no escrow URL cached - cannot join the keychain")
        return 1

    octagon.ensure_peer_identity(s, device)
    session.save(s)

    try:
        client = octagon.OctagonClient(s, device, anisette)
        session.save(s)
        ui.step("Discovering escrow bottles...")
        list_pet = _mint_pet(device, anisette, username, password)
        bottles = client.list_recoverable_bottles(escrow_host, username, list_pet, warn=ui.warn)
    except (OctagonError, CloudKitError, GSAError, AnisetteError) as e:
        ui.err(str(e))
        return 1

    if not bottles:
        ui.err("no recoverable escrow bottle - cannot join via this path")
        return 1

    chosen = _select_bottle(bottles)
    if chosen is None:
        ui.out("Aborted before selecting a bottle - no escrow attempt spent. You're signed in "
               "but NOT joined; run `icp login` again to retry the keychain join.")
        return 0

    ui.out(f"Joining iCloud Keychain will use the passcode of: {_describe_bottle(chosen)}")
    ui.out("This is IRREVERSIBLE - a wrong passcode spends 1 of ~10 attempts, and the 10th "
           "failed attempt destroys the escrow record permanently.")
    if not ui.confirm_yn("Proceed? (y/N) "):
        ui.out("Aborted - no escrow attempt spent. You're signed in but NOT joined; "
               "run `icp login` again to retry the keychain join.")
        return 0

    try:
        pet = _mint_pet(device, anisette, username, password)
    except (GSAError, AnisetteError) as e:
        ui.err(f"sign-in failed: {e}")
        return 1

    passcode = ui.secret("Device passcode / iCloud Security Code for that device: ").encode()
    if not passcode:
        ui.err("empty passcode - aborting before spending an attempt")
        return 1
    try:
        client.join_via_escrow(escrow_host, username, pet, passcode, chosen,
                               confirm_irreversible=True)
    except Exception as e:  # noqa: BLE001
        ui.err(f"join failed: {e}")
        return 1
    session.save(s)

    try:
        n = client.sync_and_decrypt()
        session.save(s)
    except CloudKitError as e:
        ui.err(f"joined, but sync failed: {e}")
        return 1
    from .. import ratelimit
    ratelimit.record_success(ratelimit.load())
    ui.out(f"Joined the keychain. Synced {n} credential(s).")
    return 0


def _open_sync_lock():
    """Open sync.lock with O_NOFOLLOW so a symlink cannot truncate another file."""
    lock_path = paths.sync_lock_file()
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(lock_path, flags, 0o600)
    return os.fdopen(fd, "w")


def cmd_sync(args) -> int:
    """Fetch the keychain zones and decrypt them into the vault (requires a prior join)."""
    import fcntl

    from .. import ratelimit
    from ..auth.grandslam import TwoFactorUnavailable

    background = getattr(args, "background", False)
    lock = _open_sync_lock()
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock.close()
        ui.err("busy - another sync is already running")
        return EXIT_SKIPPED

    try:
        state = ratelimit.load()
        allowed, why = ratelimit.may_sync(state, force=getattr(args, "force", False),
                                          background=background)
        if not allowed:
            ui.err(f"skipped: {why}")
            return EXIT_SKIPPED
        ratelimit.record_attempt(state)
        try:
            s = session.load(allow_unlock=not background)
        except SessionError as e:
            ui.err(f"skipped: {e}")
            return EXIT_SKIPPED
        if not s:
            ui.err("not signed in - run: icp login")
            return 1
        if not (s.get("octagon") or {}).get("peer_id"):
            ui.err("not joined to the keychain - run: icp login")
            return 1
        device = Device.load_or_create()
        interactive = sys.stdin.isatty() and not background
        try:
            anisette = Anisette(args.anisette)
            _ensure_fresh_tokens(s, device, anisette, interactive=interactive,
                                 allow_password=not background)
            session.save(s)
        except (icloud.ICloudAuthExpired, TwoFactorUnavailable) as e:
            ratelimit.record_failure(state, "iCloud login needed - run `icp login`", auth=True)
            ui.err(f"iCloud login needed: {e}")
            return 1
        except (icloud.ICloudError, AnisetteError, GSAError) as e:
            ratelimit.record_failure(state, f"token refresh failed: {e}",
                                     auth=isinstance(e, GSAError),
                                     retry_after=getattr(e, "retry_after", None))
            ui.err(f"could not refresh the iCloud token: {e}")
            return 1
        try:
            client = octagon.OctagonClient(s, device, anisette)
            session.save(s)
            n = client.sync_and_decrypt()
            session.save(s)
        except (OctagonError, CloudKitError) as e:
            ratelimit.record_failure(state, f"sync failed: {e}",
                                     retry_after=getattr(e, "retry_after", None))
            ui.err(f"sync failed: {e}")
            return 1
        ratelimit.record_success(state)
        ui.out(f"Synced {n} credential(s) into the vault.")
        if ratelimit.hme_due(state):
            ratelimit.mark_hme(state)
            n_aliases = len(_fetch_aliases_best_effort(interactive=False))
            if n_aliases:
                ui.out(f"Cached {n_aliases} Hide My Email alias(es).")
        return 0
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


# `sync` skipped (busy, too early, backing off, login needed) - like sysexits EX_TEMPFAIL
EXIT_SKIPPED = 75


def cmd_status(args) -> int:
    """Sync pacing state for status displays (no network, no secrets)."""
    from .. import ratelimit

    st = ratelimit.load()
    now = time.time()
    vault = paths.vault_file()
    signed_in = False
    keyring_locked = False
    try:
        sess = session.load(allow_unlock=False)
        signed_in = bool(sess and (sess.get("mme") or {}).get("mmeAuthToken"))
    except SessionError as e:
        if "locked" in str(e).lower():
            keyring_locked = True
        signed_in = False
    except Exception:
        signed_in = False

    out = {
        "signed_in": signed_in,
        "keyring_locked": keyring_locked,
        "last_success": st.get("last_success"),
        "last_attempt": st.get("last_attempt"),
        "next_allowed": (max(st.get("next_allowed", 0),
                             st.get("last_attempt", 0) + ratelimit.MIN_INTERVAL)
                         if st.get("last_attempt") else None),
        "failures": st.get("failures", 0),
        "needs_login": bool(st.get("needs_login")),
        "last_error": ui.sanitize(st.get("last_error", "")),
        "vault_mtime": vault.stat().st_mtime if vault.exists() else None,
        "now": now,
    }
    if getattr(args, "json", False):
        print(json.dumps(out))
        return 0
    for k, v in out.items():
        ui.out(f"{k:<14} {v}")
    return 0


def cmd_config(args) -> int:
    """View or update persistent user settings in ~/.config/icp/config.json."""
    cfg = paths.load_config()
    changed = False
    if getattr(args, "anisette_url", None) is not None:
        url = args.anisette_url.strip()
        if url:
            # Validate URL format & HTTPS/loopback requirement immediately.
            Anisette(url)
            cfg["anisette_url"] = url
        else:
            cfg.pop("anisette_url", None)
        changed = True
    if getattr(args, "require_keyring", None) is not None:
        cfg["require_keyring"] = args.require_keyring == "on"
        changed = True
    if changed:
        paths.save_config(cfg)
    ui.out(json.dumps(cfg, indent=2))
    return 0


def cmd_diag(args) -> int:
    """Run read-only diagnostics (never submits the saved Apple ID password)."""
    what = getattr(args, "what", "zones")
    s = session.load()
    if not s:
        ui.err("not signed in - run: icp login")
        return 1
    device = Device.load_or_create()
    try:
        anisette = Anisette(args.anisette)
        _ensure_fresh_tokens(s, device, anisette, interactive=False, allow_password=False)
        session.save(s)
        if what == "sharing":
            diag.sharing_report(s, device, anisette, ui.out)
            return 0
        if what == "container":
            if not getattr(args, "container", None):
                ui.err("`diag container` needs --container <id> (and usually --bundle <id>)")
                return 1
            diag.sharing_report(s, device, anisette, ui.out,
                                container=args.container, bundle=getattr(args, "bundle", None))
            return 0
        if not (s.get("octagon") or {}).get("peer_id"):
            ui.err("not joined to the keychain - run: icp login")
            return 1
        client = octagon.OctagonClient(s, device, anisette)
        session.save(s)
        if what == "groups":
            diag.groups_report(client, ui.out)
            session.save(s)
        else:
            diag.zone_report(client, ui.out)
    except (icloud.ICloudError, AnisetteError, GSAError, OctagonError, CloudKitError) as e:
        ui.err(f"diag failed: {e}")
        return 1
    return 0


def _ensure_web_session(s: dict, *, interactive: bool):
    """Reach a valid idmsa web session (auth/webauth.py). Reuses a saved trust token when
    possible; otherwise signs in with the saved password and prompts for 2FA once."""
    from ..auth import webauth

    wa = s.setdefault("webauth", {})
    frame_tag = wa.get("frame_tag") or f"auth-{uuid.uuid4()}"
    wa["frame_tag"] = frame_tag
    sess = webauth.WebAuthSession(frame_tag, session_data=wa.get("session_data"),
                                  cookies=wa.get("cookies"))

    account_data = None
    if sess.session_data.get("session_token"):
        try:
            account_data = sess.account_login()
            if webauth.hsa_challenge_required(account_data):
                account_data = None
        except webauth.WebAuthError:
            account_data = None

    if account_data is None:
        username, password = s.get("username"), s.get("password")
        if not username or not password:
            raise webauth.WebAuthError(
                "no saved Apple ID password for the web session - run `icp login` "
                "without --no-save-password")
        sess.signin(username, password, trust_token=sess.session_data.get("trust_token"))
        if sess.needs_2fa:
            if not interactive:
                raise webauth.WebAuthError(
                    "Apple asked for a 2FA code for the web session - run `icp show` "
                    "from a terminal once to establish trust")
            sess.request_push_notification()
            sess.submit_2fa(_hme_twofa_prompt())
        account_data = sess.account_login()
        if webauth.hsa_challenge_required(account_data):
            raise webauth.WebAuthError("2FA did not clear the web-session challenge")

    wa.update(sess.export())
    return sess, account_data


def cmd_bookmarks(args) -> int:
    """View, search, or sync decrypted Safari iCloud Bookmarks."""
    import fcntl
    from ..bookmarks import (
        BookmarkError,
        build_tree,
        load_bookmarks_with_meta,
        load_sync_state,
        search_bookmarks,
    )

    if getattr(args, "status", False):
        st = load_sync_state()
        nodes, synced_at = load_bookmarks_with_meta()
        out = {
            "initialized": st["initialized"],
            "last_sync_at": st["last_sync_at"],
            "reading_list_mode": st["reading_list_mode"],
            "linked_bookmarks": len(st.get("links") or {}),
            "cached_bookmarks": sum(1 for n in nodes if n.kind == "bookmark"),
            "cache_synced_at": synced_at,
            "backup_dir": str(paths.backup_dir()),
        }
        if getattr(args, "json", False):
            print(json.dumps(out, indent=2))
        else:
            for k, v in out.items():
                ui.out(f"{k:<18} {v}")
        return 0

    if getattr(args, "sync", False):
        lock = _open_sync_lock()
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock.close()
            ui.err("busy - another sync is already running")
            return EXIT_SKIPPED
        try:
            s = session.load()
            if not s:
                ui.err("not signed in - run: icp login")
                return 1
            if not (s.get("octagon") or {}).get("peer_id"):
                ui.err("not joined to the keychain - run: icp login")
                return 1
            device = Device.load_or_create()
            anisette = Anisette(args.anisette)
            _ensure_fresh_tokens(s, device, anisette, interactive=sys.stdin.isatty(),
                                 allow_password=True)
            session.save(s)
            client = octagon.OctagonClient(s, device, anisette)
            session.save(s)
            count = client.sync_bookmarks()
            session.save(s)
            if not getattr(args, "json", False):
                ui.out(f"Synced {count} Safari bookmark(s).")
        except (icloud.ICloudError, AnisetteError, GSAError, OctagonError,
                CloudKitError, BookmarkError) as e:
            ui.err(f"bookmarks sync failed: {e}")
            return 1
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()

    nodes, synced_at = load_bookmarks_with_meta()
    if not nodes:
        if getattr(args, "json", False):
            print(json.dumps({"synced_at": synced_at, "bookmark_count": 0, "folder_count": 0, "tree": []}))
        else:
            ui.out("No cached Safari bookmarks yet. Run `icp bookmarks --sync` (or `icp sync`).")
        return 0

    query = getattr(args, "query", None) or ""
    if getattr(args, "json", False):
        if query:
            hits = search_bookmarks(nodes, query, safe_urls_only=False, limit=500)
            print(json.dumps({"synced_at": synced_at, "query": query, "bookmarks": hits}, indent=2))
        else:
            tree = build_tree(nodes, safe_urls_only=False)
            bcount = sum(1 for n in nodes if n.kind == "bookmark")
            fcount = sum(1 for n in nodes if n.kind == "folder")
            print(json.dumps({
                "synced_at": synced_at,
                "bookmark_count": bcount,
                "folder_count": fcount,
                "tree": tree,
            }, indent=2))
        return 0

    if query:
        hits = search_bookmarks(nodes, query, safe_urls_only=False, limit=200)
        if not hits:
            ui.out("No matching bookmarks.")
            return 0
        for h in hits:
            folder = f"  [{ui.sanitize(h['folder'])}]" if h["folder"] else ""
            ui.out(f"{ui.sanitize(h['title'])}{folder}")
            ui.out(f"  {ui.sanitize(h['url'])}")
        ui.step(f"{len(hits)} matching bookmark(s).")
        return 0

    tree = build_tree(nodes, safe_urls_only=False)
    total_bookmarks = 0

    def _print_nodes(items: list[dict], indent: int = 0) -> None:
        nonlocal total_bookmarks
        pad = "  " * indent
        for it in items:
            if it["kind"] == "folder":
                kids = it.get("children") or []
                ui.out(f"{pad}[{ui.sanitize(it['title'])}] ({len(kids)})")
                _print_nodes(kids, indent + 1)
            else:
                total_bookmarks += 1
                ui.out(f"{pad}- {ui.sanitize(it['title'])}  {ui.sanitize(it['url'])}")

    _print_nodes(tree)
    ui.step(f"{total_bookmarks} Safari bookmark(s).")
    return 0


def cmd_logout(args) -> int:
    """Shred and remove local session, encrypted caches, and (unless --keep-key) master key."""
    targets = (
        paths.vault_file(),
        paths.vault_file().with_suffix(".old.enc"),
        paths.aliases_file(),
        paths.aliases_file().with_suffix(".old.enc"),
        paths.bookmarks_file(),
        paths.bookmarks_file().with_suffix(".old.enc"),
        paths.bookmark_sync_state_file(),
        paths.bookmark_sync_state_file().with_suffix(".old.enc"),
    )
    for cache in targets:
        if paths.shred_and_unlink(cache):
            ui.out(f"Shredded and removed {cache.name}.")

    session.clear()
    if not getattr(args, "keep_key", False):
        wiped, detail = session.wipe_master_key()
        if wiped:
            ui.out(f"Master key wiped ({detail}).")
        else:
            ui.warn(detail)

    ui.out("Session cleared. Device identity kept (use --wipe-device to remove it).")
    if args.wipe_device:
        if paths.shred_and_unlink(paths.device_file()):
            ui.out("Device identity wiped.")
    return 0


def main(argv=None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    p = argparse.ArgumentParser(
        prog="icp",
        description="iCloud Passwords for Linux - read-only iCloud Keychain autofill")
    p.add_argument("--anisette",
                   help="anisette server URL (falls back to $ICP_ANISETTE_URL or config.json)")
    sub = p.add_subparsers(dest="cmd", required=True)

    lp = sub.add_parser(
        "login", help="sign in, join the iCloud Keychain trust, and do the first sync")
    lp.add_argument("-u", "--username", help="Apple ID (prompted if omitted)")
    lp.add_argument("--no-save-password", action="store_true",
                    help="don't store the password for silent token refresh (re-login manually "
                         "each time the ~7-day token expires)")
    lp.add_argument("--debug", action="store_true", help="write a redacted debug transcript")
    lp.set_defaults(func=cmd_login)

    sp = sub.add_parser(
        "show", help="browse/search credentials, Hide My Email aliases, and account status (TUI)")
    sp.add_argument("query", nargs="?",
                    help="filter by substring of domain/title/username, or alias/label/note "
                         "(plain output)")
    sp.add_argument("-s", "--show-passwords", action="store_true",
                    help="reveal passwords and live 2FA codes in plain output")
    sp.add_argument("--plain", action="store_true",
                    help="print plain text instead of the interactive TUI")
    sp.set_defaults(func=cmd_show)

    syp = sub.add_parser("sync", help="re-fetch and decrypt the keychain into the vault")
    syp.add_argument("--background", action="store_true",
                     help="unattended run: never sign in with the password or prompt for 2FA; "
                          "stops until `icp login` when auth is gone")
    syp.add_argument("--force", action="store_true",
                     help="ignore the minimum interval / backoff (not the login stop)")
    syp.set_defaults(func=cmd_sync)

    bp = sub.add_parser("bookmarks", help="browse, search, or sync Safari iCloud Bookmarks")
    bp.add_argument("query", nargs="?", help="filter bookmarks by substring of title, URL, or folder")
    bp.add_argument("--sync", action="store_true",
                    help="fetch and decrypt the latest Safari iCloud Bookmarks before displaying")
    bp.add_argument("--status", action="store_true",
                    help="show 3-way Safari <-> Chrome bookmark sync baseline status")
    bp.add_argument("--json", action="store_true", help="machine-readable JSON output")
    bp.set_defaults(func=cmd_bookmarks)

    stp = sub.add_parser("status", help="sync pacing state (last sync, next allowed, login needed)")
    stp.add_argument("--json", action="store_true", help="machine-readable output")
    stp.set_defaults(func=cmd_status)

    cp = sub.add_parser("config", help="view or set persistent settings in ~/.config/icp/config.json")
    cp.add_argument("--anisette-url", help="persist anisette server URL (empty string clears)")
    cp.add_argument("--require-keyring", choices=["on", "off"],
                    help="refuse plaintext master.key fallback when desktop keyring is unavailable")
    cp.set_defaults(func=cmd_config)

    dp = sub.add_parser(
        "diag", help="read-only diagnostics (may print group names and opaque CloudKit IDs)")
    dp.add_argument("what", choices=["zones", "sharing", "container", "groups"],
                    help="zones: keychain CKKS zones this peer sees; "
                         "groups: group names and decrypted record counts; "
                         "sharing: zone/owner IDs and record counts; "
                         "container: probe an arbitrary container (needs --container)")
    dp.add_argument("--container", help="container id for `diag container`")
    dp.add_argument("--bundle", help="bundle id to use for `diag container`")
    dp.set_defaults(func=cmd_diag)

    op = sub.add_parser("logout", help="shred local session, encrypted caches, and master key")
    op.add_argument("--wipe-device", action="store_true", help="also remove the device identity")
    op.add_argument("--keep-key", action="store_true",
                    help="keep the master key instead of wiping it")
    op.set_defaults(func=cmd_logout)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        ui.err("aborted")
        return 130
    except SessionError as e:
        ui.err(str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
