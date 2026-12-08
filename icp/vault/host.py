"""Native-messaging host for the browser autofill extension. Speaks Chrome's native-messaging
protocol on stdin/stdout (4-byte LE length prefix + UTF-8 JSON) and answers domain queries from
the decrypted vault, read-only.

Protocol (JSON):
  -> {"cmd":"ping"}                                         <- {"ok":true,"count":N}
  -> {"cmd":"match","domain":"https://login.example.com"}   <- {"ok":true,"credentials":[{metadata}], "aliases":[...]}
  -> {"cmd":"get_credential","domain":...,"id":...}         <- {"ok":true,"credential":{"id",...,"username","password"}}
  -> {"cmd":"totp","domain":...,"id":...}                   <- {"ok":true,"totp":{"code",...}}

Least-privilege wire design:
- `match` returns picker metadata only (never `password`, never `notes`, never live `totp` codes).
- `get_credential` returns `username` and `password` for a single matched credential on demand
  (never `notes`).
- `totp` generates a fresh RFC 6238 code on demand; the TOTP secret never leaves this process.
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import ipaddress
import json
import os
import plistlib
import re
import resource
import struct
import sys
from urllib.parse import urlsplit

from .. import paths
from .. import totp as totp_codes

# Native messaging hard frame cap (Chrome's own limit is 1 MiB from host -> extension;
# extension -> host frames may carry larger bookmark trees up to 8 MiB).
MAX_MESSAGE_BYTES = 1024 * 1024
MAX_INCOMING_MESSAGE_BYTES = 8 * 1024 * 1024


@dataclasses.dataclass(frozen=True)
class Credential:
    domain: str
    username: str
    password: str
    title: str = ""
    mdat: float = 0.0
    notes: str = ""
    last_used: float = 0.0
    totp: str = ""
    group: str = ""  # Empty for the user's keychain.

    @property
    def recency(self) -> float:
        return self.last_used or self.mdat

    def public_dict(self) -> dict:
        """Full serialized form for the local encrypted vault (NOT sent over native messaging)."""
        return {"domain": self.domain, "username": self.username,
                "password": self.password, "title": self.title, "mdat": self.mdat,
                "notes": self.notes, "last_used": self.last_used, "totp": self.totp,
                "group": self.group}

    def picker_dict(self, cred_id: str) -> dict:
        """Metadata-only view for the extension picker: no password, no notes, no live TOTP."""
        return {
            "id": cred_id,
            "domain": _display_host(self.domain),
            "username": self.username,
            "title": self.title,
            "mdat": self.mdat,
            "last_used": self.last_used,
            "has_totp": bool(self.totp),
            "group": self.group,
        }

    def secret_dict(self, cred_id: str) -> dict:
        """On-demand fill payload for a single selected login (never includes `notes`)."""
        return {
            "id": cred_id,
            "domain": _display_host(self.domain),
            "username": self.username,
            "password": self.password,
            "has_totp": bool(self.totp),
        }

    def wire_dict(self) -> dict:
        """Legacy helper: replaces `totp` URI with a generated code and omits `notes`."""
        return {
            "domain": _display_host(self.domain),
            "username": self.username,
            "password": self.password,
            "title": self.title,
            "mdat": self.mdat,
            "last_used": self.last_used,
            "totp": totp_codes.generate(self.totp) or None,
            "group": self.group,
        }


_APPLE_EPOCH = 978307200  # 2001-01-01 UTC in unix seconds (Apple "absolute time" origin)

# Common multi-part public suffixes and multi-tenant hosting suffixes where sibling subdomains
# belong to unrelated parties and MUST NEVER share credentials.
_MULTI_PART_PUBLIC_SUFFIXES = frozenset({
    # Country-code second-level public suffixes
    "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "nhs.uk", "org.uk", "plc.uk", "sch.uk",
    "com.au", "edu.au", "gov.au", "id.au", "net.au", "org.au",
    "co.nz", "govt.nz", "net.nz", "org.nz", "school.nz",
    "ac.jp", "co.jp", "ed.jp", "go.jp", "gr.jp", "lg.jp", "ne.jp", "or.jp",
    "com.br", "edu.br", "gov.br", "net.br", "org.br",
    "com.cn", "edu.cn", "gov.cn", "net.cn", "org.cn",
    "com.hk", "edu.hk", "gov.hk", "net.hk", "org.hk",
    "com.tw", "edu.tw", "gov.tw", "net.tw", "org.tw",
    "com.sg", "edu.sg", "gov.sg", "net.sg", "org.sg",
    "co.in", "firm.in", "gen.in", "ind.in", "net.in", "org.in", "ac.in", "gov.in",
    "co.kr", "go.kr", "ne.kr", "or.kr", "re.kr",
    "co.za", "gov.za", "net.za", "org.za",
    "com.mx", "gob.mx", "net.mx", "org.mx",
    "com.ar", "gob.ar", "net.ar", "org.ar",
    "com.tr", "gen.tr", "gov.tr", "net.tr", "org.tr",
    "com.ua", "gov.ua", "net.ua", "org.ua",
    "com.pl", "net.pl", "org.pl", "gov.pl",
    "co.il", "gov.il", "net.il", "org.il",
    "co.id", "go.id", "or.id", "web.id",
    "com.my", "gov.my", "net.my", "org.my",
    "com.ph", "gov.ph", "net.ph", "org.ph",
    "com.vn", "gov.vn", "net.vn", "org.vn",
    "co.th", "go.th", "in.th", "or.th",
    "eu.org", "us.org", "uk.com", "de.com", "eu.com",
    # Multi-tenant hosting / SaaS / dynamic DNS suffixes (PSL private section)
    "github.io", "gitlab.io", "bitbucket.io", "codeberg.page",
    "pages.dev", "workers.dev", "trycloudflare.com",
    "vercel.app", "now.sh", "netlify.app", "netlify.com",
    "herokuapp.com", "herokudns.com", "fly.dev", "onrender.com", "railway.app", "replit.app",
    "appspot.com", "run.app", "web.app", "firebaseapp.com", "cloudfunctions.net",
    "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "amplifyapp.com",
    "azurewebsites.net", "azurestaticapps.net", "blob.core.windows.net", "cloudapp.azure.com",
    "okta.com", "oktapreview.com", "okta-emea.com", "auth0.com", "onelogin.com",
    "myshopify.com", "shopifypreview.com", "squarespace.com", "wixsite.com", "webflow.io",
    "blogspot.com", "wordpress.com", "tumblr.com", "substack.com", "medium.com",
    "supabase.co", "pythonanywhere.com", "glitch.me", "surge.sh", "deno.dev",
    "ngrok.io", "ngrok-free.app", "ddns.net", "duckdns.org", "no-ip.org", "hopto.org",
    "ts.net", "home.arpa",
})


def _to_unix(value) -> float:
    """Best-effort convert a keychain date (`mdat`/`cdat`) to unix epoch seconds; 0 if unknown.
    plistlib yields a datetime for binary-plist <date>; a CKKS dateValue arrives as `CKDate`;
    a bare number is Apple absolute time (secs since 2001) when small, already-unix when large."""
    if isinstance(value, datetime.datetime):
        return value.timestamp()
    value = getattr(value, "time", value)  # ckks.CKDate -> its .time (unix seconds)
    if isinstance(value, (int, float)) and value > 0:
        return float(value) + _APPLE_EPOCH if value < 1e9 else float(value)
    return 0.0


def _is_ip_host(host: str) -> bool:
    """True if `host` is an IPv4/IPv6 literal or looks like a bare numeric IP suffix."""
    if not host:
        return False
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    # Reject bare numeric fragments like "1", "2.3.4", "10.0" from ever acting as DNS suffixes.
    labels = h.split(".")
    return all(part.isdigit() for part in labels if part)


def _parse_endpoint(value: str) -> tuple[str, str, int | None]:
    """Parse a URL or hostname into (scheme, canonical_ascii_host, explicit_port).

    Returns ("", "", None) for empty, malformed, control-char, or userinfo-bearing inputs.
    """
    if not isinstance(value, str):
        return "", "", None
    raw = value.strip()
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        return "", "", None

    has_scheme = "://" in raw
    candidate = raw if has_scheme else f"https://{raw}"
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return "", "", None

    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return "", "", None

    scheme = parts.scheme.lower() if has_scheme else ""
    if scheme and scheme not in ("http", "https"):
        return "", "", None

    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        return "", "", None

    # Validate explicit port cleanly (urlsplit raises ValueError on bad ports).
    try:
        port = parts.port
    except ValueError:
        return "", "", None

    # Canonicalize non-IP hosts via IDNA so Unicode and punycode compare identically.
    if not _is_ip_host(host):
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return "", "", None
        if not re.fullmatch(r"[a-z0-9.-]+", host) or ".." in host or host.startswith("-"):
            return "", "", None

    if host.startswith("www.") and len(host) > 4:
        host = host[4:]

    # Drop default ports so explicit :443 on https matches bare https.
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None

    return scheme, host, port


def _normalize_host(value: str) -> str:
    """Reduce a URL or host to a bare canonical lowercase ASCII hostname."""
    _, host, _ = _parse_endpoint(value)
    return host


def _display_host(value: str) -> str:
    """Display the canonical host we actually match against, falling back to raw if non-host."""
    _, host, port = _parse_endpoint(value)
    if not host:
        return value
    return f"{host}:{port}" if port else host


def _registrable_domain(host: str) -> str | None:
    """Return the eTLD+1 registrable domain for `host`, or None if `host` is a bare public
    suffix, single-label name, or IP address."""
    if not host or _is_ip_host(host) or "." not in host:
        return None
    labels = host.split(".")
    if any(not lbl for lbl in labels):
        return None
    # Check 3-label and 2-label public suffixes (longest match first).
    for suffix_len in (3, 2):
        if len(labels) >= suffix_len:
            suffix = ".".join(labels[-suffix_len:])
            if suffix in _MULTI_PART_PUBLIC_SUFFIXES:
                if len(labels) == suffix_len:
                    return None  # bare public suffix itself (e.g. "github.io", "co.uk")
                return ".".join(labels[-(suffix_len + 1):])
    # Standard single-label TLD: need at least 2 labels (e.g. "example.com").
    if len(labels) < 2:
        return None
    return ".".join(labels[-2:])


def domains_match(page: str, stored: str) -> bool:
    """True if a stored item's domain should autofill on `page`.

    Security guarantees:
    - Rejects empty, malformed, or userinfo-bearing URLs (`bank.com@evil.com`).
    - Never offers an HTTPS-stored credential on an explicit `http://` page.
    - Enforces explicit non-default port matching when the stored entry specifies a port.
    - IP addresses only match exact IP (never numeric suffix matching).
    - Subdomain matching requires both hosts to share the same eTLD+1 registrable domain
      (respecting multi-part TLDs and multi-tenant hosting suffixes like `github.io`).
    """
    p_scheme, p_host, p_port = _parse_endpoint(page)
    s_scheme, s_host, s_port = _parse_endpoint(stored)
    if not p_host or not s_host:
        return False
    # Never downgrade an explicitly HTTPS-stored credential onto plaintext HTTP.
    if p_scheme == "http" and s_scheme == "https":
        return False
    # Enforce exact port match (default ports :443/:80 are normalized to None):
    # neither https://bank.com -> https://bank.com:8443 nor vice versa may cross ports.
    if p_port != s_port:
        return False

    # IP addresses only ever match exact IP.
    if _is_ip_host(p_host) or _is_ip_host(s_host):
        return p_host == s_host

    # Never match a bare single-label TLD or bare public suffix (e.g. "com", "github.io").
    p_reg = _registrable_domain(p_host)
    s_reg = _registrable_domain(s_host)
    if p_reg is None or s_reg is None:
        return False

    if p_host == s_host:
        return True
    if p_reg != s_reg:
        return False
    return p_host.endswith("." + s_host) or s_host.endswith("." + p_host)


def match_aliases(page_domain: str, aliases: list) -> list:
    """Hide My Email aliases (icp.hme.client.HmeAlias) whose recorded domain matches the
    page, same domains_match() rule as Credential. Duck-typed on `.domain` rather than
    importing HmeAlias - vault/ stays free of any import from the hme/ extension."""
    return [a for a in aliases if a.domain and domains_match(page_domain, a.domain)]


def _is_credential(domain: str, title: str) -> bool:
    """False for the non-login records iCloud Keychain also syncs: Protected Cloud Storage service
    blobs (label "PCS com.apple.*", whose `acct` is a base64 key) and per-site "Website Metadata"
    records. Checks the final domain/title so the marker is caught wherever it lands; real web
    logins are reverse-DNS free and never carry these names."""
    for tag in (domain, title):
        t = (tag or "").strip().lower()
        if t.startswith(("pcs ", "pcs-", "website metadata")) or "com.apple." in t:
            return False
    return True


# Wi-Fi network passwords sync as generic items whose service (`svce`) is "AirPort" and whose
# account and label are the network's name. They are not the login of any website.
_WIFI_SERVICE = "airport"


def is_wifi_password(domain: str) -> bool:
    return (domain or "").strip().lower() == _WIFI_SERVICE


_GENERIC_NAME_TOKENS = {
    "account", "accounts", "admin", "app", "dashboard", "login", "password", "passwords",
    "signin", "sign", "web", "www",
}


def _name_matches_host(page: str, name: str) -> bool:
    """Conservative fallback for Passwords entries that decrypt as generic items with only a saved
    label (no `srvr` host).

    Requires the entire normalized label (single alphanumeric token) to equal the page's primary
    registrable domain label (SLD of eTLD+1) — so `"Cloudflare"` matches `dash.cloudflare.com`,
    while `"Chase Bank"` does NOT match `bank.com`, and `"Cloudflare"` does NOT match
    `cloudflare.evil-phisher.com`.
    """
    _, host, _ = _parse_endpoint(page)
    reg = _registrable_domain(host)
    if not reg:
        return False
    sld = reg.split(".", 1)[0]
    if len(sld) < 4 or sld in _GENERIC_NAME_TOKENS:
        return False
    tokens = [t for t in re.findall(r"[a-z0-9]+", name.lower()) if t not in _GENERIC_NAME_TOKENS]
    return len(tokens) == 1 and tokens[0] == sld


# `agrp` is the access group of the subsystem that wrote an item, and identifies its record type.
_AGRP_LOGIN = {"com.apple.cfnetwork", "apple"}
_AGRP_SIDECAR_PREFIX = "com.apple.password-manager"
_AGRP_CARD = "com.apple.safari.credit-cards"
_AGRP_PASSKEY = "com.apple.webkit.webauthn"

_SIDECAR_LABEL_PREFIX = "password manager metadata:"
# Allowlist: unknown keys are dropped. `s_hi` is excluded deliberately - it holds previous
# passwords in cleartext, which have no autofill use and do not belong in the vault.
_SIDECAR_KEEP = {"notes", "title", "ctxt", "totp"}
_PLUMBING_KEYSETS = ({"tlkUUID", "srcIdentity"}, {"viewName", "encryptedData"})
_CARD_KEYS = {"CardNumber", "FPANHash", "PrimaryAccountIdentifier", "CardSecurityCode"}


def _load_plist(blob: bytes):
    """Parse a binary-plist payload, or None if it isn't one."""
    if not blob.startswith(b"bplist00"):
        return None
    try:
        return plistlib.loads(blob, fmt=plistlib.FMT_BINARY)
    except Exception:  # noqa: BLE001 - a malformed payload is simply "not a plist" here
        return None


def classify_payload(value, label: str = ""):
    """Classify an item's `v_Data` -> (kind, payload).

    kind is one of:
      "password" - credential text; payload is the decoded `str`
      "sidecar"  - a metadata record; payload is its plist dict
      "card"     - a payment card; payload is its plist dict
      "plumbing" - keychain-sync internals
      "binary"   - key material

    A password is text, so a payload that is not valid UTF-8 is classified rather than decoded.
    """
    if isinstance(value, str):
        return "password", value
    if not isinstance(value, (bytes, bytearray)):
        return "password", ""
    blob = bytes(value)
    if not blob:
        return "password", ""

    parsed = _load_plist(blob)
    if parsed is not None:
        keys = set(parsed) if isinstance(parsed, dict) else set()
        if any(keyset <= keys for keyset in _PLUMBING_KEYSETS):
            return "plumbing", parsed
        if keys & _CARD_KEYS:
            return "card", parsed
        return "sidecar", parsed
    if blob.lstrip()[:5] == b"<?xml":
        return "plumbing", None
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        return "binary", None
    # Some records decode as valid UTF-8 but are not text; a password has no C0 control bytes.
    if any(ord(ch) < 0x20 and ch not in "\t\n\r" or ord(ch) == 0x7f for ch in text):
        return "binary", None
    return "password", text


def classify_item(item) -> tuple:
    """Classify a decrypted keychain item -> (kind, payload), keying on its `agrp` access group.

    Adds "passkey" and "subsystem" to the kinds `classify_payload` returns. An item whose group
    is unrecognised falls back to inspecting the payload.
    """
    agrp = str(item.get("agrp") or "")
    raw = item.get("v_Data") or item.get("password") or b""
    label = str(item.get("labl") or "")

    if agrp.startswith(_AGRP_SIDECAR_PREFIX):
        kind, payload = classify_payload(raw, label)
        return "sidecar", payload if (kind == "sidecar" and isinstance(payload, dict)) else {}
    if agrp == _AGRP_CARD:
        payload = classify_payload(raw, label)[1]
        return "card", payload if isinstance(payload, dict) else {}
    if agrp == _AGRP_PASSKEY:
        return "passkey", None
    if agrp in _AGRP_LOGIN:
        # A login group still holds the odd non-text blob.
        kind, payload = classify_payload(raw, label)
        return (kind, payload) if kind in ("password", "sidecar") else ("binary", None)
    if agrp.startswith("com.apple."):
        return "subsystem", None
    return classify_payload(raw, label)


def _sidecar_last_used(ctxt) -> float:
    """Last-used time from a sidecar's `ctxt`, keyed by browser profile:
    {"<profile>": {"lUsed": <apple-absolute-seconds>}}. Takes the most recent across profiles."""
    if not isinstance(ctxt, dict):
        return 0.0
    best = 0.0
    for per_profile in ctxt.values():
        if not isinstance(per_profile, dict):
            continue
        best = max(best, _to_unix(per_profile.get("lUsed") or per_profile.get("slUsed")))
    return best


def _sidecar_text(value) -> str:
    """A sidecar string field, which plistlib may hand back as bytes."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value) if value else ""


def decode_payment_cards(items) -> list[dict]:
    """Payment-card records, decoded. Diagnostic only: `from_items` drops these, so they never
    reach the vault or the browser extension."""
    cards = []
    for it in items:
        kind, payload = classify_item(it)
        if kind == "card" and payload:
            cards.append({"id": it.get("acct") or "", **payload})
    return cards


def _credential_id(index: int, c: Credential) -> str:
    """Deterministic opaque identifier for a credential within a store snapshot (no secrets)."""
    raw = f"{index}\0{c.domain}\0{c.username}\0{c.title}\0{c.group}".encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()[:24]


class CredentialStore:
    """In-memory read-only store. The pipeline builds this from decrypted keychain items."""

    def __init__(self, credentials=None):
        self._creds: list[Credential] = list(credentials or [])
        self._ids: list[str] = [_credential_id(i, c) for i, c in enumerate(self._creds)]
        self._by_id: dict[str, Credential] = dict(zip(self._ids, self._creds))

    def __len__(self) -> int:
        return len(self._creds)

    def all(self) -> list["Credential"]:
        return list(self._creds)

    def match_with_ids(self, page_domain: str) -> list[tuple[str, Credential]]:
        def match_rank(c: Credential) -> int | None:
            if not _is_credential(c.domain, c.title):  # filters an older, unfiltered vault too
                return None
            # Never for a page: Wi-Fi passwords are not web logins.
            if is_wifi_password(c.domain):
                return None
            if domains_match(page_domain, c.domain):
                return 0 if _normalize_host(page_domain) == _normalize_host(c.domain) else 1
            stored_raw = (c.domain or "").strip()
            if ("." not in stored_raw) and _name_matches_host(page_domain, c.title or stored_raw):
                return 2
            return None

        ranked = [
            (rank, cid, c)
            for cid, c in zip(self._ids, self._creds)
            if (rank := match_rank(c)) is not None
        ]
        # exact-host matches first, then same-registrable subdomain, then SLD label fallback;
        # within a tier, most-recently-used first, then title for a stable order.
        ranked.sort(key=lambda rc: (rc[0], -rc[2].recency, rc[2].title, rc[2].username))
        return [(cid, c) for _, cid, c in ranked]

    def match(self, page_domain: str) -> list[Credential]:
        return [c for _, c in self.match_with_ids(page_domain)]

    def get_matched(self, page_domain: str, cred_id: str) -> Credential | None:
        """Return the credential with `cred_id` ONLY if it legitimately matches `page_domain`."""
        if not isinstance(cred_id, str) or not cred_id:
            return None
        for cid, c in self.match_with_ids(page_domain):
            if cid == cred_id:
                return c
        return None

    def get_by_id(self, cred_id: str) -> Credential | None:
        """Return the web login credential with exact `cred_id` (popup-only explicit user copy).
        Never exposes Wi-Fi PSKs or non-credential keychain items to the browser."""
        if not isinstance(cred_id, str) or not cred_id:
            return None
        c = self._by_id.get(cred_id)
        if c is None or not _is_credential(c.domain, c.title) or is_wifi_password(c.domain):
            return None
        return c

    def search_with_ids(self, query: str, *, limit: int = 50) -> list[tuple[str, Credential]]:
        """Search stored web credentials by domain/title/username/group (metadata only; Wi-Fi PSKs excluded)."""
        q = (query or "").strip().lower()[:128]
        tokens = [t for t in q.split() if t]
        cap = max(1, min(int(limit), 100))
        ranked = []
        for cid, c in zip(self._ids, self._creds):
            if not _is_credential(c.domain, c.title) or is_wifi_password(c.domain):
                continue
            dom = (c.domain or "").lower()
            title = (c.title or "").lower()
            user = (c.username or "").lower()
            grp = (c.group or "").lower()
            hay = f"{dom} {title} {user} {grp}"
            if tokens and not all(t in hay for t in tokens):
                continue
            if not q:
                tier = 0
            elif dom.startswith(q) or title.startswith(q):
                tier = 0
            elif q in dom or q in title:
                tier = 1
            else:
                tier = 2
            ranked.append((tier, -c.recency, title, user, cid, c))
        ranked.sort(key=lambda r: (r[0], r[1], r[2], r[3]))
        return [(r[4], r[5]) for r in ranked[:cap]]

    @classmethod
    def from_items(cls, items) -> "CredentialStore":
        """Build from decrypted keychain item dicts (plist form). Apple `inet` password items use
        `srvr` (server/domain), `acct` (username), `v_Data` (plaintext password), `labl` (title);
        tolerate the common variants.

        A login and its metadata sidecar are separate keychain items joined on `(srvr, acct)`,
        so this runs in two passes: collect both, then fold each sidecar onto its login. Cards,
        sync plumbing and key material are dropped.
        """
        logins, sidecars = [], {}
        for it in items:
            domain = (it.get("srvr") or it.get("server") or it.get("domain")
                      or it.get("url") or it.get("svce") or "")
            username = it.get("acct") or it.get("username") or it.get("user") or ""
            label = str(it.get("labl") or "")
            kind, payload = classify_item(it)
            # Only treat a label-prefixed item as a sidecar if its payload actually parsed as a
            # plist dict (or is empty), never silently forcing arbitrary data to sidecar.
            if label.lower().startswith(_SIDECAR_LABEL_PREFIX):
                if isinstance(payload, dict):
                    kind = "sidecar"
                elif not payload:
                    kind, payload = "sidecar", {}
                else:
                    continue

            key = (str(domain).lower(), str(username).lower())
            if kind == "sidecar":
                if domain or username:
                    kept = {k: v for k, v in payload.items() if k in _SIDECAR_KEEP}
                    sidecars.setdefault(key, {}).update(kept)
                continue
            if kind != "password":
                continue

            title = label or str(domain)
            if not _is_credential(str(domain), title):
                continue
            # Need a host/label to match against and at least a username or password to fill.
            if (not domain and not username) or not (username or payload):
                continue
            logins.append((key, str(domain), str(username), payload, title,
                           _to_unix(it.get("mdat") or it.get("cdat"))))

        creds = []
        for key, domain, username, pw, title, mdat in logins:
            side = sidecars.get(key, {})
            title = _sidecar_text(side.get("title")) or title
            creds.append(Credential(
                domain=domain, username=username, password=pw, title=title, mdat=mdat,
                notes=_sidecar_text(side.get("notes")),
                last_used=_sidecar_last_used(side.get("ctxt")),
                totp=totp_codes.uri_from_sidecar(side.get("totp")),
            ))
        return cls(creds)


class FramingError(ValueError):
    """Malformed or oversized native-messaging frame."""


# native-messaging framing
def read_message(stream=None) -> dict | None:
    stream = stream or sys.stdin.buffer
    raw_len = stream.read(4)
    if len(raw_len) < 4:
        return None
    (length,) = struct.unpack("<I", raw_len)
    if length == 0 or length > MAX_MESSAGE_BYTES:
        raise FramingError(f"invalid message length: {length}")
    data = stream.read(length)
    if len(data) < length:
        return None
    try:
        msg = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise FramingError("invalid JSON message") from e
    if not isinstance(msg, dict):
        raise FramingError("message must be a JSON object")
    return msg


def write_message(message: dict, stream=None) -> None:
    stream = stream or sys.stdout.buffer
    encoded = json.dumps(message).encode("utf-8")
    if len(encoded) > MAX_MESSAGE_BYTES:
        encoded = json.dumps({
            "ok": False,
            "error": f"response exceeded Chrome 1 MiB native messaging limit ({len(encoded)} bytes)",
        }).encode("utf-8")
    stream.write(struct.pack("<I", len(encoded)))
    stream.write(encoded)
    stream.flush()


def _valid_page_domain(domain) -> bool:
    """Require a non-empty string with a valid HTTPS (or bare-host for legacy callers) target."""
    if not isinstance(domain, str) or not domain.strip():
        return False
    scheme, host, _ = _parse_endpoint(domain)
    if not host:
        return False
    if scheme == "http":
        return False
    return True


def _count_tree_bookmarks(tree: list[dict]) -> int:
    total = 0
    for item in tree:
        if item.get("kind") == "folder":
            total += _count_tree_bookmarks(item.get("children") or [])
        elif item.get("kind") == "bookmark":
            total += 1
    return total


def _run_live_bookmark_op(op_kind: str, ops: list[dict] | None = None,
                          allow_bulk_delete: bool = False) -> dict:
    """Acquire sync.lock and run a live Safari bookmarks refresh or write batch (non-interactive)."""
    import fcntl
    from ..auth import icloud, session
    from ..auth.anisette import Anisette, AnisetteError
    from ..auth.device import Device
    from ..auth.gsa import GSAError
    from ..bookmarks import BookmarkError
    from ..cli import app as cli_app
    from ..octagon import client as octagon
    from ..transport.cloudkit import CloudKitError

    lock = cli_app._open_sync_lock()
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {"ok": False, "error": "another sync is currently running; please retry in a moment"}
        try:
            s = session.load(allow_unlock=False)
            if not s or not (s.get("octagon") or {}).get("peer_id"):
                return {"ok": False, "error": "not signed in or joined — run `icloud-bridge login`"}
            device = Device.load_or_create()
            anisette = Anisette()
            cli_app._ensure_fresh_tokens(s, device, anisette, interactive=False, allow_password=False)
            session.save(s)
            oc = octagon.OctagonClient(s, device, anisette)
            session.save(s)
            if op_kind == "refresh":
                count = oc.sync_bookmarks()
                session.save(s)
                return {"ok": True, "count": count}
            outcome = oc.apply_bookmark_ops(ops or [], allow_bulk_delete=allow_bulk_delete)
            session.save(s)
            if outcome.get("errors"):
                first_err = outcome["errors"][0].get("error", "Safari write failed")
                return {"ok": False, "error": first_err, **outcome}
            return {"ok": True, **outcome}
        except (icloud.ICloudError, AnisetteError, GSAError, octagon.OctagonError,
                CloudKitError, BookmarkError, session.SessionError) as e:
            return {"ok": False, "error": str(e)}
    finally:
        try:
            fcntl.flock(lock, fcntl.LOCK_UN)
        except OSError:
            pass
        lock.close()


def handle(request: dict, store: CredentialStore, aliases: list | None = None,
           bookmarks: list | None = None) -> dict:
    from ..bookmarks import (
        VALID_CONFLICT_POLICIES,
        VALID_READING_LIST_MODES,
        build_tree,
        flatten_safari_bookmarks,
        load_bookmarks,
        load_sync_state,
        plan_incremental_sync,
        plan_initial_reconciliation,
        save_chrome_backup,
        save_sync_state,
        search_bookmarks,
    )

    if not isinstance(request, dict):
        return {"ok": False, "error": "invalid request"}
    cmd = request.get("cmd")
    if cmd == "ping":
        active_aliases = [a for a in (aliases or []) if getattr(a, "is_active", True)]
        bm_count = _count_tree_bookmarks(build_tree(bookmarks or [], safe_urls_only=True))
        return {
            "ok": True,
            "count": len(store),
            "alias_count": len(active_aliases),
            "bookmark_count": bm_count,
        }
    if cmd == "match":
        domain = request.get("domain", "")
        if not _valid_page_domain(domain):
            return {"ok": False, "error": "invalid or missing domain"}
        matched_creds = store.match_with_ids(domain)
        matched_aliases = match_aliases(domain, aliases or [])
        return {
            "ok": True,
            "credentials": [c.picker_dict(cid) for cid, c in matched_creds],
            "aliases": [a.public_dict() for a in matched_aliases],
        }
    if cmd == "search":
        query = request.get("query", "")
        if not isinstance(query, str) or len(query) > 128:
            return {"ok": False, "error": "invalid search query"}
        raw_limit = request.get("limit", 50)
        limit = raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else 50
        found = store.search_with_ids(query, limit=limit)
        return {"ok": True, "credentials": [c.picker_dict(cid) for cid, c in found]}
    if cmd == "hme_list":
        query = request.get("query", "")
        if not isinstance(query, str) or len(query) > 128:
            return {"ok": False, "error": "invalid search query"}
        q = query.strip().lower()
        raw_limit = request.get("limit", 50)
        limit = max(1, min(raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else 50, 100))
        out = []
        for a in (aliases or []):
            if not getattr(a, "is_active", True):
                continue
            pub = a.public_dict()
            if q and q not in f"{pub.get('address', '')} {pub.get('label', '')} {pub.get('domain', '')}".lower():
                continue
            out.append(pub)
            if len(out) >= limit:
                break
        return {"ok": True, "aliases": out}
    if cmd == "bookmarks_tree":
        tree = build_tree(bookmarks or [], safe_urls_only=True)
        return {"ok": True, "tree": tree, "bookmark_count": _count_tree_bookmarks(tree)}
    if cmd == "bookmarks_search":
        query = request.get("query", "")
        if not isinstance(query, str) or len(query) > 128:
            return {"ok": False, "error": "invalid search query"}
        raw_limit = request.get("limit", 100)
        limit = max(1, min(raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else 100, 200))
        hits = search_bookmarks(bookmarks or [], query, safe_urls_only=True, limit=limit)
        return {"ok": True, "bookmarks": hits}
    if cmd == "bookmarks_sync_status":
        try:
            st = load_sync_state(strict=False)
        except Exception:
            st = {"initialized": False, "last_sync_at": 0.0, "reading_list_mode": "exclude", "links": {}}
        sf = flatten_safari_bookmarks(bookmarks or [])
        return {
            "ok": True,
            "initialized": bool(st.get("initialized")),
            "last_sync_at": float(st.get("last_sync_at") or 0.0),
            "reading_list_mode": st.get("reading_list_mode", "exclude"),
            "link_count": len(st.get("links") or {}),
            "safari_count": len(sf["bookmarks"]),
            "reading_list_count": len(sf["reading_list"]),
        }
    if cmd == "bookmarks_plan":
        chrome_tree = request.get("chrome_tree")
        if not isinstance(chrome_tree, list):
            return {"ok": False, "error": "missing chrome_tree"}
        mode = request.get("mode", "auto")
        if mode not in ("auto", "initial", "incremental"):
            return {"ok": False, "error": "invalid plan mode"}
        rl_mode = request.get("reading_list_mode", "exclude")
        if rl_mode not in VALID_READING_LIST_MODES:
            return {"ok": False, "error": "invalid reading_list_mode"}
        policy = request.get("conflict_policy", "prefer_safari")
        if policy not in VALID_CONFLICT_POLICIES:
            return {"ok": False, "error": "invalid conflict_policy"}
        cur_bookmarks = bookmarks
        if request.get("refresh_safari") is True:
            ref = _run_live_bookmark_op("refresh")
            if not ref.get("ok"):
                return ref
            try:
                cur_bookmarks = load_bookmarks(strict=True)
            except Exception as e:
                return {"ok": False, "error": f"failed to reload refreshed bookmarks: {e}"}
        elif cur_bookmarks is None:
            try:
                cur_bookmarks = load_bookmarks(strict=True)
            except Exception:
                cur_bookmarks = []
        else:
            # Always pick up any bookmarks.enc written after host startup (e.g. post-apply).
            try:
                if paths.bookmarks_file().exists():
                    cur_bookmarks = load_bookmarks(strict=True)
            except Exception:
                pass
        try:
            st = load_sync_state(strict=False)
        except Exception as e:
            return {"ok": False, "error": f"unable to load bookmark sync state: {e}"}
        if mode == "initial" or (mode == "auto" and not st.get("initialized")):
            plan = plan_initial_reconciliation(
                cur_bookmarks, chrome_tree, reading_list_mode=rl_mode, conflict_policy=policy
            )
        else:
            plan = plan_incremental_sync(
                cur_bookmarks, chrome_tree, st, reading_list_mode=rl_mode, conflict_policy=policy
            )
        # Keep exact_matches compact for Chrome's 1 MiB host->extension frame cap.
        if len(json.dumps({"ok": True, "plan": plan}).encode("utf-8")) > MAX_MESSAGE_BYTES - 16384:
            plan["exact_matches"] = [
                {
                    "id": ex["id"],
                    "safari": {
                        "id": ex["safari"]["id"], "title": ex["safari"]["title"],
                        "url": ex["safari"]["url"], "norm_url": ex["safari"]["norm_url"],
                        "root": ex["safari"]["root"], "folder_path": ex["safari"]["folder_path"],
                    },
                    "chrome": {"id": ex["chrome"]["id"]},
                    "action": "link",
                }
                for ex in plan.get("exact_matches") or []
            ]
        return {"ok": True, "state_initialized": bool(st.get("initialized")), "plan": plan}
    if cmd == "bookmarks_backup_chrome":
        chrome_tree = request.get("chrome_tree")
        if not isinstance(chrome_tree, list):
            return {"ok": False, "error": "missing chrome_tree"}
        try:
            bpath = save_chrome_backup(chrome_tree)
        except (OSError, ValueError, PermissionError) as e:
            return {"ok": False, "error": f"backup failed: {e}"}
        return {"ok": True, "backup_path": str(bpath)}
    if cmd == "bookmarks_apply_safari":
        ops = request.get("ops")
        if not isinstance(ops, list):
            return {"ok": False, "error": "missing ops list"}
        allow_bulk = request.get("allow_bulk_delete") is True
        return _run_live_bookmark_op("apply", ops=ops, allow_bulk_delete=allow_bulk)
    if cmd == "bookmarks_commit_state":
        raw_state = request.get("state")
        if not isinstance(raw_state, dict):
            return {"ok": False, "error": "missing state object"}
        links = raw_state.get("links")
        if not isinstance(links, dict) or len(links) > 50_000:
            return {"ok": False, "error": "invalid links map"}
        try:
            save_sync_state(raw_state)
        except Exception as e:
            return {"ok": False, "error": f"failed to save sync state: {e}"}
        return {"ok": True, "link_count": len(links)}
    if cmd == "get_credential":
        domain = request.get("domain", "")
        cred_id = request.get("id", "")
        if not _valid_page_domain(domain) or not isinstance(cred_id, str) or not cred_id:
            return {"ok": False, "error": "invalid request"}
        cred = store.get_matched(domain, cred_id)
        if cred is None:
            return {"ok": False, "error": "credential not found for domain"}
        return {"ok": True, "credential": cred.secret_dict(cred_id)}
    if cmd == "copy_password":
        from .. import clipboard
        cred_id = request.get("id", "")
        if not isinstance(cred_id, str) or not cred_id:
            return {"ok": False, "error": "invalid request"}
        cred = store.get_by_id(cred_id)
        if cred is None:
            return {"ok": False, "error": "credential not found"}
        if not clipboard.copy_to_clipboard(cred.password, sensitive=True):
            return {"ok": False, "error": "clipboard copy failed (install wl-clipboard or xclip)"}
        # Never return the plaintext password over native messaging when copying to clipboard.
        return {"ok": True, "copied": True, "clear_seconds": clipboard.CLIPBOARD_CLEAR_SECONDS}
    if cmd == "totp":
        domain = request.get("domain", "")
        cred_id = request.get("id", "")
        if not _valid_page_domain(domain) or not isinstance(cred_id, str) or not cred_id:
            return {"ok": False, "error": "invalid request"}
        cred = store.get_matched(domain, cred_id)
        if cred is not None and cred.totp:
            code = totp_codes.generate(cred.totp)
            if code:
                return {"ok": True, "totp": code}
        return {"ok": False, "error": "no code for that login"}
    if cmd == "copy_totp":
        from .. import clipboard
        cred_id = request.get("id", "")
        if not isinstance(cred_id, str) or not cred_id:
            return {"ok": False, "error": "invalid request"}
        cred = store.get_by_id(cred_id)
        if cred is not None and cred.totp:
            code = totp_codes.generate(cred.totp)
            if code:
                copied = clipboard.copy_to_clipboard(code["code"], sensitive=True)
                return {
                    "ok": True,
                    "copied": copied,
                    "clear_seconds": clipboard.CLIPBOARD_CLEAR_SECONDS if copied else 0,
                    "totp": code,
                }
        return {"ok": False, "error": "no code for that login"}
    return {"ok": False, "error": "unknown command"}


def serve(store: CredentialStore, *, aliases: list | None = None,
          bookmarks: list | None = None, instream=None, outstream=None) -> None:
    """Blocking native-messaging loop. Returns when the extension disconnects (EOF)."""
    while True:
        try:
            request = read_message(instream)
        except FramingError:
            write_message({"ok": False, "error": "invalid message"}, outstream)
            return
        if request is None:
            return
        write_message(handle(request, store, aliases, bookmarks), outstream)


def _disable_core_dumps() -> None:
    """Prevent core dumps from leaking the in-memory vault to disk."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError):
        pass


def _maybe_trigger_sync() -> None:
    """If the vault is older than ICP_SYNC_MAX_AGE (default 6h), kick off a detached `sync`
    in the background and return immediately - the current request is still served from the
    existing vault, and the refreshed data is picked up on the next host spawn.

    Best-effort: never blocks and never raises. A debounce marker stops a multi-frame page from
    launching many syncs at once; `sync` itself holds a lock so only one ever runs."""
    import subprocess
    import time

    try:
        max_age = int(os.environ.get("ICP_SYNC_MAX_AGE", str(6 * 3600)))
        if max_age <= 0:
            return  # auto-sync disabled
        vault = paths.vault_file()
        if vault.exists() and (time.time() - vault.stat().st_mtime) < max_age:
            return  # fresh enough
        attempt = paths.sync_attempt_file()
        if attempt.exists() and not attempt.is_symlink() and (time.time() - attempt.stat().st_mtime) < 300:
            return  # already triggered recently
        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(attempt, flags, 0o600)
        os.close(fd)
        os.utime(attempt, None)
        subprocess.Popen(
            [sys.executable, "-I", "-m", "icp.cli.app", "sync", "--background"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except Exception:
        pass


def main(argv=None) -> int:
    """Serve the local vault and optionally its cached Hide My Email aliases."""
    _disable_core_dumps()
    _maybe_trigger_sync()
    try:
        from .store import load_vault
        store = load_vault(strict=True)
    except Exception:
        try:
            if read_message() is not None:
                write_message({"ok": False, "error": "Error reading the vault"})
        except FramingError:
            write_message({"ok": False, "error": "invalid message"})
        return 0
    try:
        from ..hme.store import load_aliases
        aliases = load_aliases(strict=True)
    except Exception:
        aliases = []
    try:
        from ..bookmarks.store import load_bookmarks
        bookmarks = load_bookmarks(strict=True)
    except Exception:
        bookmarks = []
    serve(store, aliases=aliases, bookmarks=bookmarks)
    return 0


if __name__ == "__main__":
    sys.exit(main())
