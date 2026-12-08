"""Decrypt ProtectedCloudStorage data for shared-password groups.

See RESEARCH.md for the key hierarchy and wire format.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap

from ..errors import AppleError
from ..proto.codec import decode_fields, first

_MAX_DER_BYTES = 4 * 1024 * 1024
_MAX_DER_DEPTH = 32
_MAX_TAG_BYTES = 5
# Apple's CloudKit private-zone PCSShareProtection uses 2-byte truncated key IDs alongside the
# full 32-byte HMAC-SHA256 tag over keyset_raw + meta + sig_data.
_MIN_KEY_ID_LEN = 2


class PCSError(AppleError):
    pass


UNIVERSAL, APPLICATION, CONTEXT = 0, 1, 2


@dataclass
class Node:
    cls: int
    constructed: bool
    tag: int
    value: bytes  # Content bytes.
    raw: bytes  # Encoded TLV.
    depth: int = 0

    def children(self) -> list["Node"]:
        if self.depth >= _MAX_DER_DEPTH:
            raise PCSError("DER nesting depth exceeded")
        return parse_all(self.value, depth=self.depth + 1)

    def unwrap(self) -> "Node":
        """Content of an EXPLICIT tag: the single TLV inside."""
        kids = self.children()
        if len(kids) != 1:
            raise PCSError(f"explicit tag holds {len(kids)} elements")
        return kids[0]

    def int(self) -> int:
        return int.from_bytes(self.value, "big", signed=True)


def _parse_one(buf: bytes, pos: int, *, depth: int = 0) -> tuple[Node, int]:
    if depth > _MAX_DER_DEPTH:
        raise PCSError("DER nesting depth exceeded")
    if len(buf) > _MAX_DER_BYTES:
        raise PCSError("DER input exceeds maximum size")
    start = pos
    if pos + 2 > len(buf):
        raise PCSError("truncated DER")
    b = buf[pos]
    cls, constructed, tag = b >> 6, bool(b & 0x20), b & 0x1F
    pos += 1
    if tag == 0x1F:  # High-tag-number form.
        tag = 0
        tag_bytes = 0
        while True:
            if pos >= len(buf):
                raise PCSError("truncated DER high tag")
            tag_bytes += 1
            if tag_bytes > _MAX_TAG_BYTES:
                raise PCSError("DER high tag too long")
            c = buf[pos]
            pos += 1
            tag = (tag << 7) | (c & 0x7F)
            if not c & 0x80:
                break
    if pos >= len(buf):
        raise PCSError("truncated DER length")
    n = buf[pos]
    pos += 1
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or pos + k > len(buf):
            raise PCSError("invalid DER length encoding")
        n = int.from_bytes(buf[pos:pos + k], "big")
        pos += k
    if n > len(buf) - pos:
        raise PCSError("DER length past end of buffer")
    return Node(cls, constructed, tag, buf[pos:pos + n], buf[start:pos + n], depth=depth), pos + n


def parse(buf: bytes) -> Node:
    node, end = _parse_one(buf, 0, depth=0)
    if end != len(buf):
        raise PCSError("trailing bytes after DER root")
    return node


def parse_all(buf: bytes, *, depth: int = 0) -> list[Node]:
    out, pos = [], 0
    while pos < len(buf):
        node, pos = _parse_one(buf, pos, depth=depth)
        out.append(node)
    return out


def _ctx(nodes: list[Node], tag: int) -> Node | None:
    return next((n for n in nodes if n.cls == CONTEXT and n.tag == tag), None)


def kdf_ctr_hmac(key: bytes, label: bytes, context: bytes, length: int) -> bytes:
    """Derive bytes with the NIST SP 800-108 counter-mode HMAC-SHA256 KDF."""
    suffix = label + b"\x00" + context + struct.pack(">I", length * 8)
    out, i = b"", 1
    while len(out) < length:
        out += hmac.new(key, struct.pack(">I", i) + suffix, hashlib.sha256).digest()
        i += 1
    return out[:length]


def _public_from_x(x: bytes) -> ec.EllipticCurvePublicKey:
    """Restore a P-256 point from X; try both Y parities because ECDH depends only on X."""
    if len(x) != 32:
        raise PCSError(f"unexpected P-256 X coordinate length {len(x)}")
    for prefix in (b"\x03", b"\x02"):
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), prefix + x)
        except ValueError:
            continue
    raise PCSError("X coordinate is not on P-256")


def private_from_compact(raw: bytes) -> ec.EllipticCurvePrivateKey:
    """Compact private key: X(32) || d(32), or just d(32)."""
    d = raw[32:] if len(raw) == 64 else raw
    if len(d) != 32:
        raise PCSError(f"unexpected compact private key size {len(raw)}")
    return ec.derive_private_key(int.from_bytes(d, "big"), ec.SECP256R1())


def compact_x(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_numbers().x.to_bytes(32, "big")


_P256_OID = bytes([0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])


def rfc6637_unwrap(key: ec.EllipticCurvePrivateKey, wrapped: bytes,
                   fingerprint: bytes = b"fingerprint") -> bytes:
    """Unwrap `[u16 bits][ephemeral X][u8 len][AES-KW blob]` with ECDH + the RFC 6637 KDF."""
    if len(wrapped) < 4:
        raise PCSError("truncated RFC 6637 wrapped key")
    bits = int.from_bytes(wrapped[:2], "big")
    if bits % 8 != 0 or bits == 0:
        raise PCSError("invalid RFC 6637 bit length")
    elen = bits // 8
    if 3 + elen > len(wrapped):
        raise PCSError("truncated RFC 6637 ephemeral key")
    eph = wrapped[2:2 + elen]
    wlen = wrapped[2 + elen]
    if 3 + elen + wlen > len(wrapped):
        raise PCSError("truncated RFC 6637 AES-KW blob")
    blob = wrapped[3 + elen:3 + elen + wlen]
    secret = key.exchange(ec.ECDH(), _public_from_x(eph))
    fp = fingerprint[:20].ljust(20, b"\x00")
    kek = hashlib.sha256(b"\x00\x00\x00\x01" + secret + _P256_OID + bytes([18, 0x03, 0x01, 8, 7])
                         + b"Anonymous Sender    " + fp).digest()[:16]
    try:
        msg = aes_key_unwrap(kek, blob)
    except InvalidUnwrap as e:
        raise PCSError("PCS key unwrap failed") from e
    if len(msg) < 4:
        raise PCSError("RFC 6637 unwrapped payload too short")
    pad = msg[-1]
    if pad == 0 or pad > len(msg) - 3 or msg[-pad:] != bytes([pad]) * pad:
        raise PCSError("bad RFC 6637 padding")
    k = msg[1:len(msg) - pad - 2]
    if sum(k) & 0xFFFF != int.from_bytes(msg[1 + len(k):3 + len(k)], "big"):
        raise PCSError("bad RFC 6637 checksum")
    return k


class PCSKey:
    """A PCS master key and its label-derived working keys."""

    def __init__(self, raw: bytes):
        self.raw = raw

    def _derive(self, label: bytes) -> bytes:
        return kdf_ctr_hmac(self.raw, label, b"", len(self.raw))

    def key_id(self) -> bytes:
        return hmac.new(self._derive(b"master key id labell"), b"M key input data 2 u",
                        hashlib.sha256).digest()

    def share_variant(self) -> "PCSKey":
        return PCSKey(self._derive(b"MsaeEooevaX fooo 012"))

    def hmac(self, data: bytes) -> bytes:
        return hmac.new(self._derive(b"hmackey-of-masterkey"), data, hashlib.sha256).digest()

    def decrypt(self, ct: bytes, aad: bytes = b"") -> bytes:
        """Ciphertext v3: 0x03 || id[0:2] || n || id[2:2+n] || iv(12) || tag(12) || data.
        The header is authenticated together with the caller's AAD."""
        want, hlen = ciphertext_key_id(ct)
        kid = self.key_id()
        if len(want) > len(kid) or not hmac.compare_digest(kid[:len(want)], want):
            raise PCSError("ciphertext is for a different key")
        if len(ct) < hlen + 24:
            raise PCSError("truncated PCS ciphertext")
        iv, tag, data = ct[hlen:hlen + 12], ct[hlen + 12:hlen + 24], ct[hlen + 24:]
        try:
            dec = Cipher(algorithms.AES(self._derive(b"encryption key key m")),
                         modes.GCM(iv, tag, min_tag_length=12)).decryptor()
            dec.authenticate_additional_data(ct[:hlen] + aad)
            return dec.update(data) + dec.finalize()
        except InvalidTag as e:
            raise PCSError("PCS ciphertext authentication failed") from e


def ciphertext_key_id(ct: bytes) -> tuple[bytes, int]:
    if not isinstance(ct, (bytes, bytearray)) or len(ct) < 4 or ct[0] != 3:
        raise PCSError(f"unsupported PCS ciphertext version {ct[:1].hex() if ct else ''}")
    n = ct[3]
    if n > 30 or 4 + n + 24 > len(ct):
        raise PCSError("truncated or invalid PCS ciphertext header")
    return bytes(ct[1:3]) + bytes(ct[4:4 + n]), 4 + n


def decrypt_with_any(keys: list[PCSKey], ct: bytes, aad: bytes) -> bytes:
    want, _ = ciphertext_key_id(ct)
    last_err: PCSError | None = None
    for k in keys:
        kid = k.key_id()
        if len(want) <= len(kid) and hmac.compare_digest(kid[:len(want)], want):
            try:
                return k.decrypt(ct, aad)
            except PCSError as e:
                last_err = e
                continue
    raise last_err or PCSError("no key for this ciphertext")


def private_key_from_der(der: bytes) -> ec.EllipticCurvePrivateKey:
    """PCSPrivateKey, either V1 SEQUENCE{OCTET compact-key, public OPTIONAL} or
    V2 [APPLICATION 5]{OCTET protobuf{1: {1: compact encryption key}, 2: signing key}}."""
    node = parse(der)
    if node.cls == APPLICATION and node.tag == 5:
        pb = node.children()[0].value
        enc = first(decode_fields(pb), 1)
        if enc is None:
            raise PCSError("V2 PCS key without encryption key")
        return private_from_compact(first(decode_fields(enc), 1))
    return private_from_compact(node.children()[0].value)


@dataclass
class ShareKey:
    public_x: bytes
    wrapped: bytes
    flags: int = 0


@dataclass
class ShareProtection:
    """PCSShareProtection: [APPLICATION 1] SEQUENCE { keyset, [0] meta, [1] signature data,
    hmac, [2] truncated key id, [3] signature OPTIONAL, [4] attributes OPTIONAL }."""
    keyset_raw: bytes
    share_keys: list[ShareKey]
    meta: bytes
    sig_version: int
    sig_data: bytes
    hmac: bytes
    truncated_key_id: bytes
    extra: dict = field(default_factory=dict)

    @classmethod
    def parse(cls, raw: bytes) -> "ShareProtection":
        outer = parse(raw)
        seq = outer.unwrap() if outer.cls == APPLICATION else outer
        kids = seq.children()
        keyset = next((n for n in kids if n.cls == UNIVERSAL and n.tag == 0x10), None)
        hmac_node = next((n for n in kids if n.cls == UNIVERSAL and n.tag == 0x04), None)
        ctx0, ctx1, ctx2 = _ctx(kids, 0), _ctx(kids, 1), _ctx(kids, 2)
        if not all((keyset, hmac_node, ctx0, ctx1, ctx2)):
            raise PCSError("ShareProtection missing required ASN.1 fields")
        share_keys = []
        ks = keyset.children()
        keyset_set = next((n for n in ks if n.tag == 0x11), None)
        if keyset_set is None:
            raise PCSError("ShareProtection keyset missing SET")
        for entry in keyset_set.children():  # SET OF PCSShareKey
            e = entry.children()
            keyref = e[0].children()  # {keytype, pub_key}
            flags = e[2].int() if len(e) > 2 and e[2].tag == 0x02 else 0
            share_keys.append(ShareKey(keyref[1].value, e[1].value, flags))
        sig = ctx1.unwrap().children()
        return cls(keyset_raw=keyset.raw, share_keys=share_keys,
                   meta=ctx0.unwrap().value,
                   sig_version=sig[0].int(), sig_data=sig[1].value,
                   hmac=hmac_node.value, truncated_key_id=ctx2.unwrap().value)

    def public_keys(self) -> list[bytes]:
        return [k.public_x for k in self.share_keys]

    def open(self, privs: list[ec.EllipticCurvePrivateKey]
             ) -> tuple[list[PCSKey], list[ec.EllipticCurvePrivateKey]]:
        """Return symmetric and identity keys opened by the matching private key."""
        if len(self.truncated_key_id) < _MIN_KEY_ID_LEN or len(self.truncated_key_id) > 32:
            raise PCSError("share protection truncated key id invalid length")
        by_x = {compact_x(p): p for p in privs}
        match = next(((by_x[k.public_x], k) for k in self.share_keys if k.public_x in by_x), None)
        if match is None:
            raise PCSError("none of our keys opens this share protection")
        priv, share = match
        master = PCSKey(rfc6637_unwrap(priv, share.wrapped))
        readonly = bool(share.flags & 1)
        if self.sig_version != 5 and not readonly:
            master = master.share_variant()
        kid = master.key_id()
        if (len(self.truncated_key_id) > len(kid)
                or not hmac.compare_digest(kid[:len(self.truncated_key_id)], self.truncated_key_id)):
            raise PCSError("unwrapped key does not match the protection's key id")
        mac = master.hmac(self.keyset_raw + self.meta + self.sig_data)
        if len(mac) != len(self.hmac) or not hmac.compare_digest(mac, self.hmac):
            raise PCSError("share protection HMAC mismatch")

        meta = parse(master.decrypt(self.meta)).children()
        symm = [PCSKey(n.value) for n in (_ctx(meta, 0).unwrap().children() if _ctx(meta, 0) else [])]
        idents = []
        ident_set = _ctx(meta, 2)
        for ident in (ident_set.unwrap().children() if ident_set else []):
            keyset = parse(ident.children()[1].value)  # [APPLICATION 2]{...}
            inner = keyset.unwrap().children() if keyset.cls == APPLICATION else keyset.children()
            for k in inner[1].children():  # SET OF PCSPrivateKey
                idents.append(private_key_from_der(k.raw))
        return [master, *symm], idents


def keychain_key_index(items: list[dict]) -> dict[bytes, bytes]:
    """Index PCS service-key DER by the public X coordinate stored in `acct`."""
    out = {}
    for it in items:
        if not str(it.get("agrp") or "").startswith("com.apple.ProtectedCloudStorage"):
            continue
        acct, data = it.get("acct"), it.get("v_Data")
        if not isinstance(acct, str) or not isinstance(data, (bytes, bytearray)):
            continue
        try:
            out[base64.b64decode(acct)] = bytes(data)
        except (ValueError, TypeError):
            continue
    return out
