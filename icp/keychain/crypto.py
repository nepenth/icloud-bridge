"""iCloud Keychain decryption: SF-ECIES (P-384 / X9.63-KDF / AES-256-GCM) and AES-256-SIV
key unwrap. See RESEARCH.md "keychain/crypto.py"."""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV

from ..errors import AppleError


class KeychainCryptoError(AppleError):
    pass


def x963_kdf(secret: bytes, shared_info: bytes, length: int,
             hashfn=hashlib.sha256) -> bytes:
    out = bytearray()
    counter = 1
    while len(out) < length:
        out += hashfn(secret + counter.to_bytes(4, "big") + shared_info).digest()
        counter += 1
    return bytes(out[:length])


def ecies_decrypt(private_key: ec.EllipticCurvePrivateKey, ephemeral_sender_pub: bytes,
                  ciphertext: bytes, auth_code: bytes) -> bytes:
    if len(auth_code) != 16:
        raise KeychainCryptoError("invalid ECIES GCM tag length")
    eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(
        private_key.curve, ephemeral_sender_pub)
    secret = private_key.exchange(ec.ECDH(), eph_pub)
    derived = x963_kdf(secret, ephemeral_sender_pub, 48)
    key, iv = derived[:32], derived[32:48]
    return AESGCM(key).decrypt(iv, ciphertext + auth_code, None)


def ecies_decrypt_sf(private_key: ec.EllipticCurvePrivateKey, ies: dict) -> bytes:
    """Decrypt an Apple `IESCiphertext` dict (unarchived from a TLKShare `wrappedkey`)."""
    if not isinstance(ies, dict):
        raise KeychainCryptoError("IESCiphertext is not a dict")
    eph = ies.get("SFEphemeralSenderPublicKeyExternaRepresentation")
    ct = ies.get("SFCiphertext")
    tag = ies.get("SFIESAuthenticationCode")
    if not (isinstance(eph, (bytes, bytearray))
            and isinstance(ct, (bytes, bytearray))
            and isinstance(tag, (bytes, bytearray))):
        raise KeychainCryptoError("IESCiphertext fields must be raw bytes")
    eph_b, ct_b, tag_b = bytes(eph), bytes(ct), bytes(tag)
    # SecurityFoundation appends 97+16 bytes of junk to the stored ciphertext; trim it.
    real_ct = ct_b[:-(97 + 16)] if len(ct_b) > 97 + 16 else ct_b
    return ecies_decrypt(private_key, eph_b, real_ct, tag_b)


def siv_unwrap(key64: bytes, wrapped: bytes, associated_data=None) -> bytes:
    if not isinstance(key64, (bytes, bytearray)) or len(key64) != 64:
        raise KeychainCryptoError("AES-256-SIV requires a 64-byte key")
    return AESSIV(bytes(key64)).decrypt(wrapped, list(associated_data or []))


def _strip_iso7816_padding(data: bytes) -> bytes:
    if not data:
        raise KeychainCryptoError("empty ISO-7816-4 padded block")
    ptr = len(data)
    while ptr > 0:
        ptr -= 1
        if data[ptr] == 0x00:
            continue
        if data[ptr] == 0x80:
            return data[:ptr]
        raise KeychainCryptoError("bad ISO-7816-4 padding")
    raise KeychainCryptoError("missing 0x80 delimiter in ISO-7816-4 padding")


def decrypt_item(item_key64: bytes, data: bytes, aad_values=None) -> bytes:
    """Decrypt an `item` record's `data` (= randomIV(16) || SIV(tag||ciphertext)). The leading
    random IV is prepended as the first associated-data element."""
    if not isinstance(data, (bytes, bytearray)) or len(data) <= 16:
        raise KeychainCryptoError("item ciphertext too short")
    iv = bytes(data[:16])
    headers = [iv] + list(aad_values or [])
    plaintext = siv_unwrap(item_key64, bytes(data[16:]), headers)
    return _strip_iso7816_padding(plaintext)
