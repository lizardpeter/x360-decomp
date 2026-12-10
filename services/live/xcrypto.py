"""The cryptography the Live service shares with the console: XMACS RSA, RC4-HMAC (etype 23)."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

from cryptography.hazmat.primitives import serialization

KEYS = Path(__file__).resolve().parent / "keys"


def _load_xmacs():
    key = serialization.load_pem_private_key((KEYS / "xmacs_private.pem").read_bytes(), None)
    numbers = key.private_numbers()
    return numbers.public_numbers.n, numbers.d


XMACS_N, XMACS_D = _load_xmacs()


def _mgf1(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha1(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def oaep_decode(em: bytes, label: bytes = b"") -> bytes | None:
    """EME-OAEP decoding with SHA-1 and MGF1-SHA-1; None when the block is not valid."""
    h = 20
    if len(em) < 2 * h + 2 or em[0] != 0:
        return None
    masked_seed, masked_db = em[1:1 + h], em[1 + h:]
    seed = bytes(a ^ b for a, b in zip(masked_seed, _mgf1(masked_db, h)))
    db = bytes(a ^ b for a, b in zip(masked_db, _mgf1(seed, len(masked_db))))
    if db[:h] != hashlib.sha1(label).digest():
        return None
    rest = db[h:].lstrip(b"\x00")
    if not rest or rest[0] != 1:
        return None
    return rest[1:]


def xmacs_decrypt(blob: bytes) -> bytes | None:
    """Undoes KerbEncryptWithXmacsKey: OAEP under the hosted XMACS key (services/live/keys).

    XAM hands the RSA operation little-endian numbers, so the 256-byte block is tried that way
    first and then as a big-endian number.
    """
    for order in ("little", "big"):
        c = int.from_bytes(blob, order)
        if c >= XMACS_N:
            continue
        em = pow(c, XMACS_D, XMACS_N).to_bytes(256, "big")
        for candidate in (em, em[::-1]):
            message = oaep_decode(candidate)
            if message is not None:
                return message
    return None


# RC4-HMAC (RFC 4757), the Kerberos encryption type 23 the console uses.

def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def _usage_key(key: bytes, usage: int) -> bytes:
    return hmac.new(key, usage.to_bytes(4, "little"), hashlib.md5).digest()


def rc4_hmac_encrypt(key: bytes, usage: int, plaintext: bytes, confounder: bytes) -> bytes:
    k1 = _usage_key(key, usage)
    data = confounder + plaintext
    checksum = hmac.new(k1, data, hashlib.md5).digest()
    k3 = hmac.new(k1, checksum, hashlib.md5).digest()
    return checksum + rc4(k3, data)


def rc4_hmac_decrypt(key: bytes, usage: int, ciphertext: bytes) -> bytes | None:
    if len(ciphertext) < 24:
        return None
    k1 = _usage_key(key, usage)
    checksum, body = ciphertext[:16], ciphertext[16:]
    k3 = hmac.new(k1, checksum, hashlib.md5).digest()
    data = rc4(k3, body)
    if not hmac.compare_digest(hmac.new(k1, data, hashlib.md5).digest(), checksum):
        return None
    return data[8:]
