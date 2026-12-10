"""Kerberos for the console's Live logon: the XMACS machine account, then AS and TGS.

The message shapes follow RFC 4120 and the original XAM's client (2015 reference names):
XkerbVerifyAsReply unpacks an AS-REP (or a KRB-ERROR), passes padata type 203 to
KerbVerifyAccountCreationPreAuth, and decrypts enc-part as EncASRepPart with the client's
16-byte RC4-HMAC key and usage 8 (KerbUnpackKdcReplyBody). The machine account itself is the
padata 203 EncryptedData (etype 23, 0x6C bytes of cipher), keyed by
KerbComputeKdcRequestNonceHmacKey(client key, request nonce), usage 1203; its 0x54-byte
plaintext is the XKERB_TGT_CONTEXT block at +0x580: the account's XUID (little-endian), a
16-byte name, a 20-byte domain, a 24-byte realm and its 16-byte key.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import logging
import os
import struct
from dataclasses import dataclass, field

import der
import xcrypto
from der import app, ctx, generalized_time, general_string, integer, octets, seq

LOG = logging.getLogger("live.kerberos")

ETYPE_RC4_HMAC = 23
PA_ENC_TIMESTAMP = 2
PA_XBOX_ACCOUNT_CREATION = 203
USAGE_PA_ENC_TIMESTAMP = 1
USAGE_AS_REP_ENC_PART = 8
USAGE_ACCOUNT_CREATION = 1203
USAGE_NONCE_CHECKSUM = 1026  # bytes 02 04 00 00 in KerbComputeKdcRequestNonceHmacKey
NT_PRINCIPAL = 1
NT_SRV_INST = 2


@dataclass
class AsRequest:
    padata: list[tuple[int, bytes]]
    cname: list[str]
    realm: str
    sname: list[str]
    nonce: int
    etypes: list[int]
    till: str
    raw_body: bytes = b""

    def pa(self, kind: int) -> bytes | None:
        for t, v in self.padata:
            if t == kind:
                return v
        return None


@dataclass
class MachineAccount:
    xuid: int
    name: bytes  # 16 bytes
    domain: str
    realm: str
    key: bytes  # 16 bytes

    def block(self) -> bytes:
        return (struct.pack("<Q", self.xuid) + self.name.ljust(16, b"\0")[:16] +
                self.domain.encode().ljust(20, b"\0")[:20] +
                self.realm.encode().ljust(24, b"\0")[:24] + self.key)


def principal(node: der.Node | None) -> list[str]:
    if node is None:
        return []
    names = node.child(1)
    return [c.text() for c in names.children] if names is not None else []


def parse_as_req(data: bytes) -> AsRequest:
    message = der.decode(data)
    if message.cls != der.APPLICATION or message.tag != 10:
        raise der.DerError(f"not an AS-REQ ([APP {message.tag}])")
    body = message.children[0]
    padata = []
    pa_seq = body.child(3)
    if pa_seq is not None:
        for entry in pa_seq.children:
            padata.append((entry.child(1).int(), entry.child(2).value))
    req = body.child(4)
    etypes = [e.int() for e in req.child(8).children] if req.child(8) is not None else []
    return AsRequest(
        padata=padata,
        cname=principal(req.child(1)),
        realm=req.child(2).text() if req.child(2) is not None else "",
        sname=principal(req.child(3)),
        nonce=req.child(7).int() & 0xFFFFFFFF,
        etypes=etypes,
        till=req.child(5).text() if req.child(5) is not None else "",
    )


def nonce_key(client_key: bytes, nonce: int) -> bytes:
    """KerbComputeKdcRequestNonceHmacKey: the RFC 4757 HMAC-MD5 checksum of the nonce."""
    sign = hmac.new(client_key, b"signaturekey\0", hashlib.md5).digest()
    digest = hashlib.md5(struct.pack("<I", USAGE_NONCE_CHECKSUM) + struct.pack("<I", nonce)).digest()
    return hmac.new(sign, digest, hashlib.md5).digest()


def encrypted_data(etype: int, cipher: bytes, kvno: int | None = None) -> bytes:
    items = [ctx(0, integer(etype))]
    if kvno is not None:
        items.append(ctx(1, integer(kvno)))
    items.append(ctx(2, octets(cipher)))
    return seq(*items)


def principal_name(kind: int, parts: list[str]) -> bytes:
    return seq(ctx(0, integer(kind)), ctx(1, seq(*[general_string(p) for p in parts])))


def kerberos_time(when: dt.datetime) -> bytes:
    return generalized_time(when.strftime("%Y%m%d%H%M%SZ"))


@dataclass
class Kdc:
    """The service's KDC. Its own key protects the tickets it issues."""
    service_key: bytes = field(default_factory=lambda: os.urandom(16))

    def ticket(self, realm: str, sname: list[str], session_key: bytes, cname: list[str],
               crealm: str, start: dt.datetime, end: dt.datetime) -> bytes:
        enc_ticket = app(3, seq(
            ctx(0, der.bit_string(0x40E10000)),
            ctx(1, seq(ctx(0, integer(ETYPE_RC4_HMAC)), ctx(1, octets(session_key)))),
            ctx(2, general_string(crealm)),
            ctx(3, principal_name(NT_PRINCIPAL, cname)),
            ctx(4, seq(ctx(0, integer(0)), ctx(1, octets(b"")))),
            ctx(5, kerberos_time(start)),
            ctx(7, kerberos_time(end)),
        ))
        cipher = xcrypto.rc4_hmac_encrypt(self.service_key, 2, enc_ticket, os.urandom(8))
        return app(1, seq(
            ctx(0, integer(5)),
            ctx(1, general_string(realm)),
            ctx(2, principal_name(NT_SRV_INST, sname)),
            ctx(3, encrypted_data(ETYPE_RC4_HMAC, cipher, 1)),
        ))

    def as_reply(self, request: AsRequest, client_key: bytes, crealm: str, cname: list[str],
                 padata: list[tuple[int, bytes]] = ()) -> bytes:
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        end = now + dt.timedelta(hours=10)
        session_key = os.urandom(16)
        srealm = request.realm or crealm
        sname = request.sname or ["krbtgt", srealm]
        ticket = self.ticket(srealm, sname, session_key, cname, crealm, now, end)
        enc_part = app(25, seq(
            ctx(0, seq(ctx(0, integer(ETYPE_RC4_HMAC)), ctx(1, octets(session_key)))),
            ctx(1, seq(seq(ctx(0, integer(0)), ctx(1, kerberos_time(now))))),
            ctx(2, integer(request.nonce if request.nonce < 0x80000000 else request.nonce - (1 << 32))),
            ctx(4, der.bit_string(0x40E10000)),
            ctx(5, kerberos_time(now)),
            ctx(6, kerberos_time(now)),
            ctx(7, kerberos_time(end)),
            ctx(9, general_string(srealm)),
            ctx(10, principal_name(NT_SRV_INST, sname)),
        ))
        cipher = xcrypto.rc4_hmac_encrypt(client_key, USAGE_AS_REP_ENC_PART, enc_part, os.urandom(8))
        items = [ctx(0, integer(5)), ctx(1, integer(11))]
        if padata:
            items.append(ctx(2, seq(*[seq(ctx(1, integer(t)), ctx(2, octets(v))) for t, v in padata])))
        items += [
            ctx(3, general_string(crealm)),
            ctx(4, principal_name(NT_PRINCIPAL, cname)),
            ctx(5, ticket),
            ctx(6, encrypted_data(ETYPE_RC4_HMAC, cipher)),
        ]
        return app(11, seq(*items))


def account_creation_padata(client_key: bytes, nonce: int, account: MachineAccount) -> bytes:
    plaintext = account.block()
    assert len(plaintext) == 0x54
    cipher = xcrypto.rc4_hmac_encrypt(nonce_key(client_key, nonce), USAGE_ACCOUNT_CREATION,
                                      plaintext, os.urandom(8))
    return encrypted_data(ETYPE_RC4_HMAC, cipher)
