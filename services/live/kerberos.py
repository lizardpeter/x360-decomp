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
from accounts import USER_FLAGS
from der import app, ctx, generalized_time, general_string, integer, octets, seq

LOG = logging.getLogger("live.kerberos")

ETYPE_RC4_HMAC = 23
PA_ENC_TIMESTAMP = 2
PA_TGS_REQ = 1
PA_XBOX_ACCOUNT_CREATION = 203
PA_XENON_SERVICE_REQUEST = 214  # KerbAddServiceRequestPreAuth
PA_XENON_SERVICE_ADDRESS = 215  # KerbVerifyXenonServiceAddressPreAuth
PA_COMPOUND_IDENTITY = 130  # KerbAddCompoundIdentityPreAuth: the machine's TGT
PA_ENCRYPTED_PASSPORT_TICKET = 218  # KerbAddEncryptedPassportTicketPreAuth
USAGE_PA_ENC_TIMESTAMP = 1
USAGE_TICKET = 2
USAGE_TGS_AUTHENTICATOR = 7
USAGE_AS_REP_ENC_PART = 8
USAGE_TGS_REP_ENC_PART = 8  # RFC 4757 uses 8 for both KDC reply parts
USAGE_SERVICE_REQUEST = 1201
USAGE_SERVICE_ADDRESS = 1202
USAGE_ACCOUNT_CREATION = 1203
USAGE_COMPOUND_IDENTITY = 1024  # bytes 00 04 00 00 in KerbComputeCompoundIdentityKey
USAGE_PASSPORT_TICKET = 1206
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


@dataclass
class TgsRequest:
    padata: list[tuple[int, bytes]]
    realm: str
    sname: list[str]
    nonce: int
    etypes: list[int]

    def pa(self, kind: int) -> bytes | None:
        for t, v in self.padata:
            if t == kind:
                return v
        return None


def parse_tgs_req(data: bytes) -> TgsRequest:
    message = der.decode(data)
    if message.cls != der.APPLICATION or message.tag != 12:
        raise der.DerError(f"not a TGS-REQ ([APP {message.tag}])")
    body = message.children[0]
    padata = []
    if body.child(3) is not None:
        for entry in body.child(3).children:
            padata.append((entry.child(1).int(), entry.child(2).value))
    req = body.child(4)
    return TgsRequest(
        padata=padata,
        realm=req.child(2).text() if req.child(2) is not None else "",
        sname=principal(req.child(3)),
        nonce=req.child(7).int() & 0xFFFFFFFF,
        etypes=[e.int() for e in req.child(8).children] if req.child(8) is not None else [],
    )


@dataclass
class TicketHolder:
    """What a ticket the KDC issued says: who holds it and the session key it carries."""
    session_key: bytes
    cname: list[str]
    crealm: str


def signed_nonce(nonce: int) -> int:
    return nonce if nonce < 0x80000000 else nonce - (1 << 32)


# The privileges each signed-in user holds (XPRIVILEGE_*, 0x80-0xFF), as XkerbVerifyTgsReply copies
# them into the service context's per-user privilege bitmap (one bit per privilege, least
# significant first): 0x80-0x9F from the shared dword at +0x58, 0xA0-0xFF from three dwords per
# user at +0x28. An account in good standing holds every one; with none, XAM answers every
# privilege check "no", so XamUserIsUnsafeProgrammingAllowed is false and the dashboard runs in
# family mode (dash 9232BBE0 sets EcoIsFamily) and hides what needs a privilege.
ALL_PRIVILEGES = 0xFFFFFFFF


def service_request_title(plain: bytes) -> int:
    """The title a service request (KerbAddServiceRequestPreAuth, 0x7E bytes, little-endian) signs
    in: +2 the title library versions, +0x0A its base version, +0x0E its title id."""
    if len(plain) < 0x12:
        raise ValueError(f"service request of {len(plain)} bytes")
    return struct.unpack_from("<I", plain, 0x0E)[0]


def service_address_block(site_ip: bytes, connection_id: bytes, title: int) -> bytes:
    """XKERB_PA_XENON_SERVICE_ADDRESS3 (0xB8 bytes, little-endian), as KerbVerifyXenonService-
    AddressPreAuth reads it: hr, per-user results (+4), per-user flags (+0x14), the address the
    service sees (+0x24), per-user privileges 0xA0-0xFF (+0x28, three dwords a user), privileges
    0x80-0x9F (+0x58), the 2-bit service results (+0x5C, 0 granted), four service addresses
    (+0x7C), the title the services were granted to (+0x98), four {u8 service, u32 title}
    exceptions to it (+0x9C), and an 8-byte identifier (+0xB0) the console keeps. Every user and
    every service is granted, every user holds every privilege, and no per-service address is
    given.

    The title is what XNetLogonGetTitleID answers with. XAM asks for no token on a member's
    behalf until it equals the running title's id (TokenRequest::GetTitleSignInStatus, retail
    816C0140) and waits otherwise. Naming it is necessary but not enough: with it, walk run
    51045179678 still asked for no token and My Pins still waited."""
    block = bytearray(0xB8)
    struct.pack_into("<I", block, 0x98, title)
    struct.pack_into("<4I", block, 0x14, *([USER_FLAGS] * 4))
    block[0x24:0x28] = site_ip
    struct.pack_into("<12I", block, 0x28, *([ALL_PRIVILEGES] * 12))
    struct.pack_into("<I", block, 0x58, ALL_PRIVILEGES)
    block[0xB0:0xB8] = connection_id
    assert len(block) == 0xB8
    return bytes(block)


def nonce_key(client_key: bytes, nonce: int) -> bytes:
    """KerbComputeKdcRequestNonceHmacKey: the RFC 4757 HMAC-MD5 checksum of the nonce."""
    sign = hmac.new(client_key, b"signaturekey\0", hashlib.md5).digest()
    digest = hashlib.md5(struct.pack("<I", USAGE_NONCE_CHECKSUM) + struct.pack("<I", nonce)).digest()
    return hmac.new(sign, digest, hashlib.md5).digest()


def compound_identity_key(client_key: bytes, machine_session_key: bytes) -> bytes:
    """KerbComputeCompoundIdentityKey: the RFC 4757 HMAC-MD5 checksum of the machine TGT's
    session key (XKERB_TGT_CONTEXT +0xA8) under the user's key. XkerbBuildAsRequest uses it
    for a user who logs on beside a machine TGT, in place of the user's key: for the timestamp,
    the passport ticket and the AS-REP (it overwrites the context's key at +0x540)."""
    sign = hmac.new(client_key, b"signaturekey\0", hashlib.md5).digest()
    digest = hashlib.md5(struct.pack("<I", USAGE_COMPOUND_IDENTITY) + machine_session_key).digest()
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

    def open_ticket(self, ticket: der.Node) -> TicketHolder | None:
        """Decrypts a ticket this KDC issued ([APP 1]) and reads its holder and session key."""
        sealed = ticket.children[0].child(3).child(2).value
        plain = xcrypto.rc4_hmac_decrypt(self.service_key, USAGE_TICKET, sealed)
        if plain is None:
            return None
        part = der.decode(plain).children[0]
        key = part.child(1).child(1).value
        return TicketHolder(key, principal(part.child(3)), part.child(2).text())

    def tgs_reply(self, request: TgsRequest, holder: TicketHolder,
                  padata: list[tuple[int, bytes]] = ()) -> bytes:
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        end = now + dt.timedelta(hours=10)
        session_key = os.urandom(16)
        srealm = request.realm or holder.crealm
        ticket = self.ticket(srealm, request.sname, session_key, holder.cname, holder.crealm,
                             now, end)
        enc_part = app(26, seq(
            ctx(0, seq(ctx(0, integer(ETYPE_RC4_HMAC)), ctx(1, octets(session_key)))),
            ctx(1, seq(seq(ctx(0, integer(0)), ctx(1, kerberos_time(now))))),
            ctx(2, integer(signed_nonce(request.nonce))),
            ctx(4, der.bit_string(0x40A10000)),
            ctx(5, kerberos_time(now)),
            ctx(6, kerberos_time(now)),
            ctx(7, kerberos_time(end)),
            ctx(9, general_string(srealm)),
            ctx(10, principal_name(NT_SRV_INST, request.sname)),
        ))
        cipher = xcrypto.rc4_hmac_encrypt(holder.session_key, USAGE_TGS_REP_ENC_PART, enc_part,
                                          os.urandom(8))
        items = [ctx(0, integer(5)), ctx(1, integer(13))]
        if padata:
            items.append(ctx(2, seq(*[seq(ctx(1, integer(t)), ctx(2, octets(v))) for t, v in padata])))
        items += [
            ctx(3, general_string(holder.crealm)),
            ctx(4, principal_name(NT_PRINCIPAL, holder.cname)),
            ctx(5, ticket),
            ctx(6, encrypted_data(ETYPE_RC4_HMAC, cipher)),
        ]
        return app(13, seq(*items))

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
            ctx(2, integer(signed_nonce(request.nonce))),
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


def service_address_padata(tgt_session_key: bytes, nonce: int, block: bytes) -> bytes:
    cipher = xcrypto.rc4_hmac_encrypt(nonce_key(tgt_session_key, nonce), USAGE_SERVICE_ADDRESS,
                                      block, os.urandom(8))
    return encrypted_data(ETYPE_RC4_HMAC, cipher)
