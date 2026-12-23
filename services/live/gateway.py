"""The security gateway's side of the Xbox Live key exchange (UDP 3074).

The console opens its gateway security association with a console-to-gateway key exchange
(XNet IpXmitKeyExXbToSg) and accepts the gateway's answer in IpRecvKeyExSgToXb. Both are read
here from the original 2015 XAM; the layouts are:

  datagram   u32 SPI, 0 for a key exchange
  header     u16 type (big-endian; 0x0258 console to gateway, 0x0358 gateway to console),
             u16 header length (little-endian), u16 0, u16 flags (big-endian), u32 the
             console's SPI, then
               console: u64 console nonce, u32 user slots (0x18 bytes)
               gateway: u32 gateway SPI, u64 console nonce, u64 gateway nonce, 0x20 bytes
                        encrypted with the console's receive key (0x40 bytes)
  entries    u16 type (big-endian), u16 length including these 4 bytes (little-endian):
             0x8058 Diffie-Hellman public value (0x60 bytes, little-endian)
             0x8258 AP-REQ for sg/S0 (console) / 0x8358 AP-REP (gateway, last entry)
             0x8658 random padding (console)

The console's AP-REQ authenticator carries a checksum of type -131: HMAC-SHA1 under the ticket's
session key of the header and the Diffie-Hellman entry. The gateway answers with an AP-REP whose
subkey (type -131) is the same HMAC over its own header and Diffie-Hellman entry
(XkerbVerifyApReply, XeCryptHmacShaVerify), echoing the authenticator's ctime and cusec.

Both sides then derive 100 bytes of key material (CXnIp::SecRegSetKey): five HMAC-SHA1 blocks
under the session key, block i over the Diffie-Hellman shared secret with its first byte
increased by i, followed by the console and gateway nonces. With AES keys (header flag 0x0400),
the console stores them, in order, at CSecReg 0x88 (HMAC), 0x98 (key), 0x58 (HMAC), 0x68 (key),
0xA8 and 0x78 (16 bytes each). The encrypted 0x20 header bytes are AES-CBC under the 0x68 key,
IV the two nonces.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import logging
import os
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import der
import kerberos
import messages
import xcrypto
import xsp

LOG = logging.getLogger("live.gateway")

KEYEX_XB_TO_SG = 0x0258
KEYEX_SG_TO_XB = 0x0358
ENTRY_DH = 0x8058
ENTRY_AP_REQ = 0x8258
ENTRY_AP_REP = 0x8358
CHECKSUM_HMAC_SHA = -131
FLAG_AES_KEYS = 0x0400  # IpRecvKeyExSgToXb: 16-byte keys, secreg flag 0x200 cleared
USAGE_AP_REQ_AUTHENTICATOR = 11
USAGE_AP_REP_ENC_PART = 12

# The kernel's default group: the 768-bit Oakley group 1 prime of RFC 2409, generator 2.
OAKLEY_GROUP_1 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A0879"
    "8E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620"
    "FFFFFFFFFFFFFFFF", 16)
DH_BYTES = 0x60


class KeyExchangeError(Exception):
    pass


@dataclass
class ConsoleKeyExchange:
    header: bytes
    console_spi: bytes
    console_nonce: bytes
    dh_public: bytes
    ap_req: bytes
    signed: bytes  # header and Diffie-Hellman entry, which the authenticator checksum covers


def entries(data: bytes, start: int):
    offset = start
    while offset + 4 <= len(data):
        kind = struct.unpack_from(">H", data, offset)[0]
        length = struct.unpack_from("<H", data, offset + 2)[0]
        if length < 4 or offset + length > len(data):
            raise KeyExchangeError(f"entry {kind:04X} at {offset:#x} has length {length:#x}")
        yield offset, kind, data[offset + 4:offset + length]
        offset += length


def parse_console(payload: bytes) -> ConsoleKeyExchange:
    if len(payload) < 0x18 or struct.unpack_from(">H", payload, 0)[0] != KEYEX_XB_TO_SG:
        raise KeyExchangeError("not a console-to-gateway key exchange")
    header_length = struct.unpack_from("<H", payload, 2)[0]
    if header_length != 0x18:
        raise KeyExchangeError(f"header length {header_length:#x}")
    found = {}
    signed_end = None
    for offset, kind, value in entries(payload, header_length):
        found.setdefault(kind, value)
        if kind == ENTRY_DH:
            signed_end = offset + 4 + len(value)
    if ENTRY_DH not in found or ENTRY_AP_REQ not in found or len(found[ENTRY_DH]) != DH_BYTES:
        raise KeyExchangeError(f"entries {sorted(found)}")
    return ConsoleKeyExchange(
        header=payload[:header_length],
        console_spi=payload[8:12],
        console_nonce=payload[12:20],
        dh_public=found[ENTRY_DH],
        ap_req=found[ENTRY_AP_REQ],
        signed=payload[:signed_end],
    )


def key_material(session_key: bytes, shared: bytes, console_nonce: bytes,
                 gateway_nonce: bytes) -> bytes:
    blocks = []
    for i in range(5):
        secret = bytes([(shared[0] + i) & 0xFF]) + shared[1:]
        blocks.append(hmac.new(session_key, secret + console_nonce + gateway_nonce,
                               hashlib.sha1).digest())
    return b"".join(blocks)


@dataclass
class GatewayKeys:
    """The association's keys, by the CSecReg field SecRegSetKey puts them in (AES layout).

    The console sends under 0x88 (HMAC), 0x98 (key) and 0xA8 (IV base) and checks what the
    gateway sends under 0x58, 0x68 and 0x78 (IpXmitXsp, retail IpRecvXsp 817551E0); the key
    exchange's encrypted header bytes are under the 0x68 key too."""
    hmac_88: bytes
    key_98: bytes
    hmac_58: bytes
    key_68: bytes
    iv_a8: bytes
    iv_78: bytes

    @classmethod
    def from_material(cls, material: bytes) -> "GatewayKeys":
        return cls(material[0:16], material[16:32], material[32:48], material[48:64],
                   material[64:80], material[80:96])


def aes_cbc(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    op = cipher.encryptor() if encrypt else cipher.decryptor()
    return op.update(data) + op.finalize()


def dh_bytes(value: int) -> bytes:
    return value.to_bytes(DH_BYTES, "little")


@dataclass
class Association:
    console_spi: bytes
    gateway_spi: int
    keys: GatewayKeys
    session_key: bytes
    holder: kerberos.TicketHolder
    send_seq: int = 0
    connections: dict = field(default_factory=dict)
    users: list = field(default_factory=list)  # principals the console added (0x0553)
    xuids: list = field(default_factory=list)  # the online users, from the console's pulses
    told: dict = field(default_factory=dict)   # the last values sent about each of them

    def seal(self, packet: xsp.Packet) -> bytes:
        self.send_seq += 1
        packet.seq = self.send_seq
        # IpRecvXsp checks what the gateway sends with the 0x58 HMAC key and decrypts it with
        # the 0x68 key and the 0x78 IV base; the console's own datagrams use 0x88/0x98/0xA8.
        return xsp.seal(packet, int.from_bytes(self.console_spi, "big"), self.keys.hmac_58,
                        self.keys.key_68, self.keys.iv_78)


@dataclass
class Stream:
    """A service's answer on a connection that stays open: the bytes to send back and how many
    received bytes they answer."""
    data: bytes
    consumed: int


class TcpConnection:
    """The gateway's end of a TCP connection the console opens through the association to a
    service port. It acknowledges everything in order and hands each complete request to the
    service; there is no retransmission (the console retransmits, and a repeated segment is
    acknowledged again)."""
    MSS = 1264
    WINDOW = 0x4000

    def __init__(self, association: Association, console_port: int, service_port: int,
                 console_isn: int, service):
        self.association = association
        self.console_port = console_port
        self.service_port = service_port
        self.isn = int.from_bytes(os.urandom(4), "big")
        self.send_next = (self.isn + 1) & 0xFFFFFFFF
        self.receive_next = (console_isn + 1) & 0xFFFFFFFF
        self.service = service
        self.received = b""
        self.closed = False

    def segment(self, flags: int, data: bytes = b"", seq: int | None = None,
                options: bytes = b"") -> bytes:
        return self.association.seal(xsp.Packet(
            xsp.KIND_TCP, 0, options + data, self.service_port, self.console_port,
            self.send_next if seq is None else seq, self.receive_next, 20 + len(options), flags,
            self.WINDOW))

    def syn_ack(self) -> bytes:
        return self.segment(xsp.TCP_SYN | xsp.TCP_ACK, seq=self.isn,
                            options=struct.pack(">BBH", 2, 4, self.MSS))

    def receive(self, packet: xsp.Packet) -> list[bytes]:
        if packet.tcp_flags & xsp.TCP_RST:
            LOG.info("tcp %d->%d reset by the console", self.console_port, self.service_port)
            self.closed = True
            return []
        if packet.tcp_flags & xsp.TCP_SYN:
            return [self.syn_ack()]
        data = packet.payload[packet.tcp_offset - 20:]
        out = []
        if packet.tcp_seq != self.receive_next:
            return [self.segment(xsp.TCP_ACK)] if data or packet.tcp_flags & xsp.TCP_FIN else []
        if data:
            self.receive_next = (self.receive_next + len(data)) & 0xFFFFFFFF
            self.received += data
            response = self.service(self, self.received)
            if isinstance(response, Stream):
                # A persistent service: send what it answered and keep the connection open.
                self.received = self.received[response.consumed:]
                if response.data:
                    out += self.send(response.data)
                else:
                    out.append(self.segment(xsp.TCP_ACK))
            elif response is None:
                out.append(self.segment(xsp.TCP_ACK))
            else:
                # HTTP/1.0: the answer ends the connection.
                self.received = b""
                out += self.send(response)
                out.append(self.segment(xsp.TCP_FIN | xsp.TCP_ACK))
                self.send_next = (self.send_next + 1) & 0xFFFFFFFF
                self.closed = True
        if packet.tcp_flags & xsp.TCP_FIN:
            self.receive_next = (self.receive_next + 1) & 0xFFFFFFFF
            if not self.closed:
                out.append(self.segment(xsp.TCP_FIN | xsp.TCP_ACK))
                self.send_next = (self.send_next + 1) & 0xFFFFFFFF
                self.closed = True
            else:
                out.append(self.segment(xsp.TCP_ACK))
        return out

    def send(self, data: bytes) -> list[bytes]:
        out = []
        for start in range(0, len(data), self.MSS):
            chunk = data[start:start + self.MSS]
            out.append(self.segment(xsp.TCP_PSH | xsp.TCP_ACK, chunk))
            self.send_next = (self.send_next + len(chunk)) & 0xFFFFFFFF
        return out


class Gateway:
    def __init__(self, kdc: kerberos.Kdc, console_address: bytes, console_port: int = 3074,
                 service=None):
        self.service = service
        self.kdc = kdc
        self.console_address = console_address
        self.console_port = console_port
        self.associations: dict[int, Association] = {}

    def open_ap_req(self, ap_req: bytes):
        node = der.decode(ap_req)
        if node.cls != der.APPLICATION or node.tag != 14:
            raise KeyExchangeError("entry 0x8258 is not an AP-REQ")
        body = node.children[0]
        holder = self.kdc.open_ticket(body.child(3))
        if holder is None:
            raise KeyExchangeError("the AP-REQ ticket was not issued by this KDC")
        sealed = body.child(4).child(2).value
        plain = xcrypto.rc4_hmac_decrypt(holder.session_key, USAGE_AP_REQ_AUTHENTICATOR, sealed)
        if plain is None:
            raise KeyExchangeError("the authenticator does not decrypt with the session key")
        authenticator = der.decode(plain).children[0]
        return holder, authenticator

    def ap_rep(self, session_key: bytes, ctime: der.Node, cusec: der.Node, digest: bytes) -> bytes:
        enc_part = der.app(27, der.seq(
            der.ctx(0, der.generalized_time(ctime.text())),
            der.ctx(1, der.integer(cusec.int())),
            der.ctx(2, der.seq(der.ctx(0, der.integer(CHECKSUM_HMAC_SHA)),
                               der.ctx(1, der.octets(digest)))),
        ))
        cipher = xcrypto.rc4_hmac_encrypt(session_key, USAGE_AP_REP_ENC_PART, enc_part,
                                          os.urandom(8))
        return der.app(15, der.seq(
            der.ctx(0, der.integer(5)),
            der.ctx(1, der.integer(15)),
            der.ctx(2, kerberos.encrypted_data(kerberos.ETYPE_RC4_HMAC, cipher)),
        ))

    def answer(self, payload: bytes, private: int | None = None,
               gateway_nonce: bytes | None = None) -> bytes:
        request = parse_console(payload)
        holder, authenticator = self.open_ap_req(request.ap_req)
        session_key = holder.session_key
        checksum = authenticator.child(3)
        expected = hmac.new(session_key, request.signed, hashlib.sha1).digest()
        if checksum is None or checksum.child(0).int() != CHECKSUM_HMAC_SHA:
            raise KeyExchangeError("the authenticator has no HMAC-SHA checksum")
        if checksum.child(1).value != expected:
            raise KeyExchangeError("the authenticator checksum does not match the key exchange")
        LOG.info("key exchange from %s@%s spi=%s", holder.cname, holder.crealm,
                 request.console_spi.hex())

        console_public = int.from_bytes(request.dh_public, "little")
        if not 1 < console_public < OAKLEY_GROUP_1 - 1:
            raise KeyExchangeError("the console's Diffie-Hellman value is unusable")
        private = private if private is not None else int.from_bytes(os.urandom(DH_BYTES), "big")
        public = pow(2, private, OAKLEY_GROUP_1)
        shared = dh_bytes(pow(console_public, private, OAKLEY_GROUP_1))
        gateway_nonce = gateway_nonce or os.urandom(8)
        keys = GatewayKeys.from_material(
            key_material(session_key, shared, request.console_nonce, gateway_nonce))

        gateway_spi = int.from_bytes(os.urandom(3), "big") | 1  # low 24 bits, top byte 0
        hidden = bytearray(0x20)
        hidden[0x14:0x18] = self.console_address  # the console's address as the gateway sees it
        hidden[0x18:0x1A] = struct.pack(">H", self.console_port)
        struct.pack_into("<HH", hidden, 0x1A, 20, 60)  # gateway timers (x5 by the console)
        header = (struct.pack(">H", KEYEX_SG_TO_XB) + struct.pack("<H", 0x40) +
                  struct.pack(">HH", 0, FLAG_AES_KEYS) + request.console_spi +
                  struct.pack(">I", gateway_spi) + request.console_nonce + gateway_nonce +
                  aes_cbc(keys.key_68, request.console_nonce + gateway_nonce,
                          bytes(hidden), encrypt=True))
        assert len(header) == 0x40
        dh_entry = struct.pack(">H", ENTRY_DH) + struct.pack("<H", 4 + DH_BYTES) + dh_bytes(public)
        digest = hmac.new(session_key, header + dh_entry, hashlib.sha1).digest()
        ap_rep = self.ap_rep(session_key, authenticator.child(5), authenticator.child(4), digest)
        ap_entry = struct.pack(">H", ENTRY_AP_REP) + struct.pack("<H", 4 + len(ap_rep)) + ap_rep
        self.associations[gateway_spi] = Association(request.console_spi, gateway_spi, keys,
                                                     session_key, holder)
        # The keys are this test service's own, made for one association; logging them lets
        # the secure packets the console sends next be read back from the capture.
        LOG.info("key exchange answered: gateway spi=%06X keys %s", gateway_spi,
                 " ".join(f"{name}={value.hex()}" for name, value in vars(keys).items()))
        return header + dh_entry + ap_entry

    def change_users(self, association: Association, payload: bytes) -> list[bytes]:
        """IpXmitSecMsgChangeUsers: a u32, the request's 8-byte id (two little-endian words) and
        an AP-REQ for the gateway's service ticket of the user who signs in. The console keeps
        resending (each with a new id) until a 0x0653 carries one of its ids back; IpRecvSecMsg
        then moves the association from state 8 to 7."""
        if len(payload) < 16:
            LOG.warning("gateway: change-users message too short: %s", payload.hex())
            return []
        ident, ap_req = payload[4:12], payload[12:]
        try:
            _, length = der.decode_prefix(ap_req)
            holder, _ = self.open_ap_req(ap_req[:length])
        except (KeyExchangeError, der.DerError) as error:
            LOG.warning("gateway: change-users AP-REQ refused (%s)", error)
            return []
        name = holder.cname[0] if holder.cname else ""
        if name and name not in association.users:
            association.users.append(name)
        LOG.info("gateway: association %06X users now include %s@%s (request %s)",
                 association.gateway_spi, holder.cname, holder.crealm, ident.hex())
        return [association.seal(xsp.Packet(
            xsp.KIND_SECMSG, 0, xsp.secmsg(xsp.SECMSG_CHANGE_USERS_ACK, ident)))]

    # The console ends an association it has heard nothing on for its timeout (SecRegProbe,
    # 2015 reference 8187D2C0: SecRegSetTerm with reason 6 once the time since the last packet
    # from the gateway passes the association's timeout), and does not pulse it itself once it
    # is up. The key exchange gives it the timers (20, 60), which it scales by 5 ticks of about
    # 0.1 s: a 10 s pulse interval and a 30 s timeout (run 49196088727 deleted the member's
    # association 28.5 s after the gateway's last packet). The gateway pulses every association
    # at that interval with a header-only 0x0153, which IpRecvSecMsg takes.
    PULSE_INTERVAL = 10.0

    def keepalives(self) -> list[bytes]:
        """A sealed 0x0153 pulse for every open association, and its users' values."""
        out = []
        for association in self.associations.values():
            out.append(association.seal(
                xsp.Packet(xsp.KIND_SECMSG, 0, xsp.secmsg(xsp.SECMSG_PULSE, b""))))
            out += self.user_values(association)
        return out

    def user_values(self, association: Association, always: bool = True) -> list[bytes]:
        """A 0x0953 with the numbered values of the association's users: a u32, the number of the
        console's pulse it answers (0, none) and each user's values. The console takes only values
        with a higher count than its own, so a lost datagram is made up for by the next."""
        values = {xuid: messages.notice(xuid) for xuid in association.xuids}
        if not values or (not always and values == association.told):
            return []
        if values != association.told:
            LOG.info("gateway: association %06X values %s", association.gateway_spi,
                     {f"{x:016X}": v[8:].hex() for x, v in values.items()})
        association.told = values
        return [association.seal(xsp.Packet(xsp.KIND_SECMSG, 0, xsp.secmsg(
            xsp.SECMSG_USER_VALUES, bytes(4) + b"".join(values.values()))))]

    def news(self) -> list[bytes]:
        """The values that changed since a console was last told."""
        return [datagram for association in self.associations.values()
                for datagram in self.user_values(association, always=False)]

    def secure(self, datagram: bytes) -> list[bytes]:
        """A datagram on an open association: a secure message or a TCP segment."""
        spi = int.from_bytes(datagram[1:4], "big")
        association = self.associations.get(spi)
        if association is None:
            LOG.warning("gateway: datagram for unknown association %06X: %s", spi, datagram.hex())
            return []
        keys = association.keys
        try:
            packet = xsp.open_datagram(datagram, keys.hmac_88, keys.key_98, keys.iv_a8)
        except xsp.XspError as error:
            LOG.warning("gateway: association %06X datagram refused (%s): %s", spi, error,
                        datagram.hex())
            return []
        if packet.kind == xsp.KIND_SECMSG:
            kind, payload = xsp.parse_secmsg(packet.payload)
            LOG.info("gateway: association %06X secure message %04X %s", spi, kind, payload.hex())
            if kind == xsp.SECMSG_DELETE:
                LOG.info("gateway: the console deleted association %06X", spi)
                del self.associations[spi]
            elif kind == xsp.SECMSG_CHANGE_USERS:
                return self.change_users(association, payload)
            elif kind == xsp.SECMSG_XB_TO_SG_PULSE:
                # The console reports its users' states to the gateway; it waits for no answer
                # (the gateway's own messages, such as 0x0953, are unsolicited).
                LOG.info("gateway: association %06X presence pulse %s", spi, payload.hex())
                # A u32, a byte of flags (1 the user came, 4 a full report, 8 and 0x40 more), the XUID.
                if len(payload) >= 13:
                    xuid = struct.unpack_from("<Q", payload, 5)[0]
                    if xuid >> 48 == 9 and xuid not in association.xuids:
                        association.xuids.append(xuid)
                        return self.user_values(association)
            elif kind != xsp.SECMSG_PULSE:
                LOG.warning("gateway: secure message %04X has no handler yet", kind)
            return []
        key = (packet.source_port, packet.dest_port)
        LOG.info("gateway: tcp %d->%d flags %02X seq %08X ack %08X %d bytes", packet.source_port,
                 packet.dest_port, packet.tcp_flags, packet.tcp_seq, packet.tcp_ack,
                 len(packet.payload) - (packet.tcp_offset - 20))
        connection = association.connections.get(key)
        if packet.tcp_flags & xsp.TCP_SYN and (connection is None or connection.closed):
            connection = TcpConnection(association, packet.source_port, packet.dest_port,
                                       packet.tcp_seq, self.service)
            association.connections[key] = connection
        if connection is None:
            LOG.warning("gateway: tcp segment for no connection")
            return []
        return connection.receive(packet)
