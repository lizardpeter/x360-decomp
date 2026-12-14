"""Secure datagrams on a gateway association (XSP), after the key exchange.

Read from the original 2015 XAM (CXnIp::IpXmitXsp, IpDecrypt, IpRecvXsp, GetXspInfo) and checked
against the datagrams the hosted console sends:

  u32 SPI       the receiver's SPI in the low 24 bits; the top byte describes the packet
  body          plaintext, its first whole 16-byte blocks AES-CBC encrypted with the IV
                IpCalcIvAtSeq(IV base, seq); any remainder stays in the clear
  tail          u16 sequence (low 16 bits, little-endian), 10-byte HMAC-SHA1 of: the clear
                remainder followed by the sequence as two little-endian u16 (low, high), the
                SPI word and a zero word, cut to (clear + 11) & ~3 bytes; then the encrypted
                blocks

The console sends with the association's 0x88 HMAC key, 0x98 key and 0xA8 IV base and receives
with 0x58, 0x68 and 0x78 (retail IpRecvXsp 817551E0). The SPI's top byte holds, low nibble first:

  kind          0 a secure message; otherwise kind + port mode, where port mode
                ((low - 1) % 3) gives the ports as absent (1000/1000), one byte each (+1000) or
                two big-endian bytes each, and kind is 1 TCP, 4 UDP, 7 VDP
  pad           high nibble h: pad = (h >> 1) | ((h & 1) << 3). A secure message is followed
                by that many zero bytes to fill its last block; for TCP and UDP the header
                bytes at the end stand in for the padding: the last 16 - pad bytes of the
                body (1 to 16, all header bytes) are the clear remainder and everything before
                them is whole encrypted blocks

A secure message is u16 type (big-endian), u16 length including these 4 bytes (little-endian)
and the payload. A TCP body is the TCP options and data, then the ports, then sequence,
acknowledgement, data offset, flags and window as in a TCP header (no checksum or urgent
pointer).
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KIND_SECMSG = 0
KIND_TCP = 1
KIND_UDP = 4
KIND_VDP = 7
PORT_MODE_FULL = 2
TAIL = 12
MAC = 10
BLOCK = 16

SECMSG_DELETE = 0x0053
SECMSG_PULSE = 0x0153
SECMSG_XB_TO_SG_PULSE = 0x0253  # IpXmitSecMsgXbToSgPulse: the users' states, one way
SECMSG_CHANGE_USERS = 0x0553      # IpXmitSecMsgChangeUsers
SECMSG_CHANGE_USERS_ACK = 0x0653  # IpRecvSecMsg: 12 bytes, the request's 8-byte id


class XspError(Exception):
    pass


def iv_at(base: bytes, seq: int) -> bytes:
    """CXnIp::IpCalcIvAtSeq for a 16-byte block: each 8-byte half of the base, read as two
    little-endian words a and b, becomes (hi(b*seq) ^ lo(a*seq), lo(b*seq) ^ hi(a*seq))."""
    out = b""
    for half in (base[0:8], base[8:16]):
        a, b = struct.unpack("<II", half)
        p, q = a * seq, b * seq
        out += struct.pack("<II", ((q >> 32) ^ p) & 0xFFFFFFFF, (q ^ (p >> 32)) & 0xFFFFFFFF)
    return out


def pad_code(pad: int) -> int:
    return ((pad & 7) << 1) | (pad >> 3)


def pad_from_code(code: int) -> int:
    return (code >> 1) | ((code & 1) << 3)


def mac(key: bytes, clear: bytes, seq: int, spi_word: bytes, cipher: bytes) -> bytes:
    """The clear remainder and the tail as the sender fills it before signing (sequence low and
    high, SPI word, a zero word), cut to (clear + 11) & ~3 bytes, then the encrypted blocks."""
    signed = clear + struct.pack("<HH", seq & 0xFFFF, seq >> 16) + spi_word + bytes(4)
    message = signed[:(len(clear) + 0xB) & ~3] + cipher
    return hmac.new(key, message, hashlib.sha1).digest()[:MAC]


def aes(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    op = cipher.encryptor() if encrypt else cipher.decryptor()
    return op.update(data) + op.finalize()


@dataclass
class Packet:
    kind: int
    seq: int
    payload: bytes                 # secure message bytes, or TCP options + data
    source_port: int = 0
    dest_port: int = 0
    tcp_seq: int = 0
    tcp_ack: int = 0
    tcp_offset: int = 20           # header length in bytes, options included
    tcp_flags: int = 0
    tcp_window: int = 0


TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def open_datagram(datagram: bytes, hmac_key: bytes, key: bytes, iv_base: bytes,
                  seq_high: int = 0) -> Packet:
    if len(datagram) < 4 + TAIL:
        raise XspError("datagram too short")
    spi_word, body, tail = datagram[:4], datagram[4:-TAIL], datagram[-TAIL:]
    flags = spi_word[0]
    low, pad = flags & 0x0F, pad_from_code(flags >> 4)
    seq = (seq_high << 16) | struct.unpack_from("<H", tail)[0]
    # A secure message is padded to whole blocks; a TCP or UDP body leaves its last 16 - pad
    # bytes (all header bytes) in the clear, so that what precedes them is whole blocks.
    whole = len(body) if low == KIND_SECMSG else len(body) - (BLOCK - pad)
    if whole < 0 or whole % BLOCK:
        raise XspError("encrypted length is not whole blocks")
    cipher, clear = body[:whole], body[whole:]
    if not hmac.compare_digest(mac(hmac_key, clear, seq, spi_word, cipher), tail[2:]):
        raise XspError("HMAC does not verify")
    plain = aes(key, iv_at(iv_base, seq), cipher, encrypt=False) + clear
    if low == KIND_SECMSG:
        if clear or pad > len(plain) or any(plain[len(plain) - pad:]):
            raise XspError("secure message padding is wrong")
        return Packet(KIND_SECMSG, seq, plain[:len(plain) - pad])
    mode = (low - 1) % 3
    kind = low - mode
    if mode != PORT_MODE_FULL:
        raise XspError(f"port mode {mode} is not handled")
    if kind != KIND_TCP:
        raise XspError(f"packet kind {kind} is not handled")
    if len(plain) < 16:
        raise XspError("TCP packet too short")
    source, dest, tcp_seq, tcp_ack, offset, tcp_flags, window = struct.unpack(
        ">HHIIBBH", plain[-16:])
    return Packet(KIND_TCP, seq, plain[:-16], source, dest, tcp_seq, tcp_ack,
                  (offset >> 4) * 4, tcp_flags, window)


def seal(packet: Packet, spi: int, hmac_key: bytes, key: bytes, iv_base: bytes) -> bytes:
    if packet.kind == KIND_SECMSG:
        pad = -len(packet.payload) % BLOCK
        plain = packet.payload + bytes(pad)
        low = KIND_SECMSG
    elif packet.kind == KIND_TCP:
        plain = packet.payload + struct.pack(
            ">HHIIBBH", packet.source_port, packet.dest_port, packet.tcp_seq & 0xFFFFFFFF,
            packet.tcp_ack & 0xFFFFFFFF, (packet.tcp_offset // 4) << 4, packet.tcp_flags,
            packet.tcp_window)
        clear_length = (len(plain) - 1) % BLOCK + 1
        pad = BLOCK - clear_length
        low = KIND_TCP + PORT_MODE_FULL
    else:
        raise XspError(f"packet kind {packet.kind} is not handled")
    spi_word = bytes([(pad_code(pad) << 4) | low]) + (spi & 0xFFFFFF).to_bytes(3, "big")
    whole = len(plain) if packet.kind == KIND_SECMSG else len(plain) - (BLOCK - pad)
    cipher = aes(key, iv_at(iv_base, packet.seq), plain[:whole], encrypt=True)
    clear = plain[whole:]
    tag = mac(hmac_key, clear, packet.seq, spi_word, cipher)
    return spi_word + cipher + clear + struct.pack("<H", packet.seq & 0xFFFF) + tag


def secmsg(kind: int, payload: bytes = b"") -> bytes:
    return struct.pack(">H", kind) + struct.pack("<H", 4 + len(payload)) + payload


def secmsg(kind: int, payload: bytes) -> bytes:
    """CSecMsgHdr: the type big-endian, then the whole length (header included) little-endian."""
    return struct.pack(">H", kind) + struct.pack("<H", 4 + len(payload)) + payload


def parse_secmsg(data: bytes) -> tuple[int, bytes]:
    if len(data) < 4:
        raise XspError("secure message too short")
    kind = struct.unpack_from(">H", data)[0]
    length = struct.unpack_from("<H", data, 2)[0]
    if length < 4 or length > len(data):
        raise XspError("secure message length is wrong")
    return kind, data[4:length]
