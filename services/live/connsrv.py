"""The Connection Server: the persistent TCP link (gateway service port 26) XAM keeps for
presence and notifications (CXLiveCsConnection, 2015 reference names).

Every message starts with CsBaseMessageHeader, six little-endian u32s: a version (1), the
message type, the sequence number, the user-index flags, the whole message size and header
flags. Requests are types 100-105; the console's first is CsConnectMessage (100): a u16 user
count at +0x18 and each user's XUID (little-endian) from +0x1A. CXLiveCsConnection::
InternalReceive needs a reply larger than the header and the request's sequence number. Type 301
is the connect reply: exactly 0x1C bytes; receive state 3 (81AAA51C) takes the connect off the
queue and, when the u32 at +0x18 is not negative, marks the link connected (state 4). Type 300 is
the generic reply (receive state 2), which completes whatever request is queued; answering the
connect with it fails the logon with 0x80158203 (run 49150114110).
"""

from __future__ import annotations

import logging
import struct

LOG = logging.getLogger("live.connsrv")

PORT = 26
HEADER = struct.Struct("<6I")
VERSION = 1
CONNECT = 100
CONNECT_REPLY = 301


class CsError(Exception):
    pass


def split(data: bytes) -> tuple[list[tuple[tuple[int, ...], bytes]], int]:
    """Whole messages at the front of data, and how many bytes they take."""
    messages, at = [], 0
    while len(data) - at >= HEADER.size:
        header = HEADER.unpack_from(data, at)
        size = header[4]
        if size < HEADER.size:
            raise CsError(f"message size {size:#x} is smaller than its header")
        if len(data) - at < size:
            break
        messages.append((header, data[at + HEADER.size:at + size]))
        at += size
    return messages, at


def reply(kind: int, request: tuple[int, ...], body: bytes) -> bytes:
    _, _, seq, users, _, _ = request
    return HEADER.pack(VERSION, kind, seq, users, HEADER.size + len(body), 0) + body


def answer(header: tuple[int, ...], body: bytes) -> bytes | None:
    """The reply to one request, or None for a request this service does not implement (the
    console's own timeout then fails it)."""
    _, kind, seq, users, size, flags = header
    if kind == CONNECT:
        if len(body) < 2:
            raise CsError("connect message has no user count")
        count = struct.unpack_from("<H", body)[0]
        xuids = [struct.unpack_from("<Q", body, 2 + 8 * i)[0] for i in range(count)
                 if 2 + 8 * i + 8 <= len(body)]
        LOG.info("connect seq=%d users=%#x flags=%#x xuids=%s", seq, users, flags,
                 [f"{x:016X}" for x in xuids])
        return reply(CONNECT_REPLY, header, struct.pack("<i", 0))
    LOG.warning("message type %d (seq=%d, %d bytes) has no handler yet: %s", kind, seq, size,
                body.hex())
    return None
