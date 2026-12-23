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

InternalReceive (2015 81AA9AD0) pairs each request with one reply type: 101 with 302, 103 (unsubscribe)
with 304 and 105 with 306, all like the connect reply; 102 (subscribe) with 303 and 104 (query) with
305, which after the status carry a u32 count and that many data objects.

  subscribe       u32 count at +0x18, then per object: u16 size, u16 data type, u32 subtype, u64 the
                  XUID it is about (CsDataObjectSpecifier). The size is the most it may take.
  data object     the same 16 bytes, with its own size (header included), then u32 (unread) and the
                  data, in the Connection Server's own schemas (17559 81A903E8)
  basic presence  type 0x3E9, schema ordinal 1: the 16-byte gamertag, u32 title id, u32 time in
                  seconds from 2003 (81AC6628), the 8-byte session id, u32 state (818D3E04 reads the
                  title from the record's +0x18 and the state from +0x28). The XUID in the record is
                  marked as not sent (81CBF714); it is copied from the object.
  rich presence   type 0x3EB, schema ordinal 5: u16 count, that many u16 characters. The reader takes
                  count / 2 of them (81AC67F0), so the text is followed by as many zeros.
"""

from __future__ import annotations

import logging
import struct
import time

import friends

LOG = logging.getLogger("live.connsrv")

PORT = 26
HEADER = struct.Struct("<6I")
VERSION = 1
CONNECT = 100
CONNECT_REPLY = 301
SUBSCRIBE, SUBSCRIBE_REPLY = 102, 303
SIMPLE_REPLIES = {101: 302, 103: 304, 105: 306}
OBJECT = struct.Struct("<HHIQ")
BASIC_PRESENCE, RICH_PRESENCE = 0x3E9, 0x3EB
EPOCH = 1041379200      # 2003-01-01 00:00 UTC
MAX_TEXT = 63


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


def presence_data(kind: int, member: dict) -> bytes:
    if kind == BASIC_PRESENCE:
        seen = int(time.time()) if member["state"] else member["seen"]
        return struct.pack("<16sII8sI", member["gamertag"].encode("ascii"),
                           int(member["title"], 16), max(seen - EPOCH, 0), bytes(8), member["state"])
    text = member["activity"][:MAX_TEXT].encode("utf-16-le")
    return struct.pack("<H", len(text)) + text + bytes(len(text))


def subscribe(header: tuple[int, ...], body: bytes) -> bytes:
    if len(body) < 4:
        raise CsError("subscribe message has no object count")
    count = struct.unpack_from("<I", body)[0]
    if len(body) < 4 + count * OBJECT.size:
        raise CsError(f"subscribe message for {count} objects is {len(body)} bytes")
    out = b""
    answered = 0
    for i in range(count):
        size, kind, subtype, xuid = OBJECT.unpack_from(body, 4 + i * OBJECT.size)
        member = friends.member(xuid)
        if kind not in (BASIC_PRESENCE, RICH_PRESENCE) or member is None:
            LOG.warning("subscribe: nothing for type %#x subtype %#x of %016X", kind, subtype, xuid)
            continue
        data = presence_data(kind, member)
        if OBJECT.size + 4 + len(data) > size:
            raise CsError(f"type {kind:#x} takes {len(data)} bytes, more than {size - 20}")
        out += OBJECT.pack(OBJECT.size + 4 + len(data), kind, subtype, xuid) + bytes(4) + data
        answered += 1
    LOG.info("subscribe seq=%d: %d objects, %d answered", header[2], count, answered)
    return reply(SUBSCRIBE_REPLY, header, struct.pack("<iI", 0, answered) + out)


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
    if kind == SUBSCRIBE:
        return subscribe(header, body)
    if kind in SIMPLE_REPLIES:
        LOG.info("message type %d (seq=%d): accepted", kind, seq)
        return reply(SIMPLE_REPLIES[kind], header, struct.pack("<i", 0))
    LOG.warning("message type %d (seq=%d, %d bytes) has no handler yet: %s", kind, seq, size,
                body.hex())
    return None
