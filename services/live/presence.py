"""The presence service's Alive (XON over HTTP through the gateway, service port 1).

After the Connection Server connects, CXLiveNotification::AliveContinue sends Alive through
XPresenceSendAlives (2015 reference names): POST /xpnfront/xpresence.srf, schema ordinal 2,
"Content-Type: xon/1". Both directions start with the old presence BASEMSGHDR: message type,
length of what follows the header, sequence number and the 20-byte SGADDR (gateway address,
SPI, console id, 4 reserved bytes). Values are little-endian and in schema order; a count field
precedes the array it sizes.

  request  header (type 0x401), the user's XUID, u16 gamertag length, the console's XNADDR
           (ina, inaOnline, port, 6-byte Ethernet address, 20 online bytes), XNKID, a 16-byte key,
           u32, u32, four u16, u32, u32, u32, u16, four bytes, two u64, then the gamertag (NUL
           included)
  response header, u32 result, u32 friends-list version, u16 friend count, u32 block-list
           version, u16 block count, the friends (XUID, u16 name length, status byte, name) and
           the blocked XUIDs

AliveContinue reads the result at native +0x20 and hands the rest to
CXLiveFriendsLegacy::ProcessAliveReply; it does not read the reply's header. A result of S_OK
goes straight to ProcessAliveReply (0x001512F0 and 0x001512F1 are special presence statuses).
The console takes the friends only when the list's version is not the one it has cached
(CXLiveFriendsLegacy::ProcessAliveReply). No one is blocked.

Friend calls use the same path with other message types: after the header, the member's XUID and
the other member's. They have no response fields.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass

import friends

LOG = logging.getLogger("live.presence")

PATH = b"/xpnfront/xpresence.srf"
SERVICE = 1
ALIVE = 0x401
HEADER = struct.Struct("<III20s")
GAMERTAG_LENGTH_AT = HEADER.size + 8
GAMERTAG_AT = 152


class PresenceError(Exception):
    pass


@dataclass
class Alive:
    kind: int
    seq: int
    sgaddr: bytes
    xuid: int
    gamertag: str
    ina: bytes


def parse_alive(body: bytes) -> Alive:
    if len(body) < GAMERTAG_AT:
        raise PresenceError(f"presence request of {len(body)} bytes is too short")
    kind, length, seq, sgaddr = HEADER.unpack_from(body)
    if length != len(body) - HEADER.size:
        raise PresenceError(f"header length {length} does not match the body ({len(body)})")
    if kind != ALIVE:
        raise PresenceError(f"presence message type {kind:#x} has no handler yet")
    xuid = struct.unpack_from("<Q", body, HEADER.size)[0]
    count = struct.unpack_from("<H", body, GAMERTAG_LENGTH_AT)[0]
    name = body[GAMERTAG_AT:GAMERTAG_AT + count]
    if len(name) != count or GAMERTAG_AT + count != len(body):
        raise PresenceError("gamertag length does not match the body")
    return Alive(kind, seq, sgaddr, xuid, name.rstrip(b"\0").decode("ascii", "replace"),
                 body[GAMERTAG_LENGTH_AT + 2:GAMERTAG_LENGTH_AT + 6])


def alive_response(alive: Alive, state=None) -> bytes:
    version, held = friends.listed(alive.xuid, state)
    rest = struct.pack("<iIHIH", 0, version, len(held), 0, 0)
    for xuid, gamertag, status in held:
        name = gamertag.encode("ascii") + b"\0"
        rest += struct.pack("<QHB", xuid, len(name), status) + name
    # The reply's header type is not read by the console (see the module notes); it carries the
    # request's type and sequence number back.
    return HEADER.pack(alive.kind, len(rest), alive.seq, alive.sgaddr) + rest


# The member's messages, asked for when the Guide's Community page opens (17559 81829FA0, schema
# ordinal 0xB02, called at 818D20D4). After the header:
#   request   the member's XUID, the message type wanted (1), the most to return (0x32), the first
#   response  u32 result, u32 count, then per message its sender's XUID, two u32 (id and flags),
#             a u64 time, a u32 and the 16-byte sender gamertag (44 bytes)
LIST_MESSAGES = 0x41F
LIST_MESSAGES_REQUEST = struct.Struct("<QIII")


def message_list(body: bytes) -> bytes:
    if len(body) != HEADER.size + LIST_MESSAGES_REQUEST.size:
        raise PresenceError(f"message list request of {len(body)} bytes")
    kind, length, seq, sgaddr = HEADER.unpack_from(body)
    if kind != LIST_MESSAGES or length != LIST_MESSAGES_REQUEST.size:
        raise PresenceError(f"message list request with type {kind:#x} and length {length}")
    xuid, wanted, limit, first = LIST_MESSAGES_REQUEST.unpack_from(body, HEADER.size)
    LOG.info("messages of %016X (type %d, %d from %d): none", xuid, wanted, limit, first)
    rest = struct.pack("<II", 0, 0)
    return HEADER.pack(kind, len(rest), seq, sgaddr) + rest


# The friends of a friend, for the Friends tile of their page (schema ordinal 0x208): the member's XUID
# and the friend's -> u32 result, u64 the friend's XUID, u32, u32 count and as many friends. Nobody of
# the service's own members has any but the member who asks.
FRIENDS_OF = 0x42D


def friends_of(body: bytes) -> bytes:
    if len(body) != HEADER.size + 16:
        raise PresenceError(f"friends-of request of {len(body)} bytes")
    kind, _, seq, sgaddr = HEADER.unpack_from(body)
    _, friend = struct.unpack_from("<QQ", body, HEADER.size)
    LOG.info("friends of %016X: none", friend)
    rest = struct.pack("<iQII", 0, friend, 0, 0)
    return HEADER.pack(kind, len(rest), seq, sgaddr) + rest


# Friend messages (2015 XOnlinepFriendsRemove, ...AcceptRequest, ...RejectRequest;
# XFriendsRequestWorker_Setup), and what each makes of the other member. The service's own members
# accept a request at once.
REMOVE_FRIEND, ACCEPT_FRIEND, REJECT_FRIEND, REQUEST_FRIEND = 0x3ED, 0x3EE, 0x3EF, 0x416
FRIEND_MESSAGES = {REMOVE_FRIEND: None, ACCEPT_FRIEND: friends.FRIEND, REJECT_FRIEND: None,
                   REQUEST_FRIEND: friends.FRIEND}


def friend_message(body: bytes, state=None) -> tuple[int, int, int]:
    """Apply one friend message; (type, the member, the other member)."""
    if len(body) < HEADER.size + 16:
        raise PresenceError(f"friend message of {len(body)} bytes")
    kind = HEADER.unpack_from(body)[0]
    owner, other = struct.unpack_from("<QQ", body, HEADER.size)
    if not friends.change(owner, other, FRIEND_MESSAGES[kind], state):
        raise PresenceError(f"friend message {kind:#x} for {other:016X}, whom the service does not know")
    return kind, owner, other


# XUserFindUser (schema ordinal 0xA02): after the header the member's XUID, the XUID wanted or 0,
# and a 16-byte gamertag. The response is 32 bytes the caller does not read, the XUID and gamertag.
FIND_USER = 0x423


def find_user(body: bytes, state=None) -> bytes:
    if len(body) != HEADER.size + 32:
        raise PresenceError(f"find user request of {len(body)} bytes")
    _, xuid, name = struct.unpack_from("<QQ16s", body, HEADER.size)
    if xuid:
        known = friends.member(xuid, state)
        found = (xuid, known["gamertag"]) if known else None
    else:
        found = friends.find(name.split(b"\0")[0].decode("ascii", "replace"), state)
    if found is None:
        raise PresenceError(f"no member {xuid:016X} {name!r}")
    LOG.info("find user %016X %r: %016X %s", xuid, name, *found)
    return body[:HEADER.size] + struct.pack("<Q16s", found[0], found[1].encode("ascii"))


def http_response(status: str, body: bytes) -> bytes:
    return (f"HTTP/1.0 {status}\r\nContent-Type: xon/{SERVICE}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body
