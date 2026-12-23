"""Members' messages: text messages, game invites and party invites (the Guide's Messages page).

XON over HTTP through the gateway, POST /xpnfront/xmessaging.srf, "Content-Type: xon/12". Every request
and response starts with presence.py's header (type, length, sequence number, SGADDR); a response goes
on with a u32 result. Values are little-endian. Type, schema ordinal and 17559 caller:

  0x1B  0x513  81A4ECF0  {u64 xuid} -> u16 count, a summary and a 20-character subject each
  0x1C  0x514  81A4F2D0  {u64 xuid, u32 id} -> one summary with its subject
  0x0F  0x503  81A4EF10  {u64 xuid, u32 id, u32 flags to set, u32 flags to clear} -> a summary, u16
                         property count, u16 size, {u16 property, u16 offset} each, the data
  0x15  0x504  81A4F980  the same request -> nothing more
  0x10  0x505  81A4E988  {u64 xuid, u32 id, u32 block the sender} -> nothing more; deletes the message
  0x11  0x50A  81A5F4A0  {u64 sender, u64 context, u32 flags, u32 title, u16 minutes it stays, u16 size,
                         u16 recipients, u8 type, 15-byte gamertag, u64 each recipient, u16 properties,
                         u16 size, ...as above} -> u16 count, {u64 xuid, u32 result} each

  summary  u64 sender, u64 context, u32 time (seconds from 2003, 818E20D8), u32 id, u32 flags, u32 title,
           u16 minutes it stays, u16 details size, u8 type, 15-byte sender

How a console hears of a message (818E3DA8): the gateway keeps 16 numbered u32 per user on the console
(secure message 0x0953, IpRecvSecMsg 81754D44; notice below). The u32 at 3 counts the messages that came
and is followed by the ids of the last three; 11 does the same for those that went away. A count that
grew by one to three makes the console fetch those messages, a larger step all of them. Each new message
of a kind the dashboard knows (8 text, 10 video, 11 chat, 12 party) then shows its notification
(818E5718).

state/messages.json: {XUID: {"next": id, "came": count, "gone": count, "last": ids, "last_gone": ids,
"messages": [...]}}.
"""

from __future__ import annotations

import json
import logging
import struct
import threading
import time
from pathlib import Path

import accounts
import friends

LOG = logging.getLogger("live.messages")

PATH = b"/xpnfront/xmessaging.srf"
SERVICE = 12
HEADER = struct.Struct("<III20s")
ENUMERATE, SUMMARY_OF, DETAILS, SET_FLAGS, DELETE, SEND = 0x1B, 0x1C, 0x0F, 0x15, 0x10, 0x11
SUMMARY = struct.Struct("<QQIIIIHHB15s")
SUBJECT_LENGTH = 20
SEND_REQUEST = struct.Struct("<QQIIHHHB15s")
EPOCH = 1041379200      # 2003-01-01 00:00 UTC
MAX_MESSAGES = 125      # 818E5970 takes no more
MAX_DETAILS = 4096
NOT_FOUND = 0x80155A01 - (1 << 32)      # what XAM itself says of an id it does not have (818E53B8)
NO_SUCH_MEMBER = 0x80155A03 - (1 << 32)
# Places in the console's numbered values, each followed by three ids.
CAME, GONE = 3, 11
TEXT, PARTY_INVITE = 8, 12
# A new member finds one message, from a member of the service's own (friends.HOUSE).
WELCOME = ("Dash Pilot 13", "Welcome! This Xbox Live is your own.")
# Nobody plays as those members. They say so when they are written to.
REPLY = "Got it! I'm a placeholder friend, so nobody reads this."
# The properties of a text message, as the Guide sends them (walk run 51357747106): a u16 length and
# the UTF-8 text with its NUL, and a u32 1. The flag says that there is a text.
TEXT_PROPERTY, TEXT_MARK = 0x06C4, 0x04C5
HAS_TEXT = 0x8
DEFAULT_MINUTES = 30 * 24 * 60      # the Guide sends 0 for a text message: Live's own choice
LOCK = threading.RLock()


class MessageError(Exception):
    pass


def path(state: Path | None = None) -> Path:
    return (state or accounts.STATE) / "messages.json"


def load(state: Path | None = None) -> dict:
    file = path(state)
    return json.loads(file.read_text()) if file.exists() else {}


def save(held: dict, state: Path | None = None) -> None:
    file = path(state)
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(held, indent=1, sort_keys=True))


def box_of(held: dict, xuid: int) -> dict:
    """A member's messages, without those whose time is over."""
    new = friends.key(xuid) not in held
    box = held.setdefault(friends.key(xuid), {"next": 1, "came": 0, "gone": 0, "last": [],
                                              "last_gone": [], "messages": []})
    if new and any(a["xuid"] == friends.key(xuid) for a in accounts.load().values()):
        deliver(held, xuid, text_message(friends.member_xuid(WELCOME[0]), WELCOME[0], WELCOME[1]))
    now = time.time()
    for message in [m for m in box["messages"] if m["sent"] + 60 * m["minutes"] < now]:
        remove(box, message)
    return box


def remove(box: dict, message: dict) -> None:
    box["messages"].remove(message)
    box["gone"] += 1
    box["last_gone"] = [message["id"], *box["last_gone"]][:3]


def deliver(held: dict, xuid: int, message: dict) -> int:
    box = box_of(held, xuid)
    message = {**message, "id": box["next"]}
    box["next"] += 1
    while len(box["messages"]) >= MAX_MESSAGES:
        remove(box, box["messages"][0])
    box["messages"].append(message)
    box["came"] += 1
    box["last"] = [message["id"], *box["last"]][:3]
    return message["id"]


def notice(xuid: int, state: Path | None = None) -> bytes:
    """The member's part of a 0x0953: the XUID, groups of values and a zero. A group starts with its
    count << 8 | its place << 2 | how many more follow; the console starts from a count of 1."""
    with LOCK:
        held = load(state)
        known = friends.key(xuid) in held
        box = box_of(held, xuid)
        if not known:
            save(held, state)
        out = struct.pack("<Q", xuid)
        for place, count, ids in ((CAME, box["came"], box["last"]),
                                  (GONE, box["gone"], box["last_gone"])):
            ids = (ids + [0, 0, 0])[:3]
            out += struct.pack("<4I", (count + 1) << 8 | place << 2 | 3, *ids)
        return out + bytes(4)


def summary(message: dict) -> bytes:
    return SUMMARY.pack(int(message["from"], 16), int(message["context"], 16),
                        max(message["sent"] - EPOCH, 0), message["id"], message["flags"],
                        int(message["title"], 16), message["minutes"],
                        len(bytes.fromhex(message["details"])), message["type"],
                        message["gamertag"].encode("ascii"))


def subject(message: dict) -> bytes:
    return message["subject"][:SUBJECT_LENGTH - 1].encode("utf-16-le").ljust(2 * SUBJECT_LENGTH, b"\0")


def properties(details: bytes) -> dict[int, bytes]:
    """Each property's data. A property ends where the next one starts."""
    if len(details) < 4:
        return {}
    count, size = struct.unpack_from("<HH", details)
    data = details[4 + 4 * count:]
    if len(data) != size:
        raise MessageError(f"message details of {len(details)} bytes for {count} properties, {size} bytes")
    places = [struct.unpack_from("<HH", details, 4 + 4 * i) for i in range(count)]
    ends = [offset for _, offset in places[1:]] + [size]
    return {name: data[start:end] for (name, start), end in zip(places, ends)}


def text_message(sender: int, gamertag: str, text: str) -> dict:
    data = text.encode("utf-8") + b"\0"
    data = struct.pack("<H", len(data)) + data
    details = struct.pack("<HHHHHH", 2, len(data) + 4, TEXT_PROPERTY, 0, TEXT_MARK, len(data))
    return {"from": friends.key(sender), "gamertag": gamertag, "context": "0", "sent": int(time.time()),
            "flags": HAS_TEXT, "title": f"{friends.DASHBOARD:08X}", "minutes": DEFAULT_MINUTES, "type": TEXT,
            "details": (details + data + struct.pack("<I", 1)).hex(), "subject": text}


def text_of(held_properties: dict[int, bytes]) -> str:
    data = held_properties.get(TEXT_PROPERTY, b"")
    return data[2:].split(b"\0")[0].decode("utf-8", "replace")


def send(body: bytes, state: Path | None = None) -> bytes:
    if len(body) < SEND_REQUEST.size:
        raise MessageError(f"send request of {len(body)} bytes")
    sender, context, flags, title, minutes, size, count, kind, name = SEND_REQUEST.unpack_from(body)
    at = SEND_REQUEST.size + 8 * count
    details = body[at:]
    if len(details) != size or size > MAX_DETAILS:
        raise MessageError(f"send request with {len(details)} bytes of details, not {size}")
    recipients = struct.unpack_from(f"<{count}Q", body, SEND_REQUEST.size)
    held_properties = properties(details)
    gamertag = name.split(b"\0")[0].decode("ascii", "replace")
    LOG.info("message type %d from %s (%016X) to %s, flags %#x, title %08X, %d minutes: %s", kind, gamertag,
             sender, [f"{x:016X}" for x in recipients], flags, title, minutes,
             {f"{k:#06x}": v.hex() for k, v in held_properties.items()})
    message = {"from": friends.key(sender), "gamertag": gamertag, "context": f"{context:016X}",
               "sent": int(time.time()), "flags": flags, "title": f"{title:08X}",
               "minutes": minutes or DEFAULT_MINUTES, "type": kind, "details": details.hex(),
               "subject": text_of(held_properties)}
    results = []
    with LOCK:
        held = load(state)
        for xuid in recipients:
            member = friends.member(xuid, state)
            if member is None:
                results.append((xuid, NO_SUCH_MEMBER))
                continue
            deliver(held, xuid, message)
            results.append((xuid, 0))
            if kind == TEXT and xuid == friends.member_xuid(member["gamertag"]) and xuid != sender:
                deliver(held, sender, text_message(xuid, member["gamertag"], REPLY))
        save(held, state)
    return struct.pack("<iH", 0, len(results)) + b"".join(struct.pack("<Qi", *r) for r in results)


def answer(body: bytes, state: Path | None = None) -> bytes:
    if len(body) < HEADER.size + 8:
        raise MessageError(f"message request of {len(body)} bytes")
    kind, length, seq, sgaddr = HEADER.unpack_from(body)
    rest = body[HEADER.size:]
    if length != len(rest):
        raise MessageError(f"message request with length {length}, not {len(rest)}")
    out = send(rest, state) if kind == SEND else read(kind, rest, state)
    return HEADER.pack(kind, len(out), seq, sgaddr) + out


REQUESTS = {ENUMERATE: struct.Struct("<Q"), SUMMARY_OF: struct.Struct("<QI"), DETAILS: struct.Struct("<QIII"),
            SET_FLAGS: struct.Struct("<QIII"), DELETE: struct.Struct("<QII")}


def read(kind: int, rest: bytes, state: Path | None = None) -> bytes:
    if kind not in REQUESTS:
        raise MessageError(f"message request type {kind:#x} has no handler yet")
    if len(rest) != REQUESTS[kind].size:
        raise MessageError(f"message request type {kind:#x} of {len(rest)} bytes")
    xuid, *values = REQUESTS[kind].unpack(rest)
    with LOCK:
        held = load(state)
        box = box_of(held, xuid)
        if kind == ENUMERATE:
            LOG.info("messages of %016X: %d", xuid, len(box["messages"]))
            save(held, state)
            return struct.pack("<iH", 0, len(box["messages"])) + b"".join(
                summary(m) + subject(m) for m in box["messages"])
        message = next((m for m in box["messages"] if m["id"] == values[0]), None)
        LOG.info("message %d of %016X, request %#x %s: %s", values[0], xuid, kind, values[1:],
                 "found" if message else "no such message")
        blank = {"from": "0", "context": "0", "sent": EPOCH, "id": 0, "flags": 0, "title": "0", "minutes": 0,
                 "details": "", "type": 0, "gamertag": "", "subject": ""}
        result, shown = (0, message) if message else (NOT_FOUND, blank)
        out = struct.pack("<i", result)
        if kind in (DETAILS, SET_FLAGS) and message:
            message["flags"] = message["flags"] & ~values[2] | values[1]
        if kind == DELETE and message:
            box["messages"].remove(message)     # the console that asked has already dropped it
        save(held, state)
        if kind == SUMMARY_OF:
            return out + summary(shown) + subject(shown)
        if kind == DETAILS:
            return out + summary(shown) + (bytes.fromhex(shown["details"]) or bytes(4))
        return out


def http_response(status: str, body: bytes) -> bytes:
    return (f"HTTP/1.0 {status}\r\nContent-Type: xon/{SERVICE}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body
