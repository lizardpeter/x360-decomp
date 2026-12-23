"""User services the 17559 dashboard calls once a member is on Live (XON over HTTP through the
gateway). Layouts read from the original 2015 XAM's schemas, with CSchemaAccess's descriptor
encoding: values little-endian, in schema order, a count field before the array it sizes.

  POST /xuacs/XeUserGetAgeGroup.ashx (schema ordinal 0x063C, "xon/5")
    request   u64 user XUID, u64 machine id, u32
    response  u32 age group. The dashboard asks only for a user signed in to Live
              (XamUserGetSigninState 2) and treats group 2 as the unrestricted one
              (dash 92810230 returns 0 for it, 1 otherwise).

  POST /xstats/enumtitles.ashx (ordinal 0x0708, "xon/23")
    request   u64 requesting XUID, u64 XUID whose titles are listed, u16, u16, u16 count wanted
    response  u16 count, then per title: u32 title id, u16 name length and the name (UTF-16),
              u64, u32, u16, u16, u32, u32, u32. A new account has played no titles.

  POST /xstats/syncsettings.ashx (ordinal 0x0710, "xon/22")
    request   u32 title id, u64 XUID, u64 the version the console last synced, u16, u16 count,
              then per setting: u32, u64 XUID, u32 setting id, u16 length, the value bytes
    response  u64 the new version, u16, u16 count, then the settings in the same form

  POST /Lists/QueryDownloadQueues.ashx (ordinal 0x1202, "xon/a")
    request   u64 XUID, u32, u64, u32, u32, u32 (the queue type and the range wanted)
    response  u16, u16 count (at most 10), then per queue: u16, u16, u64, u16, the name
              (u8 count and bytes), u16 count of the u16 array after it and that array. The
              service holds no download queues: a member gets none.

  POST /xuacs/EnumFamilyMembers.ashx (ordinal 0x1700, "xon/5")
    request   u64 XUID
    response  u16 count (at most 10), then per member: u64 XUID, u16 role, the 16-byte gamertag.
              Settings > Family asks; the project's accounts are in no family.

  POST /xuacs/XeGetANID.ashx (ordinal 0x062A, "xon/5")
    request   u64 XUID
    response  u16 length and that many bytes, the member's anonymous id, then a u32 HRESULT.
              XAM keeps it for a day (AnIdTracker::HasAnIdExpired); unanswered, the dashboard
              asked again every second.

  POST /xuacs/GetUserTenure.ashx (ordinal 0x0635, "xon/5")
    request   u64 XUID, u32 title id
    response  u32 the years on Live, u32 the next milestone, u64 the FILETIME until which XAM
              may keep the answer (XampProfileGetUserTenure)

  POST /xuacs/GetSubscriptionInfo.ashx (ordinal 0x062C, "xon/5")
    request   u64 XUID
    response  u8 subscription type, u32 (XampUserGetSubscriptionType)

  POST /xuacs/FamilySubscriptionGoldUserCount.ashx (ordinal 0x1703, "xon/5")
    request   u64 XUID
    response  u16, u16

  POST /xbos/XeSubscriptionEnumerate.ashx (ordinal 0x0904, "xon/4")
    request   48 bytes: u64 XUID, u64 machine id, then the title, page and filters
    response  u16 count, the subscriptions, u32. Account Management asks; no member of this
              service pays for one.

  POST /xuacs/XeGetAccountInfo.ashx (ordinal 0x0611, "xon/5")
    request   u64 XUID, u64, u32 title id
    response  u16-counted wide strings unless said: the first and the last name, u64 birth date,
              the email address, six address lines, three telephone numbers, u16 country, four u8.
              Settings > Privacy asks before it opens.

  POST /xuacs/GetParentalControlGroupTemplates.ashx (ordinal 0x1708, "xon/5")
    request   u64 XUID
    response  three times: u32 group (0 adult, 1 teen, 2 child), u8 count and that many
              {u32 privilege, u8 value}, u8 count and that many {u32 setting, u8 value}.
              Settings > Privacy compares the member with these (Dash.PrivacyUI.xex 9CA181D8).

  POST /xuacs/GetUserParentalControlGroup.ashx (ordinal 0x1709, "xon/5")
    request   u64 XUID, u8 count, that many u64 XUIDs
    response  u8 count, then per member: u64 XUID, u32 group, u8

The service keeps each member's settings per title (services/live/state, not in git): a sync
stores what the console sent and returns every setting the service holds for that member and
title, with a version one past the highest it has given.
"""

from __future__ import annotations

import hashlib
import base64
import json
import logging
import re
import struct
import time
from dataclasses import dataclass
from pathlib import Path

import beacons
import epix
import friends

LOG = logging.getLogger("live.userservices")

AGE_GROUP = b"/xuacs/XeUserGetAgeGroup.ashx"
ENUM_TITLES = b"/xstats/enumtitles.ashx"
SYNC_SETTINGS = b"/xstats/syncsettings.ashx"
QUERY_DOWNLOAD_QUEUES = b"/Lists/QueryDownloadQueues.ashx"
ENUM_FAMILY = b"/xuacs/EnumFamilyMembers.ashx"
ANONYMOUS_ID = b"/xuacs/XeGetANID.ashx"
USER_TENURE = b"/xuacs/GetUserTenure.ashx"
SUBSCRIPTION_INFO = b"/xuacs/GetSubscriptionInfo.ashx"
FAMILY_GOLD_USERS = b"/xuacs/FamilySubscriptionGoldUserCount.ashx"
ENUM_SUBSCRIPTIONS = b"/xbos/XeSubscriptionEnumerate.ashx"
GROUP_TEMPLATES = b"/xuacs/GetParentalControlGroupTemplates.ashx"
USER_GROUPS = b"/xuacs/GetUserParentalControlGroup.ashx"
# Ordinal 0x1706, "xon/5": {u64 xuid, u64 xuid} -> {u32 granted[8], u32 second[8]}, the privilege
# numbers 0-0xFF as bits (word n >> 5, bit n & 31; Dash.PrivacyUI.xex 9CA1E9D0). The page reads the
# second set for 0xFE alone, when the first lacks it (9CA153A8).
PARENTAL_CONTROLS = b"/xuacs/GetParentalControls.ashx"
ACCOUNT_INFO = b"/xuacs/XeGetAccountInfo.ashx"
COUNTRY_US = 0x67
# The page shows 0 with the adult icon, 1 the teen and 2 the child (9CA176D0).
GROUP_ADULT, GROUP_TEEN, GROUP_CHILD = 0, 1, 2
# The privileges Dash.PrivacyUI.xex 9CA181D8 looks up; one it does not find makes the page
# "currently unavailable". A pair is (everyone, friends only).
PRIVILEGE_PAIRS = ((0xFC, 0xFB), (0xEB, 0xEA), (0xF4, 0xF3), (0xE6, 0xE5), (0xF9, 0xF8), (0xF7, 0xF6))
PRIVILEGES = (0xFF, 0xFE, 0xD9, 0xF5, 0xED, 0xD3, 0xDC, 0xD4)
# (setting 1, 2, 4, 8): 1 and 2 are one choice and 4 and 8 another. Both zero is allowed, both set
# is friends only, and 4 alone is blocked.
GROUP_SETTINGS = {GROUP_CHILD: (1, 1, 1, 0), GROUP_TEEN: (1, 1, 1, 1), GROUP_ADULT: (0, 0, 0, 0)}
SERVICES = {GROUP_TEMPLATES: "5", ACCOUNT_INFO: "5", USER_GROUPS: "5", PARENTAL_CONTROLS: "5", ANONYMOUS_ID: "5",
            USER_TENURE: "5", SUBSCRIPTION_INFO: "5", FAMILY_GOLD_USERS: "5",
            ENUM_SUBSCRIPTIONS: "4", AGE_GROUP: "5", ENUM_FAMILY: "5", ENUM_TITLES: "23", SYNC_SETTINGS: "22",
            QUERY_DOWNLOAD_QUEUES: "a", b"/xstats/readsettings.ashx": "22"}
AGE_GROUP_ADULT = 2
FILETIME_1970 = 116444736000000000

STATE = Path(__file__).resolve().parent / "state"


class UserServiceError(Exception):
    pass


def age_group(body: bytes) -> tuple[int, bytes]:
    if len(body) != 20:
        raise UserServiceError(f"XeUserGetAgeGroup request of {len(body)} bytes")
    xuid, machine, _ = struct.unpack("<QQI", body)
    LOG.info("age group for %016X (machine %016X): adult", xuid, machine)
    return xuid, struct.pack("<I", AGE_GROUP_ADULT)


def enum_titles(body: bytes) -> bytes:
    if len(body) != 22:
        raise UserServiceError(f"enumtitles request of {len(body)} bytes")
    requester, target, start, flags, wanted = struct.unpack("<QQHHH", body)
    LOG.info("titles of %016X for %016X (from %d, %d wanted): none played", target, requester,
             start, wanted)
    return struct.pack("<H", 0)


def enum_family(body: bytes) -> bytes:
    if len(body) != 8:
        raise UserServiceError(f"EnumFamilyMembers request of {len(body)} bytes")
    LOG.info("family of %016X: none", struct.unpack("<Q", body)[0])
    return struct.pack("<H", 0)


# Avatar awards: clothes and props a game or the store gave the member. The service's members have
# none. Ordinal 0x714, "xon/23": {u32 title, u64 xuid, u64 xuid, u16 first, u16 most, u16} -> {u16
# count, awards}. Ordinal 0x713, "xon/23": {u32 title, u64 xuid, u64 version, u16, u16, u16 count,
# awards the console has} -> {u64 version, u32, u16 count, awards}; XAM keeps the version (8192D180).
AVATAR_ASSETS = b"/xstats/xavatarassetenum.ashx"
SYNC_AVATAR_ASSETS = b"/xstats/syncavatarassets.ashx"
AVATAR_ASSETS_REQUEST = struct.Struct("<IQQHHH")
SERVICES.update({AVATAR_ASSETS: "23", SYNC_AVATAR_ASSETS: "23"})


def avatar_assets(body: bytes) -> bytes:
    if len(body) != AVATAR_ASSETS_REQUEST.size:
        raise UserServiceError(f"xavatarassetenum request of {len(body)} bytes")
    title, _, xuid, *_ = AVATAR_ASSETS_REQUEST.unpack(body)
    LOG.info("avatar awards of %016X for title %08X: none", xuid, title)
    return struct.pack("<H", 0)


def sync_avatar_assets(body: bytes) -> bytes:
    if len(body) < AVATAR_ASSETS_REQUEST.size:
        raise UserServiceError(f"syncavatarassets request of {len(body)} bytes")
    title, xuid, version, _, _, count = AVATAR_ASSETS_REQUEST.unpack_from(body)
    if count:
        raise UserServiceError(f"{count} avatar awards to store, which this service cannot do yet")
    LOG.info("avatar awards of %016X for title %08X: none, version %d", xuid, title, version)
    return struct.pack("<QIH", version, 0, 0)


# Ordinal 0x70A, "xon/23": the same request as syncavatarassets, with achievements -> {u64 version,
# u16, u16 count, achievements}. A console asks once per title a member starts. None of the project's
# titles has achievements.
SYNC_ACHIEVEMENTS = b"/xstats/syncachievements.ashx"
SERVICES[SYNC_ACHIEVEMENTS] = "23"


def sync_achievements(body: bytes, state: Path | None = None) -> bytes:
    if len(body) < AVATAR_ASSETS_REQUEST.size:
        raise UserServiceError(f"syncachievements request of {len(body)} bytes")
    title, xuid, version, _, _, count = AVATAR_ASSETS_REQUEST.unpack_from(body)
    if count:
        raise UserServiceError(f"{count} achievements to store, which this service cannot do yet")
    beacons.started(xuid, title, state)
    LOG.info("achievements of %016X in title %08X: none, version %d", xuid, title, version)
    return struct.pack("<QHH", version, 0, 0)


# Ordinal 0x70B, "xon/23": the achievements a friend's profile lists. {u32 title, u64 XUID asking,
# u64 XUID asked about, u16, u16 first, u16 most} -> {u16 count, achievements}. The service's
# members have a gamerscore but no achievements behind it.
ENUM_ACHIEVEMENTS = b"/xstats/xachievementenum.ashx"
SERVICES[ENUM_ACHIEVEMENTS] = "23"


def enum_achievements(body: bytes) -> bytes:
    if len(body) != AVATAR_ASSETS_REQUEST.size:
        raise UserServiceError(f"xachievementenum request of {len(body)} bytes")
    title, _, xuid, *_ = AVATAR_ASSETS_REQUEST.unpack(body)
    LOG.info("achievements of %016X in title %08X: none", xuid, title)
    return bytes(2)


# Ordinal 0xE02, "xon/f": the console draws the pictures of its member's avatar and keeps them on
# Live, for pages without a 3D avatar. {28 bytes with the XUID at 12, u16 length and the path, 156
# bytes of times, title and hash, u32 whole size, u16 0, u32 size, the file} -> nothing.
WRITE_FILE = b"/stfd/writefile.ashx"
SERVICES[WRITE_FILE] = "f"
AVATAR_PICTURE = re.compile(r"//avatar/u:([0-9a-f]{16})/([a-z0-9-]{1,40}\.png)")


def write_file(body: bytes, state: Path | None = None) -> bytes:
    try:
        xuid, _, length = struct.unpack_from("<QQH", body, 12)
        name = body[30:30 + length].decode("ascii")
        whole, part, size = struct.unpack_from("<IHI", body, 30 + length + 156)
    except (struct.error, UnicodeDecodeError) as error:
        raise UserServiceError(f"writefile request of {len(body)} bytes: {error}") from error
    data = body[30 + length + 166:]
    found = AVATAR_PICTURE.fullmatch(name)
    if not found or int(found[1], 16) != xuid:
        raise UserServiceError(f"writefile to {name!r}, which this service does not keep")
    if part or not whole == size == len(data) or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise UserServiceError(f"writefile of {len(data)} bytes, not one whole picture of {whole}")
    path = (state or STATE) / "avatars" / found[1] / found[2]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    LOG.info("avatar picture %s of %016X kept, %d bytes", found[2], xuid, size)
    return b""


# Ordinal 0x716, "xon/22": {u64 xuid, u32 0, u16 size, the avatar's description} -> {u8}. The Avatar
# Editor (920CBD88) asks before it saves; 0 makes it give up with E_FAIL (920CC5FC). Live looked for
# clothes the member does not own. This service sells none, so it checks only that the description is
# a whole one.
VALIDATE_AVATAR = b"/xstats/validateavatarmanifest.ashx"
VALIDATE_AVATAR_REQUEST = struct.Struct("<QIH")
SERVICES[VALIDATE_AVATAR] = "22"


def validate_avatar(body: bytes) -> bytes:
    head = VALIDATE_AVATAR_REQUEST.size
    if len(body) < head or len(body) != head + VALIDATE_AVATAR_REQUEST.unpack_from(body)[2]:
        raise UserServiceError(f"validateavatarmanifest request of {len(body)} bytes")
    xuid, _, size = VALIDATE_AVATAR_REQUEST.unpack_from(body)
    valid = size == AVATAR_SIZE and any(body[head:])
    LOG.info("avatar of %016X, %d bytes: %s", xuid, size, "valid" if valid else "refused")
    return bytes([valid])


# Ordinal 0x800, "xon/2": {u16 language, u16 1, u16 count, u32 titles} -> {u16 count, then per title
# u16 length and the name in UTF-8}. The schema says characters of 16 bits, but XAM's own requests
# show how such a text travels (a file's path in readfile.ashx): one byte each and no end mark. XAM's
# title name cache (816A3D60) asks it for the titles the friends run and keeps 22 characters; a name
# of length 0 becomes a space. Without an answer it goes round its list for ever (walk run 51224058744 tried to
# open the two titles' files over a million times).
TITLE_STRINGS = b"/msgserver/msgserver.ashx"
SERVICES[TITLE_STRINGS] = "2"


def title_strings(body: bytes) -> bytes:
    if len(body) < 6:
        raise UserServiceError(f"msgserver request of {len(body)} bytes")
    language, _, count = struct.unpack_from("<HHH", body)
    if len(body) != 6 + 4 * count:
        raise UserServiceError(f"msgserver request of {len(body)} bytes for {count} titles")
    titles = struct.unpack_from(f"<{count}I", body, 6)
    apps = epix.apps_by_title()
    names = [friends.TITLE_NAMES.get(t) or apps.get(f"{t:08x}", ("",))[0] for t in titles]
    LOG.info("names of titles %s in language %d: %s",
             " ".join(f"{t:08X}" for t in titles), language, names)
    answer = struct.pack("<H", count)
    for name in names:
        text = name.encode("utf-8")
        answer += struct.pack("<H", len(text)) + text
    return answer


# Ordinal 0x801, "xon/2": {u32, u32, u16 length of the locale, u16 count, the locale, then per string
# u16 length and the text in UTF-8} -> {u16 count, u32 per string}. XStringVerify asks whether a text may
# be shown to others: a negative HRESULT refuses it. The service has no list of words and its members
# are on their own console, so every text is allowed.
VET_STRINGS = b"/msgserver/vetstring2.ashx"
SERVICES[VET_STRINGS] = "2"


def vet_strings(body: bytes) -> bytes:
    try:
        _, _, locale, count = struct.unpack_from("<IIHH", body)
        at = 12 + locale
        for _ in range(count):
            at += 2 + struct.unpack_from("<H", body, at)[0]
    except struct.error as error:
        raise UserServiceError(f"vetstring2 request of {len(body)} bytes: {error}") from error
    if at != len(body):
        raise UserServiceError(f"vetstring2 request of {len(body)} bytes, read to {at}")
    LOG.info("%d texts to check: allowed", count)
    return struct.pack("<H", count) + bytes(4 * count)


def member(body: bytes, size: int, what: str) -> int:
    if len(body) != size:
        raise UserServiceError(f"{what} request of {len(body)} bytes")
    return struct.unpack_from("<Q", body)[0]


def anonymous_id(body: bytes) -> bytes:
    """An id that stays the same for a member and does not show who they are."""
    xuid = member(body, 8, "XeGetANID")
    name = hashlib.sha256(b"x360-decomp anonymous id" + struct.pack("<Q", xuid)).hexdigest()[:32]
    return struct.pack("<H", len(name)) + name.upper().encode("ascii") + struct.pack("<I", 0)


def user_tenure(body: bytes, now: float | None = None) -> bytes:
    """A member in their first year, kept for a day."""
    xuid = member(body, 12, "GetUserTenure")
    LOG.info("tenure of %016X: first year", xuid)
    until = int(((time.time() if now is None else now) + 86400) * 10_000_000) + FILETIME_1970
    return struct.pack("<IIQ", 0, 1, until)


def account_info(body: bytes) -> bytes:
    """What the member told Live of themselves. This service never asks for a name, birth date,
    address or telephone number, so each is empty; the country is the account record's."""
    LOG.info("account information of %016X: none kept", member(body, 20, "XeGetAccountInfo"))
    nothing = struct.pack("<H", 0)
    return (nothing * 2 + struct.pack("<Q", 0) + nothing + nothing * 6 + nothing * 3
            + struct.pack("<H4B", COUNTRY_US, 0, 0, 0, 0))


def subscription_info(body: bytes) -> bytes:
    """Type 1. XAM keeps the type in the profile and takes a kept 0 for "never asked"
    (ReadSubscriptionTypeProfileSettings), so with 0 it asked 363 times in one session (walk run
    51045179678). What the real types mean is not known; 1 is the first it will keep."""
    LOG.info("subscription of %016X: type 1", member(body, 8, "GetSubscriptionInfo"))
    return struct.pack("<BI", 1, 0)


def family_gold_users(body: bytes) -> bytes:
    LOG.info("family Gold users of %016X: none",
             member(body, 8, "FamilySubscriptionGoldUserCount"))
    return struct.pack("<HH", 0, 0)


def enum_subscriptions(body: bytes) -> bytes:
    LOG.info("subscriptions of %016X: none", member(body, 48, "XeSubscriptionEnumerate"))
    return struct.pack("<HI", 0, 0)


def group_privileges(group: int) -> dict[int, int]:
    held = {privilege: int(group != GROUP_CHILD) for privilege in PRIVILEGES}
    for everyone, friends in PRIVILEGE_PAIRS:
        held |= {everyone: int(group == GROUP_ADULT), friends: int(group == GROUP_TEEN)}
    return held


def parental_controls(body: bytes) -> bytes:
    """The member's own choices: those of the adult group, as user_groups says."""
    if len(body) != 16:
        raise UserServiceError(f"GetParentalControls request of {len(body)} bytes")
    granted = [0] * 8
    for privilege, held in group_privileges(GROUP_ADULT).items():
        granted[privilege >> 5] |= held << (privilege & 31)
    return struct.pack("<16I", *granted, *[0] * 8)


def group_templates(body: bytes) -> bytes:
    """What Live's own templates held is not known. These are this service's: everything for an
    adult, friends only for a teenager, nothing for a child."""
    member(body, 8, "GetParentalControlGroupTemplates")
    answer = b""
    for group, settings in GROUP_SETTINGS.items():
        rows = list(group_privileges(group).items())
        answer += struct.pack("<IB", group, len(rows)) + b"".join(struct.pack("<IB", *r) for r in rows)
        answer += bytes([len(settings)]) + b"".join(
            struct.pack("<IB", 1 << bit, value) for bit, value in enumerate(settings))
    return answer


def user_groups(body: bytes) -> bytes:
    """Every member of this service is an adult, as age_group says."""
    if len(body) < 9 or len(body) != 9 + 8 * body[8]:
        raise UserServiceError(f"GetUserParentalControlGroup request of {len(body)} bytes")
    return bytes([body[8]]) + b"".join(
        struct.pack("<QIB", xuid, GROUP_ADULT, 0)
        for xuid in struct.unpack_from(f"<{body[8]}Q", body, 9))


def query_download_queues(body: bytes) -> bytes:
    if len(body) != 32:
        raise UserServiceError(f"QueryDownloadQueues request of {len(body)} bytes")
    xuid, kind, owner, start, wanted, flags = struct.unpack("<QIQIII", body)
    LOG.info("download queues of %016X (type %08X, owner %016X, from %d, %d wanted): none",
             xuid, kind, owner, start, wanted)
    return struct.pack("<HH", 0, 0)


@dataclass
class Setting:
    entry: int
    xuid: int
    setting_id: int
    value: bytes

    def pack(self) -> bytes:
        return (struct.pack("<IQIH", self.entry, self.xuid, self.setting_id, len(self.value)) +
                self.value)


def parse_sync(body: bytes) -> tuple[int, int, int, list[Setting]]:
    if len(body) < 24:
        raise UserServiceError(f"syncsettings request of {len(body)} bytes")
    title, xuid, version, _, count = struct.unpack_from("<IQQHH", body)
    at, settings = 24, []
    for _ in range(count):
        if at + 18 > len(body):
            raise UserServiceError("syncsettings setting is truncated")
        entry, owner, setting_id, length = struct.unpack_from("<IQIH", body, at)
        at += 18
        value = body[at:at + length]
        if len(value) != length:
            raise UserServiceError("syncsettings value is truncated")
        at += length
        settings.append(Setting(entry, owner, setting_id, value))
    if at != len(body):
        raise UserServiceError(f"{len(body) - at} bytes after the syncsettings settings")
    return title, xuid, version, settings


def sync_settings(body: bytes, state: Path | None = None) -> bytes:
    title, xuid, version, sent = parse_sync(body)
    path = (state or STATE) / f"settings-{xuid:016X}-{title:08X}.json"
    saved = json.loads(path.read_text()) if path.exists() else {"version": 0, "settings": {}}
    for setting in sent:
        saved["settings"][f"{setting.setting_id:08X}"] = {
            "entry": setting.entry, "xuid": f"{setting.xuid:016X}", "value": setting.value.hex()}
    saved["version"] = max(saved["version"], version) + 1
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(saved, indent=1, sort_keys=True))
    held = [Setting(v["entry"], int(v["xuid"], 16), int(k, 16), bytes.fromhex(v["value"]))
            for k, v in sorted(saved["settings"].items())]
    LOG.info("settings of %016X for title %08X: %d sent at version %d, %d held, now version %d",
             xuid, title, len(sent), version, len(held), saved["version"])
    return (struct.pack("<QHH", saved["version"], 0, len(held)) +
            b"".join(setting.pack() for setting in held))


# Ordinal 0x711, "xon/22": what other members' profiles say, and what the console asks of its own.
#   request   u64 XUID (who asks), u16 count and that many u64 XUIDs, u16 count and that many u32
#             setting ids, u32 title id (schema parameters 0 to 4, then 5 first: the title leads)
#   response  u16 count, then the settings as syncsettings has them
READ_SETTINGS = b"/xstats/readsettings.ashx"
AVATAR, GAMER_PICTURE, GAMERSCORE = 0x63E80044, 0x4064000F, 0x10040006
AVATAR_SIZE = 1000      # XAVATAR_METADATA
AVATARS = Path(__file__).resolve().parent / "avatars.json"


def avatar_of(member: dict, xuid: int) -> bytes | None:
    """The avatar of a house member: one of the avatars the original XAM made (avatars.json, by
    tools/collect_avatars.py), always the same one."""
    made = json.loads(AVATARS.read_text())[member["gender"]] if AVATARS.exists() else []
    return base64.b64decode(made[xuid % len(made)]) if made else None


def house_settings(member: dict, xuid: int) -> dict[int, bytes]:
    n = xuid % 12       # one of the dashboard's twelve pictures, as a new profile gets
    held = {GAMER_PICTURE: f"fffe07d1{0x20001 + n:08x}{0x10001 + n:08x}\0".encode("utf-16-le"),
            GAMERSCORE: struct.pack("<I", 5 * (xuid % 4000))}
    if avatar := avatar_of(member, xuid):
        held[AVATAR] = avatar
    return held


def read_settings(body: bytes, state: Path | None = None) -> bytes:
    try:
        title, asker, count = struct.unpack_from("<IQH", body)
        at = 14
        xuids = struct.unpack_from(f"<{count}Q", body, at)
        at += 8 * count
        wanted_count = struct.unpack_from("<H", body, at)[0]
        wanted = struct.unpack_from(f"<{wanted_count}I", body, at + 2)
    except struct.error as error:
        raise UserServiceError(f"readsettings request of {len(body)} bytes: {error}") from error
    found = []
    for xuid in xuids:
        held = {}
        if member := friends.member(xuid, state):
            held = house_settings(member, xuid)
        path = (state or STATE) / f"settings-{xuid:016X}-{title:08X}.json"
        if path.exists():
            held |= {int(k, 16): bytes.fromhex(v["value"])
                     for k, v in json.loads(path.read_text())["settings"].items()}
        found += [Setting(1, xuid, i, held[i]) for i in wanted if i in held]
    LOG.info("settings %s of %s for %016X: %d held", [f"{x:08X}" for x in wanted],
             [f"{x:016X}" for x in xuids], asker, len(found))
    return struct.pack("<H", len(found)) + b"".join(x.pack() for x in found)


def http_response(status: str, body: bytes, service: str) -> bytes:
    return (f"HTTP/1.0 {status}\r\nContent-Type: xon/{service}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body
