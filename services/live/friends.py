"""Members' friends: who they are, whether they are online, and their profiles.

The console learns its friends from the reply to Alive (presence.py) and their state from the
Connection Server (connsrv.py). This service has one real member per console, so a new account
starts with a few friends of the service's own (HOUSE): made-up members that nobody plays as.
Friends the member adds by gamertag are made the same way and accept at once.

state/friends.json: {"members": {XUID: {"gamertag", "state", "title", "activity", "seen", "gender"}},
"lists": {the owner's XUID: {"version": n, "friends": {XUID: status}}}}. It can be edited; the console
reads it at its next sign-in. A status is what the console shows (CXLiveFriendsLegacy::
RebuildFriendList, 2015 81AC0FF8): 0 a friend, 1 a request the owner sent, 2 one the owner received.
"""

from __future__ import annotations

import json
import re
import threading
import time
import zlib
from pathlib import Path

import accounts

FRIEND, SENT, RECEIVED = 0, 1, 2
MAX_FRIENDS = 100       # RebuildFriendList refuses more
DASHBOARD = 0xFFFE07D1
ONLINE, PLAYING, AWAY, BUSY = 0x1, 0x2, 0x10000, 0x20000
GENDERS = ("male", "female")
# gamertag, state, title, what they are doing, minutes since last seen, gender
HOUSE = (
    ("CobaltFerret", ONLINE | PLAYING, 0x4D5307E6, "Playing Halo 3", 0, "male"),
    ("MintyKestrel", ONLINE | PLAYING, 0x545408A7, "Playing Grand Theft Auto V", 0, "female"),
    ("Dash Pilot 13", ONLINE, DASHBOARD, "Xbox 360 Dashboard", 0, "male"),
    ("OrbitTeapot", ONLINE | AWAY, DASHBOARD, "Away", 0, "female"),
    ("PaperLantern7", 0, 0x4D53085B, "", 95, "female"),
    ("GravelCometX", 0, 0x415608C3, "", 60 * 26, "male"),
)
# The names of the titles above, which the console asks for to say what a friend is playing.
TITLE_NAMES = {DASHBOARD: "Xbox 360 Dashboard", 0x4D5307E6: "Halo 3", 0x4D53085B: "Halo: Reach",
               0x545408A7: "Grand Theft Auto V", 0x415608C3: "Call of Duty: Black Ops II",
               0x584D07D1: "Avatar Editor"}
GAMERTAG = re.compile(r"[A-Za-z][A-Za-z0-9 ]{0,14}")
LOCK = threading.RLock()


def path(state: Path | None = None) -> Path:
    return (state or accounts.STATE) / "friends.json"


def load(state: Path | None = None) -> dict:
    file = path(state)
    return json.loads(file.read_text()) if file.exists() else {"members": {}, "lists": {}}


def save(held: dict, state: Path | None = None) -> None:
    file = path(state)
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(held, indent=1, sort_keys=True))


def key(xuid: int) -> str:
    return f"{xuid:016X}"


def member_xuid(gamertag: str) -> int:
    """A house member's XUID, the same on every console."""
    low = zlib.crc32(gamertag.lower().replace(" ", "").encode("ascii"))
    return accounts.ONLINE_XUID_BASE | 0xF00000000000 | low


def make(held: dict, gamertag: str, state: int = 0, title: int = DASHBOARD, activity: str = "",
         minutes: int = 0, gender: str | None = None) -> int:
    xuid = member_xuid(gamertag)
    held["members"].setdefault(key(xuid), {
        "gamertag": gamertag, "state": state, "title": f"{title:08X}", "activity": activity,
        "seen": int(time.time()) - 60 * minutes, "gender": gender or GENDERS[xuid & 1]})
    return xuid


def owned(held: dict, owner: int) -> dict:
    """The owner's list, made with the house members the first time."""
    if key(owner) not in held["lists"]:
        held["lists"][key(owner)] = {"version": 1, "friends": {
            key(make(held, *row)): FRIEND for row in HOUSE}}
    return held["lists"][key(owner)]


def listed(owner: int, state: Path | None = None) -> tuple[int, list[tuple[int, str, int]]]:
    """The list's version and (XUID, gamertag, status) of each friend."""
    with LOCK:
        held = load(state)
        mine = owned(held, owner)
        save(held, state)
        return mine["version"], [(int(x, 16), held["members"][x]["gamertag"], status)
                                 for x, status in sorted(mine["friends"].items())
                                 if x in held["members"]][:MAX_FRIENDS]


def change(owner: int, xuid: int, status: int | None, state: Path | None = None) -> bool:
    """Set a friend's status, or remove the friend (None). False if there is no such member."""
    with LOCK:
        held = load(state)
        mine = owned(held, owner)
        if key(xuid) not in held["members"]:
            return False
        if status is None:
            mine["friends"].pop(key(xuid), None)
        else:
            if len(mine["friends"]) >= MAX_FRIENDS and key(xuid) not in mine["friends"]:
                return False
            mine["friends"][key(xuid)] = status
        mine["version"] += 1
        save(held, state)
        return True


def member(xuid: int, state: Path | None = None) -> dict | None:
    with LOCK:
        return load(state)["members"].get(key(xuid))


def find(gamertag: str, state: Path | None = None) -> tuple[int, str] | None:
    """A member by gamertag: an account, a house member, or a new house member of that name.
    None if it cannot be a gamertag."""
    wanted = gamertag.strip()
    for account in accounts.load().values():
        if account["gamertag"].lower() == wanted.lower():
            with LOCK:
                held = load(state)
                held["members"].setdefault(account["xuid"], {
                    "gamertag": account["gamertag"], "state": 0, "title": f"{DASHBOARD:08X}",
                    "activity": "", "seen": int(time.time()), "gender": GENDERS[0]})
                save(held, state)
            return int(account["xuid"], 16), account["gamertag"]
    if GAMERTAG.fullmatch(wanted) is None:
        return None
    with LOCK:
        held = load(state)
        xuid = make(held, wanted)
        save(held, state)
        return xuid, held["members"][key(xuid)]["gamertag"]
