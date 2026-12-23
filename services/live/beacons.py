"""Beacons, and what a member and their friends have been playing.

A beacon says "I want to play this", with a comment; a member has at most three. The Guide's Beacons
& Activity (Guide.Beacons.xex) and the dashboard's Social page read them, and My Activity and What's
Hot list titles with how many friends play them. The paths, member names and sizes are those in the
modules' own Lua (beaconsservice.lua in the module's "lua" resource), which carries the layout of
each answer beside its request.

What was played is real for members: a console asks for a member's achievements each time they start
a title (userservices.sync_achievements), which is noted here. The service's own made-up friends
(friends.py) have the one title of their record, and two have a beacon.

state/activity.json: {XUID: {title: Unix time last started}}
state/beacons.json: {XUID: {title: {"text": comment, "set": Unix time}}}
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import accounts
import epix
import friends

MAX_BEACONS = 3
MAX_RECENT = 5          # My Activity's answer holds five entries
MAX_TITLES = 100        # the titles to set a beacon for
MAX_FRIENDS = 100
MAX_TEXT = 40           # characters; the module's buffer holds 41 with the end
AVATAR_EDITOR = 0x584D07D1
DEFAULT_TEXT = "I want to play!"
# Beacons of the service's own friends: gamertag, title, comment, minutes ago.
HOUSE = (("CobaltFerret", 0x4D5307E6, "Two more for Team Slayer?", 25),
         ("PaperLantern7", 0x4D53085B, "Finishing the campaign together", 60 * 30))
LOCK = threading.RLock()


class BeaconError(Exception):
    pass


def load(name: str, state: Path | None) -> dict:
    file = (state or accounts.STATE) / name
    return json.loads(file.read_text()) if file.exists() else {}


def save(name: str, held: dict, state: Path | None) -> None:
    file = (state or accounts.STATE) / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(held, indent=1, sort_keys=True))


def started(xuid: int, title: int, state: Path | None = None) -> None:
    """A member started a title. The dashboard is not one they play."""
    if title == friends.DASHBOARD:
        return
    with LOCK:
        held = load("activity.json", state)
        held.setdefault(friends.key(xuid), {})[f"{title:08X}"] = int(time.time())
        save("activity.json", held, state)


def played(xuid: int, state: Path | None = None) -> dict[int, int]:
    """The titles a member has played, and when each was last."""
    result = {int(t, 16): at for t, at in
              load("activity.json", state).get(friends.key(xuid), {}).items()}
    record = friends.member(xuid, state) or {}
    title = int(record.get("title", "0"), 16)
    if title and title != friends.DASHBOARD:
        result[title] = max(result.get(title, 0), record["seen"])
    return result


def now_playing(xuid: int, state: Path | None = None) -> int:
    """The title an online member has open, or 0."""
    record = friends.member(xuid, state) or {}
    return int(record["title"], 16) if record.get("state", 0) & friends.ONLINE else 0


def held_beacons(xuid: int, state: Path | None = None) -> dict[int, dict]:
    result = {title: {"text": text, "set": int(time.time()) - 60 * minutes}
              for tag, title, text, minutes in HOUSE if friends.member_xuid(tag) == xuid}
    result.update({int(t, 16): x for t, x in
                   load("beacons.json", state).get(friends.key(xuid), {}).items()})
    return result


def set_beacon(xuid: int, title: int, text: str, state: Path | None = None) -> None:
    with LOCK:
        held = load("beacons.json", state)
        mine = held.setdefault(friends.key(xuid), {})
        if f"{title:08X}" not in mine and len(mine) >= MAX_BEACONS:
            raise BeaconError(f"{friends.key(xuid)} has {MAX_BEACONS} beacons")
        if len(text) > MAX_TEXT:
            raise BeaconError(f"a comment of {len(text)} characters")
        mine[f"{title:08X}"] = {"text": text, "set": int(time.time())}
        save("beacons.json", held, state)


def remove_beacon(xuid: int, title: int, state: Path | None = None) -> bool:
    with LOCK:
        held = load("beacons.json", state)
        if held.get(friends.key(xuid), {}).pop(f"{title:08X}", None) is None:
            return False
        save("beacons.json", held, state)
        return True


# The parts of the answers.
def ago(at: float) -> dict:
    """An age as gamedetails.lua words it: "Played {1} hours ago", and one day is "yesterday"."""
    minutes = max(1, int(time.time() - at) // 60)
    for size, units in ((60 * 24 * 30, "Months"), (60 * 24, "Days"), (60, "Hours")):
        if minutes >= size:
            return {"value": minutes // size, "units": units}
    return {"value": minutes, "units": "Minutes"}


def title_entry(title: int, apps: dict) -> dict:
    app = title == AVATAR_EDITOR or f"{title:08x}" in apps
    return {"titleId": title, "titleType": "App" if app else "Game", "supportedPlatform": "Xbox360"}


def beacon_entry(title: int, beacon: dict, apps: dict) -> dict:
    return {**title_entry(title, apps), "beaconText": beacon["text"], "lastUpdated": ago(beacon["set"])}


def friend_list(owner: int, state: Path | None) -> list[tuple[int, str]]:
    return [(xuid, tag) for xuid, tag, status in friends.listed(owner, state)[1]
            if status == friends.FRIEND]


def counts(owner: int, state: Path | None) -> dict[int, list[int]]:
    """Per title, how many friends have it open and how many have played it."""
    result: dict[int, list[int]] = {}
    for xuid, _ in friend_list(owner, state):
        for title in played(xuid, state):
            result.setdefault(title, [0, 0])[1] += 1
        title = now_playing(xuid, state)
        if title in result:
            result[title][0] += 1
    return result


def activity_entry(title: int, count: dict, apps: dict) -> dict:
    online, total = count.get(title, (0, 0))
    return {**title_entry(title, apps), "activityCountOnline": online, "activityCountTotal": total}


# The answers.
def beacon_list(owner: int, state: Path | None = None) -> dict:
    apps = epix.apps_by_title()
    return {"beaconList": [beacon_entry(t, x, apps) for t, x in held_beacons(owner, state).items()]}


def titles(owner: int, skip: int, most: int, state: Path | None = None) -> dict:
    """The titles this service knows by name, which a beacon can be set for. The page says "Sorted
    by recently played", so the member's own come first; the rest follow by name."""
    apps = epix.apps_by_title()
    names = {int(t, 16): app[0] for t, app in apps.items()}
    names.update(friends.TITLE_NAMES)
    names.pop(friends.DASHBOARD)
    when = played(owner, state)
    found = sorted((t for t, name in names.items() if name),
                   key=lambda t: (-when.get(t, 0), names[t].lower()))
    return {"titleList": [title_entry(t, apps) for t in found[skip:skip + min(most, MAX_TITLES)]]}


def my_titles(owner: int, state: Path | None = None) -> dict:
    """The member's last five titles. My Beacons reads the same answer, so a title with a beacon
    keeps its place before older ones, played or not."""
    apps, count = epix.apps_by_title(), counts(owner, state)
    mine, when = held_beacons(owner, state), played(owner, state)
    times = {t: max(when.get(t, 0), mine[t]["set"] if t in mine else 0) for t in {*when, *mine}}
    kept = sorted(times, key=lambda t: (t in mine, times[t]), reverse=True)[:MAX_RECENT]
    entries = []
    for title in sorted(kept, key=times.get, reverse=True):
        entries.append(activity_entry(title, count, apps))
        if title in mine:
            entries[-1]["beacon"] = beacon_entry(title, mine[title], apps)
    return {"titleActivityCountList": entries}


def friends_titles(owner: int, state: Path | None = None) -> dict:
    """What's Hot: the titles the friends play, the busiest first."""
    apps, count = epix.apps_by_title(), counts(owner, state)
    return {"titleActivityCountList": [activity_entry(t, count, apps) for t in
                                       sorted(count, key=lambda t: (*count[t], t), reverse=True)]}


def title_count(owner: int, title: int, state: Path | None = None) -> dict:
    online, total = counts(owner, state).get(title, (0, 0))
    return {"activityCountOnline": online, "activityCountTotal": total}


def title_friends(owner: int, title: int, state: Path | None = None) -> dict:
    """The friends who play one title: those playing now, then the latest first."""
    apps, found = epix.apps_by_title(), []
    for xuid, tag in friend_list(owner, state):
        when, theirs = played(xuid, state), held_beacons(xuid, state)
        if title not in when and title not in theirs:
            continue
        playing = now_playing(xuid, state)
        entry = {"gamertag": tag, "userId": xuid,
                 "isOnline": bool((friends.member(xuid, state) or {}).get("state", 0) & friends.ONLINE),
                 **title_entry(title, apps), "presenceTitleId": playing,
                 "timeSinceLastActivity": ago(when.get(title, theirs.get(title, {}).get("set", 0)))}
        del entry["titleId"]
        if title in theirs:
            entry["beacon"] = beacon_entry(title, theirs[title], apps)
        found.append(((playing == title, when.get(title, 0)), entry))
    found.sort(key=lambda x: x[0], reverse=True)
    return {"friendActivityList": [entry for _, entry in found[:MAX_FRIENDS]]}


def friends_beacons(owner: int, state: Path | None = None) -> dict:
    """The Social page's list: each friend with a beacon."""
    return {"friendWithBeaconsList": [
        {"userId": xuid, "gamertag": tag, "beacons": beacon_list(xuid, state)}
        for xuid, tag in friend_list(owner, state) if held_beacons(xuid, state)][:MAX_FRIENDS]}
