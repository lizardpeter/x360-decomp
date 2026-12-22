"""The Live web services the dashboard, XAM and the online modules call as JSON over HTTP.

The originals build each address from a Live Hive value ("{LiveHive:ListServiceUriRoot}/users/
xuid({xuid})/lists/{listType}/{listName}") and carry the layout of every request and answer beside
it ("body{t:item,...}[?{t:item,...}[ListMetadata{...}[ListVersion{t:uint,...},...". Without the Live
Hive value there is no address: My Pins and the Activity Feed waited for ever and Bing's search
box answered 80004005 (walk run 50994384398). The names and members below are the originals' own.

What a new member of this service has is mostly nothing: no friends' beacons, no activity, no
cloud saves, no registered consoles. Pins are real and kept in state/lists-<xuid>.json. There is no
catalogue behind the store and search, so queries there find nothing. A request for anything else
is refused (404) and logged.

Not named on purpose: LiveServiceUrl.profile, .progress and .presence. XAM uses the XON services
this project already answers (syncsettings, enumtitles, Alive) while those are absent.
"""
from __future__ import annotations

import datetime
import json
import logging
import re
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

LOG = logging.getLogger("live.rest")
STATE = Path(__file__).resolve().parent / "state"

HIVE = {
    "ListServiceUriRoot": "http://eplists.xboxlive.com",
    "EDSUriRoot": "http://eds.xboxlive.com",
    "EDSAnonymousUriRoot": "http://eds.xboxlive.com",
    # Dash.Search's built-in default for this value ends in /media too.
    "SearchDataURL": "http://eds.xboxlive.com/media",
    "SearchDataAnonymousURL": "http://eds.xboxlive.com/media",
    "LiveServiceUrl.beacons": "http://beacons.xboxlive.com",
    "LiveServiceUrl.socialaggregation": "http://social.xboxlive.com",
    "LiveServiceUrl.activity": "http://activity.xboxlive.com",
    "LiveServiceUrl.savedgames": "http://savedgames.xboxlive.com",
    "LiveServiceUrl.roamingprofile": "http://roamingprofile.xboxlive.com",
}
MAX_LIST = 200          # items a list holds; the originals read at most 25 per answer
PAGE = 25
CLOUD_QUOTA = 0         # no cloud storage is offered, so none can be lost


class RestError(Exception):
    def __init__(self, status: str, why: str):
        super().__init__(why)
        self.status = status


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Lists:
    """One member's lists (list type and name, e.g. PINS/XBLPins)."""

    def __init__(self, state: Path, xuid: str):
        self.path = state / f"lists-{int(xuid):016X}.json"
        self.data = json.loads(self.path.read_text()) if self.path.exists() else {}

    def get(self, kind: str, name: str) -> dict:
        return self.data.setdefault(f"{kind}/{name}", {"version": 1, "items": []})

    def save(self, held: dict) -> None:
        held["version"] += 1
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=1))


def metadata(held: dict) -> dict:
    return {"ListVersion": held["version"], "ListCount": len(held["items"]),
            "MaxListSize": MAX_LIST, "AllowDuplicates": False, "AccessSetting": "OwnerOnly"}


ITEM = ("ContentType", "ItemId", "ProviderId", "Provider", "ImageUrl", "Title", "Locale")


def clean(item: dict) -> dict:
    if not isinstance(item, dict) or not item.get("ItemId"):
        raise RestError("400 Bad Request", "a list item without an ItemId")
    return {key: str(item[key]) for key in ITEM if item.get(key) is not None}


def lists(method: str, match: re.Match, query: dict, body: dict, state: Path) -> dict:
    kind, name, rest = unquote(match["kind"]), unquote(match["name"]), match["rest"] or ""
    store = Lists(state, match["xuid"])
    held = store.get(kind, name)
    items = held["items"]
    if method == "GET" and rest == "/metadata":
        return metadata(held)
    if method == "GET" and not rest:
        skip = int(query.get("skipItems", ["0"])[0])
        count = min(int(query.get("maxItems", [str(PAGE)])[0]), PAGE)
        return {"ListMetadata": metadata(held), "ListItems": [
            {"Index": i, "DateAdded": x["added"], "DateModified": x["modified"],
             "HydrationResult": "NotHydrated", "Item": x["item"]}
            for i, x in enumerate(items)][skip:skip + count]}
    if method == "POST" and not rest:
        added = [clean(x) for x in body.get("Items", [])]
        ids = {(x.get("ProviderId"), x["ItemId"]) for x in added}
        items[:] = [x for x in items if (x["item"].get("ProviderId"), x["item"]["ItemId"]) not in ids]
        if len(items) + len(added) > MAX_LIST:
            raise RestError("409 Conflict", "the list is full")
        at = query.get("insertIndex", ["0"])[0]
        at = len(items) if at.lower() == "end" else int(at)
        items[at:at] = [{"added": now(), "modified": now(), "item": x} for x in added]
    elif method == "PUT" and not rest:
        for change in body.get("IndexedItems", []):
            index = int(change["Index"])
            if not 0 <= index < len(items):
                raise RestError("404 Not Found", f"no item {index}")
            items[index] = {**items[index], "modified": now(), "item": clean(change["Item"])}
    elif rest == "/DeleteList" or (method == "DELETE" and not rest):
        indexes = {int(x["Index"]) for x in body.get("IndexedItems", [])}
        ids = {x.get("ItemId") for x in body.get("Items", [])}
        items[:] = [] if not indexes and not ids else [
            x for i, x in enumerate(items) if i not in indexes and x["item"]["ItemId"] not in ids]
    elif found := re.fullmatch(r"/index\((\d+)\)", rest):
        index = int(found[1])
        if not 0 <= index < len(items):
            raise RestError("404 Not Found", f"no item {index}")
        moved = items.pop(index)
        if method != "DELETE":
            items.insert(int(query.get("insertIndex", ["0"])[0]), moved)
    else:
        raise RestError("405 Method Not Allowed", f"{method} on a list")
    store.save(held)
    return metadata(held)


def fixed(answer: dict):
    return lambda method, match, query, body, state: answer


USER = r"/users/xuid\((?P<xuid>\d+)\)"
LOCALE = r"[A-Za-z]{2}-[A-Za-z]{2}"
ROUTES = [(re.compile(pattern), methods, handler) for pattern, methods, handler in (
    (USER + r"/lists/(?P<kind>[^/]+)/(?P<name>[^/]+)(?P<rest>/.*)?", None, lists),
    (rf"/media/{LOCALE}/fields", ("GET",), fixed({"Fields": "all"})),
    (rf"/media/{LOCALE}/contentRating", ("GET",), fixed({"CrossMediaRatingToken": ""})),
    # No catalogue: a query finds nothing.
    (rf"/media/{LOCALE}/(?:browse|details|related|crossMediaGroupSearch)", ("GET",),
     fixed({"Items": [], "Totals": []})),
    (USER + r"/beacons/titles", ("GET",), fixed({"beaconList": []})),
    (r"/social/jumpin" + USER + r"/friends", ("GET",), fixed({"friendWithBeaconsList": []})),
    (r"(?:/preview)?(?:/users/[^/]+)?/activity/(?:history|people/[^/]+/feed)(?:/.*)?", ("GET",),
     fixed({"numItems": 0, "activityItems": [], "contToken": ""})),
    (r"/storage" + USER + r"/savedgames", ("GET",),
     fixed({"quotaInfo": {"usedBytes": 0, "quotaBytes": CLOUD_QUOTA}})),
    (r"/storage" + USER + r"/savedgames/titles", ("GET",),
     fixed({"titles": [], "pagingInfo": {"continuationToken": ""}})),
    (r"/storage" + USER + r"/savedgames(?:/titles/[^/]+)?/files", ("GET",),
     fixed({"savedGames": [], "pagingInfo": {"continuationToken": ""}})),
    (USER + r"/devices", ("GET",), fixed({"userDeviceAssociations": []})),
)]


def hosts() -> set[str]:
    return {urlsplit(root).hostname for root in HIVE.values()}


def answer(method: str, target: str, body: bytes, state: Path | None = None) -> tuple[str, bytes]:
    """The status and JSON for one request to the hosts HIVE names."""
    parts = urlsplit(target)
    path = unquote(parts.path)
    try:
        for pattern, methods, handler in ROUTES:
            match = pattern.fullmatch(path)
            if not match:
                continue
            if methods and method not in methods:
                raise RestError("405 Method Not Allowed", f"{method} {path}")
            try:
                sent = json.loads(body) if body.strip() else {}
                if not isinstance(sent, dict):
                    raise ValueError("the body is not an object")
                result = handler(method, match, parse_qs(parts.query), sent, state or STATE)
            except (ValueError, KeyError, TypeError) as error:
                raise RestError("400 Bad Request", f"{type(error).__name__}: {error}") from error
            LOG.info("rest answer: %s %s: 200", method, target)
            return "200 OK", json.dumps(result).encode()
        raise RestError("404 Not Found", "no handler for this path")
    except RestError as error:
        LOG.warning("rest refused: %s %s (%s): %s; body %r", method, target, error.status, error,
                    body[:600])
        return error.status, b""
