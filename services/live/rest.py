"""The Live web services the dashboard, XAM and the online modules call as JSON over HTTP.

The originals build each address from a Live Hive value ("{LiveHive:ListServiceUriRoot}/users/
xuid({xuid})/lists/{listType}/{listName}") and carry the layout of every request and answer beside
it ("body{t:item,...}[?{t:item,...}[ListMetadata{...}[ListVersion{t:uint,...},...". Without the Live
Hive value there is no address: My Pins and the Activity Feed waited for ever and Bing's search
box answered 80004005 (walk run 50994384398). The names and members below are the originals' own.

What a new member of this service has is mostly nothing: no feed, no cloud saves, no registered
consoles. Pins are real and kept in state/lists-<xuid>.json; so are beacons and what members and
their friends play (beacons.py). The store and search know the products on the archived pages
(catalogue.py). A request for anything else is refused (404) and logged.

The addresses are https, as the originals' own default for search is
(https://eds.xboxlive.com/media); web.py answers them under the service's certificate. A module's
request goes out once XAM has a token for the member (walk run 51095462541 opened My Pins), which
it asks XSTS for only after the title's own sign-in event is set in guest memory. My Activity gets
its tokens itself (xtoken.py).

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
from xml.sax.saxutils import escape

import beacons
import catalogue  # noqa: E402
import epix

LOG = logging.getLogger("live.rest")
STATE = Path(__file__).resolve().parent / "state"

HIVE = {
    "ListServiceUriRoot": "https://eplists.xboxlive.com",
    "EDSUriRoot": "https://eds.xboxlive.com",
    "EDSAnonymousUriRoot": "https://eds.xboxlive.com",
    # Dash.Search's built-in default for this value ends in /media too.
    "SearchDataURL": "https://eds.xboxlive.com/media",
    "SearchDataAnonymousURL": "https://eds.xboxlive.com/media",
    # Words to choose while typing; the built-in default is Bing, https://ssl-api.bing.com/qsonhs.aspx.
    "SearchAutosuggestURL": "https://eds.xboxlive.com/qsonhs.aspx",
    "LiveServiceUrl.beacons": "https://beacons.xboxlive.com",
    "LiveServiceUrl.socialaggregation": "https://social.xboxlive.com",
    "LiveServiceUrl.activity": "https://activity.xboxlive.com",
    "LiveServiceUrl.settings": "https://settings.xboxlive.com",
    "LiveServiceUrl.savedgames": "https://savedgames.xboxlive.com",
    "LiveServiceUrl.roamingprofile": "https://roamingprofile.xboxlive.com",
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
    """One member's lists (list type and name; My Pins is QUEUE/XBLQueue)."""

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
        # RemovePins names the pins as ?indexes=0,2; DeleteList empties the list.
        indexes = {int(x) for x in re.split("[,;]", query.get("indexes", [""])[0]) if x}
        if not indexes and rest != "/DeleteList":
            raise RestError("400 Bad Request", "DELETE without indexes")
        items[:] = [] if rest else [x for i, x in enumerate(items) if i not in indexes]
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


# The media catalogue ("EDS"). A caller that accepts JSON gets JSON. The dashboard's store pages do not
# say so: Marketplace.Query (Lua) hands their answer to MPXml.ParseXml and reads Items.Item of
# whatever the root is. Dash.Search's own reader takes only a root named Response, a picture's use
# from Purposes/Purpose, and its counts from the MediaItemTypes of each media group's counter.
def media_xml(result: dict) -> bytes:
    """A catalogue answer as XML: a list's entries take the singular of its name."""
    def node(name, value):
        if isinstance(value, list):
            return f"<{name}>{''.join(node(SINGULAR[name], x) for x in value)}</{name}>"
        if isinstance(value, dict):
            return f"<{name}>{''.join(node(k, v) for k, v in value.items())}</{name}>"
        return f"<{name}>{escape(str(value))}</{name}>"
    return ('<?xml version="1.0" encoding="utf-8"?>' + node("Response", result)).encode("utf-8")


SINGULAR = {"Items": "Item", "Totals": "ResultCounter", "Images": "Image",
            "Purposes": "Purpose", "MediaItemTypes": "ResultCounter"}
PRODUCT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
CATALOGUE_PAGE = 25
SUGGESTIONS = 10
# The kind being searched for, by the name Bing had for it; bbxcomplete is everything.
SUGGESTED_GROUPS = {"bbxgames": "GameType", "bbxvideo": "MovieType.TVType", "bbxmovies": "MovieType",
                    "bbxtv": "TVType", "bbxwebvideo": "WebVideoType", "bbxmusic": "MusicType",
                    "bbxapps": "AppType"}
APP_ID = re.compile(r"66acd000-77fe-1000-9115-d802([0-9a-f]{8})")
# The pictures the app page looks for (DataSet.AppInfo, _AppImageRank).
APP_IMAGES = ((300, 300), (219, 300))


def totals(found: list[dict]) -> list[dict]:
    """How many products there are: all of them first, where the store pages (DataSet.EDSBrowse) look,
    then those of each media group, by type, for the search page."""
    groups: dict[str, dict[str, int]] = {}
    for x in found:
        types = groups.setdefault(x["MediaGroup"], {})
        types[x["MediaItemType"]] = types.get(x["MediaItemType"], 0) + 1
    return [{"Name": "Total", "Count": len(found)}] + [
        {"Name": group, "Count": sum(types.values()),
         "MediaItemTypes": [{"Name": name, "Count": count} for name, count in types.items()]}
        for group, types in groups.items()]


def listing(found: list[dict], query: dict) -> dict:
    """One page of products."""
    query = {name.lower(): value for name, value in query.items()}
    skip = number(query, "skipitems", 0)
    count = min(number(query, "maxitems", CATALOGUE_PAGE), CATALOGUE_PAGE)
    return {"Items": found[skip:skip + count], "Totals": totals(found)}


def recommendations(method, match, query, body, state):
    """Products of the types asked for. There is nothing to base a choice on, so each day shows
    another part of the catalogue, the same one all day."""
    found = catalogue.of_types(query.get("DesiredMediaItemTypes", [""])[0])
    if found:
        start = datetime.date.today().toordinal() * 7 % len(found)
        found = found[start:] + found[:start]
    return listing(found, query)


def search(method, match, query, body, state):
    """The products a search finds, or those of the types a browsing page lists. A browse with an id
    asks for the parts of one product, a show's seasons, of which nothing is known."""
    if "id" in query:
        return listing([], query)
    words = query.get("q", [""])[0]
    kinds = query.get("desiredMediaItemTypes", query.get("DesiredMediaItemTypes", [""]))[0]
    return listing(catalogue.matching(words, kinds), query)


def suggestions(method, match, query, body, state):
    """Names for the words typed so far, in the form of Bing's answer (Dash.Search reads
    AS/Results/Suggests/Txt and has room for ten)."""
    found = catalogue.matching(query.get("q", [""])[0],
                               SUGGESTED_GROUPS.get(query.get("ds", [""])[0], ""))
    names = list(dict.fromkeys(x["Name"] for x in found))[:SUGGESTIONS]
    return {"AS": {"Results": [{"Suggests": [{"Txt": name} for name in names]}] if names else []}}


def details(method, match, query, body, state):
    """What is known of the products asked for: the name and pictures on their archived tiles. No
    description, rating or offer survives; an unknown id is not listed."""
    known = catalogue.current()
    asked_ids = PRODUCT_ID.findall(query.get("ids", [""])[0].lower())
    items = [known[asked] for asked in asked_ids if asked in known]
    if query.get("mediaGroup") == ["AppType"]:
        apps = epix.apps_by_title()
        for asked in APP_ID.finditer(query.get("ids", [""])[0].lower()):
            if app := apps.get(asked[1]):
                items.append({
                    "MediaGroup": "AppType", "MediaItemType": "XboxApp", "ID": asked[0],
                    "Name": app[0], "TitleId": int(asked[1], 16),
                    "Images": [catalogue.box_art(app[1].split("#")[0], w, h)
                               for w, h in APP_IMAGES]})
    return {"Items": items, "Totals": []}


def number(query: dict, name: str, default: int | None = None) -> int:
    if name not in query and default is not None:
        return default
    return int(query[name][0])


def beacon_titles(method, match, query, body, state):
    if "view" not in query:
        return beacons.beacon_list(int(match["xuid"]), state)
    if query["view"] != ["allBeaconable"]:
        raise RestError("400 Bad Request", f"view {query['view']}")
    return beacons.titles(int(match["xuid"]), number(query, "skipItems", 0),
                          number(query, "maxItems", beacons.MAX_TITLES), state)


def beacon(method, match, query, body, state):
    xuid, title = int(match["xuid"]), int(match["title"])
    if method == "PUT":
        try:
            beacons.set_beacon(xuid, title, str(body.get("beaconText") or ""), state)
        except beacons.BeaconError as error:
            raise RestError("403 Forbidden", str(error)) from error
        return {}
    if method == "DELETE":
        if not beacons.remove_beacon(xuid, title, state):
            raise RestError("404 Not Found", "no such beacon")
        return {}
    for entry in beacons.beacon_list(xuid, state)["beaconList"]:
        if entry["titleId"] == title:
            return entry
    raise RestError("404 Not Found", "no such beacon")


def played_titles(method, match, query, body, state):
    """My Activity (view=mytitles), one title's counts (titleId), or What's Hot."""
    xuid = int(match["xuid"])
    if "titleId" in query:
        return beacons.title_count(xuid, number(query, "titleId"), state)
    if "view" not in query:
        return beacons.friends_titles(xuid, state)
    if query["view"] != ["mytitles"]:
        raise RestError("400 Bad Request", f"view {query['view']}")
    return beacons.my_titles(xuid, state)


def playing_friends(method, match, query, body, state):
    """The friends who play one title (the Guide), or those with beacons (the Social page)."""
    if "title" in query:
        return beacons.title_friends(int(match["xuid"]), number(query, "title"), state)
    return beacons.friends_beacons(int(match["xuid"]), state)


def fixed(answer: dict):
    return lambda method, match, query, body, state: answer


USER = r"/users/xuid\((?P<xuid>\d+)\)"
LOCALE = r"[A-Za-z]{2}-[A-Za-z]{2}"
ROUTES = [(re.compile(pattern), methods, handler) for pattern, methods, handler in (
    (USER + r"/lists/(?P<kind>[^/]+)/(?P<name>[^/]+)(?P<rest>/.*)?", None, lists),
    (rf"/media/{LOCALE}/fields", ("GET",), fixed({"Fields": "all"})),
    # The titles with a badge for playing on Xbox One too: eight hexadecimal digits each. The list
    # is not archived. Without an answer Dash.BCTitles fails, and with it every catalogue item.
    (r"/settings/feature/backcompat/settings/360titles", ("GET",), fixed({"360TITLES": ""})),
    (rf"/media/{LOCALE}/contentRating", ("GET",), fixed({"CrossMediaRatingToken": ""})),
    (rf"(?i:/media/{LOCALE}/details)", ("GET",), details),
    (rf"(?i:/media/{LOCALE}/Recommendations)", ("GET",), recommendations),
    (rf"(?i:/media/{LOCALE}/(?:browse|crossMediaGroupSearch))", ("GET",), search),
    (r"/qsonhs\.aspx", ("GET",), suggestions),
    (rf"(?i:/media/{LOCALE}/related)", ("GET",), fixed({"Items": [], "Totals": []})),
    (USER + r"/beacons/titles", ("GET",), beacon_titles),
    (USER + r"/beacons/titles/(?P<title>\d+)", ("GET", "PUT", "DELETE"), beacon),
    (USER + r"/beacons/titles/\d+/defaultText", ("GET",),
     fixed({"defaultBeaconText": beacons.DEFAULT_TEXT})),
    (r"/social/jumpin" + USER + r"/titles", ("GET",), played_titles),
    (r"/social/jumpin" + USER + r"/friends", ("GET",), playing_friends),
    (r"(?:/preview)?(?:/users/[^/]+)?/activity/(?:history|people/[^/]+/feed)(?:/.*)?", ("GET",),
     fixed({"numItems": 0, "activityItems": [], "contToken": ""})),
    (r"/storage" + USER + r"/savedgames", ("GET",),
     fixed({"quotaInfo": {"usedBytes": 0, "quotaBytes": CLOUD_QUOTA}})),
    (r"/storage" + USER + r"/savedgames/titles", ("GET",),
     fixed({"titles": [], "pagingInfo": {"continuationToken": ""}})),
    (r"/storage" + USER + r"/savedgames(?:/titles/[^/]+)?/files", ("GET",),
     fixed({"savedGames": [], "pagingInfo": {"continuationToken": ""}})),
    (USER + r"/devices/?", ("GET",), fixed({"userDeviceAssociations": []})),
)]


def hosts() -> set[str]:
    return {urlsplit(root).hostname for root in HIVE.values()}


def wants_xml(target: str, accept: str) -> bool:
    """Whether the answer is a catalogue answer for a caller that does not take JSON."""
    return target.lower().startswith("/media/") and "json" not in accept.lower()


def answer(method: str, target: str, body: bytes, state: Path | None = None,
           accept: str = "application/json") -> tuple[str, bytes]:
    """The status and body (JSON, or XML where wants_xml) for one request to the hosts HIVE names."""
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
            return "200 OK", (media_xml(result) if wants_xml(target, accept)
                              else json.dumps(result).encode())
        raise RestError("404 Not Found", "no handler for this path")
    except RestError as error:
        LOG.warning("rest refused: %s %s (%s): %s; body %r", method, target, error.status, error,
                    body[:600])
        return error.status, b""
