"""The service's Epix home manifest: the dashboard's hub channels for a member on Live.

The 17559 dashboard's homepage manager (dash 9232BDF0) reads EpixXManUriRoot and
EpixXManManifestUriPath from the Live Hive and, once the member is on Live, asks for
<root><path>dashhome.xml with the console's locale in place of "$locale" (run 49205560497:
GET http://manifest.xboxlive.com/epix/en-US/dashhome.xml, again every minute while it has none).
Until a manifest arrives it shows its built-in dashhome-offline.xml, whose hub tiles ask the user
to connect to Xbox Live.

The manifest uses the schema Epix::XmlDefReadManifest reads (manifest, channel, channeldef,
slotgroup, slot, deepasset, onclick, condition, metadata ...): channel ids HOME, social, GAMES,
VIDEO, APPS and SETTINGS, the layout templates and icons the dashboard carries (epix://,
common://), its own command names (EcNavToURI, EcShowGamerCard ...) and its own resource strings
(%EvResStr(id)%). Microsoft's own home pages, with their marketplace promotions, are gone; this is
the service's own home (layout "service"); genuine homes can be staged beside it and
switched between (see layouts below). It offers what the console and this service can do: the disc tray, pins,
recently played, the member's profile, the libraries and the settings. Marketplace browsing and
search, which this service does not provide, are shown disabled, as the offline home shows them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape

PATH_PREFIX = "/epix/"
HOME_MANIFEST = "dashhome.xml"


@dataclass
class Slot:
    name: str
    strings: str = ""            # resource id prefix: <prefix>_VUI_DISPLAY, _DISPLAY_ALT, _PRON
    icon: str = ""               # common:// icon shown by the EsLiveTile scene
    cmd: str = ""
    params: tuple[str, ...] = ()
    condition: str = ""
    enabled: bool = True
    definition: str = ""         # a built-in slot (slot://...)
    controller: bool = False     # showcontrollerrequired
    response: str = ""

    def xml(self) -> str:
        if self.definition:
            return f"<slot><definitionpath>{escape(self.definition)}</definitionpath></slot>"
        attrs = ' showcontrollerrequired="Yes"' if self.controller else ""
        out = [f"<slot{attrs}>"]
        if not self.enabled:
            out.append("<metadata><property><name>enabled</name><value>no</value></property>"
                       "</metadata>")
        out.append(f"<name>{escape(self.name)}</name>")
        if self.condition:
            out.append(f"<condition>{escape(self.condition)}</condition>")
        if self.strings:
            s = self.strings
            out.append(f"<description>%EvResStr({s}_VUI_DISPLAY)%</description><vui>"
                       f"<visiblephrase>%EvResStr({s}_VUI_DISPLAY_ALT)%</visiblephrase>"
                       f"<phrase>%EvResStr({s}_VUI_PRON)%</phrase>")
            if self.response:
                out.append(f"<responsetype>{self.response}</responsetype>")
            if self.controller:
                out.append("<message>%EvComResStr(IDS_CONTROLLER_REQUIRED_VUI_MESSAGE)%</message>")
            out.append("</vui>")
        if self.icon:
            out.append("<deepasset><format>EpixScene</format><path>EsLiveTile</path>"
                       f"<param>{escape(self.icon)}</param></deepasset>")
        if self.cmd and self.enabled:
            out.append("<onclick><button>A</button><action>EpixCmd</action>"
                       f"<cmd>{escape(self.cmd)}</cmd>")
            for i, param in enumerate(self.params):
                tag = "param" if i == 0 else f"param{i + 1}"
                out.append(f"<{tag}>{escape(param)}</{tag}>")
            out.append("</onclick>")
        out.append("</slot>")
        return "".join(out)


@dataclass
class Channel:
    id: str
    template: str = ""
    strings: str = ""            # IDS_CHANNEL_<x>: _VUI_DISPLAY and _VUI_PRON
    groups: list[list[Slot]] = field(default_factory=list)
    definition: str = ""         # a built-in channel (channel://...)
    vui_context: str = ""
    condition: str = ""

    def xml(self) -> str:
        out = [f"<channel><id>{self.id}</id>"]
        if self.definition:
            out.append(f"<definitionpath>{escape(self.definition)}</definitionpath></channel>")
            return "".join(out)
        if self.vui_context:
            out.append("<metadata><property><name>VuiContext</name>"
                       f"<value>{self.vui_context}</value></property></metadata>")
        out.append(f'<channeldef layouttemplate="{self.template}">')
        if self.condition:
            out.append(f"<condition>{escape(self.condition)}</condition>")
        out.append(f"<description>%EvResStr({self.strings}_VUI_DISPLAY)%</description>"
                   f"<vui><phrase>%EvResStr({self.strings}_VUI_PRON)%</phrase></vui>")
        for group in self.groups:
            out.append("<slotgroup>" + "".join(slot.xml() for slot in group) + "</slotgroup>")
        out.append("</channeldef></channel>")
        return "".join(out)


ONE_SCREEN = "epix://TemplateOffline1HD.xur"   # four slot groups: small, hero, small, small

PINS = Slot("Pins", "IDS_SLOT_PINS", "common://ico_64x_overlay_bookmark.png", enabled=False,
            response="Maintain")
RECENT = Slot("Recent", "IDS_SLOT_QUICKPLAY", "common://ico_64x_clock.png", "EcNavToURI",
              ("contentlibrary:_SlotCount=10;SortOrder=2;_Launch=true;_Quickplay",),
              response="Maintain")
PROFILE = Slot("Profile", "IDS_SLOT_SETTINGS_PROFILE", "common://ico_64x_pic.png",
               "EcShowGamerCard", condition="EcoUserSignedIn()", controller=True,
               response="RequestYesNo")


def library(name: str, strings: str, icon: str, uri: str) -> Slot:
    return Slot(name, strings, icon, "EcNavToURI", (uri,), response="SceneNavigate")


def unavailable(name: str, strings: str, icon: str) -> Slot:
    """A marketplace slot: the service has no marketplace, so the slot is shown disabled."""
    return Slot(name, strings, icon, enabled=False)


def hub_channel(id_: str, strings: str, collection: Slot, browse: Slot, search: Slot,
                vui_context: str = "", condition: str = "") -> Channel:
    return Channel(id_, ONE_SCREEN, strings, [[collection], [RECENT], [browse], [search]],
                   vui_context=vui_context, condition=condition)


def settings_slot(name: str, key: str, icon: str, cmd: str, *params: str, **kw) -> Slot:
    return Slot(name, f"IDS_SLOT_SETTINGS_{key}", f"common://ico_64x_{icon}.png", cmd, params,
                controller=kw.pop("controller", True), response="RequestYesNo", **kw)


CHANNELS = [
    Channel("HOME", ONE_SCREEN, "IDS_CHANNEL_HOME", [
        [Slot("Disc", definition="slot://DiscInTray")],
        [PROFILE],
        [PINS],
        [RECENT],
    ]),
    Channel("social", definition="channel://BuiltIn.Social.Lua.Offline.xzp"),
    hub_channel("GAMES", "IDS_CHANNEL_GAMES",
                library("Collection", "IDS_SLOT_GAMES_COLLECTION", "common://ico_64x_controller.png",
                        "gameslibrary:_RootTitle=%slot_description%;"),
                unavailable("Browse Games", "IDS_SLOT_GAMES_MARKETPLACE",
                            "common://ico_64x_marketplace.png"),
                unavailable("Search Games", "IDS_SLOT_GAMES_SEARCH", "common://ico_64x_search.png"),
                vui_context="game"),
    hub_channel("VIDEO", "IDS_CHANNEL_VIDEO",
                library("Collection", "IDS_SLOT_VIDEO_COLLECTION", "common://ico_64x_apps.png",
                        "applibrary:Category=4;_LibraryType=video;"),
                unavailable("Browse Videos", "IDS_SLOT_VIDEO_MARKETPLACE",
                            "common://ico_64x_marketplace.png"),
                unavailable("Search Videos", "IDS_SLOT_VIDEO_SEARCH", "common://ico_64x_search.png"),
                vui_context="video", condition="EcoVideoMarketplaceAvailable()"),
    hub_channel("APPS", "IDS_CHANNEL_APPS",
                library("Collection", "IDS_SLOT_APPS_COLLECTION", "common://ico_64x_apps.png",
                        "applibrary:_LibraryType=apps;"),
                unavailable("Browse Apps", "IDS_SLOT_APPS_MARKETPLACE",
                            "common://ico_64x_marketplace.png"),
                unavailable("Search Apps", "IDS_SLOT_APPS_SEARCH", "common://ico_64x_search.png")),
    Channel("SETTINGS", "epix://template6hd.xur", "IDS_CHANNEL_SETTINGS", [
        [settings_slot("System", "SYSTEM", "console", "EcNavToSettings")],
        [PROFILE],
        [settings_slot("Preferences", "PREFERENCES", "settingspreferences", "EcShowOptionsUI")],
        [settings_slot("Kinect", "KINECTID", "kinect_device", "EcNavToSceneInApp",
                       "consolesettings.xzp", "KinectSettings.xur",
                       condition="EcoKinectAvailable()"),
         settings_slot("Kinect (Disabled)", "KINECTID", "kinect_device", "", enabled=False)],
        [settings_slot("Account", "ACCOUNT", "accountmanagement", "EcAccountManagement",
                       condition="EcoConnectedToLive()")],
        [settings_slot("Online Safety", "ONLINESAFETY", "privacy", "EcNavToPamApp",
                       "dash.privacyui.xex", condition="EcoConnectedToLive()")],
        [settings_slot("Family", "FAMILY", "family", "EcNavToFamilySettings")],
        [settings_slot("Turn Off", "TURNOFF", "turnoff", "EcShutdownConsole",
                       controller=False)],
    ]),
]


def home_manifest() -> bytes:
    body = "".join(channel.xml() for channel in CHANNELS)
    return ('<?xml version="1.0" encoding="utf-8"?>\r\n<manifest><id>nuihub</id>'
            f"<defaultchannelid>HOME</defaultchannelid>{body}</manifest>").encode("utf-8")


XSIGNER_HEADER = 0x130
XSIGNER_MAGIC = b"YTGR"
SERVICE_LAYOUT = "service"


def genuine_file(data: bytes) -> bytes:
    """The bytes to serve for a genuine Epix file. A signed one (an XSigner header, "YTGR",
    0x130 bytes, before the XML; XamVerifyXSignerSignatureHelper) is served unchanged, and the
    original dashboard verifies it. A copy whose header is all zero carries no signature: the
    header is dropped and the XML served alone, which the dashboard takes only with the opt-in
    unsigned-home override (enhanced/metro_unsigned_epix.hpp). Unsigned XML is served as it is,
    under the same override."""
    if data[:4] == XSIGNER_MAGIC:
        return data
    if len(data) > XSIGNER_HEADER and not any(data[:XSIGNER_HEADER]):
        data = data[XSIGNER_HEADER:]
    if not data.lstrip(b"\xef\xbb\xbf").lstrip().startswith((b"<?xml", b"<manifest")):
        raise ValueError("not an Epix XML file")
    return data


# Experiment flights. Microsoft's 2013 homes split some slots by treatment: a <slot condition=
# "@treatment.90000:0 == 90001"> (or "... in [90003,90004]") shows only to a console the service
# enrolled in that arm of experiment 90000. The dashboards of the time took the attribute; 17559
# takes only showcontrollerrequired and showdesc on a <slot> (dash 9232D7B8) and drops the whole
# slot group for any other, so the 2013 home lost its hero and welcome groups. Enrolment was the
# service's part, and this service enrols no console in any experiment: it leaves treatment slots
# out, and every slot group keeps its ordinary slots.
SLOT_TREATMENT = re.compile(rb'<slot condition="@treatment\.[^"]*">.*?</slot>\s*', re.S)


def assign_treatments(data: bytes) -> bytes:
    """The XML as a console enrolled in no experiment sees it (SLOT_TREATMENT)."""
    return SLOT_TREATMENT.sub(b"", data)


# The 2012 layout is an export of Epix's preview server (<description>PREVIEW</description>,
# infomode "description", which shows "Culture: [en-US]" in place of the gamertag). Preview sent
# testers every audience's content at once, with the targeting written into the labels: channel
# names tagged [B]/[C]/[H] and each slot's description3 ("Validation - Green | Current",
# "Subscription Tier - Silver", "Game Played - RockBand"). The retail service evaluated that
# targeting and sent each console only its own. assign_preview_audience does that for the
# project's member: a retail console (not in a beta, validation or take-home audience), Gold, no
# TV provider app installed, no subscription about to end, none of the targeted games played.
PREVIEW = b"<description>PREVIEW</description>"
CHANNEL = re.compile(rb"[ \t]*<channel>.*?</channel>\s*", re.S)
SLOT = re.compile(rb"[ \t]*<slot\b[^>]*>.*?</slot>\s*", re.S)
# Channels for other audiences: tester-only hubs, and TV hubs for a provider app being installed.
PREVIEW_ONLY_CHANNEL = re.compile(rb"<id>(?:PRE_RELEASE_\w*|PLAYGROUNDS|TV___(?!NOT_)\w*INSTALLED\w*)</id>")
# Slot targeting the member does not meet.
OTHER_AUDIENCE_SLOT = re.compile(rb"<description3>[^<]*(?:Validation - |Beta - |TakeHome - |Hidden|"
                                 rb"Subscription Tier - Silver|Subscription Type:|Sub Ending|"
                                 rb"(?<!Not )Game Played - )")
PREVIEW_TAG = re.compile(rb"(<description>)(?:\[[A-Z]\])+ ")


def assign_preview_audience(data: bytes) -> bytes:
    """A preview-server export as the retail service sent it to the member (PREVIEW)."""
    if PREVIEW not in data:
        return data
    channels, social = [], []
    for match in CHANNEL.finditer(data):
        block = match.group(0)
        if PREVIEW_ONLY_CHANNEL.search(block):
            continue
        if b"<id>SOCIAL</id>" in block:
            social.append(block)
        channels.append(block)
    # Two social hubs: the retail one is the Avatar Store storefront every retail manifest names.
    if len(social) > 1:
        keep = next((b for b in social if b"avatareditor:storelist:storefront" in b), social[0])
        channels = [b for b in channels if b not in social or b is keep]
    first = CHANNEL.search(data)
    head = data[:first.start()] if first else data
    tail = data[[m for m in CHANNEL.finditer(data)][-1].end():] if first else b""
    body = b"".join(channels)
    body = SLOT.sub(lambda m: b"" if OTHER_AUDIENCE_SLOT.search(m.group(0)) else m.group(0), body)
    body = PREVIEW_TAG.sub(rb"\1", body)
    head = head.replace(b"<infomode>description</infomode>", b"<infomode>Gamertag</infomode>")
    head = re.sub(rb"[ \t]*<description2>Culture: [^<]*</description2>\s*", b"", head, count=1)
    return head + body + tail


# Layouts: the service's own home, and genuine homes staged under <content>/epix/<name>/ (their
# dashhome.xml, the other Epix XML they name, and assets/ with the images they show, by asset
# id). Which one the console gets is <state>/epix-layout (one line, a layout name), read on each
# request, so a switch reaches a running console at its next poll (about a minute); without it,
# the service's default (--epix-layout).
CONTENT: Path | None = None
# The pages a home opens (tools/fetch_epix_pages.py), for whichever genuine layout names them.
PAGES = "epix-pages"
STATE: Path | None = None
DEFAULT_LAYOUT = SERVICE_LAYOUT


def layouts() -> list[str]:
    staged = sorted(d.name for d in (CONTENT / "epix").iterdir()
                    if (d / HOME_MANIFEST).is_file()) if CONTENT and (CONTENT / "epix").is_dir() else []
    return [SERVICE_LAYOUT] + staged


def current_layout() -> str:
    chosen = DEFAULT_LAYOUT
    if STATE is not None and (STATE / "epix-layout").is_file():
        chosen = (STATE / "epix-layout").read_text().strip()
    if chosen not in layouts():
        raise LookupError(f"Epix layout {chosen!r} is not staged (have {', '.join(layouts())})")
    return chosen


def use_layout(name: str) -> None:
    if name not in layouts():
        raise LookupError(f"Epix layout {name!r} is not staged (have {', '.join(layouts())})")
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / "epix-layout").write_text(name + "\n")


# What Dash.Search looks for (main.lua, _EnabledProperties). It opens its page only when at least
# one is TRUE; the archived 2015 copy names none, because Bing had left by then. The matching
# ...Term properties suggest something to say, and are left out: there is no catalogue to name from.
SEARCH_SETTINGS = "searchsettings.xml"
SEARCH_CATEGORIES = ("Music", "Movies", "Tv", "Games", "Apps", "WebVideo", "LiveTV", "Sports")


def search_settings() -> bytes:
    """The settings of the search page. Its reader counts the white space between elements, so
    there is none."""
    properties = "".join(f"<property><name>{name}Enabled</name><value>TRUE</value></property>"
                         for name in SEARCH_CATEGORIES)
    return (f"<manifest><channel><metadata>{properties}</metadata></channel></manifest>").encode()


# Browse Apps. The one copy of DashAppsMP.xml left has no channels: Microsoft had emptied the page by
# then, and the dashboard waits for ever on a page with nothing in it (walk run 51143847775). The
# other archived pages still show many apps, so the service composes the page from those tiles: the
# app's own name, picture and command, on the template of Microsoft's own page of all the sports
# apps (exl-xboxsportsallapps.xml: template6hd, eight tiles a channel).
APPS_PAGE = "DashAppsMP.xml"
APPS_PER_CHANNEL = 8
APP_SLOT = re.compile(r"<slot[ >](?:(?!</slot>).)*</slot>", re.S)
APP_COMMAND = re.compile(r"<param>((?:app|appdetails):(?:MediaId=)?"
                         r"(?:66acd000-77fe-1000-9115-d802)?([0-9a-f]{8});?)</param>", re.I)
APP_NAME = re.compile(r"<visiblephrase>\s*([^<]*?)\s*</visiblephrase>")
APP_IMAGE = re.compile(r"<shallowimg>([^<]*?([0-9a-f-]{36}\.(?:jpe?g|png))[^<]*)</shallowimg>", re.I)


def app_catalogue(folders: list[Path]) -> dict[str, tuple[str, str, str]]:
    """Title id: (name, picture URL, command) of each app the pages in the folders open. Only tiles that open the app itself, have a name and show a picture that is staged."""
    found: dict[str, tuple[str, str, str]] = {}
    for folder in folders:
        for page in sorted(folder.glob("*.xml")):
            for slot in APP_SLOT.findall(page.read_bytes().decode("utf-8", "ignore")):
                command, name, image = (r.search(slot) for r in (APP_COMMAND, APP_NAME, APP_IMAGE))
                if not (command and name and name[1] and image):
                    continue
                if not any((f / "assets" / image[2].lower()).is_file() for f in folders):
                    continue
                found.setdefault(command[2].lower(), (name[1], image[1], command[1]))
    return found


def apps_by_title() -> dict[str, tuple[str, str, str]]:
    """app_catalogue for the current layout; empty for the service's own home."""
    layout = current_layout()
    if CONTENT is None or layout == SERVICE_LAYOUT:
        return {}
    return app_catalogue([CONTENT / PAGES, CONTENT / "epix" / layout])


def app_tiles(folders: list[Path]) -> list[tuple[str, str, str]]:
    return sorted(app_catalogue(folders).values(), key=lambda tile: tile[0].lower())


def apps_page(folders: list[Path]) -> bytes | None:
    tiles = app_tiles(folders)
    if not tiles:
        return None
    channels = []
    for start in range(0, len(tiles), APPS_PER_CHANNEL):
        groups = "".join(
            f"<slotgroup><slot><name>{name}</name><vui><visiblephrase>{name}</visiblephrase>"
            f"<phrase>{name}</phrase></vui><shallowimg>{image}</shallowimg><onclick>"
            "<button>A</button><helptext>Select</helptext><action>EpixCmd</action>"
            f"<cmd>EcNavToURI</cmd><param>{command}</param></onclick></slot></slotgroup>"
            for name, image, command in tiles[start:start + APPS_PER_CHANNEL])
        channels.append(f"<channel><id>apps_{len(channels) + 1}</id>"
                        '<channeldef layouttemplate="epix://template6hd.xur"><type>online</type>'
                        f"{groups}</channeldef></channel>")
    return ('<?xml version="1.0" encoding="utf-8"?>\r\n<manifest><id>DashAppsMP</id>'
            "<culture>en-US</culture><defaultchannelid>apps_1</defaultchannelid>"
            "<infomode>Description</infomode>"
            "<description>DashAppsMP</description><description2>browse apps</description2>"
            f"<surface>no</surface>{''.join(channels)}</manifest>").encode("utf-8")


def lookup(path: str) -> bytes | None:
    """The file for a request under PATH_PREFIX: <locale>/<name>. One layout serves every
    locale; the dashboard's own resource strings are localized on the console."""
    if not path.startswith(PATH_PREFIX):
        return None
    parts = path[len(PATH_PREFIX):].split("/")
    if len(parts) != 2 or not parts[0] or not re.fullmatch(r"[A-Za-z0-9_.\-]+\.xml", parts[1]):
        return None
    if parts[1] == SEARCH_SETTINGS:
        return search_settings()
    layout = current_layout()
    if layout == SERVICE_LAYOUT:
        return home_manifest() if parts[1] == HOME_MANIFEST else None
    if parts[1] == APPS_PAGE:
        page = apps_page([CONTENT / PAGES, CONTENT / "epix" / layout])
        if page:
            return page
    file = CONTENT / "epix" / layout / parts[1]
    if not file.is_file():
        file = CONTENT / PAGES / parts[1]
    if not file.is_file():
        return None
    data = genuine_file(file.read_bytes())
    return data if data[:4] == XSIGNER_MAGIC else assign_preview_audience(assign_treatments(data))


ASSET = re.compile(r"(?:/assets|/shaxam/[0-9]{4})/[0-9a-f]{2}/[0-9a-f]{2}/([0-9a-f\-]{36})\."
                   r"(jpg|jpeg|png|lzp|wmv|xml)")
ASSET_TYPES = {"jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "lzp": "application/octet-stream", "wmv": "video/x-ms-wmv",
               "xml": "text/xml"}


def asset(path: str) -> tuple[bytes, str] | None:
    """An image, video, package or Epix XML a genuine layout shows, asked for as its asset path
    (compass.xboxlive.com/assets/44/ff/44ff20d8-....jpg?n=..., or epix.xbox.com/shaXam/0201/a2/78/
    a2784c69-....PNG?v=1), from the current layout's
    assets/, by asset id."""
    if CONTENT is None:
        return None
    layout = current_layout()
    if layout == SERVICE_LAYOUT:
        return None
    folder = CONTENT / "epix" / layout
    path = path.split("?", 1)[0]
    match = ASSET.fullmatch(path.lower())
    if match:
        file = folder / "assets" / f"{match[1]}.{match[2]}"
        if not file.is_file():
            file = CONTENT / PAGES / "assets" / file.name
    else:
        # Other files a layout names by plain path (download-ssl.xboxlive.com/content/
        # dashboard/images/...), staged under files/ with the same path.
        parts = [p for p in path.split("/") if p]
        if not parts or any(p in (".", "..") or "\\" in p for p in parts):
            return None
        file = folder / "files" / "/".join(parts)
    if not file.is_file():
        return None
    kind = file.suffix.lower().lstrip(".")
    return file.read_bytes(), ASSET_TYPES.get(kind, "image/jpeg")


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description="List or choose the Epix layout the Live "
                                     "service gives the console.")
    parser.add_argument("--content", type=Path, required=True)
    parser.add_argument("--state", type=Path,
                        default=Path(__file__).resolve().parent / "state")
    parser.add_argument("layout", nargs="?", help="the layout to use from now on")
    args = parser.parse_args()
    global CONTENT, STATE
    CONTENT, STATE = args.content, args.state
    if args.layout:
        use_layout(args.layout)
    current = current_layout()
    for name in layouts():
        print(("* " if name == current else "  ") + name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
