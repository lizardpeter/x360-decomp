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
the service's own home, served unless it is given a genuine one (--epix-home). It offers what the console and this service can do: the disc tray, pins,
recently played, the member's profile, the libraries and the settings. Marketplace browsing and
search, which this service does not provide, are shown disabled, as the offline home shows them.
"""
from __future__ import annotations

from dataclasses import dataclass, field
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


# A genuine home the service was given (--epix-home), served instead of its own.
GENUINE_HOME: bytes | None = None
XSIGNER_HEADER = 0x130
XSIGNER_MAGIC = b"YTGR"


def genuine_home(data: bytes) -> bytes:
    """The bytes to serve for a genuine dashhome.xml. A signed one (an XSigner header, "YTGR",
    0x130 bytes, before the XML; XamVerifyXSignerSignatureHelper) is served unchanged, and the
    original dashboard verifies it. A copy whose header is all zero carries no signature: the
    header is dropped and the XML served alone, which the dashboard takes only with the opt-in
    unsigned-home override (enhanced/metro_unsigned_epix.hpp)."""
    if data[:4] == XSIGNER_MAGIC:
        return data
    if len(data) > XSIGNER_HEADER and not any(data[:XSIGNER_HEADER]):
        data = data[XSIGNER_HEADER:]
    if not data.lstrip(b"\xef\xbb\xbf").startswith(b"<?xml"):
        raise ValueError("not a dashhome.xml")
    return data


def lookup(path: str) -> bytes | None:
    """The file for a request under PATH_PREFIX: <locale>/<name>. One home serves every locale;
    the dashboard's own resource strings are localized on the console."""
    if not path.startswith(PATH_PREFIX):
        return None
    parts = path[len(PATH_PREFIX):].split("/")
    if len(parts) == 2 and parts[0] and parts[1] == HOME_MANIFEST:
        return GENUINE_HOME if GENUINE_HOME is not None else home_manifest()
    return None
