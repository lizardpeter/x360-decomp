"""The games, films and shows the service can name, for eds.xboxlive.com.

The marketplace catalogue behind the 2013 dashboard is gone, but the archived pages still show
hundreds of its products: a tile opens "gamedetails:<product id>;" or "zune:MovieDetailsPage?Id=<id>"
and carries the product's picture. This module lists the products whose picture is staged. A tile's
text is often a slogan ("Try FIFA 14 Free"), so NAMES gives the product's own name where the text does
not. Nothing is made up beyond that: no description, date, rating or price is known, and none is given.

The answers follow what the dashboard reads (Dash.MP.ContentExplorer.lex, DataSet.EDSBrowse
_CreateDataItem and Marketplace.Common GetEDSBoxArtImageInfo): ID, Name, MediaItemType and
Images/Image with Purpose (and Purposes/Purpose) BoxArt, Width, Height and Url.
"""

from __future__ import annotations

import functools
import html
import re
import struct
from pathlib import Path

import epix

GAME = re.compile(r"<param>\s*gamedetails:([0-9a-f]{8}-77fe-1000-9115-d802([0-9a-f]{8}));?\s*</param>",
                  re.I)
VIDEO = re.compile(r"<param>\s*zune:(Movie|TVSeries)DetailsPage\?Id=([0-9a-f\-]{36})\s*</param>", re.I)
TEXT = re.compile(r"<description>\s*([^<]*?)\s*</description>")
# Which marketplace a title id belongs to: its publisher code XA is Xbox LIVE Arcade, XU the Indie
# Games; every other publisher's are disc games.
ARCADE, INDIE = 0x5841, 0x5855
# With the store's own numbers for them (Marketplace.Common.lua GameMediaTypes); the search page
# throws away a game without its number.
GAME_TYPES = {"Xbox360Game": 1, "XboxArcadeGame": 23, "XboxXnaCommunityGame": 37}
GROUPS = {"gametype": GAME_TYPES, "movietype": ("Movie",), "tvtype": ("TVSeries",)}

# Title id or video id: the product's name, where its tiles show a slogan or half a name.
NAMES = {
    "454109c3": "FIFA 14", "58411202": "Sonic Adventure 2", "545408ab": "MLB 2K13",
    "4d5309b6": "Kinect Rush", "58411409": "Foul Play", "425607fe": "Cars 2",
    "584112b9": "World Series of Poker: Full House Pro", "55530879": "Assassin's Creed Revelations",
    "5553085d": "Assassin's Creed Brotherhood", "5553083b": "Assassin's Creed II",
    "4d5308ab": "Gears of War 3", "58410b00": "Dead Rising 2: Case West",
    "434307ec": "Dead Rising 2", "58410a8d": "Dead Rising 2: Case Zero", "434307d2": "Dead Rising",
    "454108ce": "Mass Effect 2", "4d5309c1": "Kinect: Disneyland Adventures",
    "584111f3": "Double Fine Happy Action Theater", "58410b79": "Fruit Ninja Kinect",
    "58410a67": "Dust: An Elysian Tail", "57520802": "Batman: Arkham City",
    "5841124a": "Tony Hawk's Pro Skater HD", "373307d2": "Dance Central 2",
    "415608ae": "Wipeout: In the Zone", "5451087d": "UFC Undisputed 3", "584107f3": "UNO",
    "5841098d": "Full House Poker", "4b4d07f6": "Saints Row IV", "5451086d": "Saints Row: The Third",
    "4c4107f3": "LEGO Star Wars III", "4c4107f2": "Star Wars: The Force Unleashed II",
    "5451082c": "Warhammer 40,000: Space Marine", "58410b52": "Warhammer 40,000: Kill Team",
    "58410b45": "Section 8: Prejudice", "584109db": "A World of Keflings",
    "584108db": "A Kingdom for Keflings", "475807d7": "El Chavo Kart",
    "4d5309b1": "Halo: Combat Evolved Anniversary", "4d530919": "Halo 4",
    "58410aac": "Toy Soldiers: Cold War", "58410a65": "Gotham City Impostors",
    "4c4107d7": "LEGO Star Wars: The Complete Saga", "575207e6": "LEGO Harry Potter: Years 1-4",
    "45410912": "Portal 2", "58411252": "Double Dragon Neon",
    "54510859": "The Biggest Loser: Ultimate Workout", "4d530aa6": "ScreamRide",
    "5454082b": "Red Dead Redemption", "555307d6": "Rainbow Six Vegas",
    "55530807": "Rainbow Six Vegas 2", "45410857": "Dead Space", "58410a7b": "Dead Space Ignition",
    "425307e0": "Fallout: New Vegas", "425307d5": "Fallout 3", "4d5308d6": "Fable III",
    "41560855": "Call of Duty: Black Ops", "41560817": "Call of Duty: Modern Warfare 2",
    "4156081c": "Call of Duty: World at War", "415607e6": "Call of Duty 4: Modern Warfare",
    "58410957": "Call of Duty Classic", "45410950": "Battlefield 3", "454109db": "FIFA 15",
    "5553081c": "Call of Juarez: Bound in Blood", "415608af": "GoldenEye 007: Reloaded",
    "584111de": "The Walking Dead", "584111ec": "NBA JAM: On Fire Edition",
    "5841096a": "Hydro Thunder Hurricane", "584109ff": "Plants vs. Zombies",
    "584111f2": "Sonic the Hedgehog 4: Episode II", "58410b6d": "Dungeon Defenders",
    "58410960": "Portal: Still Alive", "4541090b": "Dragon Age II", "454108c0": "Dragon Age: Origins",
    "575207ef": "The Lord of the Rings: War in the North", "58480836": "Kinect Fun Labs",
    "555307f0": "Ghost Recon Advanced Warfighter 2", "555307d5": "Ghost Recon Advanced Warfighter",
    "4d53084c": "Halo: Combat Evolved", "54540861": "BioShock 2", "5841095a": "Trials HD",
    "415608c7": "Cabela's Adventure Camp", "45410972": "Tiger Woods PGA TOUR 13",
    "55530886": "Your Shape: Fitness Evolved 2012", "4d5309d6": "Kinect Sports: Season Two",
    "555308ad": "Marvel Avengers: Battle for Earth", "415608b5": "The Amazing Spider-Man",
    "4343081c": "Resident Evil 4", "434307d4": "Resident Evil 5",
    "58411233": "Alan Wake's American Nightmare", "555308b6": "Splinter Cell: Blacklist",
    "555307e0": "Tom Clancy's EndWar", "4541096d": "SSX", "45410998": "FIFA Soccer 13",
    "4541096c": "EA SPORTS Season Ticket", "4541094e": "NCAA Football 12",
    "584109ed": "Madden NFL Arcade", "45410915": "Fight Night Champion", "45410964": "NHL 12",
    "58410975": "3 on 3 NHL Arcade", "45410911": "EA SPORTS Active 2",
    "4343081d": "Resident Evil: Operation Raccoon City", "454109d9": "Madden NFL 15",
    "454109b6": "NCAA Football 14", "454109be": "NHL 14", "4541099b": "NHL 13",
    "45410967": "FIFA Soccer 12", "45410891": "Grand Slam Tennis 2",
    "58410a77": "Faery: Legends of Avalon", "584108ac": "Happy Tree Friends: False Alarm",
    "58410a3d": "Monday Night Combat", "58410b37": "Defenders of Ardania",
    "4d5307ed": "Banjo-Kazooie: Nuts & Bolts", "415608cb": "Call of Duty: Modern Warfare 3",
    "584111f7": "Minecraft: Xbox 360 Edition", "545407f2": "Grand Theft Auto IV",
    "415608c6": "Rapala for Kinect", "555308b7": "Watch_Dogs",
    "c3d652a0-b877-4f88-aad9-0c7055d4f803": "Epic",
    "83742ceb-7fc4-426e-9321-b720692f82a3": "Justice League: The Flashpoint Paradox",
    "7a6f9323-850b-49c5-b8ec-14f369ebc983": "Curse of Chucky",
    "21bffbf8-6448-47fd-b984-2703457e5d6c": "The Conjuring",
    "e50cff0f-6738-4950-add4-877ea96f595e": "Star Trek",
    "dce68216-91b2-4c40-a59f-ea32c55449ce": "The Legend of Korra",
    "ac8eddf7-6d4c-4613-9550-51f0ec41b1a6": "Wild Kratts",
    "c5771fdc-78a9-498e-98c8-c87c46a51e61": "American Horror Story",
    "a05fa4a2-dde9-4d19-94a0-9d8ead71df5d": "Breaking Bad",
}
# Tiles with a series' picture that say neither which one nor its name.
UNNAMED = {"6daa5974-935f-41fb-b793-bbe671e95f22", "20795ec9-7cc7-4bcf-9b1b-a00e29cbeeeb"}


def box_art(url: str, width: int, height: int) -> dict:
    """A cover picture. The dashboard's pages read Purpose and Url. Its search page reads Purposes
    and ResizeUrl, to which it adds &format=jpg and a size: the picture is served as it is."""
    return {"Purpose": "BoxArt", "Purposes": ["BoxArt"], "Width": width, "Height": height, "Url": url,
            "ResizeUrl": url if "?" in url else url + "?"}


def picture_size(data: bytes) -> tuple[int, int] | None:
    """The width and height of a PNG or JPEG file."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return struct.unpack(">II", data[16:24])
    at = 2
    while data[:2] == b"\xff\xd8" and at + 9 <= len(data) and data[at] == 0xFF:
        kind, length = data[at + 1], int.from_bytes(data[at + 2:at + 4], "big")
        if 0xC0 <= kind <= 0xCF and kind not in (0xC4, 0xC8, 0xCC):
            height, width = struct.unpack(">HH", data[at + 5:at + 9])
            return width, height
        at += 2 + length
    return None


def game_type(title_id: int) -> str:
    return {ARCADE: "XboxArcadeGame", INDIE: "XboxXnaCommunityGame"}.get(title_id >> 16, "Xbox360Game")


@functools.lru_cache(maxsize=4)
def products(folders: tuple[Path, ...]) -> dict[str, dict]:
    """Product id: the catalogue entry of each game, film and show the folders' pages show."""
    found: dict[str, dict] = {}
    for folder in folders:
        for page in sorted(folder.glob("*.xml")):
            for slot in epix.APP_SLOT.findall(page.read_bytes().decode("utf-8", "ignore")):
                game, video = GAME.search(slot), VIDEO.search(slot)
                image, text = epix.APP_IMAGE.search(slot), TEXT.search(slot)
                if not (game or video) or not image:
                    continue
                product = (game[1] if game else video[2]).lower()
                key = game[2].lower() if game else product
                name = NAMES.get(key) or (html.unescape(text[1]) if text else "")
                files = [f / "assets" / image[2].lower() for f in folders]
                file = next((f for f in files if f.is_file()), None)
                size = picture_size(file.read_bytes()) if file and name else None
                if not size or key in UNNAMED:
                    continue
                if game:
                    kind = game_type(int(key, 16))
                    entry = {"MediaGroup": "GameType", "MediaItemType": kind,
                             "ItemTypeId": GAME_TYPES[kind], "TitleId": int(key, 16)}
                else:
                    movie = video[1].lower() == "movie"
                    entry = {"MediaGroup": "MovieType" if movie else "TVType",
                             "MediaItemType": "Movie" if movie else "TVSeries"}
                entry = found.setdefault(product, {**entry, "ID": product, "Name": name, "Images": []})
                url = html.unescape(image[1]).split("#")[0]
                if all(url != held["Url"] for held in entry["Images"]):
                    entry["Images"].append(box_art(url, *size))
    return found


def current() -> dict[str, dict]:
    """products for the layout the console is given; empty for the service's own home."""
    layout = epix.current_layout()
    if epix.CONTENT is None or layout == epix.SERVICE_LAYOUT:
        return {}
    return products((epix.CONTENT / epix.PAGES, epix.CONTENT / "epix" / layout))


def of_types(asked: str) -> list[dict]:
    """The products of the media item types or groups named, separated by dots; all for none."""
    kinds = set()
    for name in filter(None, asked.lower().split(".")):
        kinds.update(kind.lower() for kind in GROUPS.get(name, (name,)))
    return [x for x in current().values() if not kinds or x["MediaItemType"].lower() in kinds]


def matching(words: str, asked: str) -> list[dict]:
    """The products whose name has every word of a search, names that begin with it first."""
    wanted = words.lower().split()
    found = [x for x in of_types(asked) if all(word in x["Name"].lower() for word in wanted)]
    return sorted(found, key=lambda x: (not x["Name"].lower().startswith(words.lower().strip()),
                                        x["Name"].lower()))
