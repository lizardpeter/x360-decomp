import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "live"))
import catalogue  # noqa: E402
import epix  # noqa: E402
import genres  # noqa: E402
import marketplace  # noqa: E402
import rest  # noqa: E402
import server  # noqa: E402

LIVE = "{http://www.live.com/marketplace}"
ATOM = "{http://www.w3.org/2005/Atom}"
HALO, FRUIT, SHOW = ("66acd000-77fe-1000-9115-d8024d5307e6", "66acd000-77fe-1000-9115-d80258410b79",
                     "426c5fa9-d0ce-4e4b-8959-9d96adf262a6")
PICTURE = "10b934d6-5cfe-457b-a8fc-2e9f144641a8.jpg"
STORE = "/marketplacecatalog/v1/product/en-us"


def slot(command, text, image=PICTURE):
    return (f"<slot><description>{text}</description><shallowimg>http://epix.xbox.com/shaXam/0201/10/b9/"
            f"{image}?v=1#a.jpg</shallowimg><onclick><param>{command}</param></onclick></slot>")


class TestCatalogue(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        content = Path(folder.name)
        pages = content / epix.PAGES
        (pages / "assets").mkdir(parents=True)
        (content / "epix" / "current").mkdir(parents=True)
        (content / "epix" / "current" / "dashhome.xml").write_text("<page></page>")
        (pages / "assets" / PICTURE).write_bytes(
            b"\xff\xd8\xff\xc0\0\x11\x08" + struct.pack(">HH", 197, 263) + b"\0" * 8)
        (pages / "a.xml").write_text("<page>" + "".join((
            slot(f"gamedetails:{HALO}", "Halo 3"), slot(f"gamedetails:{FRUIT};", "Fruit Ninja Kinect"),
            slot(f"gamedetails:{HALO[:-1]}7", "No picture", "0" * 8 + PICTURE[8:]),
            slot(f"zune:TVSeriesDetailsPage?Id={SHOW}", "Sleepy Hollow"))) + "</page>")
        saved = epix.CONTENT, epix.STATE, epix.DEFAULT_LAYOUT
        def restore():
            epix.CONTENT, epix.STATE, epix.DEFAULT_LAYOUT = saved
        self.addCleanup(restore)
        epix.CONTENT, epix.STATE, epix.DEFAULT_LAYOUT = content, content / "state", "current"

    def ask(self, target):
        status, data = rest.answer("GET", target, b"", epix.STATE)
        self.assertEqual(status, "200 OK", target)
        return json.loads(data)

    def test_only_products_with_a_staged_picture_are_listed(self):
        self.assertEqual({x["Name"] for x in catalogue.current().values()},
                         {"Halo 3", "Fruit Ninja Kinect", "Sleepy Hollow"})
        halo = catalogue.current()[HALO]
        self.assertEqual((halo["MediaItemType"], halo["ItemTypeId"], halo["TitleId"]),
                         ("Xbox360Game", 1, 0x4D5307E6))
        self.assertEqual((halo["Images"][0]["Width"], halo["Images"][0]["Height"]), (263, 197))

    def test_search_answers_in_the_form_its_page_reads(self):
        found = self.ask("/media/en-US/crossMediaGroupSearch?desiredMediaItemTypes=Xbox360Game&q=ha"
                         "&maxItems=25")
        # Dash.Search.xex 9AD6E218 (elements), 9AD6E418 (texts), 9AD64630 (what an item must have).
        page = ElementTree.fromstring(rest.media_xml(found))
        self.assertEqual(page.tag, "Response")
        item = page.find("Items/Item")
        self.assertEqual([item.findtext(x) for x in ("Name", "ID", "ItemTypeId")], ["Halo 3", HALO, "1"])
        self.assertEqual(item.findtext("Images/Image/Purposes/Purpose"), "BoxArt")
        self.assertIn("?", item.findtext("Images/Image/ResizeUrl"))
        self.assertEqual([x.findtext("Name") for x in page.findall("Totals/ResultCounter")],
                         ["Total", "GameType"])
        self.assertEqual(page.findtext(".//MediaItemTypes/ResultCounter/Count"), "1")
        self.assertEqual(self.ask("/media/en-US/crossMediaGroupSearch?q=ha&desiredMediaItemTypes=Movie"
                                  )["Items"], [])

    def test_suggestions_are_of_the_kind_searched_for(self):
        def names(kind):
            found = self.ask(f"/qsonhs.aspx?q=h&ds={kind}&mkt=en-US")["AS"]["Results"]
            return [x["Txt"] for result in found for x in result["Suggests"]]
        self.assertEqual(names("bbxgames"), ["Halo 3"])
        self.assertEqual(names("bbxtv"), ["Sleepy Hollow"])
        self.assertEqual(names("bbxcomplete"), ["Halo 3", "Sleepy Hollow"])
        self.assertEqual(names("bbxmusic"), [])

    def test_the_parts_of_a_show_are_unknown(self):
        self.assertEqual(self.ask(f"/media/en-US/browse?id={SHOW}&desiredMediaItemTypes=TVSeries")["Items"],
                         [])
        self.assertEqual(self.ask(f"/media/en-US/details?mediaGroup=TVType&ids={SHOW}")["Items"][0]["Name"],
                         "Sleepy Hollow")

    def test_the_store_lists_by_type_and_category(self):
        def names(query):
            page = ElementTree.fromstring(marketplace.product(f"{STORE}?{query}"))
            found = [x.findtext(ATOM + "title") for x in page.findall(ATOM + "entry")]
            self.assertEqual(page.findtext(LIVE + "numItems"), str(len(found)))
            return found
        self.assertEqual(names("producttypes=1.23&categories=3027"), ["Fruit Ninja Kinect", "Halo 3"])
        self.assertEqual(names("producttypes=1.23&categories=3028"), ["Fruit Ninja Kinect"])
        self.assertEqual(names("producttypes=1.21&categories=3011"), ["Halo 3"])
        self.assertEqual(names("producttypes=20&categories=3025.3027"), [])
        self.assertEqual(names("producttypes=1.23&pagesize=1&pagenum=2"), ["Halo 3"])
        self.assertEqual(names(f"parentproducts={HALO}&producttypes=1"), [])

    def test_a_game_page_over_the_plain_http_service(self):
        answer = server.update_request(f"GET {STORE}/{HALO}?pagesize=1 HTTP/1.1\r\n"
                                       "Host:marketplace.xboxlive.com\r\n\r\n".encode())
        head, _, body = answer.partition(b"\r\n\r\n")
        self.assertIn(b"200 OK", head)
        entry = ElementTree.fromstring(body).find(ATOM + "entry")
        self.assertEqual([entry.findtext(LIVE + x) for x in ("gameReducedTitle", "publisherName", "titleId")],
                         ["Halo 3", "Microsoft Studios", str(0x4D5307E6)])
        self.assertEqual(entry.findtext(f".//{LIVE}categoryName"), "Shooter")
        self.assertEqual(entry.findtext(f"{LIVE}images/{LIVE}image/{LIVE}relationshipType"), "33")
        self.assertIsNotNone(entry.find(f"{LIVE}slideShows/{LIVE}slideShow/{LIVE}image/{LIVE}fileUrl"))
        refused = server.update_request(f"GET {STORE}?pagenum=0 HTTP/1.1\r\n\r\n".encode())
        self.assertIn(b"400 Bad Request", refused)
        self.assertIsNone(marketplace.product("/elsewhere"))

    def test_genres_have_numbers_the_pages_use(self):
        self.assertEqual(set(genres.GAMES), set(genres.NAMES))
        for games in genres.GAMES.values():
            self.assertEqual(len(games), len(set(games)))


if __name__ == "__main__":
    unittest.main()
