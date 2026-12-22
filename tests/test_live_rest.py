import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "live"))
import rest  # noqa: E402
import server  # noqa: E402
import web  # noqa: E402

PINS = "/users/xuid(2811234567890123)/lists/QUEUE/XBLQueue"


class TestRest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)

    def ask(self, method, target, body=None):
        status, data = rest.answer(method, target, json.dumps(body).encode() if body else b"",
                                   self.state)
        return status, json.loads(data) if data else None

    def test_a_new_member_has_no_pins(self):
        status, answer = self.ask("GET", PINS)
        self.assertEqual(status, "200 OK")
        self.assertEqual(answer["ListItems"], [])
        self.assertEqual(answer["ListMetadata"]["ListCount"], 0)

    def test_pins_are_added_moved_removed_and_kept(self):
        for name in ("a", "b", "c"):
            status, answer = self.ask("POST", PINS + "?insertIndex=End",
                                      {"Items": [{"ItemId": name, "Title": name, "ProviderId": "1"}]})
            self.assertEqual(status, "200 OK")
        self.assertEqual(answer["ListCount"], 3)
        self.ask("PUT", PINS + "/index(2)?insertIndex=0", {"Text": ""})
        self.ask("DELETE", PINS + "?indexes=1")
        held = self.ask("GET", PINS)[1]
        self.assertEqual([x["Item"]["ItemId"] for x in held["ListItems"]], ["c", "b"])
        self.assertEqual([x["Index"] for x in held["ListItems"]], [0, 1])
        self.assertEqual(self.ask("GET", PINS + "/metadata")[1]["ListCount"], 2)
        # The same item is not pinned twice.
        self.ask("POST", PINS, {"Items": [{"ItemId": "b", "ProviderId": "1"}]})
        self.assertEqual(self.ask("GET", PINS)[1]["ListMetadata"]["ListCount"], 2)

    def test_empty_services(self):
        user = "/users/xuid(2811234567890123)"
        for target, member in ((f"{user}/beacons/titles", "beaconList"),
                               (f"/social/jumpin{user}/friends", "friendWithBeaconsList"),
                               (f"{user}/activity/history?numItems=10", "activityItems"),
                               ("/media/en-US/browse?q=halo", "Items"),
                               (f"/storage{user}/savedgames/titles", "titles")):
            status, answer = self.ask("GET", target)
            self.assertEqual((status, answer[member]), ("200 OK", []), target)

    def test_the_rest_is_refused(self):
        self.assertEqual(self.ask("GET", "/users/me")[0], "404 Not Found")
        self.assertEqual(self.ask("POST", "/media/en-US/fields")[0], "405 Method Not Allowed")
        self.assertEqual(rest.answer("POST", PINS, b"[1", self.state)[0], "400 Bad Request")
        self.assertEqual(self.ask("POST", PINS, {"Items": [{"Title": "x"}]})[0], "400 Bad Request")

    def test_the_http_service_routes_by_host(self):
        request = (f"GET {PINS} HTTP/1.1\r\nHost:eplists.xboxlive.com\r\n\r\n").encode()
        head, _, body = web.web_request(request).partition(b"\r\n\r\n")
        self.assertIn(b"200 OK", head)
        self.assertIn(b"application/json", head)
        self.assertIn("ListMetadata", json.loads(body))
        self.assertTrue(set(rest.HIVE) <= set(server.LIVE_HIVE))
        self.assertTrue(all(root.startswith("https://") for root in rest.HIVE.values()))

    def test_the_list_is_emptied_only_by_name(self):
        self.ask("POST", PINS, {"Items": [{"ItemId": "a"}]})
        self.assertEqual(self.ask("DELETE", PINS)[0], "400 Bad Request")
        self.assertEqual(self.ask("DELETE", PINS + "/DeleteList")[1]["ListCount"], 0)


if __name__ == "__main__":
    unittest.main()
