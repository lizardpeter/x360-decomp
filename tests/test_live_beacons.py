import json
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "live"))
import beacons  # noqa: E402
import friends  # noqa: E402
import rest  # noqa: E402
import userservices  # noqa: E402

ME = 0x0009000000000001
USER = f"/users/xuid({ME})"
HALO, REACH = 0x4D5307E6, 0x4D53085B


class TestBeacons(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)

    def ask(self, method, target, body=None):
        status, data = rest.answer(method, target, json.dumps(body).encode() if body else b"",
                                   self.state)
        return status, json.loads(data) if data else None

    def mine(self):
        return self.ask("GET", f"/social/jumpin{USER}/titles?view=mytitles")[1]["titleActivityCountList"]

    def test_my_activity_is_what_the_member_started(self):
        self.assertEqual(self.mine(), [])
        start = lambda title: userservices.sync_achievements(
            userservices.AVATAR_ASSETS_REQUEST.pack(title, ME, 0, 0, 0, 0), self.state)
        start(friends.DASHBOARD)
        self.assertEqual(self.mine(), [])
        start(HALO)
        start(beacons.AVATAR_EDITOR)
        found = {x["titleId"]: x for x in self.mine()}
        self.assertEqual(found[HALO], {"titleId": HALO, "titleType": "Game", "supportedPlatform": "Xbox360",
                                       "activityCountOnline": 1, "activityCountTotal": 1})
        self.assertEqual(found[beacons.AVATAR_EDITOR]["titleType"], "App")

    def test_beacons_are_set_changed_and_removed(self):
        one = f"{USER}/beacons/titles/{HALO}"
        self.assertEqual(self.ask("GET", one)[0], "404 Not Found")
        self.assertEqual(self.ask("GET", one + "/defaultText")[1]["defaultBeaconText"], "I want to play!")
        self.assertEqual(self.ask("PUT", one, {"beaconText": "Tonight"})[0], "200 OK")
        self.assertEqual(self.ask("PUT", one, {"beaconText": "Tomorrow"})[0], "200 OK")
        self.assertEqual(self.ask("GET", one)[1]["beaconText"], "Tomorrow")
        self.assertEqual([x["titleId"] for x in self.ask("GET", f"{USER}/beacons/titles")[1]["beaconList"]],
                         [HALO])
        # My Beacons reads the member's titles, so a beacon for a game never played is there too.
        self.assertEqual(self.mine()[0]["beacon"]["beaconText"], "Tomorrow")
        for title in (1, 2):
            self.ask("PUT", f"{USER}/beacons/titles/{title}", {"beaconText": ""})
        self.assertEqual(self.ask("PUT", f"{USER}/beacons/titles/3", {"beaconText": ""})[0], "403 Forbidden")
        self.assertEqual(self.ask("DELETE", one)[0], "200 OK")
        self.assertEqual(self.ask("DELETE", one)[0], "404 Not Found")
        self.assertEqual(len(self.mine()), 2)

    def test_beacons_keep_their_place_in_the_last_five(self):
        beacons.set_beacon(ME, HALO, "x", self.state)
        held = beacons.load("beacons.json", self.state)
        held[friends.key(ME)][f"{HALO:08X}"]["set"] = 5
        beacons.save("beacons.json", held, self.state)
        for title in range(10, 17):
            beacons.started(ME, title, self.state)
        self.assertEqual(len(self.mine()), 5)
        self.assertEqual(self.mine()[-1]["titleId"], HALO)

    def test_titles_a_beacon_can_be_set_for(self):
        ask = f"{USER}/beacons/titles?view=allBeaconable&skipItems=0&maxItems=100"
        found = [x["titleId"] for x in self.ask("GET", ask)[1]["titleList"]]
        self.assertIn(REACH, found)
        self.assertNotIn(friends.DASHBOARD, found)
        beacons.started(ME, found[-1], self.state)
        again = [x["titleId"] for x in self.ask("GET", ask)[1]["titleList"]]
        self.assertEqual(again, found[-1:] + found[:-1])

    def test_what_friends_play(self):
        hot = self.ask("GET", f"/social/jumpin{USER}/titles")[1]["titleActivityCountList"]
        self.assertEqual([x["activityCountOnline"] for x in hot], [1, 1, 0, 0])
        self.assertEqual(self.ask("GET", f"/social/jumpin{USER}/titles?titleId={HALO}")[1],
                         {"activityCountOnline": 1, "activityCountTotal": 1})
        one, = self.ask("GET", f"/social/jumpin{USER}/friends?title={HALO}")[1]["friendActivityList"]
        self.assertEqual((one["gamertag"], one["isOnline"], one["presenceTitleId"]),
                         ("CobaltFerret", True, HALO))
        self.assertEqual(one["beacon"]["lastUpdated"], {"value": 25, "units": "Minutes"})
        one, = self.ask("GET", f"/social/jumpin{USER}/friends?title={REACH}")[1]["friendActivityList"]
        self.assertEqual((one["isOnline"], one["timeSinceLastActivity"]), (False, {"value": 1, "units": "Hours"}))
        with_beacons = self.ask("GET", f"/social/jumpin{USER}/friends")[1]["friendWithBeaconsList"]
        self.assertEqual({x["gamertag"] for x in with_beacons}, {"CobaltFerret", "PaperLantern7"})

    def test_ages(self):
        ago = lambda minutes: tuple(beacons.ago(time.time() - 60 * minutes - 1).values())
        self.assertEqual([ago(x) for x in (0, 59, 60, 1440, 1440 * 29, 1440 * 61)],
                         [(1, "Minutes"), (59, "Minutes"), (1, "Hours"), (1, "Days"), (29, "Days"), (2, "Months")])

    def test_texts_are_checked(self):
        text = b"Hi all"
        asked = struct.pack("<IIHH", 0, 0, 5, 1) + b"en-US" + struct.pack("<H", 6) + text
        self.assertEqual(userservices.vet_strings(asked), b"\1\0" + bytes(4))
        with self.assertRaises(userservices.UserServiceError):
            userservices.vet_strings(asked[:-1])


if __name__ == "__main__":
    unittest.main()
