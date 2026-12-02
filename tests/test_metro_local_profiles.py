import http.client
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest

from runtime.local_services.metro_profiles import LocalService, PRESENCE_SECONDS, Profiles


class TestLocalProfiles(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "profiles.sqlite"
        self.now = 2000
        self.profiles = Profiles(self.path, clock=lambda: self.now)

    def test_identity_survives_reopening_and_duplicate_name_is_rejected(self):
        profile, key = self.profiles.create("Player One")
        reopened = Profiles(self.path)
        self.assertEqual(reopened.authenticate(key), profile)
        self.assertIsNone(reopened.authenticate("invalid"))
        self.assertNotIn(key.encode("ascii"), self.path.read_bytes())
        with self.assertRaisesRegex(ValueError, "already in use"):
            reopened.create("player one")

    def test_loopback_presence_is_authenticated_and_expires(self):
        alice, alice_key = self.profiles.create("Alice")
        bob, bob_key = self.profiles.create("Bob")

        with LocalService(self.profiles, 0) as server:
            self.assertEqual(server.server_address[0], "127.0.0.1")
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with self.subTest("each key selects its own local profile"):
                    self.assertEqual(self.request(server, "GET", "/v1/profile", alice_key),
                                     (200, alice))
                    self.assertEqual(self.request(server, "GET", "/v1/profile", bob_key),
                                     (200, bob))
                    self.assertEqual(self.request(server, "GET", "/v1/presence")[0], 401)
                    self.assertEqual(self.request(server, "GET", "/v1/presence", bob_key),
                                     (200, {"profiles": []}))

                with self.subTest("the API cannot write someone else's presence"):
                    status, _ = self.request(server, "PUT", "/v1/presence", alice_key,
                                             {"status": "online", "id": bob["id"]})
                    self.assertEqual(status, 400)
                    self.assertEqual(self.request(server, "PUT", "/v1/presence", alice_key,
                                                  {"status": "online"}),
                                     (200, {"status": "online"}))
                    self.assertEqual(self.request(server, "GET", "/v1/presence", bob_key),
                                     (200, {"profiles": [{**alice, "status": "online"}]}))

                with self.subTest("heartbeats expire and an offline update clears presence"):
                    self.now += PRESENCE_SECONDS
                    self.assertEqual(self.request(server, "GET", "/v1/presence", bob_key),
                                     (200, {"profiles": []}))
                    self.request(server, "PUT", "/v1/presence", alice_key, {"status": "away"})
                    self.request(server, "PUT", "/v1/presence", alice_key, {"status": "offline"})
                    self.assertEqual(self.request(server, "GET", "/v1/presence", bob_key),
                                     (200, {"profiles": []}))
            finally:
                server.shutdown()
                worker.join()

    @staticmethod
    def request(server, method, path, key=None, payload=None):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload)
        try:
            connection.request(method, path, body, headers)
            with connection.getresponse() as response:
                return response.status, json.load(response)
        finally:
            connection.close()
