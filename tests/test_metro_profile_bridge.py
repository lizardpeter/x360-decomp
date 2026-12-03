import http.client
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest

from runtime.local_services.metro_profile_bridge import LocalPresence, relay_events
from runtime.local_services.metro_profiles import LocalService, Profiles


class TestMetroProfileBridge(unittest.TestCase):
    def test_matches_service_identity_and_clears_presence(self):
        with TemporaryDirectory() as tmp:
            profiles = Profiles(Path(tmp) / "metro.sqlite")
            profile, key = profiles.create("Player One")
            other, _ = profiles.create("Player Two")
            with LocalService(profiles, 0) as server:
                worker = threading.Thread(target=server.serve_forever)
                worker.start()
                try:
                    service = LocalPresence(server.server_port, key)
                    service.verify_profile(profile["id"])
                    with self.assertRaisesRegex(RuntimeError, "does not belong"):
                        service.verify_profile(other["id"])

                    def events():
                        yield "METRO_LOCAL_SERVICE_PRESENCE=offline\n"
                        self.assertEqual(profiles.presence(), [])
                        yield "METRO_LOCAL_SERVICE_PRESENCE=local\n"
                        self.assertEqual(profiles.presence(), [{**profile, "status": "online"}])
                        yield "METRO_LOCAL_SERVICE_PRESENCE=offline\n"
                        self.assertEqual(profiles.presence(), [])
                        yield "METRO_LOCAL_SERVICE_PRESENCE=local\n"

                    relay_events(events(), service)
                    self.assertEqual(profiles.presence(), [])
                finally:
                    server.shutdown()
                    worker.join()
