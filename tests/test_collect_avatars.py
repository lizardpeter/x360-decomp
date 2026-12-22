import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import collect_avatars  # noqa: E402


class CollectAvatarsTest(unittest.TestCase):
    def test_avatars_are_read_by_body(self):
        male, female = bytes(1000), b"\1" * 1000
        line = "METRO_AVATAR body=%d metadata=%s\n"
        log = line % (1, male.hex().upper()) * 2 + line % (2, female.hex().upper()) + line % (2, "00")
        self.assertEqual(collect_avatars.collect(log.encode()),
                         {"male": [base64.b64encode(male).decode()],
                          "female": [base64.b64encode(female).decode()]})
        with self.assertRaises(SystemExit):
            collect_avatars.collect(b"")


if __name__ == "__main__":
    unittest.main()
