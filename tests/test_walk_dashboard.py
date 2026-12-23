import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import walk_dashboard as walk  # noqa: E402


class TestWalk(unittest.TestCase):
    def test_the_walk_parses(self):
        sessions = dict(walk.parse((ROOT / "tools" / "walks" / "signed_in.txt").read_text()))
        self.assertIn("tabs", sessions)
        self.assertEqual(sessions["tabs"][0], ("social", ["@social"], 4.0))
        self.assertEqual(sessions["home"][0], ("my-pins", ["down", "A"], 14.0))

    def test_hub_is_a_step_word(self):
        self.assertEqual(walk.parse("[s]\nx: hub guide A 3"), [("s", [("x", ["hub", "guide", "A"], 3.0)])])

    def test_waiting_for_words(self):
        self.assertEqual(walk.parse("[s]\nx: A ~sign_out A"), [("s", [("x", ["A", "~sign_out", "A"], 4.0)])])

    def test_errors_name_the_line(self):
        for text in ("[s]\nx: @nowhere", "x: A", "[s]\nx: jump", "[s]\nx: A\nx: B", "[s]\nBad Name: A"):
            with self.assertRaisesRegex(ValueError, "line"):
                walk.parse(text)

    def test_keys_are_the_packaged_binds(self):
        binds = dict(x.split("=", 1) for x in walk.input_arguments())
        x11 = {"space": "Space", "BackSpace": "Backspace"}
        names = {"up": "dpad_up", "down": "dpad_down", "left": "dpad_left", "right": "dpad_right",
                 "A": "a", "B": "b", "X": "x", "Y": "y", "LB": "left_shoulder",
                 "RB": "right_shoulder", "LT": "left_trigger", "RT": "right_trigger",
                 "back": "back", "start": "start", "guide": "guide"}
        self.assertEqual(set(names), set(walk.KEYS))
        for key, name in names.items():
            bound = walk.KEYS[key]
            bound = x11.get(bound, bound.upper() if len(bound) == 1 else bound)
            self.assertIn(bound, binds[f"--hid.keybind_{name}"].split(","), key)


if __name__ == "__main__":
    unittest.main()
