import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import metro_keyboard_focus as F  # noqa: E402

KEY, GREEN, GREY, LABEL = (208, 213, 215), (0, 126, 0), (152, 156, 157), (60, 60, 60)


def area(focus=None, colour=GREEN):
    data = bytearray(bytes(KEY) * (F.WIDTH * F.HEIGHT))

    def fill(x0, y0, x1, y1, c):
        for y in range(int(y0), int(y1)):
            data[(y * F.WIDTH + int(x0)) * 3:(y * F.WIDTH + int(x1)) * 3] = bytes(c) * (int(x1) - int(x0))

    for i, (_, x0, y0, x1, y1) in enumerate(F.keys()):
        if i == focus:
            fill(x0 + 2, y0 + 2, x1 - 2, y1 - 2, colour)
        cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
        fill(cx - 5, cy - 7, cx + 5, cy + 7, LABEL)
    return bytes(data)


class KeyboardFocusTests(unittest.TestCase):
    def test_every_key_enabled_or_disabled(self):
        for i, (name, *_) in enumerate(F.keys()):
            for colour in (GREEN, GREY):
                with self.subTest(key=name, colour=colour):
                    self.assertEqual(F.focused_key(area(i, colour)), name)

    def test_no_highlight(self):
        self.assertEqual(F.focused_key(area()), "none")

    def test_wrong_size_fails(self):
        with self.assertRaises(ValueError):
            F.focused_key(b"\0" * 10)


if __name__ == "__main__":
    unittest.main()
