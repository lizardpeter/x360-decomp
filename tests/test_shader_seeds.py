import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import shader_seeds


def code(*words):
    return struct.pack(f">{len(words)}I", *words)


class ShaderSeedsTest(unittest.TestCase):
    def test_code_is_found_with_the_words_direct3d_filled_in(self):
        original = code(*(0x01020304 * i + 7 for i in range(1, 10)))
        image = bytes(64) + original + bytes(32)
        self.assertEqual(shader_seeds.locate(original, image), (64, {}))
        bound = bytearray(original)
        bound[12:16] = code(0xDEADBEEF)
        self.assertEqual(shader_seeds.locate(bytes(bound), image), (64, {3: 0xDEADBEEF}))
        self.assertIsNone(shader_seeds.locate(code(*range(900, 909)), image))

    def test_the_header_keeps_every_shader_and_its_patches(self):
        text = shader_seeds.header([
            ["header", "xsh", "0102"], ["header", "xpso", "03"], ["header", "xrtp", "04"],
            ["shader", "00000000000000AA", "vertex", "9", "bootanim", "98000010", "3=DEADBEEF"],
            ["shader", "00000000000000BB", "pixel", "3", "dash", "92000010", "-"],
            ["pipeline", "0506"], ["target", "07"]])
        self.assertIn("{0x00000000000000AAull,9u,false,true,0x98000010u,0u,1u},", text)
        self.assertIn("{0x00000000000000BBull,3u,true,false,0x92000010u,1u,0u},", text)
        self.assertIn("{3,0xDEADBEEFu}", text)
        self.assertIn("kXpso[] = {\n    3,5,6,", text)
        self.assertIn("kXrtp[] = {\n    4,7,", text)

    def test_the_recorded_list_holds_no_shader_code(self):
        rows = shader_seeds.read()
        shaders = [row for row in rows if row[0] == "shader"]
        self.assertGreater(len(shaders), 40)
        for row in shaders:
            changed = 0 if row[6] == "-" else len(row[6].split(","))
            self.assertLessEqual(changed, int(row[3]) // 3, row[1])
        known = {int(row[1], 16) for row in shaders}
        for row in rows:
            if row[0] == "pipeline":
                vertex, _, pixel = struct.unpack_from("<QQQ", bytes.fromhex(row[1]), 8)
                self.assertIn(vertex, known)
                self.assertTrue(not pixel or pixel in known)


if __name__ == "__main__":
    unittest.main()
