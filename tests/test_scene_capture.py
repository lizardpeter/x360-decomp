"""Scene capture decoding on a synthetic capture in the SDK's draw capture format."""
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "scene_capture"))
try:
    import numpy as np
    import decode
except ImportError:  # numpy is installed only where captures are decoded
    np = None


@unittest.skipIf(np is None, "numpy not installed")
class SceneDecodeTest(unittest.TestCase):
    def test_strip_winding_and_restart(self):
        tri = decode.triangles(6, [0, 1, 2, 3, 0xFFFFFFFF, 4, 5, 6])
        self.assertEqual(tri.tolist(), [[0, 1, 2], [2, 1, 3], [4, 5, 6]])

    def test_quads_and_degenerates(self):
        self.assertEqual(decode.triangles(0x0D, [0, 1, 2, 3]).tolist(), [[0, 1, 2], [0, 2, 3]])
        self.assertEqual(decode.triangles(4, [0, 0, 1]).tolist(), [])

    def test_decodes_a_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            cap = Path(tmp) / "capture"
            cap.mkdir()
            lines = [{"t": "capture", "version": 1, "export_slots": 18},
                     {"t": "draw", "frame": 0, "draw": 0, "seq": 0, "prim": 4, "index_count": 3,
                      "vs": "A", "ps": "B", "regs": [0, 1], "verts": [0, 3], "interpreted": True,
                      "exports": 3, "idx": [0, 3], "vbufs": [], "textures": []},
                     {"t": "frame", "frame": 0, "draws": 1, "width": 640, "height": 480}]
            (cap / "draws.jsonl").write_text("\n".join(json.dumps(l) for l in lines) + "\n")
            (cap / "regs.bin").write_bytes(struct.pack("<2I", 0x2001, 0x1234))
            v = np.zeros((3, 18, 4), dtype="<f4")
            v[:, 0] = [[0, 0, 0.5, 1], [1, 0, 0.5, 2], [0, 1, 0.5, 1]]
            v.tofile(cap / "verts.bin")
            np.array([0, 1, 2], dtype="<u4").tofile(cap / "idx.bin")
            out = Path(tmp) / "scene"
            sys.argv = ["decode.py", str(cap), "--out", str(out)]
            decode.main()
            draws = json.loads((out / "draws.json").read_text())
            self.assertEqual(draws[0]["triangles"], 1)
            self.assertEqual(draws[0]["state"]["RB_COLOR_INFO"], 0x1234)
            self.assertEqual(draws[0]["ndc_max"], [0.5, 1.0, 0.5])
            mesh = np.load(out / draws[0]["mesh"])
            self.assertEqual(mesh["exports"].tolist(), [0, 1])


if __name__ == "__main__":
    unittest.main()
