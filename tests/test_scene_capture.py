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



class BuiltMeshTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / "tools" / "scene_capture"))
        import bootanim_meshes
        self.m = bootanim_meshes

    def test_delta_indices(self):
        # absolute 5, +1, -2, escape to +300, then -1
        data = bytes([5, 1, 0xFE, 0x80, 300 & 0xFF, 300 >> 8, 0xFF])
        self.assertEqual(self.m.decode_indices(data, len(data)).tolist(), [5, 6, 4, 304, 303])

    def test_escaped_first_index(self):
        data = bytes([0x80, 0x34, 0x12])
        self.assertEqual(self.m.decode_indices(data, 3).tolist(), [0x1234])

    def test_textured_vertex(self):
        import numpy as np
        data = np.array([100, -200, 0, 50, -50], ">i2").tobytes()
        pos, uv = self.m.decode_textured(data, len(data), 100.0, 0.5, 50.0, 0.25)
        np.testing.assert_allclose(pos[0], [1.5, -1.5, 0.5])
        np.testing.assert_allclose(uv[0], [1.25, -0.75])

    def test_sphere_layout(self):
        import numpy as np
        pos, normal, uv, strip = self.m.sphere(2.0, slices=8, stacks=5)
        self.assertEqual(len(pos), 9 * 5)
        np.testing.assert_allclose(pos[0], [2, 0, 0], atol=1e-6)
        np.testing.assert_allclose(pos[-1], [-2, 0, 0], atol=1e-5)
        np.testing.assert_allclose(np.linalg.norm(normal, axis=1), 1, atol=1e-6)
        self.assertEqual(strip[:4].tolist(), [0, 9, 1, 10])
        self.assertEqual(len(strip), 2 * 4 * 9)
        np.testing.assert_allclose(uv[0], [0.5, 0.5], atol=1e-6)

    def test_strip_winding_and_degenerates(self):
        import numpy as np
        tris = self.m.strip_to_list(np.array([0, 1, 2, 3, 3, 4]))
        self.assertEqual(tris.tolist(), [[0, 1, 2], [2, 1, 3]])

    def test_smooth_normals_flat(self):
        import numpy as np
        pos = np.float32([[0, 0, 0], [1, 0, 0], [0, 1, 0], [1, 1, 0]])
        n = self.m.smooth_normals(pos, np.array([0, 1, 2, 3]))
        np.testing.assert_allclose(np.abs(n[:, 2]), 1, atol=1e-6)


class PostTests(unittest.TestCase):
    """Values checked against a capture of the original (frame 150 at 30 fps unless noted)."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "tools" / "scene_capture"))
        import bootanim_post
        self.p = bootanim_post

    def test_blur_kernel(self):
        off, w = self.p.blur_kernel(*self.p.BLUR["A"], 320)
        self.assertAlmostEqual(float(off[0]), -0.0125, places=6)
        self.assertAlmostEqual(float(w[4]), 0.299207, places=5)
        self.assertAlmostEqual(float(self.p.blur_kernel(*self.p.BLUR["G"], 128)[1][4]), 0.103725, places=5)

    def test_glow_strength(self):
        for frame, want in ((135, 0.43), (150, 0.476), (165, 0.336), (180, 0.125), (195, 0.0)):
            self.assertAlmostEqual(self.p.glow_strength(frame / 30), want, places=3)

    def test_x_brightness(self):
        for frame, want in ((132, 0.598), (147, 0.699), (165, 0.523), (180, 0.27)):
            self.assertAlmostEqual(self.p.x_brightness(frame / 30), want, places=3)

    def test_sweep(self):
        q = [tuple(round(v, 3) for v in self.p.quad_ndc(x)) for x in self.p.sweep_quads(150 / 30)]
        self.assertEqual(q, [(-0.5, 0.8, -0.187, -0.5), (-0.079, 0.8, 0.5, -0.5)])
        self.assertEqual(len(self.p.sweep_quads(4.5)), 1)

    def test_shadow_light(self):
        import numpy as np
        m = self.p.shadow_light()
        np.testing.assert_allclose(m[:, :3], [[-0.181818, 0, 0], [0, 0.011056, -0.010051],
                                              [0, 0.110560, 0.001005], [0.272727, -0.773365, 0.083372]], atol=2e-6)


class XConstantTests(unittest.TestCase):
    def test_band_texture_ends(self):
        import bootanim_textures as T
        band = T.band_texture(0x13B)
        self.assertEqual(band.shape[:2], (128, 256))
        self.assertEqual(band[0, 0, :3].tolist(), [80, 160, 40])
        self.assertEqual(band[127, 0, :3].tolist(), [250, 255, 105])
        self.assertEqual(band[64, 0, :3].tolist(), [209, 224, 80])

    def test_x_scroll_matches_capture(self):
        import bootanim_post as P
        # Captured X c1 at frames 130 and 230.
        for frame, (x, y) in ((130, (0.6883, 0.1244)), (230, (0.7693, 0.1096))):
            c = P.x_scroll(frame / 30)
            self.assertAlmostEqual(c[0], x, places=4)
            self.assertAlmostEqual(c[1], y, places=4)

    def test_x_face_colour(self):
        import bootanim_post as P
        self.assertEqual(P.x_face_colour(3.0)[3], 0.0)
        self.assertAlmostEqual(P.x_face_colour(150 / 30)[0], 0.6912, places=3)
        self.assertAlmostEqual(P.x_face_colour(186 / 30)[0], 0.1935, places=3)


class BackgroundFloorTests(unittest.TestCase):
    def test_background_offset_matches_capture(self):
        import bootanim_post as P
        # Captured background c0.x (27CAA1); the console clock runs a fraction of a frame off
        # frame / 30, hence the tolerance (frame 144 is exact).
        for frame, value in ((1, -0.018), (24, -0.016298), (64, -0.007852), (144, -0.0020357), (168, 0.0)):
            self.assertAlmostEqual(P.background_offset(frame / 30), value, delta=2e-4)

    def test_background_quad_is_half_pixel_shifted(self):
        import bootanim_post as P
        quad = P.background_quad(1280, 720)
        self.assertAlmostEqual(quad[0][0], 0.99921875)
        self.assertAlmostEqual(quad[0][1], 1.0013888888888889)

    def test_floor_o0_matches_capture(self):
        import bootanim_post as P
        expected = ((-0.2727, 1.0669, 0.0863), (1.5455, 1.0669, 0.0863),
                    (-0.2727, 0.3373, 0.0996), (1.5455, 0.3373, 0.0996))
        for got, want in zip(P.floor_o0(), expected):
            for a, b in zip(got, want):
                self.assertAlmostEqual(float(a), b, places=4)
            self.assertAlmostEqual(float(got[3]), 1.0)


class RibbonDrawOrderTests(unittest.TestCase):
    def test_table_covers_every_ribbon_once_per_range(self):
        import bootanim_ribbons as RB
        self.assertEqual(len(RB.DRAW_ORDER), 36)
        full = [s for s, a, b in RB.DRAW_ORDER if (a, b) == (0.0, 1.0)]
        bodies = [s for s, a, b in RB.DRAW_ORDER if b == RB.SPLIT]
        ends = [s for s, a, b in RB.DRAW_ORDER if a == RB.SPLIT]
        self.assertEqual(sorted(full + bodies), list(range(25)))
        self.assertEqual(sorted(bodies), sorted(ends))
        self.assertEqual(bodies[:3], [16, 15, 6])
        self.assertEqual(ends[:3], [10, 7, 8])

    def test_merged_layer_table_keeps_the_order(self):
        """ribbon_layers.json (made by ribbon_layers.py) is for this draw order, uses every piece
        once, and keeps pieces in draw order: each layer's pieces come after the first piece of
        the layer before it."""
        import bootanim_ribbons as RB
        table = json.loads((ROOT / "tools" / "scene_capture" / "ribbon_layers.json").read_text())
        self.assertEqual(table["draw_order"], [list(d) for d in RB.DRAW_ORDER])
        self.assertEqual(table["streaks"], list(RB.STREAK_SLOTS))
        for key, n in (("piece_layers", len(RB.DRAW_ORDER)), ("streak_layers", len(RB.STREAK_SLOTS))):
            groups = table[key]
            self.assertEqual(sorted(i for g in groups for i in g), list(range(n)))
            for g in groups:
                self.assertEqual(g, sorted(g))
            firsts = [g[0] for g in groups]
            self.assertEqual(firsts, sorted(firsts))

    @unittest.skipUnless(Path("/tmp/rx/rig.json").exists(), "needs the decoded rig")
    def test_piece_counts_match_capture(self):
        import json
        import bootanim_ribbons as RB
        rig = json.loads(Path("/tmp/rx/rig.json").read_text())

        def drawn(t):
            return sum(1 for s, a, b in RB.DRAW_ORDER if RB.piece_range(rig, RB.slot_def(rig, s), a, b, t))

        # Ribbon draws per EDRAM tile in the capture: 22 at frame 100, 6 at frame 150.
        self.assertEqual(drawn(99.99 / 30), 22)
        self.assertEqual(drawn(149.99 / 30), 6)


class ScanoutRampTests(unittest.TestCase):
    def test_lut_ends_and_midpoint(self):
        import bootanim_post as P
        lut = P.scanout_lut()
        self.assertEqual(len(lut), 256)
        self.assertEqual((lut[0], lut[255]), (0, 1023))
        self.assertEqual(lut[128], 462)

    def test_matches_captured_greys(self):
        import bootanim_post as P
        lut = P.scanout_lut()
        # Port (pre-ramp) grey -> presented grey in the capture, averaged over background areas.
        for port, presented in ((153, 140.2), (211, 204.8), (241, 238.3)):
            self.assertAlmostEqual(lut[port] / 1023 * 255, presented, delta=2.0)


class OrbLightTests(unittest.TestCase):
    def test_off_before_start(self):
        import bootanim_post as P
        self.assertIsNone(P.orb_light_colours(5.4))

    def test_matches_capture_at_its_clock(self):
        import bootanim_post as P
        # Captured c11, c15, c19 at frame 180, whose clock read (180 - 0.51) / 30.
        c11, c15, c19 = P.orb_light_colours(179.49 / 30)
        self.assertAlmostEqual(c11[0], -0.133, places=3)
        self.assertAlmostEqual(c15[0], 0.2217, places=3)
        self.assertAlmostEqual(c19[0], 0.209, places=3)


class SolidStateTests(unittest.TestCase):
    def test_windows(self):
        import bootanim_post as P
        self.assertEqual(P.first_orb_alpha(4.19), 1.0)  # 0x21dc is 4.1999998
        self.assertEqual(P.first_orb_alpha(4.21), 0.0)
        self.assertEqual(P.shell_alpha(3.2), 1.0)
        self.assertEqual(P.shell_alpha(3.1), 0.0)
        self.assertAlmostEqual(P.second_orb_alpha(10.0), 0.01, places=6)

    def test_match_capture(self):
        import bootanim_post as P
        # Captured (at the capture clock): obj004 c33.x at frame 124, obj048 c2.w, obj058 c1 (frame 150) and the flat X's c0 (frame 96).
        self.assertAlmostEqual(P.first_orb_fade(123.5 / 30)[0], 0.33, places=2)
        self.assertAlmostEqual(P.second_orb_alpha(131 / 30), 0.8528, delta=0.004)
        self.assertAlmostEqual(P.x_sides_colour(150 / 30)[0], 0.55, places=5)
        self.assertAlmostEqual(P.x_face_colour(96 / 30)[0], 1.362, places=3)


class GlintTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / "tools" / "scene_capture"))
        import bootanim_meshes, bootanim_post, bootanim_textures
        self.m, self.p, self.t = bootanim_meshes, bootanim_post, bootanim_textures

    def test_glint_fan(self):
        import numpy as np
        pos, uv, tris = self.m.glint()
        self.assertEqual(len(pos), 19)
        self.assertEqual(len(tris), 17)
        # centre c + 0.25 d, as captured
        np.testing.assert_allclose(pos[0], [0.0525, 1.1228, 1.3878], atol=1e-4)
        np.testing.assert_allclose(uv[1], [1.0, 0.0])
        np.testing.assert_allclose(uv[0], [0.0, 1.0])

    def test_glint_timing(self):
        self.assertEqual(self.m.glint_alpha(4.8), 0.0)
        self.assertAlmostEqual(self.m.glint_alpha(4.8333 + 0.5 / 1.2), 0.75, places=3)
        f1, f2 = self.m.flare_colours(4.8333 + 0.5 / 1.2)
        self.assertAlmostEqual(f1[3], 1.0)
        self.assertAlmostEqual(f2[0], 0.3, places=3)

    def test_star_texture_colour(self):
        import numpy as np
        tex = self.t.star_texture(1, 32, 32, glint=True)
        # red and green depend only on the radius: the centre (bottom-left) is (240, 250, 0)
        self.assertEqual(tuple(tex[-1, 0, :3]), (240, 250, 0))
        self.assertTrue((tex[..., 2] == 0).all())
        white = self.t.star_texture(1, 32, 32, glint=False)
        self.assertTrue((white[..., :3] == 255).all())
        self.assertLessEqual(int(white[..., 3].max()), 25)

    def test_noise_is_gradient_noise(self):
        import numpy as np
        n = self.t.Noise(3)
        self.assertTrue(np.allclose(n(np.arange(8, dtype=np.float32)), 0.0))   # zero at lattice points
        self.assertLessEqual(float(np.abs(n(np.linspace(0, 50, 999, dtype=np.float32))).max()), 1.0)

    def test_letter_shadow_matrix(self):
        import numpy as np
        m = self.p.letter_shadow_matrix()
        np.testing.assert_allclose(m[0, :3], [0.89897, 0.0, 0.04313], atol=1e-5)
        np.testing.assert_allclose(m[1, :3], [0.05751, 0.0, -1.19862], atol=1e-5)

if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(np is None, "numpy not installed")
class SceneExportTest(unittest.TestCase):
    def test_projection_split(self):
        import export
        p = np.array([[1.8, 0, 0.05, 0], [0, 3.2, -0.02, 0], [0, 0, 1.001, -0.1], [0, 0, 1, 0]])
        a, b = 0.4, 1.1
        rot = np.array([[np.cos(a), 0, np.sin(a)], [0, 1, 0], [-np.sin(a), 0, np.cos(a)]]) @ \
            np.array([[1, 0, 0], [0, np.cos(b), -np.sin(b)], [0, np.sin(b), np.cos(b)]])
        n = np.eye(4)
        n[:3, :3] = 2.5 * rot
        n[:3, 3] = [0.3, -0.7, 12.0]
        got_p, got_n = export.split_projection(p @ n)
        np.testing.assert_allclose(got_p, p, atol=1e-9)
        np.testing.assert_allclose(got_n, n, atol=1e-9)

    def test_fetch_parsing(self):
        import export
        text = ("vfetch_full r1.xyz1, r0.x, vf0, DataFormat=FMT_32_32_32_FLOAT, Stride=8, Signed=true\n"
                "vfetch_mini r3.xyz_, Offset=3, DataFormat=FMT_32_32_32_FLOAT, Signed=true\n"
                "vfetch_mini r2.xy__, Offset=6, DataFormat=FMT_32_32_FLOAT, Signed=true\n")
        self.assertEqual(export.fetches(text), [(1, 0, 3, 95, 8), (3, 3, 3, 95, 8), (2, 6, 2, 95, 8)])

    def test_big_endian_dwords(self):
        import export
        blob = struct.pack(">2f", 1.5, -2.0)
        self.assertEqual(export.dwords(blob, 2).view(np.float32).tolist(), [1.5, -2.0])


@unittest.skipIf(np is None, "numpy not installed")
class SceneTextureTest(unittest.TestCase):
    def test_linear_argb_with_swizzle(self):
        import textures
        # 2x1 k_8_8_8_8, 8in32 endian, linear, 256-byte row pitch; swizzle identity (0,1,2,3).
        row = struct.pack(">II", 0x40302010, 0x80706050) + bytes(248)
        fetch = [0, 6 | (2 << 6), 0, (0 | 1 << 3 | 2 << 6 | 3 << 9) << 1, 0, 1 << 9]
        img = textures.decode(row, fetch, 2, 1)
        self.assertEqual(img[0].tolist(), [[0x10, 0x20, 0x30, 0x40], [0x50, 0x60, 0x70, 0x80]])

    def test_tiled_offsets_are_a_permutation(self):
        import textures
        offs = {textures.tiled_offset_2d(x, y, 32, 2) for x in range(32) for y in range(32)}
        self.assertEqual(offs, set(range(0, 32 * 32 * 4, 4)))


@unittest.skipIf(np is None, "numpy not installed")
class BootanimRigTest(unittest.TestCase):
    def test_hermite_matches_bezier_with_third_handles(self):
        import bootanim_rig as R
        # An unweighted key pair: Maya's Hermite uses the handle slopes only, which equals a
        # Bezier with handles a third of the way along the segment.
        x = (0.0, 2.0 / 3.0, 4.0 / 3.0, 2.0)
        y = (1.0, 1.4, 2.6, 3.0)
        for t in (0.25, 1.0, 1.75):
            self.assertAlmostEqual(R.hermite(x, y, t), R.bezier_in_time(x, y, t), places=6)

    def test_curve_steps_and_holds(self):
        import bootanim_rig as R
        curve = {"weighted": False, "keys": [[0.0, 1.0, 1.0, 0.0, 0.0, 0.0], [1.0, 5.0, 1.0, 0.0, 1.0, 0.0]]}
        self.assertEqual(R.eval_curve(curve, -1.0), 1.0)   # constant before the first key
        self.assertEqual(R.eval_curve(curve, 0.5), 1.0)    # out tangent (0, 0): step
        self.assertEqual(R.eval_curve(curve, 2.0), 5.0)    # constant after the last key

    def test_rotation_is_blender_xyz_euler(self):
        import bootanim_rig as R
        x, y, z = 0.3, -0.7, 1.1
        row = R.rotation((x, y, z))[:3, :3]
        cx, sx, cy, sy, cz, sz = np.cos(x), np.sin(x), np.cos(y), np.sin(y), np.cos(z), np.sin(z)
        rx = np.array([[1, 0, 0], [0, cx, -sx], [0, sx, cx]])
        ry = np.array([[cy, 0, sy], [0, 1, 0], [-sy, 0, cy]])
        rz = np.array([[cz, -sz, 0], [sz, cz, 0], [0, 0, 1]])
        np.testing.assert_allclose(row.T, rz @ ry @ rx, atol=1e-12)

    def test_nurbs_endpoints_interpolate(self):
        import bootanim_rig as R
        rig = {"nurbs": [{"degree": 3, "refs": [1, 255], "cvs": [0, 1, 2, 3],
                          "knots": [0, 0, 0, 0, 1, 1, 1, 1]}],
               "channels_b": [[{"value": float(i)}, {"value": 0.0}, {"value": 0.0}] for i in range(4)],
               "transforms": [None, {k: None for k in ("scale_pivot", "scale", "scale_pivot_translate",
                                                       "rotate_pivot", "rotate", "rotate_pivot_translate",
                                                       "translate", "parent")}],
               "channels_a": [], "curves": []}
        self.assertAlmostEqual(R.nurbs_point(rig, 0, 0.0, 0.0)[0], 0.0)
        self.assertAlmostEqual(R.nurbs_point(rig, 0, 0.5, 0.0)[0], 1.5)
