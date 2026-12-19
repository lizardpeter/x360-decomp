"""The boot animation's post-processing, as bootanim.xex does it (17559, base 0x98000000).

A frame (9800FB30) is: the glow/mask passes (980104A8), the floor-shadow passes (98011660),
the main pass (9801EF68), then the composite (9800EBF0). This module holds what those
functions compute, as plain functions of the animation time t (seconds), for the Blender build
and for checking against captures.

Mesh slots (the scene's object list, +0xE0): 0 glass shell, 4 X sides, 8 X face, 0xC orb,
0x10 inner orb, 0x14/0x18 lettering (XBOX, 360), 0x1C/0x20 the two '0' pieces; 0x34..0x94 the
25 ribbons. 980194A8 draws a mesh in one flat colour, 9801C0A0 a ribbon; 9802E190 resolves;
9800FFF8 is the blur.
"""

from __future__ import annotations

import math

import numpy as np

POST_START = 4.199999809265137      # 980021DC: the glow passes and composite run after this


# --- 9800FFF8: separable 9-tap Gaussian ----------------------------------------------------------

def blur_kernel(gain: float, sigma: float, size: int):
    """Tap offsets (texture units along the blurred axis) and weights.

    Tap i (0..8) sits x = i - 4 texels away; weight = gain * exp(-(x/4)^2 / (2 sigma^2))
    / sqrt(2 pi sigma^2). size is the target's width for the horizontal pass, height for the
    vertical one."""
    f32 = np.float32
    x = np.arange(9, dtype=f32) - f32(4.0)
    s2 = f32(sigma) * f32(sigma)
    w = np.exp(-((x * f32(0.25)) ** 2) / (s2 * f32(2.0))) * (f32(1.0) / np.sqrt(s2 * f32(6.2831854820251465)))
    return (x / f32(size)).astype(f32), (w * f32(gain)).astype(f32)


# Blur (gain, sigma) per pass, from the .data table at 980591C0..98059284.
BLUR = {
    "A": (0.30000001192092896, 0.4000000059604645),   # 98059260
    "B": (0.33000001311302185, 0.6000000238418579),   # 98059258
    "C": (0.2800000011920929, 0.4000000059604645),    # 98059250
    "D": (0.30000001192092896, 0.4000000059604645),   # 980591D8
    "F": (0.3499999940395355, 1.100000023841858),     # 980591C0
    "G": (0.12999999523162842, 0.5),                  # 98059268 (floor shadow, 128 x 128)
}


# --- Timed values --------------------------------------------------------------------------------

def orb_mask_grey(t: float) -> float:
    """Pass A draws the orb in grey sat((t - 4.2333) * 6) (980104A8, 98010554)."""
    return min(max((t - 4.233333110809326) * 5.999988555908203, 0.0), 1.0)


def _loop(t: float, loop_time):
    """From 6 s the original reads its looping clock (global +0x24) + 6 instead of t; in the
    capture that clock carries straight on, so by default it is t - 6."""
    return (t - 6.0 if loop_time is None else loop_time) + 6.0 if t >= 6.0 else t


def x_brightness(t: float, loop_time=None) -> float:
    """9801E320: the X face's colour (+0x6C), a triangle-wave-driven cosine pulse.

    n = int((t - 3.1667) * 30), k = |n mod 101 - 50|, g = (cos(k * 0.02 * pi) * 0.4 + 0.6) * 0.7;
    0 before 3.1667 s. From 6 s on the original uses its looping clock (global +0x24) + 6."""
    if t <= 3.1666667461395264:
        return 0.0
    t = _loop(t, loop_time)
    n = int((t - 3.1666667461395264) * 30.0)
    k = abs((n - 101 * int(n / 101)) - 50)
    return (math.cos(k * 0.02 * math.pi) * 0.4 + 0.6) * 0.7


def glow_strength(t: float, loop_time=None) -> float:
    """Composite c0.x (9800EBF0): ((g * 1.6667 - 0.2) * 1.25) * 0.4 from the X brightness g,
    0 after 6.467 s."""
    if t > 6.4670000076293945:
        return 0.0
    g = x_brightness(t, loop_time)
    return ((g * 1.6666666269302368 - 0.2) * 1.25) * 0.4


def x_face_colour(t: float, loop_time=None):
    """The X face's c0 (9801A198 reads +0x6C..+0x74, +0x58): its grey is 9801E320's pulse, but
    9801F298 overrides it with max((4.26 - t) 0.7, 0.2) + 0.62 between 3.1667 and 4.3333 s; its
    alpha is 1 after 3.1667 s."""
    if 3.1666667461395264 < t < 4.3333001136779785:
        g = max((4.260000228881836 - t) * 0.699999988079071, 0.20000000298023224) + 0.6200000047683716
    else:
        g = x_brightness(t, loop_time)
    return (g, g, g, 1.0 if t > 3.1666667461395264 else 0.0)


def x_scroll(t: float, loop_time=None):
    """The X shader's c1 (9801F298 at 9801F2D8, stored at the scene's +0x28): T = t + 24;
    x = (int(T * 242.952) mod 10001) * 1e-4, y = 0.25 - (int(T * 44.344) mod 10001) * 1e-4."""
    tt = _loop(t, loop_time) + 24.0
    a = int(tt * 242.95201110839844) % 10001
    b = int(tt * 44.34400177001953) % 10001
    return (a * 9.999999747378752e-05, 0.25 - b * 9.999999747378752e-05, 0.0, 0.0)


def sweep_quads(t: float):
    """Pass F's black quads (98010330), in 0..1 screen units (x0, y0, x1, y1), y down.

    The left quad's right edge e = (t - 4.8) * 0.2475 + 0.357 after 4.8 s (none before); a
    second quad from e + 0.054 to 0.75 until 5.7333 s (e = 0.357 before 4.8 s)."""
    quads = []
    if t > 4.800000190734863:
        e = (t - 4.800000190734863) * 0.24750012159347534 + 0.41100001335144043 - 0.05400000140070915
        quads.append((0.25, 0.10000000149011612, e, 0.75))
    else:
        e = 0.3570000231266022
    if t < 5.733333110809326:
        quads.append((e + 0.05400000140070915, 0.10000000149011612, 0.75, 0.75))
    return quads


def quad_ndc(q):
    """98010330's mapping to clip space: X = 2x - 1, Y = 1 - 2y."""
    x0, y0, x1, y1 = q
    return (2 * x0 - 1, 1 - 2 * y0, 2 * x1 - 1, 1 - 2 * y1)


# --- Passes (980104A8) ---------------------------------------------------------------------------

BLACK, WHITE = (0.0, 0.0, 0.0, 1.0), (1.0, 1.0, 1.0, 1.0)
GREEN = (0.05000000074505806, 0.3499999940395355, 0.05999999865889549, 1.0)   # 98059240
RAY = (0.75, 1.0, 0.75, 1.0)                                                    # 980591C8

# Ray fans (pass E, triangle fans of 5 points in clip space, z = 0): 980022D0, 98002294, 98002258.
RAY_FANS = (
    ((-0.15, 0.6), (-0.13, 0.45), (0.15, 0.6), (0.0, 0.4), (0.11, 0.45)),
    ((-0.14, -0.1), (-0.12, 0.1), (-0.3, 0.0), (-0.04, 0.36), (-0.2, 0.2)),
    ((0.195, 0.2), (0.035, 0.36), (0.295, 0.0), (0.115, 0.1), (0.135, -0.1)),
)

# Pass D's two small 3D fans (main camera, world space): 98059204 (5 points), 980591E0 (3).
STAR_FANS = (
    ((5.0, 12.0, -100.0), (-1.0, 5.0, -100.0), (-3.0, -3.0, -100.0), (13.0, -3.0, -100.0), (11.0, 5.0, -100.0)),
    ((20.0, 12.0, -100.0), (5.0, 20.0, -100.0), (-15.0, 12.0, -100.0)),
)


def passes(t: float) -> dict:
    """Each mask pass: target size, clear colour, mesh colours in draw order, and post steps.

    Colours are (r, g, b, a); 'own' means the mesh's normal shader; 'blur' is one H+V pair;
    ('cut', mesh) redraws that mesh black over the blurred image."""
    a = orb_mask_grey(t)
    ribbons = "ribbons"
    return {
        # tf1: the orb's flash mask.
        "A": dict(size=(320, 180), clear=(0, 0, 0, 0),
                  draw=[("shell", BLACK), ("x_side", BLACK), ("x_face", BLACK), ("orb", (a, a, a, 1.0)), (ribbons, BLACK)],
                  post=["blur", "blur"], blur=BLUR["A"]),
        # tf2: the X's glow rim (blurred X with the sharp X cut out, blurred again).
        "B": dict(size=(320, 180), clear=(0, 0, 0, 0),
                  draw=[("shell", BLACK), ("x_side", BLACK), ("x_face", WHITE), ("orb", BLACK), (ribbons, BLACK)],
                  post=["blur", ("cut", "x_face"), "blur"], blur=BLUR["B"]),
        # tf3: everything but the X face, white on white (so the X is a dark hole).
        "C": dict(size=(320, 180), clear=(1, 1, 1, 0),
                  draw=[("shell", WHITE), ("x_side", WHITE), ("x_face", BLACK), (ribbons, WHITE)],
                  post=["blur", "blur"], blur=BLUR["C"]),
        # tf4: the coloured glow: green shell and sides, two green fans, the X in its shader.
        "D": dict(size=(320, 180), clear=GREEN[:3] + (1.0,),
                  draw=[("shell", GREEN), ("x_side", GREEN), ("star_fans", GREEN), ("x_face", "own")],
                  post=["blur", "blur"], blur=BLUR["D"]),
        # tf6: the light rays, unblurred.
        "E": dict(size=(320, 180), clear=(1.0, 1.0, 0.5333333, 0.0),
                  draw=[("ray_fans", RAY)], post=[]),
        # tf5: full resolution: the X face with the sweep's black quads, blurred, X cut out.
        "F": dict(size=(1280, 720), clear=(0, 0, 0, 0),
                  draw=[("shell", BLACK), ("x_side", BLACK), ("x_face", WHITE), ("sweep", BLACK)],
                  post=["blur", "blur", ("cut", "x_face")], blur=BLUR["F"]),
    }


def composite(tf0, tf1, tf2, tf3, tf4, tf5, tf6, c0x):
    """Pixel shader B82218431753880E (9800EBF0), arrays of shape (..., 3) / (...) in 0..1.

    k = sat(tf2.x * c0.x - (1 - tf3.x) * 0.1 - tf1.x); col = lerp(tf0, tf4, k);
    col = lerp(col, c255.rgb, tf1.x); out = sat(lerp(col, tf6, tf5.x))."""
    c255 = np.array([0.69, 0.94, 0.22], np.float32)
    k = np.clip(tf2[..., 0] * c0x - (1.0 - tf3[..., 0]) * 0.1 - tf1[..., 0], 0, 1)[..., None]
    col = tf0 + (tf4 - tf0) * k
    col = col + (c255 - col) * tf1[..., :1]
    return np.clip(col + (tf6 - col) * tf5[..., :1], 0, 1)


# --- Floor shadow (98011660) and its light (9800F5A8) --------------------------------------------

def _lookat_rh(eye, at, up):
    eye, at, up = (np.asarray(v, np.float64) for v in (eye, at, up))
    z = eye - at
    z /= np.linalg.norm(z)
    x = np.cross(up, z)
    x /= np.linalg.norm(x)
    y = np.cross(z, x)
    m = np.eye(4)
    m[:3, 0], m[:3, 1], m[:3, 2] = x, y, z
    m[3, :3] = [-x @ eye, -y @ eye, -z @ eye]
    return m


def _ortho_off_center_rh(l, r, b, t, zn, zf):
    m = np.zeros((4, 4))
    m[0, 0] = 2 / (r - l)
    m[1, 1] = 2 / (t - b)
    m[2, 2] = 1 / (zn - zf)
    m[3] = [(l + r) / (l - r), (t + b) / (b - t), zn / (zn - zf), 1]
    return m


def shadow_light() -> np.ndarray:
    """World to the floor-shadow texture's clip space (row vectors): camera +0x128,
    LookAtRH(eye (0, 10, 7), at (0, 0, 8), up (0, 1, 0)) * OrthoOffCenterRH(-7, 4, -10, 8, 1, 100)."""
    return _lookat_rh((0, 10, 7), (0, 0, 8), (0, 1, 0)) @ _ortho_off_center_rh(-7.0, 4.0, -10.0, 8.0, 1.0, 100.0)


def shadow_texture_matrix() -> np.ndarray:
    """+0x130: shadow_light() with the clip-to-texture bias (u = 0.5 x + 0.5, v = -0.5 y + 0.5)."""
    bias = np.array([[0.5, 0, 0, 0], [0, -0.5, 0, 0], [0, 0, 1, 0], [0.5, 0.5, 0, 1]])
    return shadow_light() @ bias


# The lettering in the floor shadow (98011660 at 98011944): the two lettering meshes (slots 0x14,
# 0x18) drawn white at their alpha (+0x58: rig curve 6, set by 9801F298) through a fixed
# flattening matrix in place of their own: diag(0.9, 1.2, 1) Rx(-pi/2) (the static at 98067964),
# z translation -7.2 (98059270, plus the never-written static at 98067960), then a rotation
# about y and the translation (-0.1617, 0.7373, 5.957) (98002318..2C).
LETTER_ALPHA_CURVE = 6


def letter_shadow_matrix() -> np.ndarray:
    c, s = math.cos(-1.5707963705062866), math.sin(-1.5707963705062866)
    rx = np.array([[1, 0, 0, 0], [0, c, s, 0], [0, -s, c, 0], [0, 0, 0, 1.0]])
    m = np.diag([0.8999999761581421, 1.2000000476837158, 1.0, 1.0]) @ rx
    m[3, 2] += -7.199999809265137
    ry = np.array([[0.9988508820533752, 0, 0.04792633280158043, 0], [0, 1, 0, 0],
                   [-0.04792633280158043, 0, 0.9988508820533752, 0],
                   [-0.16171026229858398, 0.7372909784317017, 5.957000732421875, 1]])
    return m @ ry


# --- Background and floor (98011D88, 98011C70) ------------------------------------------------------

# 98011D88's c0.x for the background (27CAA1): linear between these (time, value) keys, which it
# searches from the last key down for the first at or below t.
BACKGROUND_KEYS = ((0.0, -0.017999999225139618), (0.5333333611488342, -0.017999999225139618),
                   (2.0, -0.00800000037997961), (3.566666603088379, -0.006000000052154064),
                   (5.433333396911621, 0.0), (33.29999923706055, 0.0))


def background_offset(t: float) -> float:
    i = len(BACKGROUND_KEYS) - 2
    while i > 0 and t < BACKGROUND_KEYS[i][0]:
        i -= 1
    (t0, v0), (t1, v1) = BACKGROUND_KEYS[i], BACKGROUND_KEYS[i + 1]
    return (t - t0) / (t1 - t0) * (v1 - v0) + v0


def background_quad(width: int = 1280, height: int = 720):
    """98011D88's full-screen quad in clip space (x, y; z = 1), shifted half a pixel; the shader
    reads the position as o0 = (x, y, 1, 0)."""
    dx, dy = 1.0 / width, 1.0 / height
    return [(1.0 - dx, 1.0 + dy), (-1.0 - dx, 1.0 + dy), (-1.0 - dx, dy - 1.0), (1.0 - dx, dy - 1.0)]


# 98011C70: the floor, a 20 x 13.2 strip at y = -0.6098 drawn with an identity world matrix.
FLOOR_Y = -0.6098030209541321
FLOOR_QUAD = ((10.0, FLOOR_Y, -3.200000047683716), (-10.0, FLOOR_Y, -3.200000047683716),
              (10.0, FLOOR_Y, 10.0), (-10.0, FLOOR_Y, 10.0))


def floor_o0():
    """The floor's o0: the light's projective coordinate, position x shadow_texture_matrix()."""
    m = np.array(shadow_texture_matrix())
    return [tuple(np.array([*p, 1.0]) @ m) for p in FLOOR_QUAD]


# --- Scan-out gamma ramp (980282B0, 980345E8, 980342A8, 98034120) ---------------------------------
# The front buffer goes out through the display controller's 256-entry LUT. D3D fills it from
# VdGetCurrentDisplayGamma: the runtime's kernel reports type 2 (power 2.2222), for which
# 98034120 builds table[i] = round(1023 * bt709_encode(srgb_decode(i / 1023))) (98033FC0 with 1,
# then 98034070 with 0), and LUT[i] = table[i * 1023 / 255].
DISPLAY_GAMMA_TYPE = 2


def srgb_decode(x: float) -> float:
    """98033FC0(x, 1)."""
    if x <= 0.04045:
        return x * 0.07739938050508499
    return ((x + 0.054999999701976776) * 0.9478673338890076) ** 2.4000000953674316


def bt709_encode(x: float) -> float:
    """98034070(x, 0)."""
    if x < 0.018:
        return x * 4.5
    return x ** 0.44999998807907104 * 1.0989999771118164 - 0.0989999994635582


def scanout_lut():
    """The 256 10-bit entries the display controller gets (DC_LUT_30_COLOR, per channel)."""
    table = [min(max(int(bt709_encode(srgb_decode(i * 0.0009775171056389809)) * 1023.0 + 0.5), 0), 1023)
             for i in range(1024)]
    return [table[i * 0x3FF // 0xFF] for i in range(256)]


# --- The orb's animated spot lights (98019338) ----------------------------------------------------
# 98019EE8 uploads the light table at 98063208 as PS c3-c22 (five spot lights: colour, direction,
# position, (cos, scale)) and 98063348 as c23-c32 (five directional lights). Before each draw
# 98019338 rewrites three spot colours (c11, c15, c19) from 5.5 s: with
# ramp = sat((t - 5.5) * 1.5), c11 = 0.25 cos(1.7 t) ramp, c15 = 0.35 (cos(1.7 t + 1.67) + 1) / 2
# ramp, c19 = 0.3 (cos(1.7 t + 2) + 1) / 2 ramp, each with w = 1.
ORB_LIGHT_START = 5.5


def orb_light_colours(t: float, loop_time=None):
    """(c11, c15, c19) as RGBA, or None before 5.5 s (the table's own values stand)."""
    t = _loop(t, loop_time)
    if t < ORB_LIGHT_START:
        return None
    ramp = min(max((t - ORB_LIGHT_START) * 1.5000003576278687, 0.0), 1.0)
    w = 1.7000000476837158
    c11 = 0.25 * math.cos(w * t) * ramp
    c15 = 0.3499999940395355 * (math.cos(w * t + 1.6699999570846558) + 1.0) * 0.5 * ramp
    c19 = 0.30000001192092896 * (math.cos(w * t + 2.0) + 1.0) * 0.5 * ramp
    return tuple((v, v, v, 1.0) for v in (c11, c15, c19))


# --- The solid objects' per-frame state (9801F298, 9801C7F8) --------------------------------------
SHELL_ON = 3.166666030883789     # 0x297c: shell, X sides, X face alpha 1 after this
ORB_OFF = 4.199999809265137      # 0x21dc: the first orb (+0xC) alpha 0 after this
X_LIT = 4.329999923706055        # 0x28bc: 9801C7F8 draws the X lit after this, flat before
X_LIGHT_END = 4.3333001136779785 # 0x2978: end of the X's light-up colour; second orb fades from here
# The lettering's +0x4C colours, set at load: slots +0x14, +0x18, +0x1C grey (0x9800291C,
# 0x98002918), +0x20 green (0x98002928, 0x98002920, 0x98002924).
LETTER_RGB = (0.6431372761726379, 0.6431372761726379, 0.6549019813537598)
LETTER_GREEN = (0.46666666865348816, 0.7333333492279053, 0.2666666805744171)


def shell_alpha(t: float) -> float:
    return 1.0 if t > SHELL_ON else 0.0


def first_orb_alpha(t: float) -> float:
    return 0.0 if t > ORB_OFF else 1.0


def first_orb_fade(t: float):
    """9801C7F8's c33 for the first orb: (x, x + 0.2) with x = 1 - sat((t - 3.1333) 0.6818)."""
    x = 1.0 - min(max((t - 3.133333444595337) * 0.6818183064460754, 0.0), 1.0)
    return (x, x + 0.20000000298023224, 0.0, 0.0)


NO_FADE = (-1.0, -2.0, 0.0, 0.0)  # c33 for every other lit draw


def second_orb_alpha(t: float) -> float:
    """+0x10: the shell's alpha, then from 4.3333 s max(1 - (t - 4.3333) 4.50045, 0.01)."""
    if t >= X_LIGHT_END:
        return max(1.0 - (t - X_LIGHT_END) * 4.500450134277344, 0.009999999776482582)
    return shell_alpha(t)


def x_sides_colour(t: float):
    """+0x4's +0x6C (its lit draw's c1): the X's light-up colour, else 0.55; w 0."""
    if SHELL_ON < t < X_LIGHT_END:
        g = x_face_colour(t)[0]
    else:
        g = 0.550000011920929
    return (g, g, g, 0.0)
