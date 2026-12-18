#!/usr/bin/env python3
"""The boot animation's ribbons, generated from its rig as the original does.

Decoding (98016B48, 98012D90): 25 ribbons (98061078) and 3 intro streaks (98061338), each with
a NURBS curve, curves for its start, end and width, a width profile (entries taken in order
from 9805F120 flags, 9805F188 and 9805F250, u16 x 1/65535 or curve indices), a colour ramp and
a transparency ramp (entries 0x28 bytes: position, colour channel).

Per frame (980164B8, 9801B2F8, 98015AF8, 98013F60): the ribbon is visible while start < end.
130 samples u_i = start + (end - start) i / 129 along the NURBS curve; at each, the point P,
tangent T = C'/|C'|, normal N = the curve's fixed up vector (its form flag set) or T x C''
normalised, and B = N x T. Width w0 = max((0.992 + ... ) profile, 0.001), see width(); w1 =
0.4 w0, both halved. Six vertices at 60 degree steps: P - B cos(a) w0 + N sin(a) w1 (the three
intro streaks, before t = 2 s, use cos(a) + 1 and fade). Colour: the colour ramp at i / 129,
alpha 1 - the transparency ramp. The intro streaks have fixed colours (980028xx).
"""
import math
import struct

import numpy as np

import bootanim_rig as R

SAMPLES = 130
SIDES = 6
STREAK_COLORS = {0: (0.0031372548546642065, 0.269803911447525, 0.056470587849617004),
                 1: (0.3869999945163727, 0.6359999775886536, 0.0),
                 2: (0.9764705896377563, 0.9882352948188782, 0.29019609093666077)}


def f32(x):
    return float(np.float32(x))


def decode(im, rig):
    """Ribbon records from the image (an R.Image), in the original's order."""
    scale = 1.0 / 65535.0  # 980025C4
    cursor = 0
    out = []
    for base, n, kind in ((0x98061078, 25, "ribbon"), (0x98061338, 3, "streak")):
        for i in range(n):
            a = base + 0x1C * i
            d = im.data[a - R.BASE: a - R.BASE + 0x1C]
            count = struct.unpack_from(">b", d, 0)[0]
            if cursor == 100:
                # 98012E14: the tables hold 100 entries; at the end the last ones are reused.
                cursor = 100 - count
            entries = []
            for k in range(count):
                flag = im.data[0x9805F120 - R.BASE + cursor]
                pa = struct.unpack_from(">H", im.data, 0x9805F188 - R.BASE + 2 * cursor)[0]
                pb = struct.unpack_from(">H", im.data, 0x9805F250 - R.BASE + 2 * cursor)[0]
                entries.append({"type": 3 if flag & 1 else 1,
                                "a": {"curve": pa} if flag & 2 else {"value": f32(pa * scale)},
                                "b": {"curve": pb} if flag & 4 else {"value": f32(pb * scale)}})
                cursor += 1
            start, end, width = struct.unpack_from(">3H", d, 4)
            w_default, w_scale = struct.unpack_from(">2f", d, 0xC)
            ramps = [decode_ramp(im, p) if p else None for p in struct.unpack_from(">2I", d, 0x14)]
            fade = d[1] * 9.999999747378752e-05  # byte 1 x 980025C0
            out.append({"kind": kind, "index": i, "nurbs": d[2], "entries": entries,
                        "start": None if start == 0xFFFF else start,
                        "end": None if end == 0xFFFF else end,
                        "width": None if width == 0xFFFF else width,
                        "width_default": w_default, "width_scale": w_scale,
                        "profile_base": f32(fade), "profile_span": f32(1.0 - fade),
                        "color_ramp": ramps[0], "alpha_ramp": ramps[1],
                        "mode": -1 if kind == "ribbon" else i})
    return out


def decode_ramp(im, address):
    count = im.data[address - R.BASE]
    ptr = struct.unpack_from(">I", im.data, address - R.BASE + 4)[0]
    entries = []
    for i in range(count):
        e = ptr - R.BASE + 0x28 * i
        pos = struct.unpack_from(">f", im.data, e)[0]
        pos_curve = struct.unpack_from(">H", im.data, e + 4)[0]
        rgb = struct.unpack_from(">3f", im.data, e + 8)
        curves = struct.unpack_from(">3H", im.data, e + 0x14)
        channel = [{"curve": c} if c != 0xFFFF else {"value": v} for v, c in zip(rgb, curves)]
        entries.append({"position": {"curve": pos_curve} if pos_curve != 0xFFFF else {"value": pos},
                        "color": channel})
    return entries


def channel_value(rig, c, t):
    return R.eval_curve(rig["curves"][c["curve"]], t) if "curve" in c else c["value"]


def ramp(rig, entries, x, t):
    """980153A0 after 98015C30: linear between entries, clamped at both ends."""
    pos = [channel_value(rig, e["position"], t) for e in entries]
    col = [np.array([channel_value(rig, c, t) for c in e["color"]]) for e in entries]
    if x < pos[0]:
        return col[0]
    for j in range(len(pos) - 1):
        if x < pos[j + 1]:
            return col[j] + (col[j + 1] - col[j]) * ((x - pos[j]) / (pos[j + 1] - pos[j]))
    return col[-1]


def profile_curve(rig, r, t):
    """980164B8: the width profile as an unweighted animation curve with keys at the entries
    (a, b). A key's tangent on a side whose segment is linear (entry type 1) runs along that
    segment; otherwise it is the spline slope between the neighbours (5729578 when they nearly
    coincide in a), or the end segment at the first and last key. Tangents are normalised;
    a vertical one becomes (1e-4, +-572.958)."""
    pts = [(channel_value(rig, e["a"], t), channel_value(rig, e["b"], t)) for e in r["entries"]]
    types = [e["type"] for e in r["entries"]]
    n = len(pts)
    seg = lambda i, j: (pts[j][0] - pts[i][0], pts[j][1] - pts[i][1])
    keys = []
    for i in range(n):
        spline_in = spline_out = False
        if i == 0:
            in_t = (1.0, 0.0)
        elif types[i - 1] == 1:
            in_t = seg(i - 1, i)
        else:
            in_t, spline_in = (1.0, 0.0), True
        if i == n - 1:
            out_t = (1.0, 0.0)
        elif types[i] == 1:
            out_t = seg(i, i + 1)
        else:
            out_t, spline_out = (1.0, 0.0), True
        if spline_in or spline_out:
            if i == 0:
                if n - 1 > 0:
                    if spline_out:
                        out_t = seg(0, 1)
                    if spline_in:
                        in_t = seg(0, 1)
            elif i == n - 1:
                if spline_out:
                    out_t = seg(i - 1, i)
                if spline_in:
                    in_t = seg(i - 1, i)
            else:
                dx = pts[i + 1][0] - pts[i - 1][0]
                slope = 5729578.0 if dx < 9.999999747378752e-05 else (pts[i + 1][1] - pts[i - 1][1]) / dx
                if spline_out:
                    ox = pts[i + 1][0] - pts[i][0]
                    out_t = (ox, slope * ox)
                if spline_in:
                    ix = pts[i][0] - pts[i - 1][0]
                    in_t = (ix, slope * ix)

        def norm(v):
            x, y = max(v[0], 0.0), v[1]
            length = math.sqrt(x * x + y * y)
            if length:
                x, y = x / length, y / length
            if x == 0 and y != 0:
                x, y = 9.999999747378752e-05, (1.0 if y >= 0 else -1.0) * 572.957763671875
            return x, y

        (ix, iy), (ox, oy) = norm(in_t), norm(out_t)
        keys.append([pts[i][0], pts[i][1], ix, iy, ox, oy])
    return {"weighted": False, "keys": keys}


def nurbs_derivs(rig, index, u, t, cvs=None):
    """Point, first and second derivative of the non-rational B-spline (98013B00)."""
    c = rig["nurbs"][index]
    p, knots = c["degree"], c["knots"]
    if cvs is None:
        cvs = R.nurbs_cvs(rig, index, t)[:, :3]
    n = len(cvs)
    if u >= knots[n]:
        span = n - 1
    elif u <= knots[p]:
        span = p
    else:
        span = max(i for i in range(p, n) if knots[i] <= u)
    # Basis function derivatives (The NURBS Book A2.3).
    ndu = np.zeros((p + 1, p + 1))
    ndu[0, 0] = 1.0
    left, right = np.zeros(p + 1), np.zeros(p + 1)
    for j in range(1, p + 1):
        left[j] = u - knots[span + 1 - j]
        right[j] = knots[span + j] - u
        saved = 0.0
        for r in range(j):
            ndu[j, r] = right[r + 1] + left[j - r]
            temp = ndu[r, j - 1] / ndu[j, r] if ndu[j, r] else 0.0
            ndu[r, j] = saved + right[r + 1] * temp
            saved = left[j - r] * temp
        ndu[j, j] = saved
    ders = np.zeros((3, p + 1))
    ders[0] = ndu[:, p]
    for r in range(p + 1):
        a = np.zeros((2, p + 1))
        s1, s2 = 0, 1
        a[0, 0] = 1.0
        for k in range(1, 3):
            d = 0.0
            rk, pk = r - k, p - k
            if r >= k:
                a[s2, 0] = a[s1, 0] / ndu[pk + 1, rk] if ndu[pk + 1, rk] else 0.0
                d = a[s2, 0] * ndu[rk, pk]
            j1 = 1 if rk >= -1 else -rk
            j2 = k - 1 if r - 1 <= pk else p - r
            for j in range(j1, j2 + 1):
                a[s2, j] = (a[s1, j] - a[s1, j - 1]) / ndu[pk + 1, rk + j] if ndu[pk + 1, rk + j] else 0.0
                d += a[s2, j] * ndu[rk + j, pk]
            if r <= pk:
                a[s2, k] = -a[s1, k - 1] / ndu[pk + 1, r] if ndu[pk + 1, r] else 0.0
                d += a[s2, k] * ndu[r, pk]
            ders[k, r] = d
            s1, s2 = s2, s1
    r = p
    for k in range(1, 3):
        ders[k] *= r
        r *= p - k
    pts = cvs[span - p: span + 1]
    return ders @ pts  # rows: C, C', C''


def frame(rig, index, u, t, cvs=None):
    """98013F60: P, T, N, B."""
    c, d1, d2 = nurbs_derivs(rig, index, u, t, cvs)
    length = np.linalg.norm(d1)
    tan = d1 / length if length >= 9.999999747378752e-05 else np.zeros(3)
    cur = rig["nurbs"][index]
    if cur["form"]:
        nor = np.array(cur["floats"], dtype=float)
    else:
        l2 = np.linalg.norm(d2)
        c2 = d2 / l2 if l2 >= 9.999999747378752e-05 else np.zeros(3)
        nor = np.cross(tan, c2)
        nl = np.linalg.norm(nor)
        nor = nor / nl if nl else nor
    bi = np.cross(nor, tan)
    return c, tan, nor, bi


def generate(rig, r, t):
    """Vertices (SAMPLES * SIDES, 3) and colours (SAMPLES * SIDES, 4), or None when hidden."""
    start = R.eval_curve(rig["curves"][r["start"]], t) if r["start"] is not None else 1.0
    end = R.eval_curve(rig["curves"][r["end"]], t) if r["end"] is not None else 1.0
    if not start < end:
        return None
    if r["mode"] >= 0 and t >= 2.0:
        # The intro streaks are not drawn after 2 s (none in the capture's main pass); their
        # fixed colours and fades apply only before then (9801B4C4).
        return None
    w28 = R.eval_curve(rig["curves"][r["width"]], t) if r["width"] is not None else r["width_default"]
    prof = profile_curve(rig, r, t)
    angles = [k * 1.0471975803375244 for k in range(SIDES)]
    cos_a = [math.cos(a) for a in angles]
    sin_a = [math.sin(a) for a in angles]
    streak = r["mode"] >= 0 and t < 2.0
    cvs = R.nurbs_cvs(rig, r["nurbs"], t)[:, :3]
    pos = np.zeros((SAMPLES * SIDES, 3))
    col = np.zeros((SAMPLES * SIDES, 4))
    for i in range(SAMPLES):
        frac = i * 0.007751937955617905
        u = start + (end - start) * frac
        p, tan, nor, bi = frame(rig, r["nurbs"], u, t, cvs)
        un = min(max((u - start) / (end - start), 0.0), 1.0)
        w0 = (r["profile_span"] * R.eval_curve(prof, un) + r["profile_base"]) * w28 * r["width_scale"]
        w0 = max(w0, 0.0010000000474974513)
        w1 = w0 * 0.4000000059604645
        w0 *= 0.5
        w1 *= 0.5
        rgb = ramp(rig, r["color_ramp"], un, t) if r["color_ramp"] else np.ones(3)
        alpha = 1.0 - (ramp(rig, r["alpha_ramp"], un, t)[0] if r["alpha_ramp"] else 0.0)
        if streak:
            rgb = np.array(STREAK_COLORS[r["mode"]])
            fade = 1.0 - min(max((t * 30.0 - 42.0) * 0.0714285746216774, 0.0), 1.0)
        for k in range(SIDES):
            v = i * SIDES + k
            if streak:
                pos[v] = p - bi * ((cos_a[k] + 1.0) * w0) + nor * (sin_a[k] * w1)
                a = 1.0 - ((cos_a[k] + 1.0) * 0.42500001192092896) ** 2
                if t < 1.0:
                    a = min(a + (1.0 - t), 1.0)
                col[v] = (*rgb, a * fade * frac * 0.800000011920929)
            else:
                pos[v] = p - bi * (cos_a[k] * w0) + nor * (sin_a[k] * w1)
                col[v] = (*rgb, alpha)
    return pos, col


# --- Draw order (9801EF68, 9801C580, 9801C370) ----------------------------------------------------

# 9801C580's table: (ribbon slot, u from, u to), drawn in this order. Ribbons 6-16 are drawn in two
# parts split at u = 0.925, the ends in a different order from the bodies. The ribbons blend with
# depth test but no depth write, so this order decides how they layer.
SPLIT = 0.925000011920929
DRAW_ORDER = (
    [(n, 0.0, 1.0) for n in (17, 18, 19, 20, 21, 24, 23, 22)]
    + [(n, 0.0, SPLIT) for n in (16, 15, 6, 13, 12, 11, 9, 14, 8, 10, 7)]
    + [(n, SPLIT, 1.0) for n in (10, 7, 8, 16, 6, 14, 13, 12, 11, 15, 9)]
    + [(n, 0.0, 1.0) for n in range(6)]
)
# 9801EF68 at 9801F068: slots 25-27 (the intro streaks) over [0, 1], after everything, while t < 2.
STREAK_SLOTS = (25, 26, 27)
RIBBONS_LAST_AFTER = 3.0   # t > 3: the solid objects first, then the ribbons; else ribbons first
STREAKS_BEFORE = 2.0


def piece_range(rig, r, a, b, t):
    """9801C370: the segments [i0, i1) drawn for u in [a, b]: floor((u - start) / (end - start)
    * 130), at most 129, negative as 0 (98043F48 is floor). None when nothing is drawn."""
    start = R.eval_curve(rig["curves"][r["start"]], t) if r["start"] is not None else 1.0
    end = R.eval_curve(rig["curves"][r["end"]], t) if r["end"] is not None else 1.0
    if not start < end:
        return None
    span = f32(end - start)

    def index(u):
        i = math.floor(f32(f32(f32(u - start) / span) * 130.0))
        return 0 if i < 0 else min(i, SAMPLES - 1)

    i0, i1 = index(a), index(b)
    return (i0, i1) if i0 < i1 else None


def slot_def(rig, slot):
    """The ribbon record for a draw slot (+0x34 + 4 n): ribbons 0-24, then streaks 0-2."""
    kind, index = ("ribbon", slot) if slot < 25 else ("streak", slot - 25)
    return next(r for r in rig["ribbon_defs"] if r["kind"] == kind and r["index"] == index)
