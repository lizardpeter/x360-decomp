#!/usr/bin/env python3
"""Decodes the boot animation's animation rig from bootanim.xex (17559).

The original stores a Maya scene, quantized, in its .data section and rebuilds it at startup
(98016B48, verified against the disassembly):

- keys: 1422 Maya animCurve keys. A frame byte (x 1/30 s) and five u16 fields dequantized as
  value, in-tangent (x, y) and out-tangent (x, y), each with its own scale and offset.
- curves: 666 animation curves. A signed byte per curve gives its key count; a negative count
  marks a weighted curve. Evaluation (98014F88) is Maya's animEngine: constant before the first
  and after the last key, step when the out tangent is (0, 0), step-next when it is (FLT_MAX,
  FLT_MAX), otherwise a Hermite segment from the tangent slopes (98014E48), or for a weighted
  curve a Bezier in time with handles at a third of the tangents (98014B08, 98014D50).
- channels A: 184 xyz channels, each axis a constant float or a curve index (flag bits).
- channels B: 462 xyz channels with quantized constants; NURBS control points.
- transforms: 62 nodes of 8 bytes (9805DBB0): scale pivot, scale, scale pivot translate, rotate
  pivot, rotate, rotate pivot translate, translate (or 0x9E: a motion path), parent; channel A
  indices, FF for none. The matrix (98015D58) is Maya's: -sp S sp spt -rp R rp rpt T, then the
  parent's, with row vectors (D3DX), R = Rx(x) Ry(-y) Rz(z) in radians (980155F0).
- NURBS curves: 29 degree-3 curves (9805EED8) whose control points are channels B.
- ribbons: 25 plus 3 ribbon definitions (98061078, 98061338) referencing curves.

Usage: bootanim_rig.py <bootanim.xex> --out rig.json [--lzx build/lzx_adapter.so]
The output is derived from original data: keep it out of git.
"""
import argparse
import json
import math
import struct
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

BASE = 0x98000000
FLT_MAX = struct.unpack(">f", b"\x7f\x7f\xff\xff")[0]
N_KEYS, N_CURVES, N_CHANNELS_A, N_CHANNELS_B, N_TRANSFORMS, N_NURBS = 1422, 666, 184, 462, 62, 29


class Image:
    def __init__(self, data):
        self.data = data

    def f32(self, a):
        return struct.unpack_from(">f", self.data, a - BASE)[0]

    def arr(self, a, dtype, n):
        return np.frombuffer(self.data, dtype, n, a - BASE)


def decode_keys(im):
    # 98016B68: scales and offsets loaded from .rdata.
    k = {n: im.f32(a) for n, a in dict(time=0x98002220, s0=0x98002610, o0=0x98002614,
                                       s1=0x98002618, o3=0x9800261C, o1=0x98002620,
                                       s2=0x98002624, o2=0x98002628, s3=0x9800262C).items()}
    t = im.arr(0x98059288, np.uint8, N_KEYS).astype(np.float64) * k["time"]
    u = lambda a: im.arr(a, ">u2", N_KEYS).astype(np.float64)
    value = u(0x98059818) * k["s0"] - k["o0"]
    in_x = u(0x9805A338) * k["s1"] + k["o1"]
    in_y = u(0x9805AE58) * k["s2"] - k["o2"]
    out_x = u(0x9805B978) * k["s3"] + k["o3"]
    out_y = u(0x9805C498) * k["s2"] - k["o2"]
    return np.stack([t, value, in_x, in_y, out_x, out_y], 1).astype(np.float32).astype(np.float64)


def decode_curves(im, keys):
    counts = im.arr(0x9805CFB8, np.int8, N_CURVES).astype(int)
    curves, first = [], 0
    for c in counts:
        n = abs(c)
        curves.append({"weighted": bool(c < 0), "keys": keys[first:first + n].tolist()})
        first += n
    assert first == N_KEYS
    return curves


def decode_channels_a(im):
    flags = im.arr(0x9805D258, np.uint8, N_CHANNELS_A)
    axes = [im.arr(a, ">f4", N_CHANNELS_A).astype(np.float64) for a in (0x9805D310, 0x9805D5F0, 0x9805D8D0)]
    out = []
    for i in range(N_CHANNELS_A):
        out.append([{"curve": int(axes[j][i])} if flags[i] & (1 << j) else {"value": float(axes[j][i])}
                    for j in range(3)])
    return out


def decode_channels_b(im):
    # 98017D04: per axis a u16 that is a curve index (flag bit) or a quantized constant.
    scale = {n: im.f32(a) for n, a in dict(x_s=0x98002600, x_o=0x98002604, y_s=0x98002608,
                                           y_o=0x980025F8, z_s=0x9800260C, z_o=0x980025FC).items()}
    flags = im.arr(0x9805DDA0, np.uint8, N_CHANNELS_B)
    axes = [im.arr(a, ">u2", N_CHANNELS_B).astype(np.float64) for a in (0x9805DF70, 0x9805E310, 0x9805E6B0)]
    sc = [(scale["x_s"], scale["x_o"]), (scale["y_s"], scale["y_o"]), (scale["z_s"], scale["z_o"])]
    out = []
    for i in range(N_CHANNELS_B):
        out.append([{"curve": int(axes[j][i])} if flags[i] & (1 << j)
                    else {"value": float(np.float32(axes[j][i] * sc[j][0] - sc[j][1]))} for j in range(3)])
    return out


def decode_transforms(im):
    names = ("scale_pivot", "scale", "scale_pivot_translate", "rotate_pivot", "rotate",
             "rotate_pivot_translate", "translate", "parent")
    out = []
    for i in range(N_TRANSFORMS):
        b = im.data[0x9805DBB0 - BASE + 8 * i: 0x9805DBB0 - BASE + 8 * i + 8]
        out.append({n: (None if v == 0xFF else int(v)) for n, v in zip(names, b)})
    return out


def decode_nurbs(im, channels_b):
    """29 curves (98018384): CV count, knot count, a form byte, three floats, and two references,
    with CVs taken in order from channels B and knots from the u16 table at 9805EA50."""
    knot_scale = im.f32(0x980025C4)
    out, cv, knot = [], 0, 0
    for i in range(N_NURBS):
        a = 0x9805EED8 + 0x14 * i
        d = im.data[a - BASE: a - BASE + 0x14]
        n_cv, n_knot, form = struct.unpack_from(">bbb", d, 0)
        floats = struct.unpack_from(">3f", d, 4)
        knots = (im.arr(0x9805EA50 + 2 * knot, ">u2", n_knot).astype(np.float64) * knot_scale).tolist()
        out.append({"cvs": list(range(cv, cv + n_cv)), "knots": knots, "form": form,
                    "floats": floats, "refs": [d[0x10], d[0x11]], "degree": 3})
        cv += n_cv
        knot += n_knot
    return out


def decode_ribbons(im):
    out = []
    for base, n in ((0x98061078, 25), (0x98061338, 3)):
        for i in range(n):
            a = base + 0x1C * i
            d = im.data[a - BASE: a - BASE + 0x1C]
            out.append({"address": f"{a:08X}", "bytes": d[:4].hex(),
                        "curves": [None if v == 0xFFFF else v for v in struct.unpack_from(">3H", d, 4)],
                        "floats": struct.unpack_from(">2f", d, 0xC), "data": [f"{x:08X}" for x in struct.unpack_from(">2I", d, 0x14)]})
    return out


# Evaluation, after the original's code.

def hermite(x, y, t):
    """98014E48: Maya animEngine Hermite segment through x[0..3], y[0..3] handles."""
    dx = x[3] - x[0]
    m1 = (y[1] - y[0]) / (x[1] - x[0]) if x[1] != x[0] else 0.0
    m2 = (y[3] - y[2]) / (x[3] - x[2]) if x[3] != x[2] else 0.0
    dy = y[3] - y[0]
    tan0, tan1 = m1 * dx, m2 * dx
    a = (tan0 + tan1 - 2 * dy) / (dx ** 3)
    b = (3 * dy - 2 * tan0 - tan1) / (dx ** 2)
    s = t - x[0]
    return ((a * s + b) * s + m1) * s + y[0]


def bezier_in_time(x, y, t):
    """Weighted curve: solve the Bezier x(s) = t, return y(s)."""
    lo, hi = 0.0, 1.0
    for _ in range(60):
        s = (lo + hi) / 2
        xs = (1 - s) ** 3 * x[0] + 3 * (1 - s) ** 2 * s * x[1] + 3 * (1 - s) * s * s * x[2] + s ** 3 * x[3]
        if xs < t:
            lo = s
        else:
            hi = s
    s = (lo + hi) / 2
    return (1 - s) ** 3 * y[0] + 3 * (1 - s) ** 2 * s * y[1] + 3 * (1 - s) * s * s * y[2] + s ** 3 * y[3]


def eval_curve(curve, t):
    keys = curve["keys"]
    if not keys:
        return 0.0
    if t < keys[0][0]:
        return keys[0][1]
    if t >= keys[-1][0]:
        return keys[-1][1]
    i = max(j for j in range(len(keys)) if keys[j][0] <= t)
    k0, k1 = keys[i], keys[i + 1]
    if k0[4] == 0 and k0[5] == 0:
        return k0[1]
    if k0[4] == FLT_MAX and k0[5] == FLT_MAX:
        return k1[1]
    third = 1.0 / 3.0
    x = (k0[0], k0[0] + k0[4] * third, k1[0] - k1[2] * third, k1[0])
    y = (k0[1], k0[1] + k0[5] * third, k1[1] - k1[3] * third, k1[1])
    return bezier_in_time(x, y, t) if curve["weighted"] else hermite(x, y, t)


def eval_channel(rig, channel, t):
    return np.array([eval_curve(rig["curves"][a["curve"]], t) if "curve" in a else a["value"] for a in channel])


def translation(v):
    m = np.eye(4)
    m[3, :3] = v
    return m


def rotation(v):
    """980155F0: Rx(x) Ry(-y) Rz(z), with the original's axis matrices (row vectors)."""
    def rx(a):
        c, s = math.cos(a), math.sin(a)
        return np.array([[1, 0, 0, 0], [0, c, s, 0], [0, -s, c, 0], [0, 0, 0, 1]])

    def ry(a):  # 980129E8: m02 = sin, m20 = -sin
        c, s = math.cos(a), math.sin(a)
        return np.array([[c, 0, s, 0], [0, 1, 0, 0], [-s, 0, c, 0], [0, 0, 0, 1]])

    def rz(a):  # 98015548: m01 = sin, m10 = -sin
        c, s = math.cos(a), math.sin(a)
        return np.array([[c, s, 0, 0], [-s, c, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1]])

    return rx(v[0]) @ ry(-v[1]) @ rz(v[2])


def world_matrix(rig, node, t):
    """98015D58 for transform node, row-vector convention (v' = v M)."""
    n = rig["transforms"][node]
    ch = lambda key: eval_channel(rig, rig["channels_a"][n[key]], t) if n[key] is not None else None
    m = np.eye(4)
    sp, rp = ch("scale_pivot"), ch("rotate_pivot")
    parts = []
    if sp is not None:
        parts.append(translation(-sp))
    s = ch("scale")
    if s is not None:
        parts.append(np.diag([s[0], s[1], s[2], 1.0]))
    if sp is not None:
        parts.append(translation(sp))
    for key in ("scale_pivot_translate",):
        v = ch(key)
        if v is not None:
            parts.append(translation(v))
    if rp is not None:
        parts.append(translation(-rp))
    r = ch("rotate")
    if r is not None:
        parts.append(rotation(r))
    if rp is not None:
        parts.append(translation(rp))
    v = ch("rotate_pivot_translate")
    if v is not None:
        parts.append(translation(v))
    if n["translate"] == 0x9E:
        # 98015CD0: a point on NURBS curve 25 (path descriptor 98059816) at channel 158's x
        # times 1/9 (980025DC).
        u = eval_channel(rig, rig["channels_a"][0x9E], t)[0] * PATH_PARAM_SCALE
        parts.append(translation(nurbs_point(rig, PATH_CURVE, u, t)))
    elif n["translate"] is not None:
        parts.append(translation(ch("translate")))
    for p in parts:
        if p is not None:
            m = m @ p
    if n["parent"] is not None:
        m = m @ world_matrix(rig, n["parent"], t)
    return m


PATH_CURVE = 25        # byte at 98059816
PATH_PARAM_SCALE = 1.0 / 9.0  # 980025DC


def nurbs_cvs(rig, index, t):
    """98016320: control points from channels B, through the curve's transform nodes
    (W(ref 1) W(ref 0), row vectors)."""
    c = rig["nurbs"][index]
    m = world_matrix(rig, c["refs"][0], t)
    if c["refs"][1] != 0xFF:
        m = world_matrix(rig, c["refs"][1], t) @ m
    cvs = np.array([eval_channel(rig, rig["channels_b"][i], t) for i in c["cvs"]])
    return np.hstack([cvs, np.ones((len(cvs), 1))]) @ m


def nurbs_point(rig, index, u, t):
    """98015960: non-rational B-spline point (span search 98013020, basis 980130C0)."""
    c = rig["nurbs"][index]
    p, knots = c["degree"], c["knots"]
    cvs = nurbs_cvs(rig, index, t)[:, :3]
    n = len(cvs)
    if u >= knots[n]:
        span = n - 1
    elif u <= knots[p]:
        span = p
    else:
        span = max(i for i in range(p, n) if knots[i] <= u)
    left, right, basis = [0.0] * (p + 1), [0.0] * (p + 1), [1.0] + [0.0] * p
    for j in range(1, p + 1):
        left[j] = u - knots[span + 1 - j]
        right[j] = knots[span + j] - u
        saved = 0.0
        for r in range(j):
            denom = right[r + 1] + left[j - r]
            temp = basis[r] / denom if denom else 0.0
            basis[r] = saved + right[r + 1] * temp
            saved = left[j - r] * temp
        basis[j] = saved
    return sum(basis[k] * cvs[span - p + k] for k in range(p + 1))


def decode(data):
    im = Image(data)
    keys = decode_keys(im)
    rig = {"curves": decode_curves(im, keys), "channels_a": decode_channels_a(im),
           "channels_b": decode_channels_b(im), "transforms": decode_transforms(im)}
    rig["nurbs"] = decode_nurbs(im, rig["channels_b"])
    rig["ribbons"] = decode_ribbons(im)
    import bootanim_ribbons
    rig["ribbon_defs"] = bootanim_ribbons.decode(im, rig)
    return rig


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("xex", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--lzx", default=str(ROOT / "build" / "lzx_adapter.so"))
    ap.add_argument("--meshes", type=Path, help="also write the meshes the xex builds (npz)")
    a = ap.parse_args()
    import decode_image
    res = decode_image.decode(a.xex.read_bytes(), a.lzx)
    image = bytes(res[0] if isinstance(res, tuple) else res)
    rig = decode(image)
    a.out.write_text(json.dumps(rig))
    print(json.dumps({k: len(v) for k, v in rig.items()}))
    if a.meshes:
        import numpy as np
        import bootanim_meshes
        built = bootanim_meshes.build_all(image)
        np.savez_compressed(a.meshes, **{f"{k}.{f}": v for k, m in built.items() for f, v in m.items()})
        print(json.dumps({k: [len(m["position"]), len(m["triangles"])] for k, m in built.items()}))


if __name__ == "__main__":
    main()
