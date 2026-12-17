"""Meshes that bootanim.xex builds at startup instead of loading.

Each function is a port of one of the original builders and returns plain numpy arrays, so the
Blender build can make the objects without the capture. Addresses are in bootanim.xex
(17559, base 0x98000000).
"""

from __future__ import annotations

import numpy as np


def _rx(a):
    """980115B8: rotation about X (row vectors)."""
    c, s = np.cos(a), np.sin(a)
    return np.array([[1, 0, 0, 0], [0, c, s, 0], [0, -s, c, 0], [0, 0, 0, 1]], np.float32)


def _ry(a):
    """980129E8: rotation about Y (row vectors)."""
    c, s = np.cos(a), np.sin(a)
    return np.array([[c, 0, s, 0], [0, 1, 0, 0], [-s, 0, c, 0], [0, 0, 0, 1]], np.float32)


def _rz(a):
    """98015548: rotation about Z (row vectors)."""
    c, s = np.cos(a), np.sin(a)
    return np.array([[c, s, 0, 0], [-s, c, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1]], np.float32)


def sphere_map(normal: np.ndarray, ax, ay, az) -> np.ndarray:
    """9801FA30: uv = asin((n M).xy) / pi + 0.5 with M = Rx(ax) Ry(ay) Rz(az) (9800E088
    multiplies row-vector matrices left to right)."""
    f32 = np.float32
    m = _rx(f32(ax)) @ _ry(f32(ay)) @ _rz(f32(az))
    n_uv = normal @ m[:3, :2] + m[3, :2]
    return (np.arcsin(np.clip(n_uv, -1, 1)) * f32(0.31830987334251404) + f32(0.5)).astype(f32)


# The orb and its inner shell (9801E468 calls 98019820 twice).
ORB_RADII = (0.4598149061203003, 0.44981491565704346)
ORB_SLICES = 0x5C
ORB_STACKS = 0x5C


def sphere(radius: float, slices: int = ORB_SLICES, stacks: int = ORB_STACKS, flip: bool = False):
    """98019820: UV sphere with a sphere-mapped texture coordinate.

    Returns (position (n, 3), normal (n, 3), uv (n, 2), strip indices). Vertex (i, j) with
    phi = i * pi / (stacks - 1) and theta = j * 2pi / slices is
    radius * (cos phi, sin phi cos theta, sin phi sin theta); the normal is the unit vector
    (negated when flip is set). The UV is asin of the normal rotated by
    Rx(1.0995574) Ry(pi/2) Rz(0), over pi, plus 0.5 (9801FA30). The index list is one triangle
    strip over the stacks - 1 bands (the wind swaps with flip).
    """
    f32 = np.float32
    d_theta = f32(6.2831854820251465) / f32(slices)
    d_phi = f32(3.1415927410125732) / f32(stacks - 1)
    i = np.arange(stacks, dtype=f32)[:, None]
    j = np.arange(slices + 1, dtype=f32)[None, :]
    phi = (i * d_phi).astype(f32)
    theta = (j * d_theta).astype(f32)
    sp, cp = np.sin(phi).astype(f32), np.cos(phi).astype(f32)
    st, ct = np.sin(theta).astype(f32), np.cos(theta).astype(f32)
    nx = np.broadcast_to(cp, (stacks, slices + 1))
    ny = (ct * sp).astype(f32)
    nz = (st * sp).astype(f32)
    normal = np.stack([nx, ny, nz], -1).reshape(-1, 3).astype(f32)
    position = (normal * f32(radius)).astype(f32)
    if flip:
        normal = -normal

    uv = sphere_map(normal, f32(1.0995573997497559), f32(1.5707963705062866), f32(0.0))

    row = slices + 1
    idx = []
    for band in range(stacks - 1):
        for k in range(band * row, band * row + row):
            idx += [k + row, k] if flip else [k, k + row]
    return position, normal, uv, np.array(idx, np.int32)


def strip_triangles(strip: np.ndarray) -> np.ndarray:
    """Triangles of a triangle strip in the GPU's winding (even, odd swapped)."""
    tris = []
    for k in range(len(strip) - 2):
        a, b, c = strip[k], strip[k + 1], strip[k + 2]
        tris.append((a, b, c) if k % 2 == 0 else (b, a, c))
    return np.array(tris, np.int32)


# --- Meshes stored in the xex (decoded by 9801C480 at startup) ---------------------------------

def _sbyte(b: int) -> int:
    return b - 256 if b >= 128 else b


def decode_indices(data: bytes, size: int) -> np.ndarray:
    """98018798: delta-coded u16 indices. Each entry is a signed byte added to the previous
    index (the first is absolute); 0x80 escapes to a 16-bit value (low byte, signed high byte)."""
    out = []
    k = 0
    prev = 0
    while k < size:
        b = data[k]
        if b == 0x80:
            v = (_sbyte(data[k + 2]) << 8) | data[k + 1]
            k += 3
        else:
            v = _sbyte(b)
            k += 1
        prev = (v if not out else prev + v) & 0xFFFF
        out.append(prev)
    return np.array(out, np.int32)


def _s16(data: bytes, size: int) -> np.ndarray:
    return np.frombuffer(data[: size & ~1], ">i2").astype(np.float32)


def decode_positions(data: bytes, size: int, scale: float, offset: float):
    """980188A0: three s16 per vertex, value / scale + offset."""
    n = (size // 2) // 3
    v = _s16(data, n * 6).reshape(n, 3)
    return (v * (np.float32(1) / np.float32(scale)) + np.float32(offset)).astype(np.float32)


def decode_textured(data: bytes, size: int, pos_scale, pos_offset, uv_scale, uv_offset):
    """98018BC8: five s16 per vertex, position (/ pos_scale + pos_offset) then uv."""
    n = (size // 2) // 5
    v = _s16(data, n * 10).reshape(n, 5)
    pos = v[:, :3] * (np.float32(1) / np.float32(pos_scale)) + np.float32(pos_offset)
    uv = v[:, 3:] * (np.float32(1) / np.float32(uv_scale)) + np.float32(uv_offset)
    return pos.astype(np.float32), uv.astype(np.float32)


EPSILON = np.float32(9.999999747378752e-05)  # 980025C0


def _unit(v):
    length = np.sqrt(np.sum(v * v, axis=-1, keepdims=True, dtype=np.float32))
    return np.where(length >= EPSILON, v / np.where(length > 0, length, 1), 0).astype(np.float32)


def smooth_normals(position: np.ndarray, strip: np.ndarray) -> np.ndarray:
    """9801A3B0 with its flag set: for each strip triangle (A, B, C), with B and C swapped on
    odd triangles, add the unit normal of unit(B - A) x unit(C - B) (98019018) to all three
    vertices, then normalise each vertex (values under EPSILON give zero)."""
    a, b, c = strip[:-2], strip[1:-1].copy(), strip[2:].copy()
    odd = np.arange(len(a)) % 2 == 1
    b[odd], c[odd] = strip[2:][odd], strip[1:-1][odd]
    e1 = _unit(position[b] - position[a])
    e2 = _unit(position[c] - position[b])
    f = _unit(np.cross(e1, e2).astype(np.float32))
    n = np.zeros_like(position)
    for idx in (a, b, c):
        np.add.at(n, idx, f)
    return _unit(n)


# --- The flat "XBOX 360" lettering ------------------------------------------------------------

SHAPE_TABLE = 0x980631CC  # 3 entries of 0x14 bytes: u16 points, u16 triangles, float z, indices
SHAPE_X = 0x98061390      # u16 per point, all shapes in table order (98016B48 at 98018560)
SHAPE_Y = 0x98061980
SHAPE_X_SCALE, SHAPE_X_OFFSET = 6.110032700235024e-05, 1.97121000289917
SHAPE_Y_SCALE, SHAPE_Y_OFFSET = 1.0282979019393679e-05, 1.180899977684021


def shapes(image: bytes, base: int = 0x98000000):
    """98016B48 then 9801A9A8: the three flat shapes (triangle lists in the plane z).

    The dashboard draws entry 2 twice (the two '0' parts share it). Returns a list of
    (position (n, 3), triangles (m, 3))."""
    at = lambda a, n: image[a - base:a - base + n]
    f32 = np.float32
    out = []
    first = 0
    for e in range(3):
        ent = at(SHAPE_TABLE + e * 0x14, 0x14)
        n_pts, n_tri = int.from_bytes(ent[2:4], "big"), int.from_bytes(ent[4:6], "big")
        z = np.frombuffer(ent[8:12], ">f4")[0]
        idx_ptr = int.from_bytes(ent[16:20], "big")
        ux = np.frombuffer(at(SHAPE_X + 2 * first, 2 * n_pts), ">u2").astype(f32)
        uy = np.frombuffer(at(SHAPE_Y + 2 * first, 2 * n_pts), ">u2").astype(f32)
        x = ux * f32(SHAPE_X_SCALE) - f32(SHAPE_X_OFFSET)
        y = uy * f32(SHAPE_Y_SCALE) - f32(SHAPE_Y_OFFSET)
        pos = np.stack([x, y, np.full_like(x, z)], -1).astype(f32)
        tri = np.frombuffer(at(idx_ptr, 6 * n_tri), ">u2").astype(np.int32).reshape(n_tri, 3)
        out.append((pos, tri))
        first += n_pts
    return out


# --- Everything 9801C480 / 9801E468 build ------------------------------------------------------

def strip_to_list(strip: np.ndarray) -> np.ndarray:
    """Strip triangles without the degenerate ones (the GPU draws nothing for those)."""
    t = strip_triangles(strip)
    keep = (t[:, 0] != t[:, 1]) & (t[:, 1] != t[:, 2]) & (t[:, 0] != t[:, 2])
    return t[keep]


def _unit_rows(v):
    return _unit(v.astype(np.float32))


def build_all(image: bytes, base: int = 0x98000000) -> dict:
    """Every mesh the boot animation builds, keyed by role: position, triangles, uv, normal.

    Sources (9801C480 decodes, 9801E468 wraps with 9801A3B0 / 98019820 / 9801A9A8):
      shell      outer glass shell: 980188A0 positions at 9806AC50 (normals = unit position,
                 uv sphere-mapped), strip 98018798 at 98071A18 (12016 indices)
      x_face     the X: 98018BC8 at 98063510, strip at 98067B98 (3636 indices)
      x_side     the X's sides: 98018BC8 at 98068B40, strip at 9806A908 (792), smooth normals
      orb        98019820 radius 0.4598149, orb_inner radius 0.4498149
      letters_0..2  the lettering shapes (98016B48 / 9801A9A8)
    """
    at = lambda a: image[a - base:]
    meshes = {}

    pos = decode_positions(at(0x9806AC50), 0x6DC8, 32480.4921875, 0.0003910000086762011)
    strip = decode_indices(at(0x98071A18), 0x39BC)[:0x2EF0]
    normal = _unit_rows(pos)
    meshes["shell"] = dict(position=pos, triangles=strip_to_list(strip), normal=normal,
                           uv=sphere_map(normal, 1.0995574406290487, 1.5707963705062866, 0.0))

    pos, uv = decode_textured(at(0x98063510), 0x4682, 33023.23828125, 0.0010580000234767795,
                              65241.4140625, 0.4931429922580719)
    strip = decode_indices(at(0x98067B98), 0xFA4)[:0xE34]
    meshes["x_face"] = dict(position=pos, triangles=strip_to_list(strip), uv=uv,
                            normal=np.tile(np.float32([0, 0, 1]), (len(pos), 1)))

    pos, uv = decode_textured(at(0x98068B40), 0x1DC4, 32516.78125, 0.0014669999945908785,
                              70222.5234375, 0.48235899209976196)
    strip = decode_indices(at(0x9806A908), 0x346)[:0x318]
    meshes["x_side"] = dict(position=pos, triangles=strip_to_list(strip), uv=uv,
                            normal=smooth_normals(pos, strip))

    for key, radius in zip(("orb", "orb_inner"), ORB_RADII):
        pos, normal, uv, strip = sphere(radius)
        meshes[key] = dict(position=pos, triangles=strip_to_list(strip), normal=normal, uv=uv)

    for k, (pos, tri) in enumerate(shapes(image, base)):
        meshes[f"letters_{k}"] = dict(position=pos, triangles=tri, uv=np.zeros((len(pos), 2), np.float32),
                                      normal=np.tile(np.float32([0, 0, 1]), (len(pos), 1)))
    return meshes


# Which captured draw each built mesh is (by vertex shader / pixel shader and vertex count);
# the same mesh can be drawn by several passes with different shaders.
CAPTURE_MATCH = {
    ("E0E887", 8556, 0): "orb", ("E0E887", 8556, 1): "orb_inner",
    ("E0E887", 4684, 0): "shell", ("E0E887", 762, 0): "x_side", ("237416", 762, 0): "x_side",
    ("237416", 1805, 0): "x_face", ("1161A7", 1805, 0): "x_face",
    ("237416", 205, 0): "letters_0", ("237416", 438, 0): "letters_1", ("237416", 117, 0): "letters_2",
}
