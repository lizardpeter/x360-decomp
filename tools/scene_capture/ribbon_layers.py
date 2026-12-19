"""Which ribbon pieces of the main pass can share a render layer (BOOTANIM_MAIN_PASS=merged).

Run in Blender on a draw-order build (blender_post.py, default mode), best at 60 fps so the
table also covers 30 fps (its frames are a subset):

    blender -b bootanim-loop-60.blend --python tools/scene_capture/ribbon_layers.py -- out.json

The original blends the ribbon pieces in a fixed order without depth writes, so the result
depends on their order only where two pieces cover the same pixel. This projects every piece's
triangles through the camera on every frame, rasterizes them at 320 x 180 (ribbon_raster.c), grows
each mask by one pixel (four at full size) and records which pairs ever overlap. A piece then goes
on the layer after the last earlier piece it overlaps, so pieces on one layer never overlap and
the layers, stacked in order, give the draw-order stack's result.
"""
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import bpy
import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bootanim_ribbons as RB  # noqa: E402

W, H = 320, 180
out_path = Path(sys.argv[sys.argv.index("--") + 1])

tmp = Path(tempfile.mkdtemp())
raster = tmp / "ribbon_raster"
subprocess.run(["cc", "-O3", "-o", str(raster), str(HERE / "ribbon_raster.c"), "-lm"], check=True)

d = bpy.data.scenes.get("Main pass (draw order)")
if d is None:
    raise SystemExit("not a boot animation build: no draw-order scene")
names = [f"draw {k:02d}" for k in range(len(RB.DRAW_ORDER))] + [f"streak draw {k}" for k in range(len(RB.STREAK_SLOTS))]
objs = []
for n in names:
    c = bpy.data.collections.get(n)
    meshes = [o for o in c.objects if o.type == "MESH"] if c else []
    if len(meshes) != 1:
        raise SystemExit(f"{n}: expected one ribbon piece (is this a draw-order build?)")
    objs.append(meshes[0])
vl = d.view_layers.new("ribbon_layers: all pieces")
for lc in vl.layer_collection.children:
    lc.exclude, lc.holdout = False, False

def clip_and_project(tri, near):
    """Triangles (n, 3, 4) in clip space, cut at the camera's clip start (w = near; the camera
    renders nothing nearer), as NDC triangles (m, 3, 2). A triangle crossing the plane becomes
    its clipped polygon, fanned."""
    w = tri[:, :, 3]
    inside = w >= near
    whole = tri[inside.all(1)]
    out = [whole[:, :, :2] / whole[:, :, 3:4]]
    for t in tri[inside.any(1) & ~inside.all(1)]:
        poly = []
        for k in range(3):
            a, b = t[k], t[(k + 1) % 3]
            if a[3] >= near:
                poly.append(a)
            if (a[3] >= near) != (b[3] >= near):
                poly.append(a + (b - a) * ((near - a[3]) / (b[3] - a[3])))
        poly = np.array(poly)
        xy = poly[:, :2] / poly[:, 3:4]
        out.append(np.array([[xy[0], xy[i], xy[i + 1]] for i in range(1, len(xy) - 1)]).reshape(-1, 3, 2))
    return np.concatenate(out).astype(np.float32)


overlap = np.eye(len(names), dtype=bool)
for f in range(d.frame_start, d.frame_end + 1):
    with bpy.context.temp_override(scene=d, view_layer=vl):
        d.frame_set(f)
        dg = bpy.context.evaluated_depsgraph_get()
    cam = d.camera.evaluated_get(dg)
    near = cam.data.clip_start
    proj = np.array(cam.calc_matrix_camera(dg, x=d.render.resolution_x, y=d.render.resolution_y))
    proj = proj @ np.array(cam.matrix_world.inverted())
    blob = [struct.pack("<i", len(objs))]
    for o in objs:
        e = o.evaluated_get(dg)
        m = e.to_mesh()
        m.calc_loop_triangles()
        tris = np.zeros((0, 3, 2), np.float32)
        if len(m.vertices) and len(m.loop_triangles):
            v = np.empty(len(m.vertices) * 3, np.float32)
            m.vertices.foreach_get("co", v)
            v = np.c_[v.reshape(-1, 3), np.ones(len(m.vertices))] @ (proj @ np.array(e.matrix_world)).T
            idx = np.empty(len(m.loop_triangles) * 3, np.int32)
            m.loop_triangles.foreach_get("vertices", idx)
            tris = clip_and_project(v[idx.reshape(-1, 3)], near)
        e.to_mesh_clear()
        blob += [struct.pack("<i", len(tris)), np.ascontiguousarray(tris).tobytes()]
    masks = subprocess.run([str(raster)], input=b"".join(blob), capture_output=True, check=True).stdout
    masks = np.frombuffer(masks, np.uint8).reshape(len(objs), H, W).astype(bool)
    grown = masks.copy()
    grown[:, 1:] |= masks[:, :-1]; grown[:, :-1] |= masks[:, 1:]
    g2 = grown.copy()
    g2[:, :, 1:] |= grown[:, :, :-1]; g2[:, :, :-1] |= grown[:, :, 1:]
    flat = g2.reshape(len(objs), -1).astype(np.float32)
    overlap |= (flat @ flat.T) > 0


def layers(indices):
    lay = {}
    for a, i in enumerate(indices):
        lay[i] = 1 + max((lay[j] for j in indices[:a] if overlap[i, j]), default=-1)
    out = [[] for _ in range(max(lay.values()) + 1)]
    for i in indices:
        out[lay[i]].append(i - indices[0])
    return out


n_pieces = len(RB.DRAW_ORDER)
table = {
    "draw_order": [list(x) for x in RB.DRAW_ORDER],
    "streaks": list(RB.STREAK_SLOTS),
    "frames": [d.frame_start, d.frame_end],
    "fps": d.render.fps,
    "piece_layers": layers(list(range(n_pieces))),
    "streak_layers": layers(list(range(n_pieces, len(names)))),
}
out_path.write_text(json.dumps(table, indent=1) + "\n")
print(f"RIBBON_LAYERS pieces={n_pieces} -> {len(table['piece_layers'])} layers, "
      f"streaks -> {len(table['streak_layers'])}, overlapping pairs {(overlap.sum() - len(names)) // 2}")
