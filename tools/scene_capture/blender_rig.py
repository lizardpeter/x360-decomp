"""Builds the boot animation in Blender from the original's own rig (bootanim_rig.py).

Run with Blender:
  blender -b --python tools/scene_capture/blender_rig.py -- <rig.json> <bind.json> <export dir> <out.blend> [meshes.npz]

- Every transform node of the rig becomes up to three empties, in Maya's order (column vectors:
  T(t) T(rpt) T(rp) R T(-rp) T(spt) T(sp) S T(-sp)): one with location t + rpt + rp and
  rotation R (XYZ euler, radians, as 980155F0 composes it), one with location -rp + spt + sp and
  scale S, and one with location -sp. Each channel keeps the original's keys as Bezier keys,
  with the handles that give exactly its Hermite segments (or its weighted Bezier), at 30 frames
  per second; constants are folded into the location values. Node 4's motion path (a point on
  NURBS curve 25, whose knots Blender's NURBS cannot hold) is keyed per frame.
- The camera is node 6 (Maya cameras and Blender's both look down -Z), with the original's
  projection. The whole rig sits under a root that turns Maya's y-up world to Blender's z-up.
- Fixed meshes hang under their node with their shape matrix (rig_bind.py). Geometry the
  original rebuilds every frame (ribbons, background, floor) comes from the capture, in view
  space, under the camera.
"""
import json
import math
import os
import sys
from pathlib import Path

import bpy
import numpy as np
from mathutils import Matrix

sys.path.insert(0, str(Path(__file__).resolve().parent))
import blender_build as bb  # noqa: E402

# Frames per second of the built scene (BOOTANIM_FPS, default 30, the original's frame rate).
# Frame f is t = f / FPS; everything is evaluated from its source at that time, so any rate is
# the same animation sampled more or less often.
FPS = int(os.environ.get("BOOTANIM_FPS", "30"))
# 9800EA10: the clock runs to 10 s, then holds there, or, with the loop option (+0x1A, set
# through 98051DD0), restarts from 0 together with the boot sound. One cycle is t = 0 to 10.
CYCLE_SECONDS = 10.0
CAMERA_NODE = 6
PATH_NODE = 4

argv = sys.argv[sys.argv.index("--") + 1:]
rig = json.loads(Path(argv[0]).read_text())
bind = json.loads(Path(argv[1]).read_text())
export_dir, out_path = Path(argv[2]), Path(argv[3])
# Optional: the meshes the xex builds (bootanim_rig.py --meshes), used instead of the captured
# vertex buffers for every rigged mesh they cover.
built = {}
if len(argv) > 4:
    with np.load(argv[4]) as z:
        for key in z.files:
            mesh_name, field = key.split(".")
            built.setdefault(mesh_name, {})[field] = z[key]


def built_mesh(captured):
    """The built mesh that is the same geometry as a captured one: same vertex count, and the
    closest bounding radius (the orb and its inner shell share a count). None if none fits."""
    n = len(captured["position"])
    r = float(np.abs(captured["position"]).max())
    fits = [(abs(float(np.abs(m["position"]).max()) - r), k) for k, m in built.items() if len(m["position"]) == n]
    if not fits or min(fits)[0] > 1e-3:
        return None
    return min(fits)[1]


END = int(round(CYCLE_SECONDS * FPS))
bb.configure(export_dir, fps=FPS, frame_range=(0, END))
bb.OBJECT_MIRRORED = False
bb.WORLD_TO_LIGHTING = ((1.0, 0.0, 0.0), (0.0, 0.0, 1.0), (0.0, -1.0, 0.0))  # inverse of the root's Rx(90)
sc = bb.sc
sc.frame_current = 0


def curve_fcurve(action, path, index, curve, sign=1.0, offset=0.0, group=None):
    """An F-curve with the keys of the original's curve: frame = time x FPS, value x sign + offset."""
    fc = action.fcurves.new(path, index=index, action_group=group or "")
    keys = curve["keys"]
    fc.keyframe_points.add(len(keys))
    for i, k in enumerate(keys):
        t, v, in_x, in_y, out_x, out_y = k
        p = fc.keyframe_points[i]
        p.co = (t * FPS, v * sign + offset)
        p.handle_left_type = p.handle_right_type = "FREE"
        step = (out_x == 0 and out_y == 0) or (out_x > 1e30 and out_y > 1e30)
        p.interpolation = "CONSTANT" if step else "BEZIER"
        prev_t = keys[i - 1][0] if i else t - 1.0 / FPS
        next_t = keys[i + 1][0] if i + 1 < len(keys) else t + 1.0 / FPS
        if curve["weighted"]:
            lx, ly, rx, ry = -in_x / 3, -in_y / 3, out_x / 3, out_y / 3
        else:
            # Hermite: only the slopes count; handles a third of the way to the neighbours.
            m_in = in_y / in_x if in_x else 0.0
            m_out = out_y / out_x if out_x else 0.0
            lx, rx = -(t - prev_t) / 3, (next_t - t) / 3
            ly, ry = m_in * lx, m_out * rx
        p.handle_left = ((t + lx) * FPS, (v + ly) * sign + offset)
        p.handle_right = ((t + rx) * FPS, (v + ry) * sign + offset)
    fc.extrapolation = "CONSTANT"
    fc.update()
    return fc


def channel_parts(index):
    return rig["channels_a"][index] if index is not None else None


def empty(name, parent):
    obj = bpy.data.objects.new(name, None)
    obj.empty_display_size = 0.1
    sc.collection.objects.link(obj)
    obj.parent = parent
    return obj


def keyed_location(obj, terms, node):
    """Location = sum of signed channels; per axis at most one animated term keeps its keys and
    the constants fold into its values. Returns False when an axis has two animated terms."""
    action = obj.animation_data_create() or obj.animation_data
    action = bpy.data.actions.new(f"{obj.name} action")
    obj.animation_data.action = action
    for axis in range(3):
        animated = [(sign, ch[axis]) for sign, ch in terms if ch and "curve" in ch[axis]]
        const = sum(sign * ch[axis]["value"] for sign, ch in terms if ch and "value" in ch[axis])
        if len(animated) > 1:
            return False
        if animated:
            sign, a = animated[0]
            curve_fcurve(action, "location", axis, rig["curves"][a["curve"]], sign, const, "Location")
        else:
            obj.location[axis] = const
    return True


def keyed_property(obj, path, ch, group):
    action = obj.animation_data.action if obj.animation_data and obj.animation_data.action else None
    if action is None:
        obj.animation_data_create()
        action = obj.animation_data.action = bpy.data.actions.new(f"{obj.name} action")
    for axis in range(3):
        if "curve" in ch[axis]:
            curve_fcurve(action, path, axis, rig["curves"][ch[axis]["curve"]], group=group)
        else:
            getattr(obj, path)[axis] = ch[axis]["value"]


def path_keys(obj):
    """Node 4: the motion path point, keyed per frame from the original's NURBS evaluation."""
    import bootanim_rig as R
    obj.animation_data_create()
    action = obj.animation_data.action = bpy.data.actions.new(f"{obj.name} action")
    fcs = [action.fcurves.new("location", index=i, action_group="Motion path") for i in range(3)]
    for fc in fcs:
        fc.keyframe_points.add(END + 1)
    for f in range(0, END + 1):
        u = R.eval_channel(rig, rig["channels_a"][0x9E], f / FPS)[0] * R.PATH_PARAM_SCALE
        p = R.nurbs_point(rig, R.PATH_CURVE, u, f / FPS)
        for i, fc in enumerate(fcs):
            k = fc.keyframe_points[f]
            k.co = (f, p[i])
            k.interpolation = "LINEAR"
    for fc in fcs:
        fc.update()


root = empty("Boot animation (Maya y-up world)", None)
root.rotation_euler = (math.pi / 2, 0, 0)
nodes_out = {}


def build_node(i):
    if i in nodes_out:
        return nodes_out[i]
    n = rig["transforms"][i]
    parent = build_node(n["parent"]) if n["parent"] is not None else root
    ch = {k: channel_parts(n[k]) if k != "translate" or n[k] != 0x9E else None for k in
          ("scale_pivot", "scale", "scale_pivot_translate", "rotate_pivot", "rotate", "rotate_pivot_translate", "translate")}
    top = empty(f"node{i:02d}", parent)
    if n["translate"] == 0x9E:
        # The path point, then the rest of the translation and pivots on a child.
        path_keys(top)
        moving = empty(f"node{i:02d} rotate", top)
    else:
        moving = top
    ok = keyed_location(moving, [(1, ch["translate"]), (1, ch["rotate_pivot_translate"]), (1, ch["rotate_pivot"])], i)
    if not ok:
        raise SystemExit(f"node {i}: two animated translations on one axis")
    if ch["rotate"]:
        keyed_property(moving, "rotation_euler", ch["rotate"], "Rotation")
    out = moving
    if ch["rotate_pivot"] or ch["scale_pivot_translate"] or ch["scale_pivot"] or ch["scale"]:
        pivot = empty(f"node{i:02d} pivot", moving)
        keyed_location(pivot, [(-1, ch["rotate_pivot"]), (1, ch["scale_pivot_translate"]), (1, ch["scale_pivot"])], i)
        if ch["scale"]:
            keyed_property(pivot, "scale", ch["scale"], "Scale")
        out = pivot
        if ch["scale_pivot"]:
            out = empty(f"node{i:02d} scale pivot", pivot)
            keyed_location(out, [(-1, ch["scale_pivot"])], i)
    nodes_out[i] = out
    return out


for i in range(len(rig["transforms"])):
    build_node(i)

# Camera: node 6, with the projection the capture recovered.
cam = bb.camera_from_projection()
cam.parent = nodes_out[CAMERA_NODE]
cam.matrix_parent_inverse.identity()
cam.location = (0, 0, 0)
cam.rotation_euler = (0, 0, 0)
cam.animation_data_clear()
p = np.array(bb.scene["camera"][0]["projection"])
cam.data.animation_data_clear()
cam.data.lens = cam.data.sensor_width * p[0, 0] / 2.0
cam.data.clip_start = max(-p[2, 3] / p[2, 2], 1e-4)
cam.data.clip_end = p[2, 3] / (1.0 - p[2, 2]) if abs(1.0 - p[2, 2]) > 1e-9 else 1e4

objects = {o["name"]: o for o in bb.scene["objects"]}
rigged = 0
from_xex = 0
for name, b in bind.items():
    o = objects[name]
    if o["ps"] == "A4A965C189287B99":
        continue  # captured ribbon pieces: the ribbons are generated from the rig below
    m = np.load(export_dir / o["mesh"])
    source = built_mesh(m) if built else None
    if source:
        g = built[source]
        interp = np.zeros((len(g["position"]), 16, 4), np.float32)
        interp[:, 0, :2] = g["uv"]  # o0 is the texture coordinate in every rigged mesh's shader
        mesh = bb.build_mesh(name, g["position"], g["triangles"], interp, False)
        mesh["built_from_xex"] = source
        from_xex += 1
    else:
        mesh = bb.build_mesh(name, m["position"], m["triangles"], m["interpolators"], False)
    mesh.materials.append(bb.material(o))
    obj = bpy.data.objects.new(name, mesh)
    sc.collection.objects.link(obj)
    obj.parent = nodes_out[b["node"]]
    obj.matrix_parent_inverse.identity()
    obj.matrix_basis = Matrix(np.array(b["shape"]).T.tolist())  # row-vector shape matrix
    obj["rig_node"] = b["node"]
    bb.tag(obj, o)
    bb.set_visibility(obj, range(o["frames"][0], o["frames"][-1] + 1))
    bb.constant_keys(obj)
    rigged += 1

# Ribbons, generated from the rig as the original does (bootanim_ribbons.py), one mesh per
# frame in the rig's world, shown by a frame switch.
import bootanim_ribbons as RB  # noqa: E402

ribbon_material_source = next(o for o in bb.scene["objects"] if o["ps"] == "A4A965C189287B99")
ribbon_material = bb.material(ribbon_material_source, 0)
sides = RB.SIDES
# Wound so Blender's normals point out of the tube (the front faces the original keeps).
quads = np.array([[(i + 1) * sides + k, (i + 1) * sides + (k + 1) % sides, i * sides + (k + 1) % sides, i * sides + k]
                  for i in range(RB.SAMPLES - 1) for k in range(sides)])
ribbons = bpy.data.collections.new("Ribbons (generated per frame)")
bb.frames_root().children.link(ribbons)
for j, r in enumerate(rig["ribbon_defs"]):
    name = f"{r['kind']}{r['index']:02d}"
    col = bpy.data.collections.new(f"{name} frames")
    ribbons.children.link(col)
    shown = []
    for f in range(0, END + 1):
        g = RB.generate(rig, r, f / FPS)
        mesh = bpy.data.meshes.new(f"{name}_{f:05d}")
        if g is not None:
            pos, colr = g
            mesh.from_pydata(pos.tolist(), [], quads.tolist())
            attr = mesh.attributes.new("o0", "FLOAT_COLOR", "POINT")
            attr.data.foreach_set("color", colr.astype(np.float32).ravel())
            mesh.update()
            shown.append(f)
        mesh.materials.append(ribbon_material)
        child = bpy.data.objects.new(f"{name}_{f:05d}", mesh)
        col.objects.link(child)
    obj = bpy.data.objects.new(name, bpy.data.meshes.new(name))
    sc.collection.objects.link(obj)
    obj.parent = root
    bb.frame_switch_modifier(obj, col, 0)
    obj["nurbs_curve"] = r["nurbs"]
    bb.set_visibility(obj, shown)
    bb.constant_keys(obj)

# Geometry still taken from the capture (view space, under the camera): what the rig does not
# describe yet (background, floor, glints).
baked = 0
for o in bb.scene["objects"]:
    if o["name"] in bind or o["static"] or o["ps"] == "A4A965C189287B99":
        continue
    obj = bb.per_frame_object(o, parent=cam)
    bb.tag(obj, o)
    bb.set_visibility(obj, o["frames"])
    bb.constant_keys(obj)
    baked += 1

out_path.parent.mkdir(parents=True, exist_ok=True)
bpy.ops.wm.save_as_mainfile(filepath=str(out_path), compress=True)
print(f"RIG_BUILD nodes={len(nodes_out)} rigged_meshes={rigged} from_xex={from_xex} per_frame={baked} frames=0..{END} fps={FPS} saved={out_path}")
