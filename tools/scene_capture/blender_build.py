"""Builds the captured boot animation scene in Blender from tools/scene_capture/export.py output.

Run with Blender: blender -b --python tools/scene_capture/blender_build.py -- <scene dir> <out.blend>

- The camera sits at the origin of the original's view space with its projection (field of view,
  lens shift for an off-centre projection, clip range) taken from the recovered matrix P.
- A rigid object keeps its original object-space mesh and gets its object-to-view transform
  keyed on every frame it is drawn; a deforming object's view-space positions per frame come
  from a point cache (.pc2) through a Mesh Cache modifier. Frames an object is not drawn on
  hide it.
- Every interpolator the vertex shader exported is kept as a point attribute (o0..o15) and o0
  also as the UV map, so materials can be rebuilt from what the pixel shaders read.
D3D view space (x right, y up, z forward) becomes Blender's camera space (x right, y up, z back).
"""
import json
import struct
import sys
from pathlib import Path

import bpy
import numpy as np
from mathutils import Matrix

argv = sys.argv[sys.argv.index("--") + 1:]
scene_dir, out_path = Path(argv[0]), Path(argv[1])
scene = json.loads((scene_dir / "scene.json").read_text())
frames = scene["frames"]
first, last = frames[0], frames[-1]

bpy.ops.wm.read_factory_settings(use_empty=True)
sc = bpy.context.scene
sc.render.fps = scene["fps"]
sc.frame_start, sc.frame_end = first, last
sc.render.resolution_x, sc.render.resolution_y = 1280, 720

D3D_TO_BLENDER = Matrix(((1, 0, 0, 0), (0, 1, 0, 0), (0, 0, -1, 0), (0, 0, 0, 1)))

# Camera
cam_data = bpy.data.cameras.new("Camera")
cam = bpy.data.objects.new("Camera", cam_data)
sc.collection.objects.link(cam)
sc.camera = cam
cam_data.sensor_fit = "HORIZONTAL"
for c in scene["camera"]:
    p = np.array(c["projection"])
    p00, p11, p02, p12, p22, p23 = p[0, 0], p[1, 1], p[0, 2], p[1, 2], p[2, 2], p[2, 3]
    cam_data.lens = cam_data.sensor_width * p00 / 2.0
    cam_data.shift_x = -p02 / 2.0
    cam_data.shift_y = -p12 * p00 / (2.0 * p11)
    near = -p23 / p22
    far = p23 / (1.0 - p22) if abs(1.0 - p22) > 1e-9 else 1e6
    cam_data.clip_start, cam_data.clip_end = max(near, 1e-4), max(far, near * 2)
    for prop in ("lens", "shift_x", "shift_y", "clip_start", "clip_end"):
        cam_data.keyframe_insert(prop, frame=c["frame"])


def write_pc2(path, samples, start):
    with open(path, "wb") as f:
        f.write(b"POINTCACHE2\0")
        f.write(struct.pack("<iiffi", 1, samples.shape[1], float(start), 1.0, samples.shape[0]))
        f.write(samples.astype("<f4").tobytes())


def set_visibility(obj, drawn):
    shown = set(drawn)
    previous = None
    for fr in range(first, last + 1):
        hidden = fr not in shown
        if hidden != previous:
            obj.hide_render = obj.hide_viewport = hidden
            obj.keyframe_insert("hide_render", frame=fr)
            obj.keyframe_insert("hide_viewport", frame=fr)
            previous = hidden


for o in scene["objects"]:
    m = np.load(scene_dir / "meshes" / f"{o['name']}.npz")
    tris = m["triangles"].astype(np.int64)
    if o["rigid"]:
        verts = m["position"]
    else:
        views = np.load(scene_dir / o["cache"])
        verts = views[0].astype(np.float64) * np.array([1, 1, -1])
    mesh = bpy.data.meshes.new(o["name"])
    mesh.from_pydata(verts.tolist(), [], tris.tolist())
    if not o["rigid"]:
        mesh.flip_normals()  # the z mirror into Blender space reverses the winding
    interp = m["interpolators"]
    for slot in range(interp.shape[1]):
        if not np.any(interp[:, slot]):
            continue
        attr = mesh.attributes.new(f"o{slot}", "FLOAT_COLOR", "POINT")
        attr.data.foreach_set("color", interp[:, slot].astype(np.float32).ravel())
    if np.any(interp[:, 0]):
        uv = mesh.uv_layers.new(name="o0")
        loops = np.zeros(len(mesh.loops), dtype=np.int64)
        mesh.loops.foreach_get("vertex_index", loops)
        uvs = interp[loops, 0, :2].astype(np.float32).copy()
        uvs[:, 1] = 1.0 - uvs[:, 1]  # D3D texture v runs down
        uv.data.foreach_set("uv", uvs.ravel())
    mesh.update()
    obj = bpy.data.objects.new(o["name"], mesh)
    sc.collection.objects.link(obj)
    obj["vertex_shader"], obj["pixel_shader"] = o["vs"], o["ps"]
    obj["textures"] = json.dumps(o["textures"])
    obj["state"] = json.dumps(o["state"])
    if o["rigid"]:
        for fr, n in zip(o["frames"], o["matrices"]):
            obj.matrix_world = D3D_TO_BLENDER @ Matrix(n)
            obj.keyframe_insert("location", frame=fr)
            obj.keyframe_insert("rotation_euler", frame=fr)
            obj.keyframe_insert("scale", frame=fr)
    else:
        views = np.load(scene_dir / o["cache"]) * np.array([1, 1, -1], dtype=np.float32)
        # One sample per scene frame; frames without the object repeat its nearest sample.
        drawn = o["frames"]
        order = [min(range(len(drawn)), key=lambda i: abs(drawn[i] - fr)) for fr in range(first, last + 1)]
        pc2 = out_path.parent / "caches" / f"{o['name']}.pc2"
        pc2.parent.mkdir(parents=True, exist_ok=True)
        write_pc2(pc2, views[order], first)
        mod = obj.modifiers.new("Capture", "MESH_CACHE")
        mod.cache_format = "PC2"
        mod.filepath = f"//caches/{o['name']}.pc2"  # beside the .blend
        mod.frame_start = first
    for fc in (obj.animation_data.action.fcurves if obj.animation_data and obj.animation_data.action else []):
        for k in fc.keyframe_points:
            k.interpolation = "CONSTANT"
    set_visibility(obj, o["frames"])

for fc in (cam_data.animation_data.action.fcurves if cam_data.animation_data else []):
    for k in fc.keyframe_points:
        k.interpolation = "CONSTANT"

out_path.parent.mkdir(parents=True, exist_ok=True)
bpy.ops.wm.save_as_mainfile(filepath=str(out_path))
print(f"SCENE_BUILD objects={len(scene['objects'])} frames={first}..{last} saved={out_path}")
