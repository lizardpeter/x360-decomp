"""Make an EEVEE version of a boot animation build (Blender 4.2 or newer).

    blender -b bootanim-merged-30.blend --python tools/scene_capture/blender_eevee.py -- out.blend

Every scene renders with EEVEE and every material uses the Dithered render method, which
writes depth and resolves transparency stochastically per sample, like Cycles does, so
surfaces layer by distance within each render layer exactly as in the Cycles build (the
Blended method sorts per object, which breaks the orb's own faces). The compositor and the
layer stack are unchanged; use a merged or draw-order build, not the single-layer one.

On a one-layer build (BOOTANIM_MAIN_PASS=one-layer) the ribbon pieces share one layer with the
solid objects. EEVEE draws Blended objects after the depth-writing ones, depth-tested against them
and without writing depth themselves, back to front by the distance of each object's origin to
the camera: the original's rule for the ribbons. So each piece's origin is moved out along one
line, earlier draws farther (ORDER_DISTANCE + (n - 1 - k) * ORDER_STEP from the root), and a
last geometry-nodes step moves its geometry back by the same amount, so nothing moves on screen.
For points on a line, distance from any camera whose projection on the line is nearer than
ORDER_DISTANCE grows along it, so the order holds on every frame.
"""
import sys

import bpy

if bpy.app.version < (4, 2, 0):
    raise SystemExit(f"needs Blender 4.2 or newer (EEVEE Next), not {bpy.app.version_string}")
out = sys.argv[sys.argv.index("--") + 1]
SAMPLES = 64
for sc in bpy.data.scenes:
    sc.render.engine = "BLENDER_EEVEE_NEXT" if "BLENDER_EEVEE_NEXT" in {
        e.identifier for e in type(sc.render).bl_rna.properties["engine"].enum_items} else "BLENDER_EEVEE"
    sc.eevee.taa_render_samples = SAMPLES
# Ribbon pieces: Blended (no dither noise). A layer's pieces never overlap each other, so EEVEE's
# per-object sorting has nothing to order. Everything else: Dithered.
# (their geometry nodes pick each frame's mesh from a collection, so read the materials there)
ribbon_mats = set()


def collect(obj):
    for slot in obj.material_slots:
        if slot.material:
            ribbon_mats.add(slot.material)
    for mod in obj.modifiers:
        for node in (mod.node_group.nodes if getattr(mod, "node_group", None) else ()):
            if node.bl_idname == "GeometryNodeCollectionInfo" and node.inputs[0].default_value:
                for o in node.inputs[0].default_value.all_objects:
                    collect(o)


for c in bpy.data.collections:
    if c.name.startswith(("draw ", "streak draw ")):
        for o in c.all_objects:
            collect(o)
if not ribbon_mats:
    raise SystemExit("no ribbon piece materials found: not a draw-order or merged build")
for m in bpy.data.materials:
    m.surface_render_method = "BLENDED" if m in ribbon_mats else "DITHERED"
ORDER_DISTANCE, ORDER_STEP = 1000.0, 1.0
draw = bpy.data.scenes.get("Main pass (draw order)")
one_layer = draw is not None and draw.view_layers.get("everything") is not None
ordered = 0
if one_layer:
    pieces = []
    for prefix, n in (("draw ", 36), ("streak draw ", 3)):
        for k in range(n):
            c = bpy.data.collections.get(f"{prefix}{k:02d}" if prefix == "draw " else f"{prefix}{k}")
            objs = [o for o in (c.objects if c else ()) if o.type == "MESH"]
            if len(objs) != 1:
                raise SystemExit(f"{prefix}{k}: expected one ribbon piece")
            pieces.append(objs[0])
    # Objects drawn before the ribbons that write no depth (the glint) go first: Blended, and
    # farther than every piece.
    rest = bpy.data.collections["solid objects and glint"].all_objects
    depth = set(bpy.data.collections["depth writers (holdout for the ribbons)"].all_objects)
    first = [o for o in rest if o.type == "MESH" and o not in depth]
    for o in first:
        for slot in o.material_slots:
            if slot.material:
                slot.material.surface_render_method = "BLENDED"
    pieces = first + pieces
    n = len(pieces)
    for k, o in enumerate(pieces):
        if any(abs(x) > 1e-9 for x in o.location):
            raise SystemExit(f"{o.name}: expected the piece at its parent's origin")
        off = (0.0, 0.0, -(ORDER_DISTANCE + (n - 1 - k) * ORDER_STEP))
        group = bpy.data.node_groups.new(f"draw order key {k:02d}", "GeometryNodeTree")
        group.interface.new_socket("Geometry", in_out="INPUT", socket_type="NodeSocketGeometry")
        group.interface.new_socket("Geometry", in_out="OUTPUT", socket_type="NodeSocketGeometry")
        gi, go = group.nodes.new("NodeGroupInput"), group.nodes.new("NodeGroupOutput")
        tr = group.nodes.new("GeometryNodeTransform")
        tr.inputs["Translation"].default_value = tuple(-x for x in off)
        group.links.new(gi.outputs[0], tr.inputs["Geometry"])
        group.links.new(tr.outputs["Geometry"], go.inputs[0])
        o.location = off
        o.modifiers.new("draw order key", "NODES").node_group = group
        ordered += 1
bpy.ops.wm.save_as_mainfile(filepath=out)
print(f"EEVEE_BUILD scenes={len(bpy.data.scenes)} materials={len(bpy.data.materials)} ribbon={len(ribbon_mats)} "
      f"ordered_pieces={ordered} samples={SAMPLES} blender={bpy.app.version_string} saved={out}")
