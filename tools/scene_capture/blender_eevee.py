"""Make an EEVEE version of a boot animation build (Blender 4.2 or newer).

    blender -b bootanim-merged-30.blend --python tools/scene_capture/blender_eevee.py -- out.blend

Every scene renders with EEVEE and every material uses the Dithered render method, which
writes depth and resolves transparency stochastically per sample, like Cycles does, so
surfaces layer by distance within each render layer exactly as in the Cycles build (the
Blended method sorts per object, which breaks the orb's own faces). The compositor and the
layer stack are unchanged; use a merged or draw-order build, not the single-layer one.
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
bpy.ops.wm.save_as_mainfile(filepath=out)
print(f"EEVEE_BUILD scenes={len(bpy.data.scenes)} materials={len(bpy.data.materials)} ribbon={len(ribbon_mats)} "
      f"samples={SAMPLES} blender={bpy.app.version_string} saved={out}")
