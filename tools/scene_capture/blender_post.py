"""Adds the boot animation's post-processing to the rig scene (blender_rig.py), from the
original's own passes (bootanim_post.py).

Run with Blender, on the .blend blender_rig.py wrote:
  blender -b <bootanim-rig.blend> --python tools/scene_capture/blender_post.py -- <out.blend>

The original renders, before the main pass, a set of flat-colour mask passes of the same
meshes (980104A8: A-F at 320 x 180 except F at 1280 x 720) and a floor-shadow pass from a
light camera (98011660, 128 x 128), blurs them with its 9-tap Gaussian (9800FFF8), then
composites them over the main pass (9800EBF0, pixel shader B82218). Here:

- Every material gets a pass switch: the view layer's "post_pass" property selects a pass, and
  each object's "pass_<n>" property (r, g, b, a) gives its flat colour in that pass (a = 0: not
  drawn; a = 2: its own shader). Ribbons read it from their instancer.
- Scene "Post masks 320 x 180" (same objects and camera) has one view layer per low-resolution
  pass; the main scene gets view layers for pass F's X mask and for the floor's shadow UVs;
  scene "Floor shadow light" renders pass G through the original's light camera.
- The compositor does the original's blurs exactly (integer texel taps, its weights), the cuts,
  pass F's sweep quads (98010330) as boxes, the floor shadow (B417DC: black at alpha
  shadow * o1.x, through the floor's projective texture coordinate), and B82218. Everything is
  in the GPU's own value space (view transform Raw), so blending matches the original's.

Not yet from source: the lettering in the floor shadow (98011660 flattens the two lettering
meshes with their own alpha), the two flares drawn after the composite, and the glint.
"""
import math
import os
import sys
from pathlib import Path

import bpy
import numpy as np
from mathutils import Matrix

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bootanim_meshes as M  # noqa: E402
import bootanim_post as P  # noqa: E402
import bootanim_textures as T  # noqa: E402

argv = sys.argv[sys.argv.index("--") + 1:]
out_path = Path(argv[0])
# Optional: the decoded rig (bootanim_rig.py) and built meshes (--meshes), for the lettering in
# the floor shadow; without them it is left out.
rig_path = Path(argv[1]) if len(argv) > 1 else None
meshes_path = Path(argv[2]) if len(argv) > 2 else None
# Optional: the original boot sound, decoded to WAV (tools/dump_system_audio.py writes
# bootanim/bootanim_0007a000.wav). It is packed into the file.
sound_path = Path(argv[3]) if len(argv) > 3 else None
# BOOTANIM_MAIN_PASS picks how the main pass is layered; the post passes are the same in all:
#   draw-order (default) every ribbon piece on its own layer, stacked in the original's order (41)
#   merged      ribbon pieces that never overlap on screen share a layer, from the table that
#               ribbon_layers.py writes (BOOTANIM_LAYER_GROUPS); the same stacking result
#   single      one ordinary Cycles layer for everything but the background, layered by distance
#   one-layer   the solid objects and every ribbon piece on one layer, for EEVEE only: after
#               blender_eevee.py, EEVEE draws the pieces in draw order (see that script)
MAIN_PASS = os.environ.get("BOOTANIM_MAIN_PASS", "draw-order")
LAYERED = MAIN_PASS in ("draw-order", "merged")
if MAIN_PASS not in ("draw-order", "merged", "single", "one-layer"):
    raise SystemExit(f"BOOTANIM_MAIN_PASS={MAIN_PASS}: expected draw-order, merged, single or one-layer")

main = bpy.context.scene
FPS = main.render.fps
START, END = main.frame_start, main.frame_end
PASS = {"A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6, "G": 7, "FLOOR_UV": 8, "FLARE1": 9, "FLARE2": 10}
HOLDOUT = 3.0
OWN = 2.0

# Captured objects by their role in the original's mesh list (980104A8, +0xE0).
ROLE = {"shell": "obj047", "x_side": "obj058", "x_face": "obj057", "orb": "obj004"}
objects = {o.name.split("_")[0]: o for o in main.objects}
role = {k: objects[v] for k, v in ROLE.items()}
ribbons = [o for o in main.objects if o.name.startswith(("ribbon", "streak"))]
floor = objects["obj003"]
camera = main.camera
root = next(o for o in main.objects if o.type == "EMPTY" and o.parent is None and o.name.startswith("Boot"))


# --- Per-object pass colours --------------------------------------------------------------------

def set_pass(obj, n, rgba):
    obj[f"pass_{n}"] = list(rgba)


def key_pass(obj, n, fn):
    """Per-frame constant keys for a timed colour."""
    prop = f"pass_{n}"
    obj[prop] = list(fn(START / FPS))
    for f in range(START, END + 1):
        obj[prop] = list(fn(f / FPS))
        obj.keyframe_insert(f'["{prop}"]', frame=f)
    for fc in obj.animation_data.action.fcurves:
        if fc.data_path == f'["{prop}"]':
            for k in fc.keyframe_points:
                k.interpolation = "CONSTANT"


B, W = P.BLACK, P.WHITE
for n, spec in P.passes(0.0).items():
    for name, colour in spec["draw"]:
        c = (0.0, 0.0, 0.0, OWN) if colour == "own" else colour
        if name == "ribbons":
            for r in ribbons:
                set_pass(r, PASS[n], c)
        elif name in role:
            set_pass(role[name], PASS[n], c)
# The orb's grey in pass A is timed.
key_pass(role["orb"], PASS["A"], lambda t: (P.orb_mask_grey(t),) * 3 + (1.0,))
# Pass F's cut needs the X alone (the sweep quads are applied in the compositor).
# Floor shadow (pass G, light camera +0x128): ribbons white, the orb, shell and X at their alpha.
for r in ribbons:
    set_pass(r, PASS["G"], W)
ALPHA_ON = 3.1666667461395264                       # 9801F298: shell and X alpha 1 after 3.1667 s
for k in ("shell", "x_side", "x_face"):
    key_pass(role[k], PASS["G"], lambda t: (1.0, 1.0, 1.0, 1.0 if t > ALPHA_ON else 0.0))
key_pass(role["orb"], PASS["G"], lambda t: (1.0, 1.0, 1.0, max(1.0 - max(t - 4.3333001136779785, 0.0) * 4.500450134277344, 0.0)))
# Floor UV pass: everything drawn after the floor occludes it.
for o in list(role.values()) + ribbons + [objects[k] for k in ("obj048", "obj059", "obj060", "obj061", "obj062", "obj044", "obj045")]:
    set_pass(o, PASS["FLOOR_UV"], B)


# --- Material pass switch -----------------------------------------------------------------------

def attr(nodes, kind, name):
    a = nodes.new("ShaderNodeAttribute")
    a.attribute_type = kind
    a.attribute_name = name
    return a


def math_node(nodes, links, op, a, b=None, clamp=False):
    m = nodes.new("ShaderNodeMath")
    m.operation = op
    m.use_clamp = clamp
    for i, v in enumerate((a, b)):
        if v is None:
            continue
        if isinstance(v, (int, float)):
            m.inputs[i].default_value = v
        else:
            links.new(v, m.inputs[i])
    return m.outputs[0]


def pass_switch(mat):
    """Route the material's surface through the pass switch (idempotent)."""
    if mat.get("post_switch"):
        return
    mat["post_switch"] = 1
    nt = mat.node_tree
    nodes, links = nt.nodes, nt.links
    out = next(n for n in nodes if n.bl_idname == "ShaderNodeOutputMaterial" and n.is_active_output)
    original = out.inputs["Surface"].links[0].from_socket if out.inputs["Surface"].links else None
    post = attr(nodes, "VIEW_LAYER", "post_pass").outputs["Fac"]
    colour = None
    alpha = None
    for n in range(1, len(PASS) + 1):
        sel = math_node(nodes, links, "COMPARE", post, float(n))
        sel.node.inputs[2].default_value = 0.25
        # The object's own value, else its instancer's (ribbons are instanced from per-frame
        # collections; for an object that is not instanced the instancer lookup returns the
        # object's own value, so the two must not be added).
        own_attr = attr(nodes, "OBJECT", f"pass_{n}")
        inst_attr = attr(nodes, "INSTANCER", f"pass_{n}")
        has_own = math_node(nodes, links, "GREATER_THAN", own_attr.outputs["Alpha"], 0.0)
        pick = nodes.new("ShaderNodeMix")
        pick.data_type = "RGBA"
        links.new(has_own, pick.inputs["Factor"])
        links.new(inst_attr.outputs["Color"], pick.inputs[6])
        links.new(own_attr.outputs["Color"], pick.inputs[7])
        a_n = math_node(nodes, links, "MAXIMUM", own_attr.outputs["Alpha"],
                        math_node(nodes, links, "MULTIPLY", inst_attr.outputs["Alpha"],
                                  math_node(nodes, links, "SUBTRACT", 1.0, has_own)))
        scaled = nodes.new("ShaderNodeVectorMath")
        scaled.operation = "SCALE"
        links.new(pick.outputs[2], scaled.inputs[0])
        links.new(sel, scaled.inputs["Scale"])
        if colour is None:
            colour = scaled.outputs[0]
        else:
            add = nodes.new("ShaderNodeVectorMath")
            add.operation = "ADD"
            links.new(colour, add.inputs[0])
            links.new(scaled.outputs[0], add.inputs[1])
            colour = add.outputs[0]
        term = math_node(nodes, links, "MULTIPLY", a_n, sel)
        alpha = term if alpha is None else math_node(nodes, links, "ADD", alpha, term)
    emit = nodes.new("ShaderNodeEmission")
    links.new(colour, emit.inputs["Color"])
    clear = nodes.new("ShaderNodeBsdfTransparent")
    flat = nodes.new("ShaderNodeMixShader")
    links.new(math_node(nodes, links, "MINIMUM", alpha, 1.0), flat.inputs["Fac"])   # a > 1: special
    links.new(clear.outputs[0], flat.inputs[1])
    links.new(emit.outputs[0], flat.inputs[2])
    is_post = math_node(nodes, links, "GREATER_THAN", post, 0.5)
    own = math_node(nodes, links, "MULTIPLY", math_node(nodes, links, "GREATER_THAN", alpha, 1.5),
                    math_node(nodes, links, "LESS_THAN", alpha, 2.5))
    holdout = math_node(nodes, links, "GREATER_THAN", alpha, 2.5)
    hold = nodes.new("ShaderNodeHoldout")
    flat_h = nodes.new("ShaderNodeMixShader")
    links.new(holdout, flat_h.inputs["Fac"])
    links.new(flat.outputs[0], flat_h.inputs[1])
    links.new(hold.outputs[0], flat_h.inputs[2])
    flat = flat_h
    use_flat = math_node(nodes, links, "MULTIPLY", is_post, math_node(nodes, links, "SUBTRACT", 1.0, own))
    final = nodes.new("ShaderNodeMixShader")
    links.new(use_flat, final.inputs["Fac"])
    if original is None:   # post-only geometry: nothing in the normal render
        original = nodes.new("ShaderNodeBsdfTransparent").outputs[0]
    links.new(original, final.inputs[1])
    links.new(flat.outputs[0], final.inputs[2])
    links.new(final.outputs[0], out.inputs["Surface"])
    mat.blend_method = "BLEND"


def floor_material():
    """The floor (B417DC): drawn by the compositor in the main pass; in the floor-UV pass it
    outputs (u, v, o1.x) with u, v = o0.xy / o0.w (the light's projective coordinate)."""
    mat = bpy.data.materials.new("floor (shadow receiver)")
    mat.use_nodes = True
    nt = mat.node_tree
    nodes, links = nt.nodes, nt.links
    nodes.clear()
    out = nodes.new("ShaderNodeOutputMaterial")
    post = attr(nodes, "VIEW_LAYER", "post_pass").outputs["Fac"]
    o0 = attr(nodes, "GEOMETRY", "o0")
    o1 = attr(nodes, "GEOMETRY", "o1")
    sep = nodes.new("ShaderNodeSeparateXYZ")
    links.new(o0.outputs["Vector"], sep.inputs[0])
    sep1 = nodes.new("ShaderNodeSeparateXYZ")
    links.new(o1.outputs["Vector"], sep1.inputs[0])
    comb = nodes.new("ShaderNodeCombineXYZ")
    u = math_node(nodes, links, "DIVIDE", sep.outputs["X"], o0.outputs["Alpha"])
    u = math_node(nodes, links, "MULTIPLY_ADD", math_node(nodes, links, "SUBTRACT", u, 0.5), 11.0 / LIGHT_W_FOR_UV)
    u.node.inputs[2].default_value = 0.5
    links.new(u, comb.inputs["X"])
    links.new(math_node(nodes, links, "DIVIDE", sep.outputs["Y"], o0.outputs["Alpha"]), comb.inputs["Y"])
    links.new(sep1.outputs["X"], comb.inputs["Z"])
    emit = nodes.new("ShaderNodeEmission")
    links.new(comb.outputs[0], emit.inputs["Color"])
    clear = nodes.new("ShaderNodeBsdfTransparent")
    mix = nodes.new("ShaderNodeMixShader")
    is_uv = math_node(nodes, links, "COMPARE", post, float(PASS["FLOOR_UV"]))
    is_uv.node.inputs[2].default_value = 0.25
    links.new(is_uv, mix.inputs["Fac"])
    links.new(clear.outputs[0], mix.inputs[1])
    links.new(emit.outputs[0], mix.inputs[2])
    links.new(mix.outputs[0], out.inputs["Surface"])
    mat.blend_method = "BLEND"
    mat["post_switch"] = 1
    return mat


LIGHT_W_FOR_UV = 18.0 * main.render.resolution_x / main.render.resolution_y
receiver = floor_material()
for m in bpy.data.materials:
    if m.use_nodes and not m.get("post_switch") and m.users:
        pass_switch(m)
# The floor's per-frame meshes carry the captured material; replace it everywhere it is used.
for me in bpy.data.meshes:
    for i, m in enumerate(me.materials):
        if m and m.name.startswith("obj003_"):
            me.materials[i] = receiver


# --- Floor and background from source (98011C70, 98011D88) ----------------------------------------

def from_source(holder, mesh):
    """Give a per-frame capture holder one static mesh: drop its frame switch and the captured
    meshes it switched between."""
    frames = bpy.data.collections.get(f"{holder.name} frames")
    for mod in list(holder.modifiers):
        holder.modifiers.remove(mod)
    old = holder.data
    holder.data = mesh
    if frames is not None:
        for o in list(frames.objects):
            me = o.data
            bpy.data.objects.remove(o)
            if me is not None and me.users == 0:
                bpy.data.meshes.remove(me)
        bpy.data.collections.remove(frames)
    if old is not None and old.users == 0:
        bpy.data.meshes.remove(old)


def point_colour(me, name, values):
    """A per-vertex float4 (foreach_set: the .color setter clamps negatives to 0)."""
    a = me.attributes.new(name, "FLOAT_COLOR", "POINT")
    a.data.foreach_set("color", np.asarray(values, dtype=np.float32).ravel())


# The floor: 98011C70's strip (0 1 2, 1 3 2) in the rig's world (identity world matrix), o0 from
# the light's texture matrix, o1.x = 1.
floor_me = bpy.data.meshes.new("floor (98011C70)")
floor_me.from_pydata([list(p) for p in P.FLOOR_QUAD], [], [(0, 2, 1), (1, 2, 3)])
point_colour(floor_me, "o0", P.floor_o0())
point_colour(floor_me, "o1", [(1.0, 0.0, 0.0, 0.0)] * 4)
floor_me.materials.append(receiver)
from_source(floor, floor_me)
floor.parent = root
floor.matrix_parent_inverse.identity()
floor.matrix_basis.identity()
floor.name = "floor (98011C70)"

# The background: 98011D88's full-screen quad (o0 = clip position), far behind everything, with
# c0.x keyed from its time table.
background = objects["obj005"]
bg_mat = next((o.data.materials[0] for o in bpy.data.objects
               if o.name.startswith("obj005_") and o is not background and o.data and o.data.materials), None)
proj = np.array(camera.data["projection"]) if "projection" in camera.data else None
p00 = proj[0, 0] if proj is not None else 1.0 / math.tan(camera.data.angle_x / 2)
p11 = proj[1, 1] if proj is not None else p00 * main.render.resolution_x / main.render.resolution_y
BG_DEPTH = 499.0
quad = P.background_quad(main.render.resolution_x, main.render.resolution_y)
bg_me = bpy.data.meshes.new("background (98011D88)")
bg_me.from_pydata([(x * BG_DEPTH / p00, y * BG_DEPTH / p11, -BG_DEPTH) for x, y in quad], [], [(0, 2, 1), (0, 3, 2)])
point_colour(bg_me, "o0", [(x, y, 1.0, 0.0) for x, y in quad])
if bg_mat is not None:
    bg_mat = bg_mat.copy()
    bg_mat.name = "background 27CAA1 (98011D88)"
    bg_me.materials.append(bg_mat)
from_source(background, bg_me)
background.name = "background (98011D88)"
if bg_mat is not None:
    c0 = next(n for n in bg_mat.node_tree.nodes if n.label == "c0")
    for f in range(START, END + 1):
        c0.inputs[0].default_value = P.background_offset(f / FPS)
        c0.inputs[0].keyframe_insert("default_value", frame=f)
    for fc in bg_mat.node_tree.animation_data.action.fcurves:
        for kp in fc.keyframe_points:
            kp.interpolation = "CONSTANT"


# --- Extra source geometry -----------------------------------------------------------------------

def camera_space_fans(name, fans, d=1.0):
    """Clip-space triangle fans (z = 0, w = 1) as a mesh in front of the main camera."""
    proj = np.array(main.camera.data["projection"]) if "projection" in main.camera.data else None
    p00 = proj[0, 0] if proj is not None else 1.0 / math.tan(main.camera.data.angle_x / 2)
    p11 = proj[1, 1] if proj is not None else p00 * main.render.resolution_x / main.render.resolution_y
    verts, faces = [], []
    for fan in fans:
        base = len(verts)
        verts += [(x * d / p00, y * d / p11, -d) for x, y in fan]
        faces += [(base, base + i, base + i + 1) for i in range(1, len(fan) - 1)]
    me = bpy.data.meshes.new(name)
    me.from_pydata(verts, [], faces)
    obj = bpy.data.objects.new(name, me)
    main.collection.objects.link(obj)
    obj.parent = camera
    obj.matrix_parent_inverse.identity()
    return obj


def world_fans(name, fans):
    verts, faces = [], []
    for fan in fans:
        base = len(verts)
        verts += list(fan)
        faces += [(base, base + i, base + i + 1) for i in range(1, len(fan) - 1)]
    me = bpy.data.meshes.new(name)
    me.from_pydata(verts, [], faces)
    obj = bpy.data.objects.new(name, me)
    main.collection.objects.link(obj)
    obj.parent = root
    obj.matrix_parent_inverse.identity()
    return obj


flat_mat = bpy.data.materials.new("post-only (flat colour)")
flat_mat.use_nodes = True
flat_mat.node_tree.nodes.remove(flat_mat.node_tree.nodes["Principled BSDF"])
pass_switch(flat_mat)
rays = camera_space_fans("rays (pass E, 980022D0 98002294 98002258)", P.RAY_FANS)
stars = world_fans("green fans (pass D, 98059204 980591E0)", P.STAR_FANS)
for o in (rays, stars):
    o.data.materials.append(flat_mat)
set_pass(rays, PASS["E"], P.RAY)
set_pass(stars, PASS["D"], P.GREEN)


# --- Glint (main pass, 9801DC88) and flares (after the composite, 9801DF38) ------------------------

def texture_image(name, rgba):
    """A generated texture as a packed image (rgba rows top first, uint8)."""
    h, w = rgba.shape[:2]
    img = bpy.data.images.new(name, w, h, alpha=True)
    # Sampled as stored, like the GPU. Set before the pixels: changing the colour space of a
    # generated image regenerates (blanks) it.
    img.colorspace_settings.name = "Non-Color"
    img.alpha_mode = "STRAIGHT"
    img.pixels = (np.flipud(rgba).astype(np.float32) / 255.0).ravel()
    img.pack()
    return img


# 9800F5A8: +0xF0 from the noise seeded 0x2CC (glint, coloured), +0xF4 from 0x13B (white). The
# original's seeds do not matter (its rand() is hardware random); these make the build repeatable.
tex_glint = texture_image("glint texture +0xF0 (980204E0)", T.star_texture(0x2CC, glint=True))
tex_flare = texture_image("flare texture +0xF4 (980204E0)", T.star_texture(0x13B, glint=False))


def fan_object(name, profiles, scale):
    pos, uv, tris = M.glint(profiles, scale)
    me = bpy.data.meshes.new(name)
    me.from_pydata(pos.tolist(), [], tris.tolist())
    layer_uv = me.uv_layers.new(name="UVMap")
    for poly in me.polygons:
        for li, vi in zip(poly.loop_indices, poly.vertices):
            layer_uv.data[li].uv = (float(uv[vi, 0]), 1.0 - float(uv[vi, 1]))
    obj = bpy.data.objects.new(name, me)
    main.collection.objects.link(obj)
    obj.parent = root
    obj.matrix_parent_inverse.identity()
    return obj


def textured_material(name, image, visible_pass):
    """tex * c0 (pixel shader 91DC8C2A): emission tex.rgb * c0.rgb, alpha tex.a * c0.a, with c0
    the object's "c0" property. Drawn in the main render (visible_pass 0) or only in its own
    post pass."""
    mat = bpy.data.materials.new(name)
    mat.use_nodes = True
    nt = mat.node_tree
    nodes, links = nt.nodes, nt.links
    nodes.clear()
    out = nodes.new("ShaderNodeOutputMaterial")
    texn = nodes.new("ShaderNodeTexImage")
    texn.image = image
    texn.interpolation = "Linear"
    texn.extension = "CLIP"
    c0 = attr(nodes, "OBJECT", "c0")
    rgb = nodes.new("ShaderNodeMix")
    rgb.data_type = "RGBA"
    rgb.blend_type = "MULTIPLY"
    rgb.inputs["Factor"].default_value = 1.0
    links.new(texn.outputs["Color"], rgb.inputs[6])
    links.new(c0.outputs["Color"], rgb.inputs[7])
    colour = rgb.outputs[2]
    emit = nodes.new("ShaderNodeEmission")
    links.new(colour, emit.inputs["Color"])
    alpha = math_node(nodes, links, "MULTIPLY", texn.outputs["Alpha"], c0.outputs["Alpha"], clamp=True)
    post = attr(nodes, "VIEW_LAYER", "post_pass").outputs["Fac"]
    shown = math_node(nodes, links, "COMPARE", post, float(visible_pass))
    shown.node.inputs[2].default_value = 0.25
    fac = math_node(nodes, links, "MULTIPLY", alpha, shown)
    clear = nodes.new("ShaderNodeBsdfTransparent")
    mix = nodes.new("ShaderNodeMixShader")
    links.new(fac, mix.inputs["Fac"])
    links.new(clear.outputs[0], mix.inputs[1])
    links.new(emit.outputs[0], mix.inputs[2])
    links.new(mix.outputs[0], out.inputs["Surface"])
    mat.blend_method = "BLEND"
    mat["post_switch"] = 1
    return mat


def key_c0(obj, fn):
    for f in range(START, END + 1):
        obj["c0"] = list(fn(f / FPS))
        obj.keyframe_insert('["c0"]', frame=f)
    for fc in obj.animation_data.action.fcurves:
        for k in fc.keyframe_points:
            k.interpolation = "CONSTANT"


# The captured glint is replaced by the one built from source.
captured_glint = objects.get("obj063")
if captured_glint is not None:
    if captured_glint.animation_data:
        captured_glint.animation_data_clear()
    captured_glint.hide_render = True
glint_obj = fan_object("glint (9801DC88 / 9801CA28)", M.GLINT_PROFILES, 1.0)
glint_obj.data.materials.append(textured_material("glint 91DC8C (+0xF0)", tex_glint, 0))
key_c0(glint_obj, lambda t: (1.0, 1.0, 1.0, M.glint_alpha(t)))
flares = []
for i, (prof_scale, n) in enumerate(zip(M.FLARE_SCALES, ("FLARE1", "FLARE2"))):
    fo = fan_object(f"flare {i + 1} (9801DF38)", M.FLARE_PROFILES, prof_scale)
    fo.data.materials.append(textured_material(f"flare {i + 1} 91DC8C (+0xF4)", tex_flare, PASS[n]))
    key_c0(fo, lambda t, i=i: M.flare_colours(t)[i])
    flares.append(fo)
# The flares are drawn after the composite, behind the shell (primed into depth first): the
# flare scene holds the shell in a holdout collection (below).


# --- The X's scrolling textures (980200D8) -------------------------------------------------------

# The X's shader (3A9B99) samples +0xE8 and +0xEC, both 980200D8 noise bands (256 x 128). The
# captured images are replaced by the port's (the original's noise is hardware-random anyway).
X_BANDS = (T.band_texture(0x13B), T.band_texture(0x2CC))
replaced = set()
for m in bpy.data.materials:
    if "3A9B9930" not in m.name or not m.use_nodes:
        continue
    nodes = [n for n in m.node_tree.nodes if n.bl_idname == "ShaderNodeTexImage" and n.image]
    for slot, n in enumerate(sorted(nodes, key=lambda n: n.name)[:2]):
        img = n.image
        if img.name in replaced:
            continue
        rgba = X_BANDS[slot]
        img.scale(rgba.shape[1], rgba.shape[0])
        img.pixels = (np.flipud(rgba).astype(np.float32) / 255.0).ravel()
        img.pack()
        img.name = f"X band texture +0x{0xE8 + 4 * slot:X} (980200D8)"
        replaced.add(img.name)

# Its constants from source instead of the capture (9801A198): c0 = the X colour (9801E320's
# pulse, 9801F298's override while it lights up) with alpha +0x58, c1 = the scroll offsets
# (9801F298). The capture's own c0 steps by the console's wall clock, so it jitters by a step.
def key_constants(shader, constants, materials=None):
    """Re-key pixel shader constants c<k> of every material of this shader (or of the given
    materials) from source: each function of t gives the RGBA value (replacing the capture's
    keys)."""
    for m in (materials if materials is not None else bpy.data.materials):
        if m is None or (materials is None and shader not in m.name) or not m.use_nodes:
            continue
        tree = m.node_tree
        for k, fn in constants.items():
            # The rig's constant nodes (c<k>.xyz + c<k>.w) and any RGB node labelled c<k>.
            targets = []
            for n in tree.nodes:
                if n.label == f"c{k}.xyz" or (n.label == f"c{k}" and n.bl_idname == "ShaderNodeCombineXYZ"):
                    targets += [(n.inputs[i], i) for i in range(3)]
                elif n.label == f"c{k}.w":
                    targets.append((n.outputs[0], 3))
                elif n.label == f"c{k}" and n.bl_idname == "ShaderNodeRGB":
                    targets.append((n.outputs[0], None))
            if not targets:
                continue
            paths = {s.path_from_id("default_value") for s, _ in targets}
            action = tree.animation_data.action if tree.animation_data else None
            if action:
                for fc in [fc for fc in action.fcurves if fc.data_path in paths]:
                    action.fcurves.remove(fc)
            for f in range(START, END + 1):
                c = fn(f / FPS)
                for sock, i in targets:
                    sock.default_value = c if i is None else c[i]
                    sock.keyframe_insert("default_value", frame=f)
        if tree.animation_data and tree.animation_data.action:
            for fc in tree.animation_data.action.fcurves:
                for kp in fc.keyframe_points:
                    kp.interpolation = "CONSTANT"


key_constants("3A9B9930", {0: P.x_face_colour, 1: P.x_scroll})


# The lit orb (6B9D33): its three animated spot colours from 98019338 (the table at 98063208 holds
# 0 for them until 5.5 s).
def orb_light(index):
    return lambda t: (P.orb_light_colours(t) or ((0.0, 0.0, 0.0, 0.0),) * 3)[index]


key_constants("6B9D3365", {11: orb_light(0), 15: orb_light(1), 19: orb_light(2)})


# --- Every solid object's visibility and constants from source, over the whole cycle -----------
# (9801F298's alphas and colours, 9801C7F8's draws; the capture covered only its frames.)
import json  # noqa: E402
import bootanim_rig as R  # noqa: E402

if not (rig_path and rig_path.exists()):
    raise SystemExit("blender_post: the objects' state over the cycle needs rig.json (the lettering's alpha curve)")
rig = json.loads(rig_path.read_text())
def rekey_visibility(obj, visible):
    ad = obj.animation_data
    if ad and ad.action:
        for fc in [fc for fc in ad.action.fcurves if fc.data_path in ("hide_render", "hide_viewport")]:
            ad.action.fcurves.remove(fc)
    previous = None
    for f in range(START, END + 1):
        hidden = not visible(f / FPS)
        if hidden != previous:
            obj.hide_render = obj.hide_viewport = hidden
            obj.keyframe_insert("hide_render", frame=f)
            obj.keyframe_insert("hide_viewport", frame=f)
            previous = hidden
    for fc in obj.animation_data.action.fcurves:
        if fc.data_path in ("hide_render", "hide_viewport"):
            for kp in fc.keyframe_points:
                kp.interpolation = "CONSTANT"


def solid(prefix):
    return next(o for o in bpy.data.objects if o.name.startswith(prefix + "_") and o.type == "MESH"
                and not o.name[len(prefix) + 1:].split("_")[-1].isdigit())


def letter_alpha(t):
    return R.eval_curve(rig["curves"][P.LETTER_ALPHA_CURVE], t)


def flat_x(t):
    return P.x_face_colour(t)        # 980194a8 with the face's +0x6C colour and +0x58 alpha


SOLIDS = {
    # capture object: (visible while, {constant: value of t})
    "obj004": (lambda t: P.first_orb_alpha(t) > 0.0, {33: P.first_orb_fade}),
    "obj047": (lambda t: P.shell_alpha(t) > 0.0, {33: lambda t: P.NO_FADE}),
    "obj048": (lambda t: P.second_orb_alpha(t) > 0.0,
               {2: lambda t: (*SOLID_C2["obj048"], P.second_orb_alpha(t)), 33: lambda t: P.NO_FADE}),
    "obj058": (lambda t: t > P.X_LIT and P.shell_alpha(t) > 0.0, {1: P.x_sides_colour, 33: lambda t: P.NO_FADE}),
    "obj057": (lambda t: t > P.X_LIT and P.shell_alpha(t) > 0.0, {}),
    "obj044": (lambda t: t <= P.X_LIT and P.shell_alpha(t) > 0.0, {0: flat_x}),
    "obj045": (lambda t: t <= P.X_LIT and P.shell_alpha(t) > 0.0, {0: flat_x}),
}
for n, rgb in (("obj059", P.LETTER_RGB), ("obj060", P.LETTER_RGB), ("obj061", P.LETTER_RGB), ("obj062", P.LETTER_GREEN)):
    SOLIDS[n] = (lambda t: letter_alpha(t) > 0.0, {0: lambda t, rgb=rgb: (*rgb, letter_alpha(t))})
# The second orb's c2 colour (+0x4C, set once at load) as the capture has it.
SOLID_C2 = {}
for n, (visible, constants) in SOLIDS.items():
    try:
        obj = solid(n)
    except StopIteration:
        raise SystemExit(f"blender_post: no {n} in the rig scene")
    if n == "obj048":
        c2 = next(nd for nd in obj.active_material.node_tree.nodes if nd.label == "c2.xyz")
        SOLID_C2[n] = tuple(c2.inputs[i].default_value for i in range(3))
    rekey_visibility(obj, visible)
    if constants:
        key_constants(None, constants, [obj.active_material])
rekey_visibility(objects["obj003"], lambda t: True)   # the floor and background: every frame
rekey_visibility(objects["obj005"], lambda t: True)


# --- Lettering in the floor shadow (98011660) -----------------------------------------------------

letter_shadows = []
if rig_path and meshes_path and rig_path.exists() and meshes_path.exists():
    import json
    import bootanim_rig as R
    rig = json.loads(rig_path.read_text())
    curve = rig["curves"][P.LETTER_ALPHA_CURVE]
    shadow_m = Matrix(P.letter_shadow_matrix().T.tolist())
    with np.load(meshes_path) as z:
        for k in (0, 1):
            pos, tri = z[f"letters_{k}.position"], z[f"letters_{k}.triangles"]
            me = bpy.data.meshes.new(f"lettering {k} shadow")
            me.from_pydata(pos.tolist(), [], tri.tolist())
            me.materials.append(flat_mat)
            o = bpy.data.objects.new(f"lettering {k} in the floor shadow (98011944)", me)
            main.collection.objects.link(o)
            o.parent = root
            o.matrix_parent_inverse.identity()
            o.matrix_basis = shadow_m
            key_pass(o, PASS["G"], lambda t: (1.0, 1.0, 1.0, max(R.eval_curve(curve, t), 0.0)))
            letter_shadows.append(o)


# --- Scenes and view layers ----------------------------------------------------------------------

def flat_render_settings(scene, w, h):
    scene.render.engine = "CYCLES"
    scene.cycles.samples = 1
    scene.cycles.use_denoising = False
    scene.cycles.pixel_filter_type = "BOX"
    scene.cycles.filter_width = 0.01
    scene.render.film_transparent = True
    scene.render.resolution_x, scene.render.resolution_y = w, h
    scene.render.resolution_percentage = 100
    scene.view_settings.view_transform = "Raw"
    scene.view_settings.look = "None"
    scene.render.fps = FPS
    scene.frame_start, scene.frame_end = START, END


def layer(scene, name, n):
    vl = scene.view_layers.new(name)
    vl["post_pass"] = float(n)
    return vl


masks = bpy.data.scenes.new("Post masks 320 x 180")
flat_render_settings(masks, 320, 180)
masks.camera = camera
masks.world = bpy.data.worlds.new("black")
for o in main.collection.objects:
    masks.collection.objects.link(o)
for c in main.collection.children:
    masks.collection.children.link(c)
default_masks = masks.view_layers[0]
for n in "ABCDE":
    layer(masks, n, PASS[n])
masks.view_layers.remove(default_masks)

main.view_layers[0].name = "main"
main.view_layers[0]["post_pass"] = 0.0
vl_x = layer(main, "F X mask", PASS["F"])
vl_uv = layer(main, "floor UV", PASS["FLOOR_UV"])
for vl in (vl_x, vl_uv):
    vl.samples = 1
    vl.use_pass_combined = True

# The flares need a transparent film (their alpha is their coverage); same camera and size.
flare_scene = bpy.data.scenes.new("Post flares")
flat_render_settings(flare_scene, main.render.resolution_x, main.render.resolution_y)
flare_scene.camera = camera
flare_scene.world = masks.world
for o in main.collection.objects:
    flare_scene.collection.objects.link(o)
for c in main.collection.children:
    flare_scene.collection.children.link(c)
default_flares = flare_scene.view_layers[0]
vl_f1 = layer(flare_scene, "flare 1", PASS["FLARE1"])
vl_f2 = layer(flare_scene, "flare 2", PASS["FLARE2"])
flare_scene.view_layers.remove(default_flares)
flare_scene.cycles.samples = 8
flare_scene.cycles.filter_width = 1.5

light_scene = bpy.data.scenes.new("Floor shadow light")
# The original renders this pass into a 128 x 128 texture over an 11 x 18 ortho box
# (anisotropic texels). The compositor stretches a render layer whose aspect differs from the
# canvas, so this renders the canvas aspect with square pixels instead: a 32 x 18 view around
# the same centre, the original box in its middle (u' = 0.5 + (u - 0.5) * 11 / 32).
flat_render_settings(light_scene, main.render.resolution_x, main.render.resolution_y)
light_scene.world = masks.world
for o in main.collection.objects:
    light_scene.collection.objects.link(o)
for c in main.collection.children:
    light_scene.collection.children.link(c)
LIGHT_W, LIGHT_H = 18.0 * main.render.resolution_x / main.render.resolution_y, 18.0
lc = bpy.data.cameras.new("light +0x128")
lc.type = "ORTHO"
lc.ortho_scale = LIGHT_W                     # OrthoOffCenterRH(-7, 4, -10, 8, 1, 100), widened
lc.sensor_fit = "HORIZONTAL"
lc.shift_x, lc.shift_y = -1.5 / LIGHT_W, -1.0 / LIGHT_W
lc.clip_start, lc.clip_end = 1.0, 100.0
lcam = bpy.data.objects.new("floor shadow light (9800F5A8)", lc)
light_scene.collection.objects.link(lcam)
lcam.parent = root
lcam.matrix_parent_inverse.identity()
view = P._lookat_rh((0, 10, 7), (0, 0, 8), (0, 1, 0))
lcam.matrix_basis = Matrix(np.linalg.inv(view).T.tolist())
light_scene.camera = lcam
default_light = light_scene.view_layers[0]
layer(light_scene, "G", PASS["G"])
light_scene.view_layers.remove(default_light)


# --- The main pass in the original's draw order (9801EF68, 9801C580, 9801C370) --------------------
# The ribbons blend with depth test but no depth write, so they layer in draw order, not by
# distance, and before 3 s they are drawn before the solid objects (which then cover them). Cycles
# layers transparency by distance, so this scene renders the background, the solid objects
# ("rest") and every ribbon piece on its own view layer, each piece against the objects that
# write depth as holdouts, and the compositor stacks them in the original's order.
import json  # noqa: E402
import bootanim_ribbons as RB  # noqa: E402

if not (rig_path and rig_path.exists()):
    raise SystemExit("blender_post: the main pass's draw order needs rig.json (the ribbons' curves)")
rig = json.loads(rig_path.read_text())
draw = bpy.data.scenes.new("Main pass (draw order)")
draw.render.engine = "CYCLES"
draw.render.resolution_x, draw.render.resolution_y = main.render.resolution_x, main.render.resolution_y
draw.render.resolution_percentage = 100
draw.render.fps = FPS
draw.frame_start, draw.frame_end = START, END
draw.render.film_transparent = True
draw.view_settings.view_transform = "Raw"
draw.view_settings.look = "None"
draw.cycles.use_denoising = False
draw.cycles.pixel_filter_type = main.cycles.pixel_filter_type
draw.cycles.filter_width = main.cycles.filter_width
draw.camera = camera
draw.world = masks.world
_drv = draw.driver_add("cycles.samples").driver   # rendered at the main scene's sample count
_drv.type = "AVERAGE"
_var = _drv.variables.new()
_var.targets[0].id_type = "SCENE"
_var.targets[0].id = main
_var.targets[0].data_path = "cycles.samples"


def draw_collection(name):
    c = bpy.data.collections.new(name)
    draw.collection.children.link(c)
    return c


coll_background = draw_collection("background (drawn first)")
coll_rest = draw_collection("solid objects and glint")
coll_depth = draw_collection("depth writers (holdout for the ribbons)")


def segment_range_group():
    """Keeps the faces of segments [From, To) of a generated ribbon (face = segment * 6 + side)."""
    g = bpy.data.node_groups.new("ribbon segments (9801C370)", "GeometryNodeTree")
    g.interface.new_socket("Geometry", in_out="INPUT", socket_type="NodeSocketGeometry")
    s_from = g.interface.new_socket("From", in_out="INPUT", socket_type="NodeSocketInt")
    s_to = g.interface.new_socket("To", in_out="INPUT", socket_type="NodeSocketInt")
    g.interface.new_socket("Geometry", in_out="OUTPUT", socket_type="NodeSocketGeometry")
    n, li = g.nodes, g.links
    gin, gout = n.new("NodeGroupInput"), n.new("NodeGroupOutput")
    idx = n.new("GeometryNodeInputIndex")
    seg = n.new("ShaderNodeMath"); seg.operation = "DIVIDE"; seg.inputs[1].default_value = RB.SIDES
    li.new(idx.outputs[0], seg.inputs[0])
    segf = n.new("ShaderNodeMath"); segf.operation = "FLOOR"; li.new(seg.outputs[0], segf.inputs[0])
    below = n.new("ShaderNodeMath"); below.operation = "LESS_THAN"
    li.new(segf.outputs[0], below.inputs[0]); li.new(gin.outputs[s_from.identifier], below.inputs[1])
    at_or_above = n.new("ShaderNodeMath"); at_or_above.operation = "LESS_THAN"   # To < seg + 1
    plus = n.new("ShaderNodeMath"); plus.operation = "ADD"; plus.inputs[1].default_value = 1.0
    li.new(segf.outputs[0], plus.inputs[0])
    li.new(gin.outputs[s_to.identifier], at_or_above.inputs[0]); li.new(plus.outputs[0], at_or_above.inputs[1])
    out_of_range = n.new("ShaderNodeMath"); out_of_range.operation = "MAXIMUM"
    li.new(below.outputs[0], out_of_range.inputs[0]); li.new(at_or_above.outputs[0], out_of_range.inputs[1])
    delete = n.new("GeometryNodeDeleteGeometry"); delete.domain = "FACE"
    li.new(gin.outputs[0], delete.inputs["Geometry"]); li.new(out_of_range.outputs[0], delete.inputs["Selection"])
    li.new(delete.outputs[0], gout.inputs[0])
    return g, s_from.identifier, s_to.identifier


seg_group, SEG_FROM, SEG_TO = segment_range_group()


def ribbon_piece(slot, a, b, label):
    """A copy of the generated ribbon in this slot, cut to 9801C370's segments for u in [a, b]."""
    r = RB.slot_def(rig, slot)
    src = bpy.data.objects[f"{r['kind']}{r['index']:02d}"]
    piece = src.copy()
    piece.name = f"{label} {src.name} u {a:.3f}-{b:.3f}"
    if piece.animation_data and piece.animation_data.action:
        # copy() shares the ribbon's action; each piece keys its own range.
        piece.animation_data.action = piece.animation_data.action.copy()
    mod = piece.modifiers.new("draw range (9801C370)", "NODES")
    mod.node_group = seg_group
    for f in range(START, END + 1):
        rng = RB.piece_range(rig, r, a, b, f / FPS) or (0, 0)
        mod[SEG_FROM], mod[SEG_TO] = rng
        piece.keyframe_insert(f'modifiers["{mod.name}"]["{SEG_FROM}"]', frame=f)
        piece.keyframe_insert(f'modifiers["{mod.name}"]["{SEG_TO}"]', frame=f)
    coll = draw_collection(label)
    coll.objects.link(piece)
    return coll


if MAIN_PASS != "single":
    piece_colls = [ribbon_piece(s, a, b, f"draw {k:02d}") for k, (s, a, b) in enumerate(RB.DRAW_ORDER)]
    streak_colls = [ribbon_piece(s, 0.0, 1.0, f"streak draw {k}") for k, s in enumerate(RB.STREAK_SLOTS)]
    if MAIN_PASS in ("draw-order", "one-layer"):
        piece_groups = [(c.name, (c,)) for c in piece_colls]
        streak_groups = [(c.name, (c,)) for c in streak_colls]
    else:
        groups_path = os.environ.get("BOOTANIM_LAYER_GROUPS")
        if not groups_path or not Path(groups_path).is_file():
            raise SystemExit("BOOTANIM_MAIN_PASS=merged needs BOOTANIM_LAYER_GROUPS (ribbon_layers.py output)")
        table = json.loads(Path(groups_path).read_text())
        if table.get("draw_order") != [list(d) for d in RB.DRAW_ORDER] or table.get("streaks") != list(RB.STREAK_SLOTS):
            raise SystemExit(f"{groups_path} was made for another draw order")

        def merged(groups, colls, label):
            if sorted(i for g in groups for i in g) != list(range(len(colls))):
                raise SystemExit(f"{groups_path}: {label} groups do not cover every piece once")
            return [(f"{label} {n:02d}", tuple(colls[i] for i in g)) for n, g in enumerate(groups)]

        piece_groups = merged(table["piece_layers"], piece_colls, "ribbon layer")
        streak_groups = merged(table["streak_layers"], streak_colls, "streak layer")
else:
    piece_colls, streak_colls = [], []
    coll_ribbons = draw_collection("ribbons (whole)")


def draw_layer(name, visible, holdout=None):
    visible = visible if isinstance(visible, tuple) else (visible,)
    vl = draw.view_layers.new(name)
    vl["post_pass"] = 0.0
    for c in draw.collection.children:
        lc = vl.layer_collection.children[c.name]
        lc.exclude = c not in visible and c is not holdout
        lc.holdout = c is holdout
    return vl


default_draw = draw.view_layers[0]
draw_layer("background", coll_background)
if LAYERED:
    draw_layer("rest", coll_rest)
    for name, colls in piece_groups + streak_groups:
        draw_layer(name, colls, coll_depth)
elif MAIN_PASS == "one-layer":
    draw_layer("everything", (coll_rest, *piece_colls, *streak_colls))
else:
    draw_layer("everything", (coll_rest, coll_ribbons))
draw.view_layers.remove(default_draw)
main.view_layers["main"].use = False   # the draw-order scene renders the main pass

# --- Compositor -----------------------------------------------------------------------------------

main.use_nodes = True
ct = main.node_tree
ct.execution_mode = "FULL_FRAME"   # the tiled compositor re-runs the deep blur graph per tile
cn, cl = ct.nodes, ct.links
cn.clear()
col_x = [0]


def node(kind, **kw):
    n = cn.new(kind)
    n.location = (col_x[0], -len(cn) * 4)
    for k, v in kw.items():
        setattr(n, k, v)
    return n


def rl(scene, layer_name):
    n = node("CompositorNodeRLayers", scene=scene, layer=layer_name)
    return n.outputs["Image"], n.outputs["Alpha"]


def rgb(colour):
    n = node("CompositorNodeRGB")
    n.outputs[0].default_value = tuple(colour[:3]) + (1.0,)
    return n.outputs[0]


def value(v):
    n = node("CompositorNodeValue")
    n.outputs[0].default_value = v
    return n.outputs[0]


def mix(kind, a, b, fac=1.0, clamp=False):
    n = node("CompositorNodeMixRGB", blend_type=kind, use_clamp=clamp)
    if isinstance(fac, (int, float)):
        n.inputs["Fac"].default_value = fac
    else:
        cl.new(fac, n.inputs["Fac"])
    for i, v in ((1, a), (2, b)):
        if isinstance(v, tuple):
            n.inputs[i].default_value = v
        else:
            cl.new(v, n.inputs[i])
    return n.outputs[0]


def over_clear(layer, colour):
    """A premultiplied render over the pass's clear colour: rgb + clear * (1 - alpha). The
    render is the first input so the result keeps its own resolution (a node takes its size from
    its first input; a constant there would scale the pass to the canvas)."""
    img, alpha = layer
    if not any(colour[:3]):
        return img
    behind = mix("MULTIPLY", alpha, (1.0, 1.0, 1.0, 1.0))
    behind = mix("SUBTRACT", behind, behind)               # zero image at the pass's size
    behind = mix("ADD", behind, (1.0, 1.0, 1.0, 1.0))      # one
    behind = mix("SUBTRACT", behind, alpha)                # 1 - alpha
    behind = mix("MULTIPLY", behind, tuple(colour[:3]) + (1.0,))
    return mix("ADD", img, behind)


def kernel_image(params):
    """The original's H + V blur as one 9 x 9 kernel (the outer product of its taps), stored
    as a float image normalised to its peak (Bokeh Blur normalises the kernel's sum)."""
    _, w = P.blur_kernel(*params, 1)
    k = np.outer(w, w)
    name = f"blur kernel gain {params[0]:.4f} sigma {params[1]:.4f} (9800FFF8)"
    if name in bpy.data.images:
        return bpy.data.images[name], float(w.sum()) ** 2
    img = bpy.data.images.new(name, 9, 9, float_buffer=True, alpha=False)
    px = np.ones((9, 9, 4), np.float32)
    px[..., :3] = (k / k.max())[..., None]
    img.pixels = px.ravel()
    img.file_format = "OPEN_EXR"
    img.pack()
    return img, float(w.sum()) ** 2


def blur(img, params, w, h):
    """One 9800FFF8 pass pair (horizontal then vertical): out(x, y) = sum w_i w_j
    in(x + i - 4, y + j - 4). Bokeh Blur with the 9 x 9 kernel is exact when its size is
    512 / max(width, height) (the kernel then spans exactly the 9 texels); it normalises, so the
    original's gain (sum w)^2 is applied after."""
    kimg, gain = kernel_image(params)
    kn = node("CompositorNodeImage")
    kn.image = kimg
    b = node("CompositorNodeBokehBlur", use_variable_size=False)
    cl.new(img, b.inputs["Image"])
    cl.new(kn.outputs[0], b.inputs["Bokeh"])
    b.inputs["Size"].default_value = 512.0 / max(w, h)
    col_x[0] += 300
    # Every pass resolves to an 8-bit texture, so values saturate at 1 after each blur.
    return mix("MULTIPLY", b.outputs[0], (gain, gain, gain, 1.0), clamp=True)


def red(img):
    s = node("CompositorNodeSepRGBA")
    cl.new(img, s.inputs[0])
    return s.outputs["R"]


def inverse(img):
    """1 - img for img in 0..1, keeping img's resolution (|img - 1|, img first)."""
    return mix("DIFFERENCE", img, (1.0, 1.0, 1.0, 1.0))


spec = P.passes(0.0)
tex = {}
for n in "ABCDE":
    s = spec[n]
    img = over_clear(rl(masks, n), s["clear"])
    raw = img
    for step in s["post"]:
        if step == "blur":
            img = blur(img, s["blur"], 320, 180)
        # ("cut", mesh) in pass B: 980104A8 redraws the X black over the blurred image, but
        # without pass F's 98022448(1) that draw fails its depth test; the captured texture
        # shows no cut, so it is left out.
    tex[n] = img

# Pass F: the X, minus the sweep's black quads (98010330, timed boxes), blurred, X cut out.
xmask = over_clear(rl(main, vl_x.name), (0, 0, 0, 0))
boxes = []
for q in range(2):
    b = node("CompositorNodeBoxMask")
    boxes.append(b)
    cl.new(value(0.0), b.inputs["Mask"])
    b.inputs["Value"].default_value = 1.0
img = xmask
for b in boxes:
    img = mix("MULTIPLY", img, inverse(b.outputs["Mask"]))
img = blur(blur(img, P.BLUR["F"], 1280, 720), P.BLUR["F"], 1280, 720)
# Here the redraw does cut: 98022448(1) changes the depth state before it (pass B has no such
# call), and the captured texture shows the X removed.
tex["F"] = mix("MULTIPLY", img, inverse(xmask))

# Floor shadow: pass G blurred once (98011660), looked up through the floor's UV pass.
g = over_clear(rl(light_scene, "G"), (0, 0, 0, 0))


def blur_aniso(img, params, step_x, step_y, canvas):
    """The original's 9-tap H + V blur on a texture whose texels are step_x x step_y canvas
    pixels: its taps, linearly interpolated between texels, as one Bokeh kernel. Approximate:
    the original also rasterises at the coarse texel grid."""
    _, w = P.blur_kernel(*params, 1)
    r = int(math.ceil(4 * max(step_x, step_y)))
    d = np.arange(-r, r + 1, dtype=np.float64)
    kx = np.interp(d / step_x, np.arange(-4, 5), w, left=0, right=0)
    ky = np.interp(d / step_y, np.arange(-4, 5), w, left=0, right=0)
    k = np.outer(ky, kx)
    name = f"blur kernel gain {params[0]:.4f} sigma {params[1]:.4f} step {step_x:.4f} x {step_y:.4f}"
    kimg = bpy.data.images.new(name, len(d), len(d), float_buffer=True, alpha=False)
    px = np.ones((len(d), len(d), 4), np.float32)
    px[..., :3] = (k / k.max())[..., None]
    kimg.pixels = px.ravel()
    kimg.file_format = "OPEN_EXR"
    kimg.pack()
    kn = node("CompositorNodeImage")
    kn.image = kimg
    b = node("CompositorNodeBokehBlur", use_variable_size=False)
    cl.new(img, b.inputs["Image"])
    cl.new(kn.outputs[0], b.inputs["Bokeh"])
    # Bokeh Blur's radius is size * max(W, H) / 100 - 1 pixels (measured: an impulse through this
    # kernel matches it exactly at this size, while r * 128 / max made it 23% wider).
    b.inputs["Size"].default_value = (r + 1) * 100.0 / max(canvas)
    gain = float(w.sum()) ** 2
    return mix("MULTIPLY", b.outputs[0], (gain, gain, gain, 1.0), clamp=True)


canvas = (main.render.resolution_x, main.render.resolution_y)
px_per_unit = canvas[1] / LIGHT_H
shadow = blur_aniso(g, P.BLUR["G"], 11.0 / 128 * px_per_unit, 18.0 / 128 * px_per_unit, canvas)
uvp = rl(main, vl_uv.name)[0]
sep = node("CompositorNodeSepRGBA")
cl.new(uvp, sep.inputs[0])
comb = node("CompositorNodeCombRGBA")
cl.new(sep.outputs["R"], comb.inputs["R"])
cl.new(mix("SUBTRACT", (1.0, 1.0, 1.0, 1.0), sep.outputs["G"]), comb.inputs["G"])
cl.new(sep.outputs["A"], comb.inputs["B"])   # Map UV reads coverage from the third channel
comb.inputs["A"].default_value = 1.0
mapuv = node("CompositorNodeMapUV")
cl.new(shadow, mapuv.inputs["Image"])
cl.new(comb.outputs[0], mapuv.inputs["UV"])
shadow_alpha = mix("MULTIPLY", mix("MULTIPLY", red(mapuv.outputs[0]), sep.outputs["B"]), sep.outputs["A"])

# The main pass (9801EF68): background, floor shadow (B417DC, black at shadow_alpha), then by
# time: t > 3 s the solid objects and glint, then the ribbon pieces in 9801C580's order; earlier
# the ribbon pieces, the solid objects over them, and the intro streaks (t < 2 s). Render layers
# are premultiplied, so Alpha Over is fg + bg (1 - fg alpha), the GPU's SRC_ALPHA blend.


def over(fg, bg):
    n = node("CompositorNodeAlphaOver")
    cl.new(bg, n.inputs[1])
    cl.new(fg, n.inputs[2])
    return n.outputs[0]


base = mix("MULTIPLY", rl(draw, "background")[0], inverse(shadow_alpha))
if LAYERED:
    rest = rl(draw, "rest")[0]
    pieces = [rl(draw, name)[0] for name, _ in piece_groups]
    late_chain = over(rest, base)
    for pc in pieces:
        late_chain = over(pc, late_chain)
    early_chain = base
    for pc in pieces:
        early_chain = over(pc, early_chain)
    early_chain = over(rest, early_chain)
    for name, _ in streak_groups:
        early_chain = over(rl(draw, name)[0], early_chain)
    ribbons_last = node("CompositorNodeValue")
    ribbons_last.name = ribbons_last.label = "ribbons drawn last (t > 3 s, 9801EF68)"
    tf0 = mix("MIX", early_chain, late_chain, ribbons_last.outputs[0])
else:
    tf0 = over(rl(draw, "everything")[0], base)


def upscale(img):
    n = node("CompositorNodeScale", space="ABSOLUTE")
    cl.new(img, n.inputs["Image"])
    n.inputs["X"].default_value = main.render.resolution_x
    n.inputs["Y"].default_value = main.render.resolution_y
    return n.outputs[0]


tf1, tf2, tf3, tf4, tf6 = (upscale(tex[k]) for k in "ABCDE")
tf5 = tex["F"]
glow = node("CompositorNodeValue")
glow.name = glow.label = "c0.x (glow strength, 9800EBF0)"
post_on = node("CompositorNodeValue")
post_on.name = post_on.label = "composite on (t > 4.2 s, 980021DC)"
# B82218: k = sat(tf2.x c0.x - (1 - tf3.x) 0.1 - tf1.x); lerp(tf0, tf4, k); lerp(., c255, tf1.x);
# lerp(., tf6, tf5.x).
k = mix("SUBTRACT", mix("MULTIPLY", red(tf2), glow.outputs[0]), mix("MULTIPLY", inverse(red(tf3)), (0.1, 0.1, 0.1, 1.0)))
k = mix("SUBTRACT", k, red(tf1), clamp=True)
col = mix("MIX", tf0, tf4, red(k))
col = mix("MIX", col, (0.69, 0.94, 0.22, 1.0), red(tf1))
col = mix("MIX", col, tf6, red(tf5), clamp=True)
final = mix("MIX", tf0, col, post_on.outputs[0])
# 9801DF38 after the composite: flare 1 alpha-blended, flare 2 SRC_ALPHA, ONE (premultiplied
# renders: over, then add).
f1_rgb, f1_a = rl(flare_scene, vl_f1.name)
final = mix("ADD", mix("MULTIPLY", final, inverse(f1_a)), f1_rgb, clamp=True)
final = mix("ADD", final, rl(flare_scene, vl_f2.name)[0], clamp=True)


# Scan-out (980282B0): the display controller's gamma ramp, sRGB decode then BT.709 encode for
# VdGetCurrentDisplayGamma type 2 (bootanim_post.scanout_lut). Per channel, continuous (the
# original's 8 to 10 bit table differs by under one level). "display gamma ramp" 0 turns it off.
def cmath(op, a, b=None):
    n = node("CompositorNodeMath", operation=op)
    for i, x in enumerate((a, b)):
        if x is None:
            continue
        if isinstance(x, (int, float)):
            n.inputs[i].default_value = x
        else:
            cl.new(x, n.inputs[i])
    return n.outputs[0]


def scanout_channel(x):
    low = cmath("LESS_THAN", x, 0.0404500001)                           # x <= 0.04045
    lin = cmath("ADD", cmath("MULTIPLY", low, cmath("MULTIPLY", x, 0.07739938050508499)),
                cmath("MULTIPLY", cmath("SUBTRACT", 1.0, low),
                      cmath("POWER", cmath("MULTIPLY", cmath("ADD", x, 0.054999999701976776),
                                           0.9478673338890076), 2.4000000953674316)))
    low2 = cmath("LESS_THAN", lin, 0.018)
    enc = cmath("SUBTRACT", cmath("MULTIPLY", cmath("POWER", lin, 0.44999998807907104), 1.0989999771118164),
                0.0989999994635582)
    return cmath("ADD", cmath("MULTIPLY", low2, cmath("MULTIPLY", lin, 4.5)),
                 cmath("MULTIPLY", cmath("SUBTRACT", 1.0, low2), enc))


sep_out = node("CompositorNodeSepRGBA")
cl.new(final, sep_out.inputs[0])
comb_out = node("CompositorNodeCombRGBA")
for ch in "RGB":
    cl.new(scanout_channel(sep_out.outputs[ch]), comb_out.inputs[ch])
comb_out.inputs["A"].default_value = 1.0
ramp_on = node("CompositorNodeValue")
ramp_on.name = ramp_on.label = "display gamma ramp (scan-out, VdGetCurrentDisplayGamma type 2)"
ramp_on.outputs[0].default_value = 1.0
presented = mix("MIX", final, comb_out.outputs[0], ramp_on.outputs[0])
out = node("CompositorNodeComposite")
cl.new(presented, out.inputs["Image"])
viewer = node("CompositorNodeViewer")
cl.new(presented, viewer.inputs["Image"])

# Timed compositor values: per-frame constant keys from the original's formulas.
for f in range(START, END + 1):
    t = f / FPS
    glow.outputs[0].default_value = P.glow_strength(t)
    glow.outputs[0].keyframe_insert("default_value", frame=f)
    post_on.outputs[0].default_value = 1.0 if t > P.POST_START else 0.0
    post_on.outputs[0].keyframe_insert("default_value", frame=f)
    if LAYERED:
        ribbons_last.outputs[0].default_value = 1.0 if t > RB.RIBBONS_LAST_AFTER else 0.0
        ribbons_last.outputs[0].keyframe_insert("default_value", frame=f)
    quads = P.sweep_quads(t)
    for i, b in enumerate(boxes):
        if i < len(quads):
            x0, y0, x1, y1 = quads[i]
            b.x, b.y = (x0 + x1) / 2, 1.0 - (y0 + y1) / 2
            b.width, b.height = max(x1 - x0, 0.0), y1 - y0
        else:
            b.width = b.height = 0.0
        for prop in ("x", "y", "width", "height"):
            b.keyframe_insert(prop, frame=f)
if ct.animation_data and ct.animation_data.action:
    for fc in ct.animation_data.action.fcurves:
        for kp in fc.keyframe_points:
            kp.interpolation = "CONSTANT"

# Optional: write every intermediate (POST_DEBUG_DIR) to check the graph against a capture.
import os  # noqa: E402
if os.environ.get("POST_DEBUG_DIR"):
    dbg = node("CompositorNodeOutputFile", base_path=os.environ["POST_DEBUG_DIR"])
    dbg.format.file_format = "OPEN_EXR"
    dbg.file_slots.clear()
    for name, sock in (("tf0", tf0), ("tf1", tf1), ("tf2", tf2), ("tf3", tf3), ("tf4", tf4), ("tf5", tf5),
                       ("tf6", tf6), ("k", k), ("shadow", shadow), ("shadow_alpha", shadow_alpha), ("uv", uvp), ("g_raw", g)):
        dbg.file_slots.new(name)
        cl.new(sock, dbg.inputs[name])

# Each post-only object lives only in the scene that draws it: the flares lie in the glint's
# plane, and coincident surfaces make Cycles skip one of them at random (grain).
def only_in(obj, keep):
    for sc in (main, masks, flare_scene, light_scene):
        if sc is not keep and obj.name in sc.collection.objects:
            sc.collection.objects.unlink(obj)


only_in(glint_obj, main)
for o in flares:
    only_in(o, flare_scene)
# The flare scene needs only the shell (its occluder): the X face lies on the shell, and a
# coincident transparent surface makes the holdout flicker.
for o in list(flare_scene.collection.objects):
    if o.type == "MESH" and o is not role["shell"] and o not in flares:
        flare_scene.collection.objects.unlink(o)
for c in list(flare_scene.collection.children):
    flare_scene.collection.children.unlink(c)
# The two flares are coplanar too: each view layer of the flare scene sees only its own.
flare_colls = []
for i, o in enumerate(flares):
    coll = bpy.data.collections.new(f"flare {i + 1}")
    flare_scene.collection.children.link(coll)
    flare_scene.collection.objects.unlink(o)
    coll.objects.link(o)
    flare_colls.append(coll)
occluder = bpy.data.collections.new("flare occluder (shell, depth only)")
flare_scene.collection.children.link(occluder)
flare_scene.collection.objects.unlink(role["shell"])
occluder.objects.link(role["shell"])
for i, vl in enumerate((vl_f1, vl_f2)):
    for j, coll in enumerate(flare_colls):
        vl.layer_collection.children[coll.name].exclude = (i != j)
    # A per-layer holdout collection is exact; a holdout shader resolves stochastically
    # behind the semi-transparent flares.
    vl.layer_collection.children[occluder.name].holdout = True
for o in (rays, stars):
    only_in(o, masks)
for o in letter_shadows:
    only_in(o, light_scene)

# The draw-order scene's members (after the post-only objects have left the main scene): the
# background; the solid objects and the glint; as holdouts for the ribbons, those that write
# depth (everything but the glint: 91DC8C draws without depth write, like the ribbons).
draw_ribbons = set(ribbons)
for o in main.collection.objects:
    if o.type != "MESH":
        draw.collection.objects.link(o)       # rig nodes, root, camera: parents of the meshes
    elif o is background:
        coll_background.objects.link(o)
    elif o in draw_ribbons:
        if MAIN_PASS == "single":
            coll_ribbons.objects.link(o)
    else:
        coll_rest.objects.link(o)
        if o is not glint_obj:
            coll_depth.objects.link(o)

# The glint, flares and post-only fans are drawn on top in the original; in Cycles their emission
# would also light the shaded meshes (grain). Camera rays only, and no emission sampling.
for o in [glint_obj, rays, stars] + flares + letter_shadows:
    for vis in ("visible_diffuse", "visible_glossy", "visible_transmission", "visible_volume_scatter", "visible_shadow"):
        setattr(o, vis, False)
    for slot in o.material_slots:
        if slot.material:
            slot.material.cycles.emission_sampling = "NONE"
for m in bpy.data.materials:
    if m.get("post_switch"):
        m.cycles.emission_sampling = "NONE"

# The glint, the flares and the alpha-blended X and shells stack many transparent layers; paths
# cut off at Cycles' default 8 transparent bounces render black (speckles).
# Cycles also ends paths through transparent surfaces at random (Russian roulette) unless the
# minimum transparent bounces covers them, which turns faint layers into noise.
for sc in (main, masks, flare_scene, light_scene, draw):
    sc.cycles.transparent_max_bounces = 64
    sc.cycles.min_transparent_bounces = 64
    sc.cycles.max_bounces = max(sc.cycles.max_bounces, 64)

main.render.use_compositing = True
# The file renders as checked against the capture with no further setup (F12 in Blender):
# Cycles, 16 samples, no denoising. The draw-order scene follows this sample count.
main.render.engine = "CYCLES"
main.cycles.samples = 16
main.cycles.use_denoising = False

if sound_path is not None:
    # 9800FF08 starts the voice (9800E550) right before its first frame, when the clock is 0;
    # each loop restart at t > 10 s stops it and starts it again (9800EAEC/9800EAF4). The sound
    # (8.1 s) ends inside the cycle, so one strip at the cycle start plays it the same way.
    if not sound_path.is_file():
        raise SystemExit(f"sound {sound_path} not found")
    if main.sequence_editor is None:
        main.sequence_editor_create()
    strips = main.sequence_editor.strips if hasattr(main.sequence_editor, "strips") else main.sequence_editor.sequences
    strip = strips.new_sound("boot sound", str(sound_path), channel=1, frame_start=START)
    strip.sound.use_memory_cache = True
    strip.sound.pack()
    main.render.ffmpeg.audio_mixrate = 48000
    main.render.ffmpeg.audio_channels = "STEREO"
    main.sync_mode = "AUDIO_SYNC"
    print(f"POST_SOUND {sound_path.name} start={START} frames={strip.frame_final_duration}")

bpy.ops.wm.save_as_mainfile(filepath=str(out_path))
print(f"POST_BUILD masks={len(masks.view_layers)} main_layers={len(main.view_layers)} saved={out_path}")
