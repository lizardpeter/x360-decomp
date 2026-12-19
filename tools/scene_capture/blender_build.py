"""Builds the captured boot animation scene in Blender from tools/scene_capture/export.py output.

Run with Blender: blender -b --python tools/scene_capture/blender_build.py -- <scene dir> <out.blend>

- The camera sits at the origin of the original's view space with its projection (field of view,
  lens shift for an off-centre projection, clip range) from the recovered matrix P.
- A fixed mesh keeps its original object-space geometry and gets its object-to-view transform
  keyed on every frame it is drawn (stepped, as the original draws whole frames).
- Geometry rewritten every frame (ribbons, the background quad) gets one mesh per frame in a
  collection that is not in the scene; a Geometry Nodes object shows the mesh of the current
  frame, so it stays a single object in the outliner.
- Every interpolator the vertex shader exported is kept as a point attribute (o0..o15); o0 is
  also the UV map. Materials follow the pixel shaders: vertex color (A4A965), constant color
  (54AAA6, c0), texture (others); the original shader hash is kept on each object.
D3D view space (x right, y up, z forward) becomes Blender's camera space (x right, y up, z back).
"""
import json
import sys
from pathlib import Path

import bpy
import numpy as np
from mathutils import Matrix

scene_dir = out_path = scene = sc = None
# True when fixed meshes are built mirrored into Blender's z (the capture-only build); the rig
# build keeps the original's object space.
OBJECT_MIRRORED = True
# When set (rows of the 3 x 3 from Blender's world to the original's), lighting_space reads the
# object's own world transform instead of the captured vertex-shader rotation: the original's
# c4-c6 is the object's world 3 x 3 (scale included), so this holds at any time, not only
# for the captured frames.
WORLD_TO_LIGHTING = None
first = last = 0


def configure(directory, fps=None, frame_range=None):
    """Loads an export directory and starts an empty Blender scene for it."""
    global scene_dir, scene, sc, first, last
    scene_dir = Path(directory)
    scene = json.loads((scene_dir / "scene.json").read_text())
    first, last = frame_range or (scene["frames"][0], scene["frames"][-1])
    bpy.ops.wm.read_factory_settings(use_empty=True)
    sc = bpy.context.scene
    sc.render.fps = fps or scene["fps"]
    sc.frame_start, sc.frame_end = first, last
    sc.render.resolution_x, sc.render.resolution_y = 1280, 720
    sc.render.film_transparent = False
    sc.view_settings.view_transform = "Raw"  # values are the GPU's own (see gamma_to_linear)

D3D_TO_BLENDER = Matrix(((1, 0, 0, 0), (0, 1, 0, 0), (0, 0, -1, 0), (0, 0, 0, 1)))
VERTEX_COLOR_PS = {"A4A965C189287B99"}
CONSTANT_COLOR_PS = {"54AAA6882BF85C23"}


def constant_keys(owner):
    action = owner.animation_data.action if getattr(owner, "animation_data", None) else None
    for fc in (action.fcurves if action else []):
        for k in fc.keyframe_points:
            k.interpolation = "CONSTANT"


def camera_from_projection():
    """The capture's view-space camera: at the origin, with the recovered projection."""
    cam_data = bpy.data.cameras.new("Camera")
    cam = bpy.data.objects.new("Camera", cam_data)
    sc.collection.objects.link(cam)
    sc.camera = cam
    cam_data.sensor_fit = "HORIZONTAL"
    previous = None
    for c in scene["camera"]:
        p = np.array(c["projection"])
        p00, p11, p02, p12, p22, p23 = p[0, 0], p[1, 1], p[0, 2], p[1, 2], p[2, 2], p[2, 3]
        values = (cam_data.sensor_width * p00 / 2.0, -p02 / 2.0, -p12 * p00 / (2.0 * p11),
                  max(-p23 / p22, 1e-4), p23 / (1.0 - p22) if abs(1.0 - p22) > 1e-9 else 1e6)
        if values == previous:
            continue
        previous = values
        cam_data.lens, cam_data.shift_x, cam_data.shift_y, cam_data.clip_start, cam_data.clip_end = values
        for prop in ("lens", "shift_x", "shift_y", "clip_start", "clip_end"):
            cam_data.keyframe_insert(prop, frame=c["frame"])
    constant_keys(cam_data)


    return cam


BLEND_FACTORS = {0: "zero", 1: "one", 4: "src_color", 5: "one_minus_src_color", 6: "src_alpha",
                 7: "one_minus_src_alpha"}


def blend_mode(state):
    """RB_BLENDCONTROL0 color blend: 'opaque', 'alpha' or 'add'."""
    b = state["RB_BLENDCONTROL0"]
    src, dst = BLEND_FACTORS.get(b & 0x1F), BLEND_FACTORS.get((b >> 8) & 0x1F)
    if (src, dst) == ("one", "zero"):
        return "opaque"
    if dst == "one":
        return "add"
    return "alpha"


def gamma_to_linear(nodes, links, socket):
    """The original's colours stay as the GPU writes them. Its main surface is plain 8 bit
    (RB_COLOR_INFO format 0, not the gamma format) and it alpha-blends on those values, so the
    build renders in that space (view transform Raw) and Cycles' transparency blends exactly
    as the GPU does. Kept as a hook: no conversion."""
    return socket


def image_node(nodes, path, uv_socket=None, links=None):
    tex = nodes.new("ShaderNodeTexImage")
    tex.image = bpy.data.images.get(path) or bpy.data.images.load(str(scene_dir / path))
    tex.image.name = path
    tex.image.colorspace_settings.name = "Non-Color"  # decoded as stored; converted below
    tex.image.pack()
    tex.extension = "EXTEND"
    if uv_socket is not None:
        links.new(uv_socket, tex.inputs["Vector"])
    return tex


def uv_from(nodes, links, name, projective=False):
    """Interpolator name's xy (divided by w when projective) as a Blender UV (v up)."""
    attr = nodes.new("ShaderNodeAttribute")
    attr.attribute_name = name
    sep = nodes.new("ShaderNodeSeparateXYZ")
    links.new(attr.outputs["Vector"], sep.inputs[0])
    u, v = sep.outputs["X"], sep.outputs["Y"]
    if projective:
        w = attr.outputs["Alpha"]
        du = nodes.new("ShaderNodeMath"); du.operation = "DIVIDE"
        dv = nodes.new("ShaderNodeMath"); dv.operation = "DIVIDE"
        links.new(u, du.inputs[0]); links.new(w, du.inputs[1])
        links.new(v, dv.inputs[0]); links.new(w, dv.inputs[1])
        u, v = du.outputs[0], dv.outputs[0]
    flip = nodes.new("ShaderNodeMath"); flip.operation = "SUBTRACT"
    flip.inputs[0].default_value = 1.0
    links.new(v, flip.inputs[1])
    comb = nodes.new("ShaderNodeCombineXYZ")
    links.new(u, comb.inputs["X"]); links.new(flip.outputs[0], comb.inputs["Y"])
    return comb.outputs[0], attr


def math(nodes, links, op, a, b=None, c=None):
    m = nodes.new("ShaderNodeMath")
    m.operation = op
    for i, x in enumerate((a, b, c)):
        if x is None:
            continue
        if isinstance(x, (int, float)):
            m.inputs[i].default_value = x
        else:
            links.new(x, m.inputs[i])
    return m.outputs[0]


class Constants:
    """Shader constants as nodes: c[k] gives (xyz vector socket, w value socket). For a fixed
    mesh every constant is keyed on the frames it changes; for a per-frame mesh it holds the
    frame's value."""

    def __init__(self, nodes, o, frame):
        self.nodes, self.o, self.frame = nodes, o, frame
        self.made = {}

    @staticmethod
    def slot(k):
        return k if k < 34 else 34 + (k - 253)

    def __getitem__(self, k):
        if k not in self.made:
            vec = self.nodes.new("ShaderNodeCombineXYZ")
            vec.label = f"c{k}.xyz"
            w = self.nodes.new("ShaderNodeValue")
            w.label = f"c{k}.w"
            frames = self.o["ps_frames"]
            j = self.slot(k)

            def put(i):
                c = frames[i][j]
                for axis, value in zip(("X", "Y", "Z"), c[:3]):
                    vec.inputs[axis].default_value = value
                w.outputs[0].default_value = c[3]

            if self.frame is None and len({tuple(f[j]) for f in frames}) > 1:
                previous = None
                for i, fr in enumerate(self.o["frames"]):
                    if frames[i][j] == previous:
                        continue
                    previous = frames[i][j]
                    put(i)
                    for axis in ("X", "Y", "Z"):
                        vec.inputs[axis].keyframe_insert("default_value", frame=fr)
                    w.outputs[0].keyframe_insert("default_value", frame=fr)
            else:
                put(self.frame or 0)
            self.made[k] = (vec.outputs[0], w.outputs[0])
        return self.made[k]


def vmath(nodes, links, op, a, b=None, scale=None):
    m = nodes.new("ShaderNodeVectorMath")
    m.operation = op
    for i, x in enumerate((a, b)):
        if x is None:
            continue
        if isinstance(x, (tuple, list)):
            m.inputs[i].default_value = x
        else:
            links.new(x, m.inputs[i])
    if scale is not None:
        if isinstance(scale, (int, float)):
            m.inputs["Scale"].default_value = scale
        else:
            links.new(scale, m.inputs["Scale"])
    return m.outputs["Value"] if op in ("DOT_PRODUCT", "LENGTH", "DISTANCE") else m.outputs["Vector"]


def lighting_space(nodes, links, o, frame):
    """The vertex shader's c4-c6 rotation applied per pixel to the object-space position and
    normal (o2 and o1 of the original), keyed per frame for a fixed mesh, or from the object's
    world transform when WORLD_TO_LIGHTING is set."""
    if WORLD_TO_LIGHTING is not None:
        rows = [tuple(float(v) for v in row) for row in WORLD_TO_LIGHTING]
        coords = nodes.new("ShaderNodeTexCoord")
        geo = nodes.new("ShaderNodeNewGeometry")
        to_world = nodes.new("ShaderNodeVectorTransform")
        to_world.label = "object world 3 x 3 (vs c4-c6)"
        to_world.vector_type = "VECTOR"
        to_world.convert_from, to_world.convert_to = "OBJECT", "WORLD"
        links.new(coords.outputs["Object"], to_world.inputs["Vector"])

        def rotate_rows(v):
            comb = nodes.new("ShaderNodeCombineXYZ")
            for axis, row in zip(("X", "Y", "Z"), rows):
                links.new(vmath(nodes, links, "DOT_PRODUCT", v, row), comb.inputs[axis])
            return comb.outputs[0]

        return rotate_rows(to_world.outputs["Vector"]), vmath(nodes, links, "NORMALIZE", rotate_rows(geo.outputs["Normal"]))
    rows = []
    for r in range(3):
        row = nodes.new("ShaderNodeCombineXYZ")
        row.label = f"vs c{4 + r}"
        values = [f[r] for f in o["vs_rotation"]]

        def put(i):
            for axis, value in zip(("X", "Y", "Z"), values[i][:3]):
                row.inputs[axis].default_value = value

        if frame is None and len({tuple(v) for v in values}) > 1:
            previous = None
            for i, fr in enumerate(o["frames"]):
                if values[i] == previous:
                    continue
                previous = values[i]
                put(i)
                for axis in ("X", "Y", "Z"):
                    row.inputs[axis].keyframe_insert("default_value", frame=fr)
        else:
            put(frame or 0)
        rows.append(row.outputs[0])
    coords = nodes.new("ShaderNodeTexCoord")
    geo = nodes.new("ShaderNodeNewGeometry")
    to_object = nodes.new("ShaderNodeVectorTransform")
    to_object.vector_type = "NORMAL"
    to_object.convert_from, to_object.convert_to = "WORLD", "OBJECT"
    links.new(geo.outputs["Normal"], to_object.inputs["Vector"])
    # Blender's object space is the original's, with z negated when the mesh was mirrored.
    mirror = (1.0, 1.0, -1.0) if OBJECT_MIRRORED else (1.0, 1.0, 1.0)

    def rotate(v):
        v = vmath(nodes, links, "MULTIPLY", v, mirror)
        comb = nodes.new("ShaderNodeCombineXYZ")
        for axis, row in zip(("X", "Y", "Z"), rows):
            links.new(vmath(nodes, links, "DOT_PRODUCT", v, row), comb.inputs[axis])
        return comb.outputs[0]

    position = rotate(coords.outputs["Object"])
    normal = vmath(nodes, links, "NORMALIZE", rotate(to_object.outputs["Vector"]))
    return position, normal


def lit_orb(nodes, links, o, frame, images):
    """Pixel shader 6B9D3365D41FEF81: tex0(o0) * (c1 + 5 spot lights + 5 directional lights),
    alpha c2.w * sat((c255.y - c33.y + o3.z * c255.x) / (c33.x - c33.y))."""
    c = Constants(nodes, o, frame)
    position, normal = lighting_space(nodes, links, o, frame)
    total = c[1][0]
    # Spot lights: (position, direction, (cos offset, scale), color).
    for pos, direction, cone, color in ((5, 4, 6, 3), (9, 8, 10, 7), (13, 12, 14, 11), (17, 16, 18, 15), (21, 20, 22, 19)):
        to_light = vmath(nodes, links, "NORMALIZE", vmath(nodes, links, "SUBTRACT", c[pos][0], position))
        facing = vmath(nodes, links, "DOT_PRODUCT", to_light, vmath(nodes, links, "SCALE", c[direction][0], scale=-1.0))
        sep = nodes.new("ShaderNodeSeparateXYZ")
        links.new(c[cone][0], sep.inputs[0])
        spot = math(nodes, links, "SUBTRACT", facing, sep.outputs["X"])
        spot = math(nodes, links, "MULTIPLY", spot, sep.outputs["Y"])
        spot = clamp01(nodes, links, spot)
        diffuse = clamp01(nodes, links, vmath(nodes, links, "DOT_PRODUCT", to_light, normal))
        amount = math(nodes, links, "MULTIPLY", spot, diffuse)
        total = vmath(nodes, links, "ADD", total, vmath(nodes, links, "SCALE", c[color][0], scale=amount))
    for direction, color in ((24, 23), (26, 25), (28, 27), (30, 29), (32, 31)):
        amount = clamp01(nodes, links, vmath(nodes, links, "DOT_PRODUCT", normal,
                                             vmath(nodes, links, "SCALE", c[direction][0], scale=-1.0)))
        total = vmath(nodes, links, "ADD", total, vmath(nodes, links, "SCALE", c[color][0], scale=amount))
    color = total
    if images and images[0]:
        uv, _ = uv_from(nodes, links, "o0")
        tex = image_node(nodes, images[0], uv, links)
        color = vmath(nodes, links, "MULTIPLY", tex.outputs["Color"], total)
    color = clamp_vector(nodes, links, color)
    # Alpha: the height fade on the object-space z (o3.z).
    coords = nodes.new("ShaderNodeTexCoord")
    z = nodes.new("ShaderNodeSeparateXYZ")
    links.new(coords.outputs["Object"], z.inputs[0])
    obj_z = math(nodes, links, "MULTIPLY", z.outputs["Z"], -1.0 if OBJECT_MIRRORED else 1.0)
    c255 = nodes.new("ShaderNodeSeparateXYZ"); links.new(c[255][0], c255.inputs[0])
    c33 = nodes.new("ShaderNodeSeparateXYZ"); links.new(c[33][0], c33.inputs[0])
    num = math(nodes, links, "ADD", math(nodes, links, "SUBTRACT", c255.outputs["Y"], c33.outputs["Y"]),
               math(nodes, links, "MULTIPLY", obj_z, c255.outputs["X"]))
    den = math(nodes, links, "SUBTRACT", c33.outputs["X"], c33.outputs["Y"])
    alpha = math(nodes, links, "MULTIPLY", clamp01(nodes, links, math(nodes, links, "DIVIDE", num, den)), c[2][1])
    return gamma_to_linear(nodes, links, color), alpha


def logo_x(nodes, links, o, frame, images):
    """Pixel shader 3A9B99300CB864A9: two scrolling textures summed and scaled by c254.w, a
    saturation change by c0.x around their sum weighted by c253.y, then a blend toward c255
    by c0.x * c253.w * (c255.w - sat(c253.z + g * c253.x)); alpha c0.w."""
    c = Constants(nodes, o, frame)
    attr = nodes.new("ShaderNodeAttribute"); attr.attribute_name = "o0"
    uvs = nodes.new("ShaderNodeSeparateXYZ"); links.new(attr.outputs["Vector"], uvs.inputs[0])
    u, v = uvs.outputs["X"], uvs.outputs["Y"]
    k254 = nodes.new("ShaderNodeSeparateXYZ"); links.new(c[254][0], k254.inputs[0])
    k253 = nodes.new("ShaderNodeSeparateXYZ"); links.new(c[253][0], k253.inputs[0])
    k1 = nodes.new("ShaderNodeSeparateXYZ"); links.new(c[1][0], k1.inputs[0])
    k0 = nodes.new("ShaderNodeSeparateXYZ"); links.new(c[0][0], k0.inputs[0])
    vv = math(nodes, links, "MULTIPLY", v, k254.outputs["Y"])

    def sample(path, uu):
        comb = nodes.new("ShaderNodeCombineXYZ")
        links.new(uu, comb.inputs["X"])
        links.new(math(nodes, links, "SUBTRACT", 1.0, vv), comb.inputs["Y"])
        return image_node(nodes, path, comb.outputs[0], links).outputs["Color"]

    if not images or len(images) < 2 or not images[0] or not images[1]:
        return None, None
    t0 = sample(images[0], math(nodes, links, "MULTIPLY_ADD", u, c[254][1], k1.outputs["X"]))
    t1 = sample(images[1], math(nodes, links, "MULTIPLY_ADD", u, k254.outputs["Z"], k1.outputs["Y"]))
    t = vmath(nodes, links, "SCALE", vmath(nodes, links, "ADD", t0, t1), scale=c[254][1])
    tsep = nodes.new("ShaderNodeSeparateXYZ"); links.new(t, tsep.inputs[0])
    total = math(nodes, links, "ADD", math(nodes, links, "ADD", tsep.outputs["X"], tsep.outputs["Y"]), tsep.outputs["Z"])
    lum = math(nodes, links, "MULTIPLY", total, k253.outputs["Y"])
    sat = math(nodes, links, "ADD", c[255][1], k0.outputs["X"])
    lum3 = nodes.new("ShaderNodeCombineXYZ")
    for axis in ("X", "Y", "Z"):
        links.new(lum, lum3.inputs[axis])
    color = vmath(nodes, links, "ADD", vmath(nodes, links, "SCALE",
                  vmath(nodes, links, "SUBTRACT", t, lum3.outputs[0]), scale=sat), lum3.outputs[0])
    glint = clamp01(nodes, links, math(nodes, links, "MULTIPLY_ADD", tsep.outputs["Y"], k253.outputs["X"], k253.outputs["Z"]))
    toward = math(nodes, links, "MULTIPLY", math(nodes, links, "MULTIPLY", k0.outputs["X"], c[253][1]),
                  math(nodes, links, "SUBTRACT", c[255][1], glint))
    mix = nodes.new("ShaderNodeMix"); mix.data_type = "VECTOR"
    links.new(toward, mix.inputs["Factor"])
    links.new(color, mix.inputs[4]); links.new(c[255][0], mix.inputs[5])
    return gamma_to_linear(nodes, links, mix.outputs[1]), c[0][1]


def clamp01(nodes, links, socket):
    m = nodes.new("ShaderNodeClamp")
    links.new(socket, m.inputs["Value"])
    return m.outputs[0]


def clamp_vector(nodes, links, socket):
    lo = vmath(nodes, links, "MAXIMUM", socket, (0.0, 0.0, 0.0))
    return vmath(nodes, links, "MINIMUM", lo, (1.0, 1.0, 1.0))


def material(o, frame=None):
    """A material for the object's pixel shader. frame: index into the object's frames for a
    per-frame mesh (its own constants and textures); None for a fixed mesh, whose constant c0
    is keyed per frame."""
    i = 0 if frame is None else frame
    mat = bpy.data.materials.new(f"{o['name']}_{o['ps'][:8]}" + ("" if frame is None else f"_{o['frames'][frame]:05d}"))
    mat.use_nodes = True
    mat["pixel_shader"] = o["ps"]
    nodes, links = mat.node_tree.nodes, mat.node_tree.links
    bsdf = nodes["Principled BSDF"]
    out = nodes["Material Output"]
    ps = o["ps"]
    images = o["frame_images"][i] if o.get("frame_images") else [x["image"] for x in o["images"]]
    # Combine XYZ rather than an RGB node: RGB colours clamp at 0, and c0 can be negative
    # (the background's 98011D88 offset is -0.018 at the start).
    c0_node = nodes.new("ShaderNodeCombineXYZ")
    c0_node.label = "c0"
    alpha_node = nodes.new("ShaderNodeValue")
    alpha_node.label = "c0.w"

    def set_c0(k):
        c0 = o["ps_c0"][k]
        for axis in range(3):
            c0_node.inputs[axis].default_value = c0[axis]
        alpha_node.outputs[0].default_value = c0[3]

    set_c0(i)
    if frame is None and len({tuple(c) for c in o["ps_c0"]}) > 1:
        previous = None
        for k, fr in enumerate(o["frames"]):
            if o["ps_c0"][k] == previous:
                continue
            previous = o["ps_c0"][k]
            set_c0(k)
            for axis in range(3):
                c0_node.inputs[axis].keyframe_insert("default_value", frame=fr)
            alpha_node.outputs[0].keyframe_insert("default_value", frame=fr)
        constant_keys(mat.node_tree)
    color, alpha = None, None
    if ps == "A4A965C189287B99":  # oC0 = o0
        attr = nodes.new("ShaderNodeAttribute"); attr.attribute_name = "o0"
        color, alpha = gamma_to_linear(nodes, links, attr.outputs["Color"]), attr.outputs["Alpha"]
    elif ps == "54AAA6882BF85C23":  # oC0 = c0
        color, alpha = gamma_to_linear(nodes, links, c0_node.outputs[0]), alpha_node.outputs[0]
    elif ps == "91DC8C768B3C03A0" and images and images[0]:  # oC0 = tex0(o0.xy) * c0
        uv, _ = uv_from(nodes, links, "o0")
        tex = image_node(nodes, images[0], uv, links)
        mix = nodes.new("ShaderNodeMix"); mix.data_type = "RGBA"; mix.blend_type = "MULTIPLY"
        mix.inputs["Factor"].default_value = 1.0
        links.new(tex.outputs["Color"], mix.inputs["A"]); links.new(c0_node.outputs[0], mix.inputs["B"])
        color = gamma_to_linear(nodes, links, mix.outputs["Result"])
        alpha = math(nodes, links, "MULTIPLY", tex.outputs["Alpha"], alpha_node.outputs[0])
    elif ps == "B417DCF563A47E0A" and images and images[0]:  # oC0 = (0, 0, 0, tex0(o0.xy/o0.w).x * o1.x)
        uv, _ = uv_from(nodes, links, "o0", projective=True)
        tex = image_node(nodes, images[0], uv, links)
        sep = nodes.new("ShaderNodeSeparateColor")
        links.new(tex.outputs["Color"], sep.inputs[0])
        o1 = nodes.new("ShaderNodeAttribute"); o1.attribute_name = "o1"
        o1x = nodes.new("ShaderNodeSeparateXYZ"); links.new(o1.outputs["Vector"], o1x.inputs[0])
        black = nodes.new("ShaderNodeRGB"); black.outputs[0].default_value = (0, 0, 0, 1)
        color = black.outputs[0]
        alpha = math(nodes, links, "MULTIPLY", sep.outputs["Red"], o1x.outputs["X"])
    elif ps == "27CAA1716EE7635E":  # background: c0.x + c255.x + (c255.y - c255.x)(c255.z - c255.w(|x|^3 + y^2))
        c255 = o["ps_constants"][255]
        attr = nodes.new("ShaderNodeAttribute"); attr.attribute_name = "o0"
        sep = nodes.new("ShaderNodeSeparateXYZ"); links.new(attr.outputs["Vector"], sep.inputs[0])
        ax = math(nodes, links, "ABSOLUTE", sep.outputs["X"])
        x3 = math(nodes, links, "POWER", ax, 3.0)
        y2 = math(nodes, links, "POWER", sep.outputs["Y"], 2.0)
        r = math(nodes, links, "ADD", x3, y2)
        t = math(nodes, links, "MULTIPLY_ADD", r, -c255[3], c255[2])
        c0x = nodes.new("ShaderNodeSeparateXYZ"); links.new(c0_node.outputs[0], c0x.inputs[0])
        base = math(nodes, links, "ADD", c0x.outputs["X"], c255[0])
        span = math(nodes, links, "SUBTRACT", c255[1], c255[0])
        g = math(nodes, links, "MULTIPLY_ADD", span, t, base)
        rgb = nodes.new("ShaderNodeCombineColor")
        for ch in ("Red", "Green", "Blue"):
            links.new(g, rgb.inputs[ch])
        color = gamma_to_linear(nodes, links, rgb.outputs[0])
        alpha = 1.0
    elif ps == "6B9D3365D41FEF81":
        color, alpha = lit_orb(nodes, links, o, frame, images)
    elif ps == "3A9B99300CB864A9":
        color, alpha = logo_x(nodes, links, o, frame, images)
    if color is None:
        # Pixel shaders not rebuilt: their texture as base color, lit by Blender.
        if images and images[0]:
            uv, _ = uv_from(nodes, links, "o0")
            tex = image_node(nodes, images[0], uv, links)
            links.new(gamma_to_linear(nodes, links, tex.outputs["Color"]), bsdf.inputs["Base Color"])
        return mat
    nodes.remove(bsdf)
    emit = nodes.new("ShaderNodeEmission")
    links.new(color, emit.inputs["Color"])
    # PA_SU_SC_MODE_CNTL bit 1: the original culls back faces. It matters for the see-through
    # ribbons (vertex colour), whose generated tubes face outward; only in the main render
    # (view layer "post_pass" 0), as their shadow-pass draw does not cull.
    if ps in VERTEX_COLOR_PS and o["state"].get("PA_SU_SC_MODE_CNTL", 0) & 2 and not isinstance(alpha, float):
        geo = nodes.new("ShaderNodeNewGeometry")
        post = nodes.new("ShaderNodeAttribute"); post.attribute_type = "VIEW_LAYER"; post.attribute_name = "post_pass"
        main_pass = math(nodes, links, "LESS_THAN", post.outputs["Fac"], 0.5)
        culled = math(nodes, links, "MULTIPLY", geo.outputs["Backfacing"], main_pass)
        alpha = math(nodes, links, "MULTIPLY", alpha, math(nodes, links, "SUBTRACT", 1.0, culled))
    blends = o.get("blend") or [o["state"]["RB_BLENDCONTROL0"]]
    # A per-frame mesh blends as on its frame; a fixed one as on most of its frames.
    b = blends[i] if frame is not None else max(set(blends), key=blends.count)
    mode = blend_mode({"RB_BLENDCONTROL0": b})
    if mode == "add":
        add = nodes.new("ShaderNodeAddShader")
        clear = nodes.new("ShaderNodeBsdfTransparent")
        strength = alpha if not isinstance(alpha, float) else None
        if strength is not None:
            links.new(strength, emit.inputs["Strength"])
        links.new(emit.outputs[0], add.inputs[0]); links.new(clear.outputs[0], add.inputs[1])
        links.new(add.outputs[0], out.inputs["Surface"])
        mat.blend_method = "BLEND"
    elif mode == "alpha" and not isinstance(alpha, float):
        mix = nodes.new("ShaderNodeMixShader")
        clear = nodes.new("ShaderNodeBsdfTransparent")
        links.new(alpha, mix.inputs["Fac"])
        links.new(clear.outputs[0], mix.inputs[1]); links.new(emit.outputs[0], mix.inputs[2])
        links.new(mix.outputs[0], out.inputs["Surface"])
        mat.blend_method = "BLEND"
    else:
        links.new(emit.outputs[0], out.inputs["Surface"])
    return mat


def build_mesh(name, position, triangles, interpolators, flip):
    mesh = bpy.data.meshes.new(name)
    mesh.from_pydata(position.tolist(), [], triangles.astype(np.int64).tolist())
    if flip:
        mesh.flip_normals()
    for slot in range(interpolators.shape[1]):
        if not np.any(interpolators[:, slot]):
            continue
        attr = mesh.attributes.new(f"o{slot}", "FLOAT_COLOR", "POINT")
        attr.data.foreach_set("color", interpolators[:, slot].astype(np.float32).ravel())
    if np.any(interpolators[:, 0]):
        uv = mesh.uv_layers.new(name="o0")
        loops = np.zeros(len(mesh.loops), dtype=np.int64)
        mesh.loops.foreach_get("vertex_index", loops)
        uvs = interpolators[loops, 0, :2].astype(np.float32).copy()
        uvs[:, 1] = 1.0 - uvs[:, 1]  # D3D texture v runs down
        uv.data.foreach_set("uv", uvs.ravel())
    mesh.update()
    return mesh


def frame_switch_modifier(obj, collection, start):
    """Geometry Nodes: show the child of the collection for the current frame (children are
    named by frame, so sorted by frame and contiguous from start)."""
    ng = bpy.data.node_groups.new(f"{obj.name}_frame", "GeometryNodeTree")
    ng.interface.new_socket(name="Geometry", in_out="INPUT", socket_type="NodeSocketGeometry")
    ng.interface.new_socket(name="Geometry", in_out="OUTPUT", socket_type="NodeSocketGeometry")
    n = ng.nodes
    n.new("NodeGroupInput")
    gout = n.new("NodeGroupOutput")
    info = n.new("GeometryNodeCollectionInfo")
    info.transform_space = "ORIGINAL"
    info.inputs["Collection"].default_value = collection
    info.inputs["Separate Children"].default_value = True
    info.inputs["Reset Children"].default_value = True
    time = n.new("GeometryNodeInputSceneTime")
    sub = n.new("ShaderNodeMath")
    sub.operation = "SUBTRACT"
    sub.inputs[1].default_value = start
    index = n.new("GeometryNodeInputIndex")
    cmp = n.new("FunctionNodeCompare")
    cmp.data_type = "INT"
    cmp.operation = "NOT_EQUAL"
    delete = n.new("GeometryNodeDeleteGeometry")
    delete.domain = "INSTANCE"
    realize = n.new("GeometryNodeRealizeInstances")
    ng.links.new(time.outputs["Frame"], sub.inputs[0])
    ng.links.new(index.outputs["Index"], cmp.inputs[2])
    ng.links.new(sub.outputs[0], cmp.inputs[3])
    ng.links.new(info.outputs["Instances"], delete.inputs["Geometry"])
    ng.links.new(cmp.outputs["Result"], delete.inputs["Selection"])
    ng.links.new(delete.outputs["Geometry"], realize.inputs["Geometry"])
    ng.links.new(realize.outputs["Geometry"], gout.inputs["Geometry"])
    mod = obj.modifiers.new("Frame", "NODES")
    mod.node_group = ng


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


def per_frame_object(o, parent=None):
    """An object showing the per-frame meshes of o (view space) through a frame switch."""
    varies = (bool(o.get("frame_images")) or len({tuple(c) for c in o["ps_c0"]}) > 1
              or len(set(o.get("blend", []))) > 1)
    shared = None if varies else material(o, 0)
    col = bpy.data.collections.new(f"{o['name']} frames")
    frames_root().children.link(col)
    files = dict(zip(o["frames"], o["frame_meshes"]))
    start, end = o["frames"][0], o["frames"][-1]
    for fr in range(start, end + 1):
        if fr in files:
            m = np.load(scene_dir / files[fr])
            pos = m["position"] * np.array([1.0, 1.0, -1.0])
            mesh = build_mesh(f"{o['name']}_{fr:05d}", pos, m["triangles"], m["interpolators"], True)
        else:
            mesh = bpy.data.meshes.new(f"{o['name']}_{fr:05d}")  # not drawn on this frame
        k = o["frames"].index(fr) if fr in files else 0
        mesh.materials.append(shared or material(o, k))
        child = bpy.data.objects.new(f"{o['name']}_{fr:05d}", mesh)
        col.objects.link(child)
    obj = bpy.data.objects.new(o["name"], bpy.data.meshes.new(o["name"]))
    sc.collection.objects.link(obj)
    if parent is not None:
        obj.parent = parent
    frame_switch_modifier(obj, col, start)
    return obj


def frames_root():
    name = "Per-frame meshes (not rendered directly)"
    return bpy.data.collections.get(name) or bpy.data.collections.new(name)


def tag(obj, o):
    obj["vertex_shader"], obj["pixel_shader"] = o["vs"], o["ps"]
    obj["textures"] = json.dumps(o["images"])
    obj["state"] = json.dumps(o["state"])


def main():
    global out_path
    argv = sys.argv[sys.argv.index("--") + 1:]
    configure(argv[0])
    out_path = Path(argv[1])
    camera_from_projection()
    for o in scene["objects"]:
        if o["static"]:
            mat = material(o)
            m = np.load(scene_dir / o["mesh"])
            # Mirror the mesh into Blender's z and conjugate its transform (C N C): a proper
            # rotation and positive scale that Blender's location, rotation and scale can hold.
            mesh = build_mesh(o["name"], m["position"] * np.array([1.0, 1.0, -1.0]), m["triangles"],
                              m["interpolators"], True)
            mesh.materials.append(mat)
            obj = bpy.data.objects.new(o["name"], mesh)
            sc.collection.objects.link(obj)
            drawn = []
            for fr, n in zip(o["frames"], o["matrices"]):
                if n is None:
                    continue  # scaled to nothing on this frame
                drawn.append(fr)
                obj.matrix_world = D3D_TO_BLENDER @ Matrix(n) @ D3D_TO_BLENDER
                for prop in ("location", "rotation_euler", "scale"):
                    obj.keyframe_insert(prop, frame=fr)
        else:
            obj = per_frame_object(o)
            drawn = o["frames"]
        tag(obj, o)
        set_visibility(obj, drawn)
        constant_keys(obj)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    bpy.ops.wm.save_as_mainfile(filepath=str(out_path), compress=True)
    print(f"SCENE_BUILD objects={len(scene['objects'])} frames={first}..{last} saved={out_path}")


if __name__ == "__main__":
    main()
