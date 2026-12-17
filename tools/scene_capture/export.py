#!/usr/bin/env python3
"""Turn an SDK draw capture into a scene description that tools/scene_capture/blender_build.py
builds in Blender.

Which draws: the main pass only. The boot animation renders 1280x720 with predicated tiling, so
the main surface (the RB_SURFACE_INFO most perspective color draws use) is drawn once per screen
tile; only the first tile (PA_SC_WINDOW_OFFSET 0) is kept. Draws into other surfaces (shadow,
blur and glow passes) and depth-only draws are left out of the geometry and listed as passes.

Objects: a draw's identity is its shaders, its vertex buffer contents when those recur across
frames (fixed meshes) or else the buffer size (buffers rewritten every frame), and its ordinal
among the frame's draws with the same shaders and buffers. An identity whose vertex buffer contents and triangles
never change and whose draws are rigid becomes one object-space mesh with an object-to-view
matrix per frame; otherwise it becomes a mesh per frame in view space.

Rigid: the vertex shader's first four float constants (c0-c3, the rows it dp4s the position with)
times the fetched object-space position reproduce the shader's exported position (checked against
the capture's CPU run of the shader). M = P N then splits exactly into the projection P and an
object-to-view similarity N. Screen-space draws (w = 1) on the main surface, such as the
background, are placed at their depth in view space through P.

View space is D3D's (x right, y up, z forward); blender_build.py turns it into a Blender camera at
the origin looking down -Z. Output (under --out): scene.json, meshes/*.npz, frames/*.npz,
textures/*.png. Original artwork: not committed.
"""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import decode  # noqa: E402
import textures  # noqa: E402

FMT = {"FMT_32_FLOAT": 1, "FMT_32_32_FLOAT": 2, "FMT_32_32_32_FLOAT": 3,
       "FMT_32_32_32_32_FLOAT": 4}
VFETCH = re.compile(r"vfetch_(full|mini)\s+r(\d+)\.?(\S*?),\s*(?:r\d+\.\w,\s*vf(\d+),\s*)?(?:Offset=(\d+),\s*)?"
                    r"DataFormat=(\w+)(?:.*?Stride=(\d+))?")
SQ_VS_CONST, SQ_PS_CONST = 0x2307, 0x2308
CONST0 = 0x4000
RB_SURFACE_INFO, RB_COLOR_MASK, PA_SC_WINDOW_OFFSET = 0x2000, 0x2104, 0x2080


def fetches(disasm):
    """[(register, offset_dwords, components, fetch_slot, stride_dwords)] in shader order."""
    out, slot, stride = [], None, None
    for m in VFETCH.finditer(disasm):
        kind, reg, _swz, vf, off, fmt, st = m.groups()
        if kind == "full":
            slot, stride, off = 95 - int(vf), int(st), 0
        out.append((int(reg), int(off or 0), FMT.get(fmt), slot, stride))
    return out


def dwords(blob, endian):
    a = np.frombuffer(blob, dtype=np.uint32)
    if endian == 2:  # k8in32
        a = a.byteswap()
    elif endian == 1:  # k8in16
        a = ((a & 0x00FF00FF) << 8) | ((a >> 8) & 0x00FF00FF)
    elif endian == 3:  # k16in32
        a = (a << 16) | (a >> 16)
    return a.astype(np.uint32)


def split_projection(m):
    """M = P N with N a similarity (orthogonal rows of equal length) and P perspective, where
    P's last row is (0, 0, 1, 0). Returns (P, N) or None."""
    n2 = m[3]
    s2 = np.dot(n2[:3], n2[:3])
    if s2 < 1e-12:
        return None
    p = np.zeros((4, 4))
    rows = []
    for r in (0, 1):
        off = np.dot(m[r, :3], n2[:3]) / s2
        rest = m[r] - off * n2
        scale = np.linalg.norm(rest[:3]) / np.sqrt(s2)
        if scale < 1e-12:
            return None
        p[r, r], p[r, 2] = scale, off
        rows.append(rest / scale)
    k = np.dot(m[2, :3], n2[:3]) / s2
    p[2, 2], p[2, 3] = k, m[2, 3] - k * n2[3]
    p[3, 2] = 1.0
    n = np.vstack([rows[0], rows[1], n2, [0, 0, 0, 1]])
    return p, n


def float_consts(regs, which, count):
    base = regs[which] & 0x1FF
    return regs[CONST0 + 4 * base: CONST0 + 4 * (base + count)].view(np.float32).astype(np.float64).reshape(count, 4)


def main_surface(cap):
    """The RB_SURFACE_INFO most perspective color draws use."""
    votes = Counter()
    verts = np.memmap(cap / "verts.bin", dtype="<f4", mode="r")
    for rec, regs in decode.replay(cap):
        if rec["t"] != "draw" or not rec["interpreted"] or not rec["verts"][1]:
            continue
        if (regs[RB_COLOR_MASK] & 0xF) == 0:
            continue
        w = verts[rec["verts"][0] // 4 + 3]
        if abs(w - 1.0) > 1e-6:
            votes[int(regs[RB_SURFACE_INFO])] += 1
    return votes.most_common(1)[0][0]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("capture", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    cap, out = a.capture, a.out
    for d in ("meshes", "frames", "textures"):
        (out / d).mkdir(parents=True, exist_ok=True)
    verts = np.memmap(cap / "verts.bin", dtype="<f4", mode="r")
    idx = np.memmap(cap / "idx.bin", dtype="<u4", mode="r")
    vtx = np.memmap(cap / "vtx.bin", dtype="<u4", mode="r")
    disasm = {p.name.split("_")[1].split(".")[0]: p.read_text()
              for p in (cap / "shaders").glob("shader_*.ucode.vert")}
    surface = main_surface(cap)
    # Vertex buffers whose contents recur in several frames hold fixed meshes: they identify
    # their object. Buffers rewritten every frame (ribbons, the background) identify nothing.
    blob_frames = defaultdict(set)
    for rec in decode.records(cap)[1:]:
        if rec["t"] == "draw":
            for v in rec["vbufs"]:
                blob_frames[v["blob"]].add(rec["frame"])
    passes = Counter()
    skipped = Counter()
    draws = []  # main pass, first tile
    ordinal = Counter()
    frame_of_ordinal = None
    for rec, regs in decode.replay(cap):
        if rec["t"] != "draw":
            continue
        frame = rec["frame"]
        if frame != frame_of_ordinal:
            ordinal.clear(); frame_of_ordinal = frame
        surf = int(regs[RB_SURFACE_INFO])
        if surf != surface:
            passes[(f"{surf:08X}", rec["vs"], rec["ps"])] += 1; skipped["other_surface"] += 1; continue
        if int(regs[PA_SC_WINDOW_OFFSET]) != 0:
            skipped["later_tile"] += 1; continue
        if (regs[RB_COLOR_MASK] & 0xF) == 0:
            skipped["depth_only"] += 1; continue
        if not rec["interpreted"] or rec["prim"] not in (4, 5, 6, 0x0D) or not rec["verts"][1]:
            skipped["not_triangles"] += 1; continue
        voff, vcount = rec["verts"]
        ex = np.asarray(verts[voff // 4: voff // 4 + vcount * 72]).reshape(vcount, 18, 4).astype(np.float64)
        ioff, icount = rec["idx"]
        tris = decode.triangles(rec["prim"], idx[ioff // 4: ioff // 4 + icount])
        if not len(tris):
            skipped["no_triangles"] += 1; continue
        toff, tcount = rec["vtx"]
        guest = np.asarray(vtx[toff // 4: toff // 4 + tcount]).astype(np.int64)
        c = float_consts(regs, SQ_VS_CONST, 8)
        ps_c = float_consts(regs, SQ_PS_CONST, 256)
        attrs = {}
        f = fetches(disasm.get(rec["vs"], ""))
        vb = {v["slot"]: v for v in rec["vbufs"]}
        for reg, off, comps, slot, stride in f:
            v = vb.get(slot)
            if not v or not comps or not v["blob"]:
                continue
            d = dwords((cap / "blobs" / (v["blob"] + ".bin")).read_bytes(), v["endian"])
            sel = guest[:, None] * stride + off + np.arange(comps)[None, :]
            if len(sel) and sel.max() < len(d):
                attrs[reg] = d[sel].view(np.float32).astype(np.float64)
        clip = ex[:, 0]
        screen = bool(np.allclose(clip[:, 3], 1.0))
        pos = attrs.get(f[0][0]) if f else None
        split = None
        collapsed = False  # rigid, scaled to nothing: nothing to place on this frame
        if not screen and pos is not None and pos.shape[1] >= 3:
            pred = np.hstack([pos[:, :3], np.ones((len(pos), 1))]) @ c[:4].T
            if np.abs(pred - clip).max() / (np.abs(clip).max() + 1e-9) < 1e-4:
                split = split_projection(c[:4])
                collapsed = split is None and np.abs(c[:4, :3]).max() < 1e-9
        # Dynamic vertex buffers move between frames, so the buffer address is not identity.
        fixed = all(len(blob_frames[v["blob"]]) > 1 for v in rec["vbufs"])
        ident = (rec["vs"], rec["ps"], tuple(sorted(v["blob"] if fixed else v["size"] for v in rec["vbufs"])))
        ordinal[ident] += 1
        tri_hash = hashlib.sha1(tris.tobytes()).hexdigest()[:16]
        draws.append({"frame": frame, "ident": ident + (ordinal[ident],), "screen": screen,
                      "split": split, "collapsed": collapsed, "clip": clip, "ex": ex, "tris": tris, "pos": pos, "attrs": attrs,
                      "content": (tuple(v["blob"] for v in rec["vbufs"]), tri_hash),
                      "textures": rec["textures"], "ps_c": ps_c, "vs_c": c,
                      "state": {k: int(regs[v]) for k, v in decode.STATE_REGS.items()}})
    if not draws:
        sys.exit("no main-pass draws")
    # Projection per frame from its rigid draws; frames without one take the nearest.
    proj = defaultdict(list)
    for d in draws:
        if d["split"]:
            proj[d["frame"]].append(d["split"][0])
    if not proj:
        sys.exit("no rigid perspective draw: cannot recover the projection")
    cams = {fr: np.median(np.array(ps), axis=0) for fr, ps in proj.items()}
    all_frames = sorted({d["frame"] for d in draws})
    known = sorted(cams)
    camera = {fr: cams[min(known, key=lambda k: abs(k - fr))] for fr in all_frames}

    def view_space(d):
        p_inv = np.linalg.inv(camera[d["frame"]])
        clip = d["clip"].copy()
        if d["screen"]:
            clip[:, 2] = np.minimum(clip[:, 2], 0.99999)  # the far plane itself is clipped
        v = (p_inv @ clip.T).T
        return v[:, :3] / v[:, 3:4]

    def save_texture(t):
        """PNG of a captured texture level, decoded once per blob; None when not decodable."""
        blob = t.get("base")
        if not blob:
            return None
        if blob not in decoded:
            img = textures.decode((cap / "blobs" / f"{blob}.bin").read_bytes(), t["fetch"],
                                  t["width"], t["height"])
            decoded[blob] = None
            if img is not None:
                from PIL import Image
                Image.fromarray(img, "RGBA").save(out / "textures" / f"{blob}.png")
                decoded[blob] = f"textures/{blob}.png"
        return decoded[blob]

    by_ident = defaultdict(list)
    for d in draws:
        by_ident[d["ident"]].append(d)
    objects = []
    decoded = {}
    for n, (ident, ds) in enumerate(sorted(by_ident.items(), key=lambda kv: (kv[1][0]["frame"], kv[0]))):
        name = f"obj{n:03d}_{ident[0][:4]}_{ident[1][:4]}"
        first = ds[0]
        static = (any(d["split"] for d in ds) and all(d["split"] or d["collapsed"] for d in ds)
                  and len({d["content"] for d in ds}) == 1)
        images = [{"slot": t["slot"], "image": save_texture(t)} for t in first["textures"]]
        # Textures that change between frames (render targets such as the floor's shadow) are
        # kept per frame, as an image sequence.
        per_frame = [[save_texture(t) for t in d["textures"]] for d in ds]
        changing = len({tuple(f) for f in per_frame}) > 1
        obj = {"name": name, "vs": ident[0], "ps": ident[1], "frames": [d["frame"] for d in ds],
               "images": images, "state": first["state"], "screen": first["screen"],
               "ps_constants": first["ps_c"].tolist(), "static": bool(static),
               # c0 animates (fades); the rest of the constants are kept from the first frame.
               "ps_c0": [d["ps_c"][0].tolist() for d in ds],
               "blend": [d["state"]["RB_BLENDCONTROL0"] for d in ds],
               # Per frame, for pixel shaders rebuilt exactly: their constants c0-c33 and
               # c253-c255, and the vertex shader's c4-c6 (the rotation into lighting space).
               "ps_frames": [d["ps_c"][list(range(34)) + [253, 254, 255]].tolist() for d in ds],
               "vs_rotation": [d["vs_c"][4:7].tolist() for d in ds],
               "frame_images": per_frame if changing else None}
        if static:
            placed = next(d for d in ds if d["split"])
            mesh = {"position": placed["pos"][:, :3], "triangles": placed["tris"],
                    "interpolators": placed["ex"][:, 1:17]}
            for reg, arr in placed["attrs"].items():
                mesh[f"attr_r{reg}"] = arr
            np.savez_compressed(out / "meshes" / f"{name}.npz", **mesh)
            obj["mesh"] = f"meshes/{name}.npz"
            obj["matrices"] = [d["split"][1].tolist() if d["split"] else None for d in ds]
        else:
            files = []
            for d in ds:
                fn = f"frames/{name}_{d['frame']:05d}.npz"
                np.savez_compressed(out / fn, position=view_space(d), triangles=d["tris"],
                                    interpolators=d["ex"][:, 1:17])
                files.append(fn)
            obj["frame_meshes"] = files
        objects.append(obj)
    scene = {"frames": all_frames, "fps": 60,
             "camera": [{"frame": fr, "projection": camera[fr].tolist()} for fr in all_frames],
             "objects": objects, "main_surface": f"{surface:08X}", "skipped": dict(skipped),
             "other_passes": [{"surface": s, "vs": vs, "ps": ps, "draws": k} for (s, vs, ps), k in passes.most_common()]}
    (out / "scene.json").write_text(json.dumps(scene))
    print(json.dumps({"frames": len(all_frames), "objects": len(objects),
                      "static": sum(o["static"] for o in objects), "skipped": skipped,
                      "main_surface": scene["main_surface"],
                      "objects_by_shader": Counter(f"{o['vs'][:6]}/{o['ps'][:6]}" for o in objects)}, indent=1))


if __name__ == "__main__":
    main()
