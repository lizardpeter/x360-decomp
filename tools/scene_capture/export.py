#!/usr/bin/env python3
"""Turn an SDK draw capture into a scene description that tools/scene_capture/blender_build.py
builds in Blender.

The main pass is every draw that writes color through a perspective projection. For each:
- the vertex shader's own fetches are read from the disassembly, and the captured vertex buffer
  is decoded for the vertices the draw used, giving object-space positions, normals and UVs;
- its object-to-clip matrix M is the vertex shader's first four float constants (c0-c3, the
  rows the shaders dp4 the position with). The capture's CPU run of the shader checks it: if
  M times the fetched position reproduces the shader's exported position, the draw is rigid;
- M splits into the camera projection P and an object-to-view transform N (M = P N), with P a
  perspective matrix and N a similarity, which fixes P's terms exactly.
Rigid draws of the same mesh across frames become one object with an object-to-view matrix per
frame; a draw whose shader output does not match is exported as view-space positions per frame
(a point cache). View space is D3D's (x right, y up, z forward); blender_build.py turns it into a
Blender camera at the origin looking down -Z.
Output (under --out): scene.json, meshes/*.npz, caches/*.npy. Original artwork: not committed.
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import decode  # noqa: E402

FMT = {"FMT_32_FLOAT": 1, "FMT_32_32_FLOAT": 2, "FMT_32_32_32_FLOAT": 3,
       "FMT_32_32_32_32_FLOAT": 4}
VFETCH = re.compile(r"vfetch_(full|mini)\s+r(\d+)\.?(\S*?),\s*(?:r\d+\.\w,\s*vf(\d+),\s*)?(?:Offset=(\d+),\s*)?"
                    r"DataFormat=(\w+)(?:.*?Stride=(\d+))?")
SQ_VS_CONST = 0x2307
CONST0 = 0x4000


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


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("capture", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    cap, out = a.capture, a.out
    (out / "meshes").mkdir(parents=True, exist_ok=True)
    (out / "caches").mkdir(parents=True, exist_ok=True)
    verts = np.memmap(cap / "verts.bin", dtype="<f4", mode="r")
    idx = np.memmap(cap / "idx.bin", dtype="<u4", mode="r")
    vtx = np.memmap(cap / "vtx.bin", dtype="<u4", mode="r")
    disasm = {p.name.split("_")[1].split(".")[0]: p.read_text()
              for p in (cap / "shaders").glob("shader_*.ucode.vert")}
    objects = {}
    frames = defaultdict(list)
    projections = defaultdict(list)
    skipped = defaultdict(int)
    for rec, regs in decode.replay(cap):
        if rec["t"] != "draw":
            continue
        frame = rec["frame"]
        if not rec["interpreted"] or rec["prim"] not in (4, 5, 6, 0x0D):
            skipped["not_triangles"] += 1; continue
        if (regs[0x2104] & 0xF) == 0:  # RB_COLOR_MASK: depth only
            skipped["depth_only"] += 1; continue
        voff, vcount = rec["verts"]
        ex = np.asarray(verts[voff // 4: voff // 4 + vcount * 72]).reshape(vcount, 18, 4)
        clip = ex[:, 0].astype(np.float64)
        if np.allclose(clip[:, 3], clip[0, 3]) and abs(clip[0, 3] - 1) < 1e-6:
            skipped["screen_space"] += 1; continue
        ioff, icount = rec["idx"]
        tris = decode.triangles(rec["prim"], idx[ioff // 4: ioff // 4 + icount])
        toff, tcount = rec["vtx"]
        guest = np.asarray(vtx[toff // 4: toff // 4 + tcount])
        base = regs[SQ_VS_CONST] & 0x1FF
        c = regs[CONST0 + 4 * base: CONST0 + 4 * base + 16].view(np.float32).astype(np.float64).reshape(4, 4)
        attrs = {}
        f = fetches(disasm.get(rec["vs"], ""))
        vb = {v["slot"]: v for v in rec["vbufs"]}
        for reg, off, comps, slot, stride in f:
            v = vb.get(slot)
            if not v or not comps or not v["blob"]:
                continue
            d = dwords((cap / "blobs" / (v["blob"] + ".bin")).read_bytes(), v["endian"])
            sel = guest[:, None] * stride + off + np.arange(comps)[None, :]
            ok = sel.max() < len(d) if len(sel) else False
            if ok:
                attrs[reg] = d[sel].view(np.float32).astype(np.float64)
        pos = attrs.get(f[0][0]) if f else None
        rigid = False
        if pos is not None and pos.shape[1] >= 3:
            h = np.hstack([pos[:, :3], np.ones((len(pos), 1))])
            pred = h @ c.T
            scale = np.abs(clip).max() + 1e-9
            rigid = np.abs(pred - clip).max() / scale < 1e-4
        split = split_projection(c) if rigid else None
        if split:
            projections[frame].append(split[0])
        key = (rec["vs"], rec["ps"], tuple(sorted((v["address"], v["size"]) for v in rec["vbufs"])),
               int(guest.min()) if len(guest) else 0, int(guest.max()) if len(guest) else 0, len(tris))
        # A mesh drawn several times in a frame (instances) gets one object per occurrence.
        occurrence = sum(1 for e in frames[frame] if e["key"] == key)
        okey = key + (occurrence,)
        obj = objects.get(okey)
        if obj is None:
            name = f"obj{len(objects):03d}"
            obj = objects[okey] = {"name": name, "vs": rec["vs"], "ps": rec["ps"], "rigid": bool(split),
                                   "first_frame": frame, "frames": [], "matrices": [], "cache": [],
                                   "textures": rec["textures"], "state": {k: int(regs[v]) for k, v in decode.STATE_REGS.items()}}
            mesh = {"triangles": tris, "interpolators": ex[:, 1:17]}
            if split:
                mesh["position"] = pos[:, :3]
                for reg, arr in attrs.items():
                    mesh[f"attr_r{reg}"] = arr
            else:
                mesh["clip"] = clip
            np.savez_compressed(out / "meshes" / f"{name}.npz", **mesh)
        obj["frames"].append(frame)
        if obj["rigid"] and split:
            obj["matrices"].append(split[1].tolist())
        else:
            obj["rigid"] = False
            obj["cache"].append(clip)
        frames[frame].append({"key": key, "object": obj["name"]})
    # One projection per frame; frames without a rigid draw reuse the nearest one.
    cams = {}
    for fr, ps in projections.items():
        p = np.median(np.array(ps), axis=0)
        cams[fr] = p
    if not cams:
        sys.exit("no rigid perspective draw: cannot recover the projection")
    all_frames = sorted(frames)
    known = sorted(cams)
    camera = []
    for fr in all_frames:
        near = min(known, key=lambda k: abs(k - fr))
        camera.append({"frame": fr, "projection": cams[near].tolist()})
    # Deforming objects: clip-space positions to view space with that frame's projection.
    for obj in objects.values():
        if obj["rigid"]:
            obj.pop("cache")
            continue
        views = []
        for fr, clip in zip(obj["frames"], obj["cache"]):
            p = np.array(next(c["projection"] for c in camera if c["frame"] == fr))
            views.append((np.linalg.inv(p) @ clip.T).T)
        views = np.array([v[:, :3] / v[:, 3:4] for v in views], dtype=np.float32)
        np.save(out / "caches" / f"{obj['name']}.npy", views)
        obj["cache"] = f"caches/{obj['name']}.npy"
        obj.pop("matrices")
    scene = {"frames": all_frames, "fps": 60, "camera": camera,
             "objects": list(objects.values()), "skipped": dict(skipped)}
    (out / "scene.json").write_text(json.dumps(scene))
    print(json.dumps({"frames": len(all_frames), "objects": len(objects),
                      "rigid": sum(o["rigid"] for o in objects.values()), "skipped": skipped,
                      "projection_first": camera[0]["projection"]}, indent=1))


if __name__ == "__main__":
    main()
