#!/usr/bin/env python3
"""Decode an SDK draw capture (X360_DRAW_CAPTURE_DIR) into per-draw triangle meshes.

Reads draws.jsonl, regs.bin, verts.bin and idx.bin as the SDK's gpu/xenos/draw_capture.cpp
writes them. For every captured draw it rebuilds the triangle list from the primitive type and
the vertex shader's exported clip-space positions and interpolators, and records the render
state the draw used. Output (under --out):
  draws.json   per draw: frame, primitive, shaders, triangle count, clip-space bounds, the
               registers that decide where and how it is drawn, and its mesh file;
  meshes/      one .npz per draw: positions (clip xyzw), interpolators, triangles;
  summary      shaders, passes and render targets used, for planning the scene export.
The capture holds original artwork, so neither it nor this output is committed.
"""
import argparse
import json
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

EXPORT_SLOTS = 18
PRIM = {1: "point_list", 2: "line_list", 3: "line_strip", 4: "triangle_list", 5: "triangle_fan",
        6: "triangle_strip", 8: "rectangle_list", 0x0D: "quad_list", 0x0E: "quad_strip",
        0x0F: "polygon"}
# Register indices (rex/xenos/register_table.inc) kept per draw.
STATE_REGS = {
    "RB_SURFACE_INFO": 0x2000, "RB_COLOR_INFO": 0x2001, "RB_DEPTH_INFO": 0x2002,
    "RB_COLOR1_INFO": 0x2003, "RB_COLOR2_INFO": 0x2004, "RB_COLOR3_INFO": 0x2005,
    "RB_DEPTHCONTROL": 0x2200, "RB_BLENDCONTROL0": 0x2201, "RB_COLORCONTROL": 0x2202,
    "RB_MODECONTROL": 0x2208, "RB_COLOR_MASK": 0x2104, "PA_SU_SC_MODE_CNTL": 0x2205,
    "PA_CL_VTE_CNTL": 0x2206, "PA_CL_VPORT_XSCALE": 0x210F, "PA_CL_VPORT_XOFFSET": 0x2110,
    "PA_CL_VPORT_YSCALE": 0x2111, "PA_CL_VPORT_YOFFSET": 0x2112, "PA_CL_VPORT_ZSCALE": 0x2113,
    "PA_CL_VPORT_ZOFFSET": 0x2114, "RB_BLEND_RED": 0x2105, "RB_BLEND_GREEN": 0x2106,
    "RB_BLEND_BLUE": 0x2107, "RB_BLEND_ALPHA": 0x2108,
}


def triangles(prim, idx):
    """Triangle list (n, 3) of local vertex indices; strips restart at UINT32_MAX."""
    tris = []
    runs, run = [], []
    for i in idx:
        if i == 0xFFFFFFFF:
            runs.append(run); run = []
        else:
            run.append(int(i))
    runs.append(run)
    for r in runs:
        if prim == 4:
            tris += [r[i:i + 3] for i in range(0, len(r) - 2, 3)]
        elif prim == 6:
            for i in range(len(r) - 2):
                a, b, c = r[i], r[i + 1], r[i + 2]
                tris.append([a, b, c] if i % 2 == 0 else [b, a, c])
        elif prim == 5:
            tris += [[r[0], r[i], r[i + 1]] for i in range(1, len(r) - 1)]
        elif prim == 0x0D:
            for i in range(0, len(r) - 3, 4):
                a, b, c, d = r[i:i + 4]
                tris += [[a, b, c], [a, c, d]]
        elif prim == 8:
            # Three corners per rectangle; the fourth is implied (v1 + v2 - v0 in screen space).
            tris += [r[i:i + 3] for i in range(0, len(r) - 2, 3)]
    return np.array([t for t in tris if len(t) == 3 and len(set(t)) == 3], dtype=np.uint32).reshape(-1, 3)


def records(cap):
    """The capture's records: header first, then draws, copies and frames of presented frames."""
    lines = []
    raw = (cap / "draws.jsonl").read_text().splitlines()
    for n, l in enumerate(raw):
        try:
            lines.append(json.loads(l))
        except json.JSONDecodeError:
            # A capture cut off mid-write ends in a partial line; anything else is corrupt.
            if n != len(raw) - 1:
                raise
    # Draws of a frame that never presented are incomplete: keep presented frames only.
    presented = {r["frame"] for r in lines if r.get("t") == "frame"}
    return [r for r in lines if r["t"] == "capture" or r.get("frame") in presented]


def replay(cap):
    """Yields (record, register file) for each record after the header; the register file is the
    full guest register state at that draw, updated in place, so copy what must outlive a step."""
    lines = records(cap)
    header = lines[0]
    assert header["t"] == "capture" and header["export_slots"] == EXPORT_SLOTS, header
    regs_raw = np.fromfile(cap / "regs.bin", dtype="<u4")
    regfile = np.zeros(0x5003, dtype=np.uint32)
    for rec in lines[1:]:
        if rec["t"] == "draw":
            off, n = rec["regs"]
            pairs = regs_raw[off // 4: off // 4 + n * 2].reshape(-1, 2)
            regfile[pairs[:, 0]] = pairs[:, 1]
        yield rec, regfile


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("capture", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--receipt", type=Path)
    a = p.parse_args()
    cap = a.capture
    verts = np.memmap(cap / "verts.bin", dtype="<f4", mode="r")
    idx = np.memmap(cap / "idx.bin", dtype="<u4", mode="r")
    out = a.out
    (out / "meshes").mkdir(parents=True, exist_ok=True)
    draws, frames, copies = [], [], Counter()
    shader_use = Counter()
    targets = Counter()
    uninterpreted = 0
    for rec, regfile in replay(cap):
        if rec["t"] == "frame":
            frames.append(rec); continue
        if rec["t"] == "copy":
            copies[rec["frame"]] += 1; continue
        state = {k: int(regfile[v]) for k, v in STATE_REGS.items()}
        shader_use[(rec["vs"], rec["ps"])] += 1
        targets[(state["RB_SURFACE_INFO"], state["RB_COLOR_INFO"], state["RB_DEPTH_INFO"])] += 1
        entry = {k: rec[k] for k in ("frame", "draw", "seq", "prim", "index_count", "vs", "ps",
                                     "exports", "textures", "vbufs")}
        entry["prim_name"] = PRIM.get(rec["prim"], hex(rec["prim"]))
        entry["state"] = state
        if not rec["interpreted"]:
            uninterpreted += 1
            entry["mesh"] = None
            draws.append(entry); continue
        voff, vcount = rec["verts"]
        v = np.asarray(verts[voff // 4: voff // 4 + vcount * EXPORT_SLOTS * 4]).reshape(vcount, EXPORT_SLOTS, 4)
        ioff, icount = rec["idx"]
        tri = triangles(rec["prim"], idx[ioff // 4: ioff // 4 + icount])
        name = f"f{rec['frame']:05d}_d{rec['draw']:04d}.npz"
        used = [s for s in range(EXPORT_SLOTS) if rec["exports"] & (1 << s)]
        np.savez_compressed(out / "meshes" / name, position=v[:, 0], interpolators=v[:, 1:17],
                            misc=v[:, 17], triangles=tri, exports=np.array(used))
        pos = v[:, 0]
        w = pos[:, 3]
        ok = np.abs(w) > 1e-8
        ndc = pos[ok, :3] / w[ok, None] if ok.any() else np.zeros((0, 3))
        entry.update(mesh=f"meshes/{name}", vertices=int(vcount), triangles=int(len(tri)),
                     w_range=[float(w.min()), float(w.max())] if vcount else None,
                     ndc_min=ndc.min(0).tolist() if len(ndc) else None,
                     ndc_max=ndc.max(0).tolist() if len(ndc) else None)
        draws.append(entry)
    (out / "draws.json").write_text(json.dumps(draws))
    per_frame = Counter(d["frame"] for d in draws)
    summary = {
        "frames": len(frames), "draws": len(draws), "uninterpreted_draws": uninterpreted,
        "draws_per_frame": [min(per_frame.values(), default=0), max(per_frame.values(), default=0)],
        "copies_per_frame": [min(copies.values(), default=0), max(copies.values(), default=0)],
        "shader_pairs": [{"vs": vs, "ps": ps, "draws": n} for (vs, ps), n in shader_use.most_common()],
        "render_targets": [{"surface_info": f"{s:08X}", "color_info": f"{c:08X}", "depth_info": f"{d:08X}",
                            "draws": n} for (s, c, d), n in targets.most_common()],
        "prims": Counter(d["prim_name"] for d in draws),
        "frame_size": [frames[0]["width"], frames[0]["height"]] if frames else None,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    if a.receipt:
        a.receipt.parent.mkdir(parents=True, exist_ok=True)
        a.receipt.write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1)[:4000])


if __name__ == "__main__":
    main()
