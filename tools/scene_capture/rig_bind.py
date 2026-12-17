#!/usr/bin/env python3
"""Binds the captured fixed meshes to the decoded boot animation rig (bootanim_rig.py).

The original draws a mesh with S W_node V: a fixed shape matrix S, the node's world matrix and
the view, which is the inverse of transform node 6 with its z row negated (98012338). For each
fixed mesh this finds the node and S that reproduce its captured object-to-view matrices. The
captured frames' animation times jitter by up to a frame around frame / 30 (the stepped capture
clock sometimes delivers one vblank per presented frame instead of two), so each frame's time is
fitted on a 1/60 s grid before comparing.

Usage: rig_bind.py <rig.json> <export dir> --out bind.json
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bootanim_rig as R  # noqa: E402

CAMERA_NODE = 6
FPS = 30.0


class Rig:
    def __init__(self, rig):
        self.rig, self.cache = rig, {}

    def world(self, n, t):
        k = (n, round(t, 6))
        if k not in self.cache:
            self.cache[k] = R.world_matrix(self.rig, n, t)
        return self.cache[k]

    def view(self, t):
        c = self.world(CAMERA_NODE, t).copy()
        c[2, :] *= -1
        return np.linalg.inv(c)


def times(frame):
    return [(frame + d) / FPS for d in (0.0, -0.5, -1.0, 0.5)]


def bind(rig, frames):
    """frames: [(frame, N)] with N the captured object-to-view matrix (column vectors)."""
    best = None
    # The reference frame: the largest drawn size (a mesh scaled to almost nothing on its last
    # frames would give a degenerate shape matrix).
    ref_frame, ref_n = max(frames, key=lambda fn: abs(np.linalg.det(fn[1][:3, :3])))
    for node in range(len(rig.rig["transforms"])):
        try:
            ref = [ref_n.T @ np.linalg.inv(rig.world(node, t) @ rig.view(t)) for t in times(ref_frame)]
        except np.linalg.LinAlgError:
            continue
        for s in ref:
            worst, fitted = 0.0, []
            for f, n in frames[:: max(1, len(frames) // 12)]:
                errs = []
                for t in times(f):
                    try:
                        errs.append((np.abs(s @ rig.world(node, t) @ rig.view(t) - n.T).max(), t))
                    except np.linalg.LinAlgError:
                        pass
                e, t = min(errs) if errs else (np.inf, None)
                worst = max(worst, e)
                fitted.append((f, t))
            if best is None or worst < best[0]:
                best = (worst, node, s, fitted)
    return best


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("rig", type=Path)
    ap.add_argument("export", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    rig = Rig(json.loads(a.rig.read_text()))
    scene = json.loads((a.export / "scene.json").read_text())
    out = {}
    for o in scene["objects"]:
        if not o["static"]:
            continue
        frames = [(f, np.array(m)) for f, m in zip(o["frames"], o["matrices"]) if m]
        if len(frames) < 2:
            continue
        err, node, s, fitted = bind(rig, frames)
        out[o["name"]] = {"node": node, "shape": s.tolist(), "max_error": err, "frames": [o["frames"][0], o["frames"][-1]]}
        print(f"{o['name']} node {node} error {err:.1e}", flush=True)
    a.out.write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
