# Boot animation scene capture

The original boot animation (bootanim.xex) draws its scene live on the GPU each frame. This
side project rebuilds that scene for Blender from what the original actually submits.

## Capture

Two SDK diagnostics (fork 24dc6e35cfbb), both off unless their environment variable is set:

- `X360_GUEST_CLOCK_STEP_US`: guest time advances by this step per presented frame instead of
  with host time. The animation discards update gaps over 100 ms, so on a software renderer
  (about 166 ms a frame on CI) it barely moves in real time; with a 16667 us step every frame is
  one 60 Hz frame of the original's own timeline.
- `X360_DRAW_CAPTURE_DIR` (with `X360_DRAW_CAPTURE_FRAMES=first:last` and
  `X360_DRAW_CAPTURE_EVERY`): records each draw's changed registers, the vertex shader's exports
  for every referenced vertex (run on the CPU with the SDK's shader interpreter, so procedural
  or skinned geometry comes out exactly as the GPU receives it), indices, vertex buffers,
  texture levels and shader microcode with disassembly. See src/gpu/xenos/draw_capture.h.

`tools/capture_bootanim_scene.sh` runs the isolated boot animation with both, plus reference
screenshots. The workflow `.github/workflows/bootanim-scene-capture.yml` builds, captures,
decodes and uploads the result as a short-lived artifact.

## Decode and export

`tools/scene_capture/decode.py` turns a capture into per-draw meshes (clip-space positions,
interpolators, triangles) and a summary of shaders, passes and render targets. Later stages
recover the camera projection, convert to view space and write Alembic and textures for Blender.

The capture and everything derived from it is Microsoft's artwork: it is never committed. It
goes to R2 beside the boot animation's source files. Only the tools, tests and docs are in git.

The first capture (run 49950867867) stopped after one frame: vblanks are generated from guest
time, so with the clock advancing only on swaps the guest waited forever for the vblank it
presents on. The stepped clock now advances once per vblank, and each vblank after the first
waits for the guest to present a frame.

## Blender

`tools/scene_capture/export.py` reads each main-pass draw's own vertex fetches from its shader
disassembly, decodes the captured vertex buffer for the vertices it used (`vtx.bin`), and checks
that the vertex shader's first four constants times the fetched position reproduce the CPU run's
exported position. Such rigid draws keep their object-space mesh; their matrix splits exactly into
the projection and an object-to-view similarity. Others are exported as view-space positions per
frame. `tools/scene_capture/blender_build.py` (run inside Blender) builds the camera from the
projection, keys each rigid object's transform per frame, drives deforming ones with a .pc2 Mesh
Cache, hides objects on frames they are not drawn, and keeps every exported interpolator as a
point attribute (o0 also as the UV map) for rebuilding materials.

## First results (run 49965177525)

The capture covers the whole animation: 235 presented frames, 22424 draws. The main 1280x720
surface (RB_SURFACE_INFO 14020500) is drawn with predicated tiling, three screen tiles a frame;
the export keeps the first tile. Other surfaces hold the shadow map, blur and glow passes.
The camera projection is the same on every frame (P00 1.9444, P11 3.4568, near 0.01).

Materials rebuilt from the pixel shaders: vertex color (ribbons, A4A965), constant color (the
letters, 54AAA6, c0 keyed for their fade), textured glints (91DC8C), the background vignette
(27CAA1: c0.x + c255.x + (c255.y - c255.x)(c255.z - c255.w(|x|^3 + y^2))), the orb and logo
shell (6B9D33: texture times ambient c1 plus five spot lights c3-c22 and five directional
lights c23-c32, alpha faded by object height) and the X (3A9B99: two scrolling textures with a
saturation change and a blend toward c255). Colors are gamma encoded in the original and are
converted to linear in Blender, whose view transform is set to Standard.

Still open: the floor's shadow is a render target (resolved on the GPU), so it needs
`--gpu.xenos.readback_resolve=full`, now set in the capture script; the glow passes on the other
surfaces are not rebuilt yet.

## The original rig (bootanim_rig.py)

bootanim.xex carries no model files, but its .data section holds the Maya scene the animation
was made from, quantized; 98016B48 rebuilds it at startup:

| Data | Count | Where | Notes |
|---|---|---|---|
| keys | 1422 | 98059288 frame bytes, 98059818-9805C498 u16 fields | time (1/30 s), value, in and out tangent (x, y) |
| curves | 666 | 9805CFB8 signed key counts | negative: weighted |
| channels A | 184 | 9805D258 flags, 9805D310/D5F0/D8D0 | xyz, each a constant or a curve |
| channels B | 462 | 9805DDA0 flags, 9805DF70/E310/E6B0 | NURBS control points |
| transforms | 60 | 9805DBB0, 8 bytes | sp, S, spt, rp, R, rpt, T (or 0x9E: motion path), parent |
| NURBS curves | 29 | 9805EED8, knots 9805EA50 | degree 3, non-rational |
| ribbons | 25 + 3 | 98061078, 98061338 | reference curves and NURBS |

Curve evaluation (98014F88) is Maya's animEngine (Hermite from handle slopes, weighted Bezier,
step and step-next keys, constant infinity). The transform (98015D58) is Maya's
`-sp S sp spt -rp R rp rpt T` with R = Rx Ry Rz (row vectors, radians), times the parent's.
Node 4 follows NURBS curve 25 (98015CD0). The camera is node 6, its z row negated into the
D3D view (98012338). A mesh is drawn with a fixed shape matrix S times its node's matrix
(980633F8 for the orb).

Checked against the capture: the camera recovered from the orb (node 51 with S) and from the
second orb shell (node 49) agree to 1e-7, and S W V reproduces the captured matrices to 1e-6
on frames whose capture time is exact. The capture's times sit up to one frame early on others
(the stepped clock sometimes gives a presented frame one vblank instead of two). The animation
runs 5.5 s at 30 keyframes a second.

`rig_bind.py` finds each captured fixed mesh's node and shape matrix (the X parts: node 9 with a
0.4366 scale; the letters: node 11; the orbs: nodes 51 and 49). `blender_rig.py` builds the
scene from the rig: 60 nodes as empties in Maya's pivot order with the original keys as Bezier
F-curves (handles chosen so Blender reproduces the Hermite segments exactly), the camera on
node 6, meshes on their nodes. The ribbons, background and floor still come from the capture
(view space, under the camera); the ribbons are the NURBS curves and channels B, which are next.

## Ribbons from the rig (bootanim_ribbons.py)

The ribbons are generated as the original does (980164B8, 9801B2F8, 98015AF8, 98013F60):
130 samples between the animated start and end along the ribbon's NURBS curve, each with the
curve's point, unit tangent, a normal (the curve's fixed up vector, or T x C'' normalised) and
B = N x T; six vertices at 60 degree steps, P - B cos(a) w0 + N sin(a) w1, w1 = 0.4 w0, with
w0 from a width profile curve built at runtime from the ribbon's entries (Maya linear and
spline tangents); colour from the ribbon's colour ramp, alpha 1 - its transparency ramp, both
with curve-animated entries. The three intro streaks use fixed colours, a shifted section and
fades, and are not drawn after 2 s. Checked against the capture: within 0.001 to 0.04 pixels
on screen at the capture's time (the capture reads vertex buffers as the GPU consumes them, so
a few draws show the next frame's ribbon). The 100-entry profile table is reused from its end
by the last ribbons (98012E14).

## Meshes from the xex (bootanim_meshes.py)

No mesh is loaded from a file; bootanim.xex builds them all at startup, and the port rebuilds
them from the same data (`bootanim_rig.py --meshes`). Each matches the captured vertex buffer
to float precision, with the same triangles in the same order:

| Mesh | Built by | Data | Captured as |
|---|---|---|---|
| orb, inner orb | 98019820 UV sphere, 92 slices x 92 stacks, radius 0.4598149 / 0.4498149 | none | E0E887 8556 vertices |
| glass shell | 980188A0 (3 x s16 per vertex), normal = unit position, uv sphere-mapped (9801FA30) | 9806AC50, strip 98071A18 | E0E887 4684 |
| X face | 98018BC8 (5 x s16: position, uv) | 98063510, strip 98067B98 | 237416 / 1161A7 1805 |
| X sides | 98018BC8, smooth normals (9801A3B0 with 98019018) | 98068B40, strip 9806A908 | 237416 / E0E887 762 |
| lettering (3 shapes, the last drawn twice) | 9801A9A8 triangle lists in the plane z = -7.9667 | table 980631CC, points 98061390 / 98061980 | 237416 205 / 438 / 117 |

Strip indices are delta coded (98018798: a signed byte per index, 0x80 escaping to 16 bits).
The sphere map is uv = asin((n Rx(1.09956) Ry(pi/2)).xy) / pi + 0.5. The Blender rig build
uses these meshes for every rigged object they cover; the glint (BC83CA, 19 vertices) and
98019C48's quad (0.36 x 2.16, uv 0..1) are not yet placed from source.
