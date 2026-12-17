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
