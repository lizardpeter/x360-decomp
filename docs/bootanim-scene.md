# Boot animation scene capture

The original boot animation (bootanim.xex) draws its scene live on the GPU each frame. This
side project rebuilds that scene for Blender from what the original actually submits.

## Capture

Two SDK diagnostics (fork ef44b9427364), both off unless their environment variable is set:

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
