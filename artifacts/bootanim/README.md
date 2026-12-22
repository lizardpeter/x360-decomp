# Boot animation Blender scenes

Built by `tools/scene_capture/blender_rig.py` and `blender_post.py` from the decoded boot animation
(see `docs/bootanim-scene.md`). Each file holds one 10-second cycle; Blender's looping playback
restarts it the way the original does with its loop option. The original boot sound is packed
into both files as a sound strip at the first frame, so playback (AV-sync) and audio renders include it.

| File | Frame rate | Frames |
|---|---|---|
| `bootanim-loop-30.blend` | 30 fps (the original's rate) | 0-300 |
| `bootanim-loop-60.blend` | 60 fps | 0-600 |
| `bootanim-merged-30.blend` | 30 fps, 22 layers | 0-300 |
| `bootanim-merged-60.blend` | 60 fps, 22 layers | 0-600 |
| `bootanim-eevee-30.blend` | 30 fps, 22 layers, EEVEE | 0-300 |
| `bootanim-eevee-60.blend` | 60 fps, 22 layers, EEVEE | 0-600 |
| `bootanim-eevee-one-layer-30.blend` | 30 fps, one layer, EEVEE | 0-300 |
| `bootanim-eevee-one-layer-60.blend` | 60 fps, one layer, EEVEE | 0-600 |

The `merged` files give the same picture with ribbon pieces that never overlap on one layer
(22 render layers instead of 41; about 30% faster to render). See "Merged layers" in
`docs/bootanim-scene.md`.

Render the scene named "Scene" (F12); it is set to Cycles at 16 samples, the settings it was checked
against the capture with, and the other scenes render with it. Expect a few minutes per frame on a CPU. It composites the main pass from the
"Main pass (draw order)" scene and applies the console's scan-out gamma ramp (switch it off with
the "display gamma ramp" value node in the compositor). The textures, meshes and animation are
Microsoft's artwork from the Xbox 360 boot animation; they are committed here at the repository
owner's choice.

The `eevee` files render with EEVEE and need Blender 5.3 or newer (they were saved with 5.3.1).
They measure as close to the capture as Cycles in software OpenGL, but are not verified on a real
GPU: a wrong final render was reported there and is still open. See
"EEVEE" in `docs/bootanim-scene.md`.
The `eevee-one-layer` files put the solid objects and all ribbon pieces on one render layer
(plus the background) and let EEVEE's object order reproduce the draw order; they match the
22-layer EEVEE files and render about twice as fast.
