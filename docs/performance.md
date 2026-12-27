# Performance

How the dashboard's cost per frame is measured, and what was done about it.

## Measuring

`--gpu.vulkan.frame_stats=true` logs a `GPU_FRAME_STATS` line per guest frame: the guest's draws
and resolves (`copies`), the host's submissions, render passes, pixels of pass area, contents moved
between render targets (`transfers`, `transfer_mpix`), draws, dispatches, barriers, pipeline binds
and buffer copies, and the milliseconds of the GPU worker (`worker_ms`) and of the GPU (`gpu_ms`).

Runs of `metro-profile-integrated.yml` with `walk_only` keep the walked Linux program as the
artifact `metro-linux-program` for three days, so a renderer change can be tried without building
the dashboard again: replace `librexgpu-xenos-vulkan.so` in it and walk.

The counts carry over to any GPU. The times below do not: they are from a software renderer on two
processor cores, where a pixel costs far more than on a GPU.

## December 2026

Medians per frame, SDK 69e7a472 against 6481bb8f:

| | Home before | Home after | Social before | Social after |
| --- | ---: | ---: | ---: | ---: |
| Render passes | 40 | 25 | 128 | 91 |
| Pass area, megapixels | 52 | 22 | 169 | 85 |
| Barriers | 88 | 58 | 286 | 205 |
| Transferred between render targets, megapixels | 7.3 | 2.1 | 21.9 | 4.2 |
| Frame, software renderer, ms | 367 | 173 | 929 | 363 |

- **Clears took all of the EDRAM.** Direct3D clears with a rectangle and no scissor. The renderer
  took such a draw as reaching the end of the 10 MB, and moved everything stored there into the new
  render target first. It now runs the three vertices to find the real area
  (`gpu.xenos.execute_unclipped_draw_vs_on_cpu`).
- **Contents were moved and then cleared.** A rectangle that replaces color, depth and stencil in
  every sample needs no old contents. The test is in `draw_state::GetReplacedRenderTargets` and
  `DrawExtentEstimator::GetCoveredRectangle`; anything that can keep an old bit fails it, such as
  blending, a depth test, or a clear of depth alone, which leaves the stencil.
- **Uploads split render passes.** Every draw with new vertices ended the pass for a copy. Pages the
  submission has not used yet are now copied before all of it.
- **Threads polled the GPU.** Direct3D waits for a fence in a loop with the console's hint to let the
  other hardware thread run, which kept one processor busy for most of every frame. XAM does the
  same for a free command buffer while a dialog or the Guide is open. Both now sleep after 50
  microseconds, until the GPU writes to guest memory or a millisecond passes. All dashboard threads
  together went from more than a whole processor to about a tenth of one.
- **Sleeps spun on Windows.** Every sleep ended with 250 microseconds of spinning, in threads that
  wake hundreds of times a second.

- **The boot animation stuttered where its second half begins** (reported from a real PC, 27 December).
  A GPU pipeline is built when a draw first needs it, and the picture stands still meanwhile. That
  scene needs 20 new ones, 15 of them in one frame. The renderer can keep what it built, but the
  launcher never gave it a folder, so every start built everything again, and the render target
  cache's own pipelines were not kept at all. Now the store is `live-console/gpu-cache`, it holds both
  kinds (SDK a9f479e7), and all are built before the first frame.
- **The first start of a new installation** has no store. `records/shader_seeds.tsv` lists where each
  shader is in the original images and with what state the dashboard draws with it, and the host
  (`tools/native/metro_shader_seeds.hpp`) makes the store from that and the loaded images. It holds no
  shader code. `tools/shader_seeds.py` makes the list from the store of a test run;
  `tools/verify_sdk_fork.py` fails when the renderer's store version has moved on. With a store made
  that way the animation built nothing after its first frame (99 pipelines before it).
- `GPU_HITCH` in the log names each frame over 40 ms that had to build pipelines.

Still open: a resolve takes three compute passes (render target to EDRAM, to guest memory, to the
texture). `gpu.xenos.direct_host_resolve` is meant to skip the first but has no shaders and does the
full path.
