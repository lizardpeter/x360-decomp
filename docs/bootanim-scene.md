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

The capture and everything derived from it is Microsoft's artwork. The captures go to R2 beside
the boot animation's source files and are not committed. The built Blender scenes are the one
exception: at the repository owner's choice they are in `artifacts/bootanim/`.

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

## Post-processing from the xex (bootanim_post.py, blender_post.py)

A frame (9800FB30) runs the mask passes (980104A8), the floor shadow (98011660), the main pass
(9801EF68) and the composite (9800EBF0). From the code:

| Pass | Target | Clear | Drawn | Post | Used as |
|---|---|---|---|---|---|
| A | 320 x 180 | black | orb grey sat((t - 4.2333) * 6), shell, X and ribbons black | 2 x blur (0.30, 0.40) | tf1 flash mask |
| B | 320 x 180 | black | X face white, rest black | blur (0.33, 0.60), X face redrawn black, blur | tf2 rim |
| C | 320 x 180 | white | shell, X sides, ribbons white, X face black | 2 x blur (0.28, 0.40) | tf3 |
| D | 320 x 180 | 98059240 green | shell, sides and two fans (98059204, 980591E0) green, X face in its shader | 2 x blur (0.30, 0.40) | tf4 glow colour |
| E | 320 x 180 | FFFF88 | three ray fans (98002258...) in 980591C8 | none | tf6 |
| F | 1280 x 720 | black | X face white, sweep quads black (98010330) | 2 x blur (0.35, 1.10), X face redrawn black | tf5 |
| G | 128 x 128 | black | ribbons, orb, shell, X at their alpha, lettering flattened | blur (0.13, 0.50) | floor shadow |

The blur (9800FFF8) has 9 taps at whole texels, weight gain * exp(-(x/4)^2 / 2 sigma^2) /
sqrt(2 pi sigma^2). Pass G's light (9800F5A8, camera +0x128) is LookAtRH((0, 10, 7), (0, 0, 8),
(0, 1, 0)) * OrthoOffCenterRH(-7, 4, -10, 8, 1, 100), matching the capture to 1e-6. The X face's
brightness (9801E320) pulses: (cos(|int((t - 3.1667) * 30) mod 101 - 50| * 0.02 pi) * 0.4 + 0.6)
* 0.7, and the composite's c0.x is ((g * 1.6667 - 0.2) * 1.25) * 0.4 until 6.467 s. The
composite (B82218) is k = sat(tf2 c0.x - (1 - tf3) 0.1 - tf1), lerp(main, tf4, k), lerp toward
(0.69, 0.94, 0.22) by tf1, lerp toward tf6 by tf5; recomposing a captured frame from its seven
captured inputs this way reproduces the presented frame. All of these values match the
capture (tests/test_scene_capture.py PostTests).

blender_post.py builds this in Blender: a pass switch in every material (view layer
"post_pass", object "pass_<n>" colours), a 320 x 180 scene for A-E, view layers for F's X mask
and the floor's projective UVs, a scene with the light camera for G, and a compositor graph
(full-frame execution) with the blurs, sweep boxes, the floor shadow (Map UV) and B82218.

- Each blur is one Bokeh Blur with the 9 x 9 outer product of the original's taps as its kernel
  image, times (sum w)^2 (Bokeh normalises). It is exact when its size is 512 / max(width,
  height) of its input; chains of shifted copies are exact too but Blender 4.0 re-evaluates
  them per tap, which grows exponentially with nesting. Every pass resolves to 8 bits in the
  original, so each blur is clamped to 0..1.
- Pass B's redraw of the X does not cut in the original (no 98022448(1) before it, so it fails
  the depth test; the captured texture is an uncut blurred X); pass F's does.
- Pass G is rendered at the canvas aspect with square pixels (a 32 x 18 view around the light
  box; the floor maps u into it), because Blender stretches render layers of another aspect;
  its blur is therefore the original's taps interpolated onto 3.44 x 5.63 pixel texels.

Checked at frame 150 against the readback capture: tf2, tf3, tf5 and tf6 match the captured
textures (mean error 0.001-0.002), tf4 within 0.01, the floor shadow's peak 0.198 against 0.22.
## Glint, flares and the lettering's shadow

- The glint (9801DC88) is a 19-vertex fan built by 9801CA28 in world space: centre c + 0.25 d
  (c and the direction toward from 980028C4..D8), four petals of two 4-point profiles (98063484,
  980634A4) along B, -A, -B, A with A = (-0.665, -0.747, 0) made perpendicular to d and B =
  A x d; it matches the captured vertices to 1e-7 and the triangles exactly. Its alpha is
  (1 - |2u - 1|) 0.75 with u = sat((t - 4.8333) 1.2).
- After the composite, 9801DF38 primes the shell into depth and draws two more fans (profiles
  980634C4 / 980634E4, at half and full scale) with the white texture: alpha-blended at
  sat(2.5 f), then additively (SRC_ALPHA, ONE) at grey 0.3 f.
- The textures are procedural (bootanim_textures.py): 9801ADA8 shuffles a 256-entry
  permutation for 1D gradient noise (twelve gradients +-1 and 0, quintic fade), and 980204E0
  renders a quarter star from a 6-octave profile over the angle and a radius falloff. The
  original shuffles with the console's hardware random source (its srand is empty), so its
  textures differ every boot; the port's red, green and blue match the captured texture
  exactly and its alpha differs only in the noise.
- The lettering in the floor shadow (98011944) is the two lettering meshes through a fixed
  matrix (letter_shadow_matrix, exact against the capture) at the alpha of rig curve 6.

In Blender each of these lives only in the scene that draws it (coincident surfaces make Cycles
skip one at random), the flares in a transparent-film scene with the shell as a holdout
collection, and the scenes keep every transparent bounce (min_transparent_bounces 64): Russian
roulette on transparent bounces otherwise turns faint layers into noise.

## The X's material from source

- Textures: the X shader (3A9B99) samples +0xE8 and +0xEC, two 256 x 128 noise bands from
  980200D8 (`bootanim_textures.band_texture`, seeds 0x13B and 0x2CC). The intensity is
  ln(y)/ln(0.2) for y <= 1, with the colour lerping from (80, 160, 40) to (209, 224, 80) by y²,
  and ln(2 - y)/ln(0.5) above 1, toward (250, 255, 105); the result is mixed with
  (209, 224, 80). 98044050 is the natural log. Each row matches the captured textures; the
  noise itself is hardware-random, so it differs on every boot.
- c0 (9801A198 reads +0x6C..+0x74 and +0x58): the colour is 9801E320's pulse. Between
  3.1667 s and 4.3333 s, 9801F298 overrides it with max((4.26 - t) 0.7, 0.2) + 0.62; alpha is
  1 after 3.1667 s (`bootanim_post.x_face_colour`). The capture's steps follow the console's
  wall clock, so they repeat or skip a step against the frame count. The port steps once per
  1/30 s.
- c1, the scroll (9801F298 at 9801F2D8, scene +0x28): with T = t + 24,
  x = (int(242.952 T) mod 10001) * 1e-4 and y = 0.25 - (int(44.344 T) mod 10001) * 1e-4
  (`bootanim_post.x_scroll`). It matches every captured frame to 1e-4.
- c253 to c255 are the shader's literal constants: (4, 1/3, -1.6, 1/0.9) and
  (0.3, 0.88, 0.12, 0.5).

`blender_post.py` replaces the captured images and keys with these.

## Floor and background from source (98011C70, 98011D88)

- The floor (98011C70, object +0xE4) is a strip of four points, x = ±10, y = -0.6098,
  z from -3.2 to 10. 98011D88 draws it with an identity world matrix, so it is fixed in
  the rig's world. Its o0 is the position times the light's texture matrix (global +0x130,
  `shadow_texture_matrix`), which matches the captured values to 1e-4; o1.x is 1.
- The background is 98011D88's full-screen quad, shifted half a pixel (x ± 1 - 1/W,
  y ± 1 + 1/H, o0 = (x, y, 1, 0)). Its c0.x is linear in time through the keys
  (0, -0.018), (0.533, -0.018), (2.0, -0.008), (3.567, -0.006), (5.433, 0), (33.3, 0)
  (`background_offset`), which matches the capture at every frame.
- `blender_post.py` gives the two capture holders one static mesh each and drops their
  per-frame copies.
- Two Blender clamps had hidden negative values. RGB nodes and the attribute `.color` setter
  both clamp at 0, which had zeroed the background's c0 (-0.018 at the start) and would
  zero o0's negative x. The build now keeps c0 in a Combine XYZ and writes attributes with
  `foreach_set`.

## Blending and culling as the GPU does them

- The main surface is plain 8-bit (RB_COLOR_INFO format 0, not the gamma format), and the
  original alpha-blends with SRC_ALPHA / ONE_MINUS_SRC_ALPHA on the values its shaders write.
  The build therefore renders in that value space: materials emit shader values unconverted,
  the view transform is Raw, and the compositor works on the same values. Cycles'
  transparency then blends as the GPU does. Converting to linear (as the build used to)
  lightened every see-through surface: faded ribbon ends and glow streaks.
- Generated textures (glint, flares) are Non-Color, so they are sampled as stored. A byte
  image defaults to sRGB, which Blender linearises. The colour space is set before the
  pixels, because changing it regenerates a generated image and blanks it.
- The ribbons are drawn with back faces culled (PA_SU_SC_MODE_CNTL 0x18002) and with depth test
  but no depth write. The generated tubes are wound outward, and the ribbon material is
  transparent on back faces in the main render; the shadow pass draws them without culling.
  Where the original shows two layers, two different ribbons overlap (checked by rasterising
  the captured triangles).
- The capture's clock is not frame / 30. Reading the background's time table back gives
  offsets of -0.5 or -1 frame for most of frames 19-91 and about 0 for frames 94-151: the
  console reads its real clock, in 1/60 s steps. At the capture's own time the camera
  matches the floor to 0.002 and the ribbons match to 0.007. The port keeps the ideal
  t = frame / 30, so comparisons in frames 20-90 are half a frame apart.
- The capture's screen images are numbered one frame after the draws they show: screen N + 1
  is the main pass of export frame N. Compare a render of frame N with
  `screens/frame-(N+1).png` (frame 100: 0.028 mean error against 0.091 for screen 100).

## Main pass draw order (9801EF68, 9801C580, 9801C370)

- The ribbons blend with depth test and no depth write, so they layer in draw order.
  9801C580 draws 36 pieces from a table (`bootanim_ribbons.DRAW_ORDER`):
  1. ribbons 17-24 in full;
  2. the bodies of ribbons 6-16 (u 0-0.925);
  3. their ends (u 0.925-1) in a different order;
  4. ribbons 0-5.
- 9801C370 turns a piece's u range into segments
  floor((u - start) / (end - start) * 130), clamped to 0-129 (`piece_range`). The drawn
  pieces match the capture's ribbon draws per tile (22 at frame 100, 6 at frame 150).
- 9801EF68 draws the solid objects (C7F8) and the glint (DC88) before the ribbons when
  t > 3 s. Earlier it draws the ribbons first, then the solid objects over them, then the
  intro streaks (slots 25-27) while t < 2 s.
- `blender_post.py` builds a "Main pass (draw order)" scene for this. It renders the
  background, the solid objects with the glint, and one view layer per ribbon piece (cut by a
  keyed Geometry Nodes range). The objects that write depth (all but the glint) are holdouts
  for the ribbons. The compositor stacks the layers in the original's order for each time
  range. The floor shadow (B417DC) now darkens only the background, as it is drawn before
  everything else.

## Scan-out gamma ramp (980282B0)

- The presented frame goes through the display controller's 256-entry gamma LUT
  (DC_LUT_30_COLOR). The boot animation's Direct3D fills it at 980343C8 with the default ramp
  (980345E8), mapped through 98034120's table for VdGetCurrentDisplayGamma's type.
- The runtime's kernel reports type 2 (power 2.2222). For that type each entry is
  BT.709-encode(sRGB-decode(x)): 98033FC0(x, 1) then 98034070(x, 0)
  (`bootanim_post.scanout_lut`). On a console the type follows the display settings, so
  this is the output for that setting.
- The capture's screens include the ramp; this was the "background 5-7 levels too bright"
  difference. The compositor applies it last, as a continuous per-channel curve (under one
  level from the 8-to-10-bit table). The "display gamma ramp" value node set to 0 gives the
  framebuffer itself.
- With the ramp, rendered frames 100 and 150 are within 0.0074 and 0.0051 mean error of the
  capture (each render compared with the next screen image).

## The orb's lights (98019EE8, 98019338)

- 98019EE8 sets the lit orb's (6B9D33) pixel constants:
  - c0: the eye (camera +0xEC);
  - c1 and c2: the object's +0x6C and +0x4C (c2.w is its alpha);
  - c3-c22: the spot-light table at 98063208 (five records of colour, direction, position
    and (cos, scale));
  - c23-c32: the directional lights at 98063348.

  These match the capture's constants value for value.
- 98019338 animates three spot colours before each draw, from 5.5 s on. With
  ramp = sat((t - 5.5) * 1.5):
  - c11 = 0.25 cos(1.7 t) ramp;
  - c15 = 0.35 (cos(1.7 t + 1.67) + 1) / 2 ramp;
  - c19 = 0.3 (cos(1.7 t + 2) + 1) / 2 ramp.

  98043B00 is cosf. At the capture's own clock (half a frame behind) this matches c11, c15
  and c19 to 1e-4 at every frame from 166 to 180. `blender_post.py` keys them from
  `orb_light_colours` (`key_constants`).

## Checks across the animation

Each render was compared with the next screen image, with the scan-out ramp applied. Mean
absolute error by frame:

| Frame | Error |
|---|---|
| 10 | 0.0073 |
| 50 | 0.0065 |
| 75 | 0.0070 |
| 100 | 0.0074 |
| 125 | 0.0050 |
| 150 | 0.0051 |
| 170 | 0.0051 |

The remaining differences are the capture's half-frame clock on fast motion (the streaks' ends
early on).

## Floor shadow pass (98011660), checked against the capture

- The captured floor draws (B417DC) carry their shadow texture (+0x120). Decoded at
  frame 10, the port's shadow (light canvas cropped to the 11 x 18 box, at 128 x 128)
  correlates 0.977 with it, with the same mean (0.0098 against 0.0097).
- Its peaks were lower (0.186 against 0.216). The cause was the compositor, not sampling:
  - Bokeh Blur's radius is size * max(W, H) / 100 - 1 pixels. Measured with an impulse, it
    matches the kernel exactly at that size; the earlier r * 128 / max made the floor-shadow
    kernel 23% too wide. The mask passes' 9 x 9 blurs (512 / max) already landed on radius 4.
  - With the corrected size, the shadow sampled at texel centres peaks at 0.213 against
    0.216 at frame 10 (correlation 0.978) and 0.229 against 0.22 at frame 150 (0.986), with
    the same means.
- The shadow target is 128 x 128 with 4x MSAA (pitch 160). Rendering the light pass at that
  grid (11 : 18 pixel aspect) was tried and was no closer, so the canvas-resolution light
  pass stays. The compositor brings a layer with a non-square pixel aspect in at the canvas
  size, narrowed by the aspect about the centre (an 11 : 18 layer covers the middle 11 / 18
  of a 1280 x 720 canvas).
- While t < 2.433 s, 98011660 first renders the ribbons from the camera at +0x128's sibling
  +0x12C, with the orb as a depth-only occluder. It blurs that twice (0.2, 1.0) into +0x11C,
  which aliases +0x120's memory. The regular pass then clears and resolves into +0x120, so
  the early result is overwritten; the decoded texture agrees.
- Shadow-pass ribbons are 9801C0A0 draws of the whole strip in constant white (c0 =
  (1, 1, 1, 1)), as the port draws them.

## The whole cycle, looping, at any frame rate

- 9800EA10 advances the clock t (+0xC) by each frame's dt. From 6 s it also advances +0x24,
  so "loop clock + 6" is just t. Past 10 s the clock holds at 10, unless the loop option
  (+0x1A, set through 98051DD0, off by default) is on. With it on, the clock and +0x24 go back
  to 0, and 9800E5F0 restarts the boot sound. +0x1D runs the clock at a quarter of the speed.
- Every rig curve ends by 5.5 s. From then on only the time-driven effects move: the X's
  scroll and pulse, the orb lights and the end of the glow.
- 9801EF68's last draw is a textured overlay (slot +0x24, texture +0xFC, c0 = (0.4, 0.4,
  0.4, alpha)). It is drawn only when the host sets +0x1E (9800F548 records the time it does).
  A standalone run never sets it, so it is not built.
- The objects' state comes from 9801F298 and 9801C7F8 (`bootanim_post`):
  - the first orb (+0xC) is visible while t <= 4.2 and fades through c33 =
    (x, x + 0.2), x = 1 - sat((t - 3.133) 0.682);
  - the shell, X sides and X face have alpha 1 after 3.1667 s;
  - the X is drawn lit after 4.33 s and flat (54AAA6, the face's colour) before;
  - the X sides' colour is the light-up pulse until 4.3333 s, then 0.55;
  - the second orb (+0x10) has c2.w = max(1 - (t - 4.3333) 4.50045, 0.01);
  - the lettering is grey (0x9800291C, 0x98002918) with a green +0x20 piece (0x98002928,
    0x98002920, 0x98002924), with alpha from rig curve 6.

  They match the capture to within its clock jitter.
- The orb's lighting space (VS c4-c6) is the object's world 3 x 3, read live in the material
  (`WORLD_TO_LIGHTING`) instead of keyed from the capture. It matches the captured rows to
  0.004.
- `blender_rig.py` builds one cycle, frames 0 to 10 s x FPS (`BOOTANIM_FPS`, default 30), with
  frame f at t = f / FPS. Blender's playback wraps from the last frame to frame 0, as the loop
  option restarts. Things the original steps per 1/30 s (the X's pulse) still step at that rate.

## Boot sound

The sound is the module's own 137,560-byte RIFF resource: XMA1, stereo, 48 kHz, 8.108 s once
decoded (`tools/dump_system_audio.py` writes it to `artifacts/audio/bootanim/`). The start
body 9800FF08 starts the voice (9800E550) right after it maps the resource (9800E448) and before
the first frame, when the clock is still 0. The loop restart in 9800EA10 (t > 10 s with the loop
option set) stops the voice (9800E5F0 at 9800EAEC) and starts it again (9800E550 at 9800EAF4)
in the same tick that resets the clock. So each cycle plays the sound once from its first frame,
and it ends 1.9 s before the cycle does.

`blender_post.py` takes the decoded WAV as an optional fourth argument. It adds it to "Scene" as
one sound strip at the first frame, packs it into the file and sets AV-sync playback at 48 kHz.
A mixdown of the 30 fps file matches the decoded sound sample for sample (correlation 1.0) and
is silent after it. FFmpeg's XMA decoder returns a few hundred samples fewer than the encoded
count (under 16 ms); the stored `.xma` next to it is the resource byte for byte.

## Single-layer main pass (BOOTANIM_MAIN_PASS=single)

`BOOTANIM_MAIN_PASS=single` builds the main pass as one ordinary Cycles layer: the background on
its own (the floor shadow multiplies it), everything else together, layered by distance. The post
passes and the compositor are unchanged. The default (`draw-order`) is the 41-layer stack above.
Plain renders (F12) of the 30 fps build, mean absolute error against the capture:

| Frame (s) | Draw order | Single layer | Single vs draw order |
|---|---|---|---|
| 10 (0.33) | 0.0073 | 0.0073 | 0 |
| 30 (1.0) | 0.0101 | 0.0102 | 0.0002 |
| 50 (1.67) | 0.0065 | 0.0067 | 0.0008 |
| 75 (2.5) | 0.0071 | 0.0138 | 0.0078 |
| 100 (3.33) | 0.0074 | 0.0152 | 0.0084 |
| 125 (4.17) | 0.0050 | 0.0084 | 0.0037 |
| 150 (5.0) | 0.0052 | 0.0052 | 0 |
| 220 (7.33) | 0.0048 | 0.0048 | 0 |
| 300 (10.0) | (no capture) | | 0 |

They are identical whenever the ribbons don't overlap each other and the orb. From 2.5 to 4.2 s,
while the ribbons wrap the orb, distance layering puts the wrong strands on top (dark green
strands over the yellow ones that the original draws last), and the error doubles. A frame
renders in about 2 min 40 s instead of 4 min 40 s on two CPU cores.

## Past 7.8 s: the long capture (run 50503792635)

A 7,800-second capture run reached 320 presented frames (to 10.6 s). Plain renders of the
30 fps loop build against it (frame N against screen N + 1): 240 0.0047, 270 0.0047, 300 0.0047,
the same as at 220 (0.0048). Past 10 s the original holds, as 9800EA10 says with the loop option
off: the screens after 301 stay the settled logo and nothing restarts. Only the X face keeps
changing (about 0.0015 mean over 20 frames, inside the orb): its pulse and scroll read the loop
clock (+0x24), which 9800EA10 advances by dt on every tick once t is 6 s or more, before it clamps
t to 10. The loop build resets both clocks at frame 300, as the original does with the option on.

Fewer layers were also tried, keeping the solid objects as holdouts for the ribbons and the
original's early/late order between them: all ribbon pieces on one layer (4 layers), and
9801C580's four runs on four layers (8). Both measured the same as the single layer at 2.5, 3.33
and 4.17 s (0.0138, 0.0152, 0.0084). The error is between ribbon pieces inside one run, which the
original draws in an order that is not their distance order, so only separate layers reproduce it.

## Merged layers (BOOTANIM_MAIN_PASS=merged): the same result with 22 layers

The draw order only matters where two ribbon pieces cover the same pixel. `ribbon_layers.py`
(run in Blender on a 60 fps draw-order build, so it covers 30 fps too) projects every piece's
triangles through the camera on every frame, cut at the camera's clip start, rasterizes them at
320 x 180 (`ribbon_raster.c`), grows each mask by one pixel and records which pairs ever
overlap: 336 of the 741 pairs. Each piece goes on the layer after the last earlier piece it
overlaps, so pieces sharing a layer never overlap and the layers stack in draw order. The 36
pieces need 17 layers (the longest chain of overlapping pieces) and the 3 intro streaks 3, so
the scene has 22 view layers instead of 41. The table is `tools/scene_capture/ribbon_layers.json`;
`blender_post.py` uses it with `BOOTANIM_MAIN_PASS=merged BOOTANIM_LAYER_GROUPS=<table>`.

Plain renders of the 30 fps merged build at frames 30, 75, 100, 125 and 220 are pixel-identical
to the draw-order build (largest difference 0). A frame takes about 3 min 20 s instead of
4 min 40 s on two CPU cores. The table must be made again whenever the ribbons' geometry, timing
or the camera change.

## EEVEE (Blender 4.2 or newer)

`blender_eevee.py` turns a merged (or draw-order) build into an EEVEE one: every scene renders
with EEVEE at 64 samples, the ribbon pieces' material uses the Blended render method and every
other material Dithered. Dithered writes depth and resolves transparency per sample, so the solid
objects layer by distance as they do in Cycles; Blended sorts whole objects and breaks the orb's
own faces, which is what a plain switch to EEVEE shows. The ribbons can stay Blended (no dither
noise) because pieces on one merged layer never overlap. The layer stack and compositor are the
same. `bootanim-eevee-30.blend` and `-60.blend` were converted with Blender 5.3.1 (the `bpy`
5.3.1 module), from the merged files.

Renders of the 30 fps file in 5.3.1 (software OpenGL here, no GPU), mean absolute error against
the capture, with the Cycles draw-order build (Blender 4.0.2) for comparison:

| Frame | EEVEE | Cycles | EEVEE vs Cycles |
|---|---|---|---|
| 30 | 0.0091 | 0.0101 | 0.0028 |
| 75 | 0.0061 | 0.0071 | 0.0026 |
| 100 | 0.0064 | 0.0074 | 0.0028 |
| 150 | 0.0045 | 0.0052 | 0.0033 |
| 220 | 0.0038 | 0.0048 | 0.0027 |

The Cycles files also render in Blender 5.3.1 (frame 75 of the merged file: 0.0062 against the
capture, 0.0021 from the 4.0.2 render, 70 s instead of 200 s).

### One layer with EEVEE (BOOTANIM_MAIN_PASS=one-layer)

EEVEE draws Blended objects after the depth-writing (Dithered) ones, depth-tested against them,
without writing depth, back to front by the distance of each object's origin to the camera. That
is the original's rule for the ribbons: hidden by the solid objects, stacked among themselves in
the order drawn. The `one-layer` build puts the solid objects, the glint and every ribbon piece
on one layer (the background keeps its own, since the compositor darkens only it with the floor
shadow). `blender_eevee.py` then moves each piece's origin out along one line, earlier draws
farther (1000 + (n - 1 - k) units from the root, the glint first), and adds a geometry-nodes step
that moves the geometry back by the same amount, so nothing moves on screen. For points on a line,
the distance from a camera grows along it once past the camera's projection, so the order holds
on every frame.

EEVEE renders of the 30 fps file (Blender 5.3.1), against the capture and the 22-layer EEVEE file:

| Frame | One layer | 22 layers | One vs 22 |
|---|---|---|---|
| 30 | 0.0091 | 0.0091 | 0.0001 |
| 75 | 0.0060 | 0.0061 | 0.0001 |
| 100 | 0.0064 | 0.0064 | 0.0003 |
| 150 | 0.0043 | 0.0045 | 0.0005 |
| 220 | 0.0038 | 0.0038 | 0.0000 |

The remaining differences are thin lines at ribbon edges (antialiasing). In software OpenGL a
frame took 200-270 s against 500-630 s for the 22-layer file. The one-layer trick needs EEVEE;
Cycles has no per-object order.

### Open: wrong final renders on the owner's PC

Status 2026-12-21, paused. The owner reports that `bootanim-eevee-one-layer` looks right in the
viewport but renders out "messed up" on their machine. Not reproduced and the cause is not known.

- Not known yet: the GPU and driver, the exact Blender version, the frame, and whether the
  picture was the finished frame or one of the layers and helper scenes shown during a render.
- Every EEVEE measurement above comes from software OpenGL (no GPU) with the `bpy` 5.3.1 module.
  No EEVEE file has been checked on a real GPU, and GPU render times are unmeasured.
- The saved settings were checked and are as built: all five scenes on EEVEE at 64 samples,
  compositing on, compositor device CPU, 1280 x 720 (masks 320 x 180).
- An earlier report, against the first Cycles files, had a known cause (saved with Blender's
  default engine and 4096 samples) and was fixed; this one is separate.

To resume: get a screenshot of a finished frame plus the GPU and Blender version, then render the
same frame from `bootanim-merged-30.blend` (Cycles) on that machine. If Cycles is right there, the
fault is in the EEVEE path (origin-distance order, Dithered solids); if it is wrong too, look at
the compositor and the helper scenes.
