#!/usr/bin/env bash
# Records the original boot animation's draws for an offline scene rebuild (tools/scene_capture).
# Diagnostic only: the guest clock steps one 60 Hz frame per presented frame
# (X360_GUEST_CLOCK_STEP_US), so a slow software renderer still sees the original's own
# frame timing, and the SDK draw capture (X360_DRAW_CAPTURE_DIR) writes what each draw submits.
# Resolves are read back to guest memory, so render targets the original samples as textures
# (the floor's shadow map) are captured with their contents.
# Usage: capture_bootanim_scene.sh <native> <inputs> <out> [first:last] [every] [seconds]
set -euo pipefail
native="$(realpath "$1")"
inputs="$(realpath "$2")"
out="$(realpath -m "$3")"
frames="${4:-0:100000}"
every="${5:-1}"
seconds="${6:-1800}"
mkdir -p "$out/capture" "$out/user-root" "$out/screens"
cd "$native"
export X360_BOOTANIM_FLAGS=0 X360_BOOTANIM_CONTROL=graceful_event
export SDL_AUDIODRIVER=dummy
export X360_GUEST_CLOCK_STEP_US=16667
export X360_DRAW_CAPTURE_DIR="$out/capture" X360_DRAW_CAPTURE_FRAMES="$frames" X360_DRAW_CAPTURE_EVERY="$every"
mode_width="${METRO_CAPTURE_WIDTH:-1280}"
mode_height="${METRO_CAPTURE_HEIGHT:-720}"
./metro_bootanim_live --app.user_root="$out/user-root" --title.game_root="$inputs" --title.entry=bootanim.xex \
  --ui.fullscreen=false --ui.window_width="$mode_width" --ui.window_height="$mode_height" \
  --ui.video_mode_width="$mode_width" --ui.video_mode_height="$mode_height" \
  --gpu.driver=vulkan --gpu.vulkan.sparse_shared_memory=false \
  --gpu.resolution_scale_x=1 --gpu.resolution_scale_y=1 --gpu.xenos.async_shader_compilation=false \
  --gpu.xenos.readback_resolve=full \
  > "$out/bootanim-scene.log" 2>&1 &
pid=$!
trap 'kill -KILL "$pid" 2>/dev/null || true' EXIT
# Reference screenshots of the guest's own presented frames, numbered by capture frame.
deadline=$((SECONDS+seconds))
while ((SECONDS<deadline)); do
  kill -0 "$pid" 2>/dev/null || break
  window="$(xdotool search --onlyvisible --pid "$pid" 2>/dev/null | head -1 || true)"
  if [[ -n "$window" ]]; then
    frame="$(grep -c '"t":"frame"' "$out/capture/draws.jsonl" 2>/dev/null || true)"
    shot="$out/screens/frame-$(printf '%05d' "${frame:-0}").png"
    [[ -f "$shot" ]] || import -window "$window" "$shot" 2>/dev/null || true
  fi
  sleep 1
done
set +e
timed_out=false
if kill -0 "$pid" 2>/dev/null; then
  timed_out=true
  kill -KILL "$pid" 2>/dev/null
fi
wait "$pid"
status=$?
set -e
trap - EXIT
{
  printf 'exit_code=%s\ntimed_out=%s\n' "$status" "$timed_out"
  printf 'captured_frames=%s\n' "$(grep -c '"t":"frame"' "$out/capture/draws.jsonl" || true)"
  printf 'captured_draws=%s\n' "$(grep -c '"t":"draw"' "$out/capture/draws.jsonl" || true)"
  printf 'shaders=%s\nblobs=%s\n' "$(ls "$out/capture/shaders" | wc -l)" "$(ls "$out/capture/blobs" | wc -l)"
  du -sb "$out/capture" | awk '{print "capture_bytes=" $1}'
} | tee "$out/receipt.txt"
grep -E '^BOOTANIM_LIVE ' "$out/bootanim-scene.log" | tee "$out/gates.txt" || true
grep -q '"t":"draw"' "$out/capture/draws.jsonl"
