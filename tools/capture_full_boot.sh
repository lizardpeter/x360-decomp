#!/usr/bin/env bash
# The whole boot as the packaged launcher runs it (tools/metro_live.py launch --intro): original
# boot animation, original XAM and dashboard, then the member's Live sign-in on Home.
# usage: capture_full_boot.sh NATIVE_DIR INPUTS OUT, with build/{system-ext,system-aux}-partition,
# build/live-content and build/hdd-content staged.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
native="$(realpath "$1")"
inputs="$(realpath "$2")"
out="$(realpath -m "$3")"
rm -rf "$out" "$repo/live-console" "$repo/metro-live.log"
mkdir -p "$out/xdg"
chmod 700 "$out/xdg"
export XDG_RUNTIME_DIR="$out/xdg" SDL_AUDIODRIVER=dummy SDL_VIDEODRIVER=x11
# Software rendering is slower than the animation's 100 ms limit: guest time waits for its frames
# (see capture_metro_intro.sh). The launcher itself runs as shipped.
export X360_GUEST_CLOCK_STEP_US=16667 X360_GUEST_CLOCK_VBLANK_TIMEOUT_MS=1000
gamertag=FullBoot
log="$repo/metro-live.log"
python3 "$repo/tools/metro_live.py" launch --intro --gamertag "$gamertag" "$native/dash_17559" \
  --title.game_root="$inputs" --title.entry=dash.xex \
  --ui.fullscreen=false --ui.window_width=640 --ui.window_height=480 \
  --ui.video_mode_width=640 --ui.video_mode_height=480 \
  --gpu.driver=vulkan --gpu.vulkan.sparse_shared_memory=false \
  --gpu.resolution_scale_x=1 --gpu.resolution_scale_y=1 --gpu.xenos.async_shader_compilation=false \
  --log.level=info --log.flush_level=info > "$out/launcher.log" 2>&1 &
launcher=$!
host=""
finish() {
  if [ -n "$host" ]; then kill -KILL "$host" 2>/dev/null || true; fi
  # The launcher stops the service once the host is gone.
  for _ in $(seq 1 60); do kill -0 "$launcher" 2>/dev/null || break; sleep 0.5; done
  kill "$launcher" 2>/dev/null || true
  cp "$log" "$out/boot.log" 2>/dev/null || true
  cp "$repo/live-console/live-service.log" "$out/service.log" 2>/dev/null || true
}
trap finish EXIT
for _ in $(seq 1 240); do
  host="$(pgrep -P "$launcher" -f dash_17559 | head -1 || true)"
  [ -n "$host" ] && break
  kill -0 "$launcher" 2>/dev/null || { cat "$out/launcher.log"; exit 1; }
  sleep 0.25
done
[ -n "$host" ] || { cat "$out/launcher.log"; exit 1; }
count() { grep -E "^METRO_INTRO $1 [0-9]+\$" "$log" 2>/dev/null | tail -1 | awk '{print $3}' || true; }
shot() {
  local win
  win="$(xdotool search --onlyvisible --pid "$host" 2>/dev/null | head -1 || true)"
  [ -n "$win" ] && import -window "$win" "$out/$1.png" 2>/dev/null
}
intro=0; next_intro=0; home=0; next_home=0; signed_in_at=""
deadline=$((SECONDS+1200))
while ((SECONDS<deadline)); do
  kill -0 "$host" 2>/dev/null || break
  if ! grep -Fq 'METRO_INTRO original_return ' "$log"; then
    frame="$(count frames)"
    if [ -n "$frame" ] && ((frame>=next_intro)); then
      shot "intro-$(printf '%03d' "$intro")" && { intro=$((intro+1)); next_intro=$((frame+30)); }
    fi
  elif grep -Fxq 'METRO_BOOT pass dashboard_entry' "$log"; then
    frame="$(count post_handoff_frames)"
    if [ -n "$frame" ] && ((frame>=next_home && home<30)); then
      shot "home-$(printf '%03d' "$home")" && { home=$((home+1)); next_home=$((frame+40)); }
    fi
    if [ -z "$signed_in_at" ] && grep -Eq '^METRO_LIVE join live_signin=0x' "$log"; then
      signed_in_at="${frame:-0}"
    fi
    # Home redraws for the member over the next seconds (gamertag, picture, Live content).
    if [ -n "$signed_in_at" ] && ((${frame:-0}>=signed_in_at+200)); then
      shot signed-in && break
    fi
  fi
  sleep 0.5
done
alive=false; kill -0 "$host" 2>/dev/null && alive=true
{
  printf 'intro_frames=%s\nhome_frames=%s\nalive_at_capture_end=%s\nguest_clock=stepped\ngamertag=%s\n' "$intro" "$home" "$alive" "$gamertag"
  grep -E '^METRO_(INTRO|BOOT) (pass|fail|original_)|^METRO_LIVE (pass|fail|join)|^METRO_BOOT exit_reason' "$log" || true
  if [ -f "$out/signed-in.png" ] && command -v tesseract >/dev/null; then
    printf 'signed_in_text=%s\n' "$(convert "$out/signed-in.png" -resize 300% png:- | tesseract stdin stdout -l eng --psm 11 2>/dev/null | grep -v '^\s*$' | paste -sd '|')"
  fi
} > "$out/receipt.txt"
cat "$out/receipt.txt"
order="$(grep -nE '^METRO_INTRO pass original_completion$|^METRO_BOOT pass xam_attach$|^METRO_BOOT pass dashboard_entry$|^METRO_LIVE join live_signin=0x0$' "$log" | sed 's/^[0-9]*://' | paste -sd '|')"
test "$order" = "METRO_INTRO pass original_completion|METRO_BOOT pass xam_attach|METRO_BOOT pass dashboard_entry|METRO_LIVE join live_signin=0x0"
test "$alive" = true
test "$intro" -gt 0
test -f "$out/signed-in.png"
