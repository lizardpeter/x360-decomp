#!/usr/bin/env bash
# Separately verify the original animation -> original XAM -> dashboard
# sequence. Never count intro screenshots as dashboard screenshots.
set -euo pipefail
native="$(realpath "$1")"
root="$(realpath "$2")"
out="$(realpath -m "$3")"
mkdir -p "$out/xdg"
chmod 700 "$out/xdg"
export XDG_RUNTIME_DIR="$out/xdg" SDL_AUDIODRIVER=dummy SDL_VIDEODRIVER=x11
export X360_METRO_BOOT=1 X360_METRO_INTRO=1 X360_METRO_LOCAL_PROFILES=0
# Keep integrated intro runs isolated from baseline and prior CI runs.
user_root="$(mktemp -d "$out/user.XXXXXXXX")"
mode_width="${METRO_CAPTURE_WIDTH:-1280}"
mode_height="${METRO_CAPTURE_HEIGHT:-720}"
# METRO_GUEST_CLOCK=stepped (default host): guest time advances one 60 Hz vblank at a time and each
# vblank waits for the guest's frame, up to a second when it draws none. The original drops update
# gaps over 100 ms (9800FE54), so on a renderer slower than that its animation cannot end in host
# time. No guest code, flag or gate changes; only the clock the hosted console reads.
guest_clock="${METRO_GUEST_CLOCK:-host}"
case "$guest_clock" in
  host) ;;
  stepped) export X360_GUEST_CLOCK_STEP_US=16667 X360_GUEST_CLOCK_VBLANK_TIMEOUT_MS=1000 ;;
  *) echo "Unknown guest clock: $guest_clock" >&2; exit 2 ;;
esac
perf_args=()
[[ "${METRO_INTRO_PERF:-0}" == 1 ]] && perf_args=(--gpu.vulkan.frame_stats=true)
cd "$native"
./dash_17559 --title.game_root="$root" --title.entry=dash.xex --app.user_root="$user_root" \
  --ui.title="Metro integrated original boot" --ui.fullscreen=false \
  --ui.window_width="$mode_width" --ui.window_height="$mode_height" \
  --ui.video_mode_width="$mode_width" --ui.video_mode_height="$mode_height" \
  --gpu.driver=vulkan --gpu.vulkan.sparse_shared_memory=false \
  --gpu.resolution_scale_x=1 --gpu.resolution_scale_y=1 --gpu.xenos.async_shader_compilation=false \
  --hid.mnk_mode=true "${perf_args[@]}" --log.level=info --log.flush_level=info > "$out/integrated.log" 2>&1 &
pid=$!
trap 'kill -KILL "$pid" 2>/dev/null || true' EXIT
intro=0;dash=0;last_intro=0;last_dash=0
# Dashboard samples 10 frames apart: the original Home fades in over about 25, so the last ones
# show it whole.
dash_samples=8
# Optional CPU profile of the running intro (METRO_INTRO_PERF=1): where its update time goes.
perf_started=false
last_sample_time=-2
# This is a diagnostic observation budget, not a guest handoff deadline.
: > "$out/dashboard-samples.txt"
deadline=$((SECONDS+${METRO_CAPTURE_SECONDS:-110}))
while ((SECONDS<deadline)); do
    kill -0 "$pid" 2>/dev/null || break
    win="$(xdotool search --onlyvisible --pid "$pid" 2>/dev/null | head -1 || true)"
    if [[ "${METRO_INTRO_PERF:-0}" == 1 && "$perf_started" == false ]] &&
       grep -Eq '^METRO_INTRO frames (2[0-9]|[3-9][0-9]|[0-9]{3,})$' "$out/integrated.log"; then
        perf record -F 199 -g -p "$pid" -o "$out/perf.data" -- sleep 25 > "$out/perf-record.log" 2>&1 &
        perf_started=true
    fi
    if [[ -n "$win" ]]; then
        frame="$(grep -E '^METRO_INTRO frames [0-9]+$' "$out/integrated.log" | tail -1 | awk '{print $3}' || true)"
        if [[ "$frame" =~ ^[0-9]+$ ]] && ((frame>=last_intro+12 && intro<40 && SECONDS-last_sample_time>=2)) &&
           ! grep -Fq 'METRO_INTRO original_return ' "$out/integrated.log"; then
            if import -window "$win" "$out/intro-$(printf '%03d' "$intro").png" 2>/dev/null; then
                intro=$((intro+1));last_intro="$frame";last_sample_time=$SECONDS
            fi
        fi
        frame="$(grep -E '^METRO_INTRO post_handoff_frames [0-9]+$' "$out/integrated.log" | tail -1 | awk '{print $3}' || true)"
        if [[ "$frame" =~ ^[0-9]+$ ]] && ((frame>=last_dash+10 && dash<dash_samples)) &&
           grep -Fxq 'METRO_BOOT pass dashboard_entry' "$out/integrated.log"; then
            # A surface with only the previous intro or blank pixels cannot
            # be counted as a successful dashboard capture. Keep authentic
            # candidates only with actual post-attach counter advancement.
            if import -window "$win" "$out/dashboard-next.png" 2>/dev/null; then
                info="$(identify -format '%w %h %k' "$out/dashboard-next.png" 2>/dev/null || true)"
                if read -r width height colors <<< "$info" &&
                   [[ "$width" =~ ^[0-9]+$ && "$height" =~ ^[0-9]+$ && "$colors" =~ ^[0-9]+$ ]] &&
                   ((width>=640 && height>=360 && colors>=32)); then
                    name="dashboard-$(printf '%03d' "$dash").png"
                    mv "$out/dashboard-next.png" "$out/$name"
                    printf 'sample=%s post_attach_frames=%s width=%s height=%s colors=%s\n' \
                        "$name" "$frame" "$width" "$height" "$colors" >> "$out/dashboard-samples.txt"
                    dash=$((dash+1));last_dash="$frame"
                else
                    rm -f "$out/dashboard-next.png"
                fi
            fi
        fi
    fi
    if ((dash>=dash_samples)); then break; fi
    sleep 0.4
done
if [[ "$perf_started" == true ]]; then
    wait %perf 2>/dev/null || sleep 26
    perf report -i "$out/perf.data" --stdio --no-children --sort comm > "$out/perf-threads.txt" 2>&1 || true
    perf report -i "$out/perf.data" --stdio --no-children --sort comm,dso -g none > "$out/perf-dsos.txt" 2>&1 || true
    perf report -i "$out/perf.data" --stdio --no-children --sort dso,sym -g none --percent-limit 0.2 > "$out/perf-symbols.txt" 2>&1 || true
    # Callers of the host threads' time, to tell rendering from presentation.
    perf report -i "$out/perf.data" --stdio --children --comm dash_17559 --sort dso,sym -g caller,0.5,callee --percent-limit 2 > "$out/perf-main-callers.txt" 2>&1 || true
    perf report -i "$out/perf.data" --stdio --no-children --comm dash_17559 --sort dso,sym -g none --percent-limit 0.3 > "$out/perf-main-symbols.txt" 2>&1 || true
fi
alive=false
if kill -0 "$pid" 2>/dev/null; then
    alive=true
    # No forced guest-shutdown assertion is confused with a boot fault.
    kill -KILL "$pid" 2>/dev/null || true
fi
set +e
wait "$pid"; status=$?
set -e
trap - EXIT
printf 'intro_frames=%s\npost_handoff_frames=%s\nalive_at_capture_end=%s\nexit_code=%s\nmenu_visually_verified=false\naudio_audibly_verified=false\n' \
  "$intro" "$dash" "$alive" "$status" > "$out/receipt.txt"
grep -E '^METRO_(INTRO|BOOT) (pass|fail|original_entry|original_return|original_initial_update_event|post_handoff_frames|guest_exit)' "$out/integrated.log" >> "$out/receipt.txt" || true
printf 'requested_guest_mode=%sx%s\nrender_scale=1x1\nasync_shader_compilation=false\nguest_clock=%s\n' "$mode_width" "$mode_height" "$guest_clock" >> "$out/receipt.txt"
placeholder_frames="$(grep -c 'Skipping Vulkan frame presentation due to async placeholder draw' "$out/integrated.log" || true)"
printf 'placeholder_draw_frames=%s\n' "$placeholder_frames" >> "$out/receipt.txt"
grep -E '^METRO_BOOT exit_reason=' "$out/integrated.log" >> "$out/receipt.txt" || true
cat "$out/dashboard-samples.txt" >> "$out/receipt.txt"
cat "$out/receipt.txt"
for gate in "METRO_INTRO pass loaded_as_user_module" "METRO_INTRO pass original_completion" "METRO_BOOT pass xam_attach" "METRO_BOOT pass dashboard_entry"; do
    grep -Fxq "$gate" "$out/integrated.log"
done
test "$placeholder_frames" -eq 0
test "$intro" -gt 0
test "$dash" -eq "$dash_samples"
test "$alive" = true

# Require the original event and original graceful-control return, in order.
# A successful visual capture cannot excuse a missing lifecycle transition.
python - "$out/integrated.log" <<'PY'
import sys
from pathlib import Path
lines=Path(sys.argv[1]).read_text(errors="replace").splitlines()
def first(prefix):
    return next((i for i,l in enumerate(lines) if l.startswith(prefix)),None)
events=[first(p) for p in (
    "METRO_INTRO original_entry ",
    "METRO_INTRO original_initial_update_event signaled",
    "METRO_INTRO pass control_return argument=0 flag_b=1",
    "METRO_INTRO pass original_completion",
    "METRO_BOOT pass xam_attach",
    "METRO_BOOT pass dashboard_entry",
)]
if any(x is None for x in events) or events!=sorted(set(events)):
    raise SystemExit("Original event-driven intro lifecycle not verified")
print("Original event-driven intro lifecycle verified; visual/audio fidelity remains unverified.")
PY
