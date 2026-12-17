#!/usr/bin/env bash
# Capture only the actual guest window after the SDK reports title frames.
# A captured candidate is NOT proof that the dashboard menu has loaded.
set -euo pipefail
if [ "$#" -ne 2 ]; then echo "usage: $0 HOST_BUILD_DIR RUNTIME_ROOT" >&2; exit 2; fi
script_dir="$(cd "$(dirname "$0")" && pwd)"
native="$(realpath "$1")"
root="$(realpath "$2")"
variant="${METRO_CAPTURE_VARIANT:-baseline}"
mode_args=(--ui.video_mode_width=1280 --ui.video_mode_height=720)
case "$variant" in
  baseline) out="$native/metro-capture"; quad=false;;
  quad) out="$native/metro-capture-quad"; quad=true;;
  audio) out="$native/metro-capture-audio"; quad=false;;
  system) out="$native/metro-capture-system"; quad=false;;
  1080p)
    out="$native/metro-capture-1080p"
    quad=false
    mode_args=(--ui.video_mode_width=1920 --ui.video_mode_height=1080)
    ;;
  guide) out="$native/metro-capture-guide"; quad=false;;
  create-profile) out="$native/metro-capture-create-profile"; quad=false;;
  live-signin) out="$native/metro-capture-live-signin"; quad=false;;
  text-fit) out="$native/metro-capture-text-fit"; quad=false;;
  *) echo "Unknown capture variant: $variant" >&2; exit 2;;
esac
mkdir -p "$out"
# Each capture has its own private storage. The integrated run stages only
# the pinned synthetic package through the packaged profile importer.
user_root="$(mktemp -d "$out/user.XXXXXXXX")"
# Content a retail hard drive carries before any download (tools/stage_hdd_content.py): the
# dashboard's gamer picture packages.
if [ -n "${X360_METRO_HDD_CONTENT:-}" ] && [ -d "$X360_METRO_HDD_CONTENT/Content" ]; then
  mkdir -p "$user_root/metro-17559/profile-storage"
  cp -R "$X360_METRO_HDD_CONTENT/Content" "$user_root/metro-17559/profile-storage/"
fi
rm -f "$out"/candidate-*.png "$out"/input-*.png "$out/next.png" "$out/receipt.txt" "$out/boot.log"
export X360_METRO_BOOT=1
export X360_METRO_LOCAL_PROFILES=1
export X360_METRO_TEXT_CLIP_TRACE=1
if [[ "$variant" == audio || "$variant" == system || "$variant" == create-profile || "$variant" == live-signin ]]; then
  unset X360_METRO_INTRO
fi
if [[ "$variant" == audio ]]; then
  export SDL_AUDIO_DRIVER=pulseaudio
  export SDL_AUDIODRIVER=pulseaudio
else
  export SDL_AUDIODRIVER=dummy
fi
export SDL_VIDEODRIVER=x11
export XDG_RUNTIME_DIR="$out/xdg"
mkdir -p "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
cd "$native"
profile_args=()
profile_fixture=empty
if [[ "$variant" == create-profile ]]; then
  export X360_METRO_PROFILE_PROBE=1
  export X360_METRO_GUIDE_LAUNCH=1
  unset X360_METRO_PROFILE_FIXTURE
  printf '%s\n' "$user_root" > "$out/profile-user-root.txt"
fi
if [[ "$variant" == live-signin ]]; then
  # The project's Live service issues an account; the launcher saves it into a new profile
  # through the original XamProfileCreate and XamProfileSaveAccountInfo before the dashboard runs.
  export X360_METRO_PROFILE_PROBE=1
  export X360_METRO_GUIDE_LAUNCH=1
  unset X360_METRO_PROFILE_FIXTURE
  python3 -c 'import cryptography' 2>/dev/null || python3 -m pip install --quiet cryptography
  # This name is only read back by OCR, never typed: lower-case letters that OCR keeps
  # apart (digits such as 9 and 5 read as S, and g, j, q and l are easily misread).
  letters=abcdefhkmnprstuvwxyz
  gamertag=""
  for _ in $(seq 1 8); do gamertag+="${letters:RANDOM%${#letters}:1}"; done
  python3 "$script_dir/../services/live/accounts.py" create "$gamertag" "$out/live-account.bin" \
    | tee "$out/live-account.txt"
  export X360_METRO_LIVE_ACCOUNT="$out/live-account.bin"
  # Enhanced, opt-in (records/patches.tsv metro_unsigned_epix_home): the dashboard takes the
  # Live service's home without Microsoft's signature.
  export X360_METRO_UNSIGNED_EPIX=1
fi
# The system extended partition of a console updated to 17559 (the system update's loose
# $SystemUpdate files and system.manifest), a fresh writable copy per run: XAM's package
# manager deletes packages the manifest does not name.
system_ext_args=()
live_args=()
if [ -n "${X360_METRO_SYSTEM_EXT:-}" ]; then
  rm -rf "$out/system-ext"
  cp -r "$X360_METRO_SYSTEM_EXT" "$out/system-ext"
  system_ext_args=(--title.system_ext_root="$out/system-ext")
  live_args=(--system-manifest "$X360_METRO_SYSTEM_EXT/system.manifest")
fi
# The system auxiliary partition (\sap) of a console that has signed in to Live: the system
# online manifest it cached, which Live names and the logon loads. A fresh writable copy per run.
if [ -n "${X360_METRO_SYSTEM_AUX:-}" ]; then
  rm -rf "$out/system-aux"
  cp -r "$X360_METRO_SYSTEM_AUX" "$out/system-aux"
  system_ext_args+=(--title.system_aux_root="$out/system-aux")
  live_args+=(--system-online-manifest "$(ls "$X360_METRO_SYSTEM_AUX"/online/system.online.manifest.* | head -1)")
fi
if [ "${X360_METRO_PROFILE_PROBE:-0}" = 1 ]; then
  if [ -n "${X360_METRO_PROFILE_FIXTURE:-}" ]; then
    python "$script_dir/verify_metro_profile_storage.py" stage-live-fixture \
      "$X360_METRO_PROFILE_FIXTURE" "$user_root"
    profile_fixture=staged
  fi
  export X360_METRO_PROFILE_TRACE=1
  export X360_METRO_GUIDE_TRACE=1
  export X360_METRO_GUIDE_UI="${X360_METRO_GUIDE_UI:-1}"
  profile_args=(--hid.guide_button=true --hid.keybind_guide=F9)
fi
# Genuine Live content (tools/stage_live_content.py) and the Epix layout to show, when the run
# has them.
if [ -n "${X360_METRO_LIVE_CONTENT:-}" ]; then
  live_args+=(--live-content "$X360_METRO_LIVE_CONTENT")
fi
if [ -n "${X360_METRO_EPIX_LAYOUT:-}" ]; then
  live_args+=(--epix-layout "$X360_METRO_EPIX_LAYOUT")
fi
# The project's own Live service, reached through the hosted router at port + offset.
live_offset=20000
python3 -c 'import cryptography' 2>/dev/null || python3 -m pip install --quiet cryptography
python3 "$script_dir/../services/live/server.py" --port-offset "$live_offset" --log "$out/live.log" \
  "${live_args[@]}" > /dev/null 2>&1 &
live_pid=$!
./dash_17559 --title.game_root="$root" --kernel.live_port_offset="$live_offset" --title.entry=dash.xex --app.user_root="$user_root" \
  "${system_ext_args[@]}" --gpu.vulkan.force_convert_quad_lists_to_triangle_lists="$quad" \
  --ui.title="Metro 17559 Native Boot" --ui.fullscreen=false \
  --ui.window_width=1280 --ui.window_height=720 "${mode_args[@]}" \
  --gpu.resolution_scale_x=1 --gpu.resolution_scale_y=1 --gpu.xenos.async_shader_compilation=false \
  --gpu.driver=vulkan --gpu.vulkan.sparse_shared_memory=false --hid.mnk_mode=true --hid.mnk_mouse=false --hid.mnk_passthrough=false --hid.guide_button=true --hid.keybind_guide=F9 --hid.keybind_dpad_up=W,Up,Shift+Up --hid.keybind_dpad_down=S,Down,Shift+Down --hid.keybind_dpad_left=A,Left,Shift+Left --hid.keybind_dpad_right=D,Right,Shift+Right --hid.keybind_a=Space,Return --hid.keybind_b=Escape,Backspace --hid.keybind_x=X --hid.keybind_y=Y --hid.keybind_left_shoulder=Q --hid.keybind_right_shoulder=E --hid.keybind_left_trigger=1 --hid.keybind_right_trigger=3 --hid.keybind_back=Tab --hid.keybind_start=F10 --hid.keybind_lstick_up=Shift+W --hid.keybind_lstick_down=Shift+S --hid.keybind_lstick_left=Shift+A --hid.keybind_lstick_right=Shift+D --hid.keybind_rstick_up=Ctrl+Up --hid.keybind_rstick_down=Ctrl+Down --hid.keybind_rstick_left=Ctrl+Left --hid.keybind_rstick_right=Ctrl+Right \
  "${profile_args[@]}" --log.level=info --log.flush_level=info > "$out/boot.log" 2>&1 &
pid=$!
held_key=""
cleanup() {
  if [ -n "$held_key" ]; then xdotool keyup "$held_key" || true; fi
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in 1 2 3 4 5; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -KILL "$pid" 2>/dev/null || true
  fi
  wait "$pid" 2>/dev/null || true
}
cleanup_all() {
  cleanup
  kill "$live_pid" 2>/dev/null || true
  wait "$live_pid" 2>/dev/null || true
}
trap cleanup_all EXIT
trap 'exit 124' TERM INT
# A splash screen may be the first nonblank frame. Retain a sequence of
# authentic, independently presented frames for visual menu inspection.
samples=0
last_frame=0
last_sample=0
: > "$out/receipt.txt"
printf 'menu_visually_verified=false\nvariant=%s\nquad_conversion=%s\nsynthetic_profile_fixture=%s\nprofile_probe=%s\nguide_ui=%s\n' "$variant" "$quad" "$profile_fixture" "${X360_METRO_PROFILE_PROBE:-0}" "${X360_METRO_GUIDE_UI:-0}" >> "$out/receipt.txt"
for tick in $(seq 1 65); do
  kill -0 "$pid" 2>/dev/null || break
  frame="$(grep -E '^METRO_BOOT frames [1-9][0-9]*$' "$out/boot.log" | tail -n 1 | awk '{print $3}' || true)"
  if grep -Fxq "METRO_BOOT pass dashboard_entry" "$out/boot.log" &&
     [[ "$frame" =~ ^[1-9][0-9]*$ ]] &&
     [ "$frame" -gt "$last_frame" ] &&
     { [ "$samples" -eq 0 ] || [ "$((tick-last_sample))" -ge 8 ]; }; then
    win="$(xdotool search --all --onlyvisible --pid "$pid" --name 'Metro 17559 Native Boot' 2>/dev/null | head -n 1 || true)"
    if [ -n "$win" ] && import -window "$win" "$out/next.png" 2>/dev/null; then
      info="$(identify -format '%w %h %k' "$out/next.png" 2>/dev/null || true)"
      if read -r width height colors <<< "$info" &&
         [[ "$width" =~ ^[0-9]+$ && "$height" =~ ^[0-9]+$ && "$colors" =~ ^[0-9]+$ ]] &&
         [ "$width" -ge 640 ] && [ "$height" -ge 360 ] && [ "$colors" -ge 32 ] &&
         kill -0 "$pid" 2>/dev/null; then
        samples=$((samples+1))
        last_sample="$tick"
        last_frame="$frame"
        name="$(printf 'candidate-%02d.png' "$samples")"
        mv "$out/next.png" "$out/$name"
        printf 'sample=%s guest_frames=%s width=%s height=%s colors=%s\n' \
          "$name" "$frame" "$width" "$height" "$colors" >> "$out/receipt.txt"
        (cd "$out" && sha256sum "$name") >> "$out/receipt.txt"
        if [ "$samples" -ge 4 ]; then break; fi
      fi
    fi
  fi
  sleep 1
done
printf 'captured_samples=%s\n' "$samples" >> "$out/receipt.txt"
# Fail the baseline if the known incomplete-pipeline draw path was observed.
placeholder_frames="$(grep -c 'Skipping Vulkan frame presentation due to async placeholder draw' "$out/boot.log" || true)"
printf 'guest_mode=%sx%s\nrender_scale=1x1\nasync_shader_compilation=false\nplaceholder_draw_frames=%s\n' "${mode_args[0]#*=}" "${mode_args[1]#*=}" "$placeholder_frames" >> "$out/receipt.txt"
if [ "$placeholder_frames" -ne 0 ]; then
  echo "The capture encountered asynchronous placeholder draws." >&2
  exit 1
fi
grep -E '^METRO_BOOT (pass|fail|frames|guest_exit)|^METRO_GUIDE_LAUNCH ' "$out/boot.log" >> "$out/receipt.txt" || true
cat "$out/receipt.txt"
if [ "$samples" -eq 0 ]; then
  echo "No live, nonblank title-frame candidate captured." >&2
  # Preserve fatal startup evidence even if teardown/audio logs bury it.
  # Only this synthetic CI session is inspected; no imported profile is present.
  grep -Ei "bugcheck|STOP:? 0x|DeviceAuth|00474000|NtDeviceIoControlFile|METRO_BOOT (fail|guest_exit)|exception: SIG" "$out/boot.log" | tail -n 80 >&2 || true
  tail -n 100 "$out/boot.log" >&2
  exit 1
fi
if ! kill -0 "$pid" 2>/dev/null; then
  echo "Guest exited before capture completed; candidates are diagnostic only." >&2
  tail -n 100 "$out/boot.log" >&2
  exit 1
fi
# The candidate series must be complete, not just one animated splash frame.
if [ "$samples" -ne 4 ]; then
  echo "Only $samples of four genuine live frame candidates captured." >&2
  exit 1
fi
if [[ "$variant" == quad || "$variant" == 1080p ]]; then
  # These comparisons need actual title frames without additional navigation.
  printf 'comparison_only=true\n' >> "$out/receipt.txt"
  exit 0
fi
printf 'navigation_visually_verified=false\n' >> "$out/receipt.txt"
win="$(xdotool search --all --onlyvisible --pid "$pid" --name 'Metro 17559 Native Boot' 2>/dev/null | head -n 1 || true)"
if [ -z "$win" ] || ! xdotool windowfocus --sync "$win"; then
  echo "Could not focus original dashboard window for navigation probe." >&2
  exit 1
fi
# Test both axes; a blocked direction is not itself an input failure.
read_frame() {
  grep -E '^METRO_BOOT frames [1-9][0-9]*$' "$out/boot.log" | tail -n 1 | awk '{print $3}' || true
}
# Waits up to seconds (third argument, default 6) for delta more guest-presented frames.
wait_frames() {
  local before="$1" delta="$2" seconds="${3:-6}" after
  [[ "$before" =~ ^[0-9]+$ ]] || return 1
  for _ in $(seq 1 $((seconds*2))); do
    kill -0 "$pid" 2>/dev/null || return 1
    after="$(read_frame)"
    if [[ "$after" =~ ^[0-9]+$ ]] && ((after>=before+delta)); then
      printf '%s' "$after"; return 0
    fi
    sleep 0.5
  done
  return 1
}
# Keep a key held until the original guest actually samples that pad bit.
# Release on success, timeout, or shutdown. This is input synchronization,
# not a guest startup delay; no press is fabricated by the harness.
pulse_key() {
  local key="$1" expected="$2" start pressed=0 released=0
  start="$(wc -l < "$out/boot.log")"
  held_key="$key"
  xdotool keydown "$key"
  for _ in $(seq 1 40); do
    kill -0 "$pid" 2>/dev/null || break
    if tail -n "+$((start+1))" "$out/boot.log" | grep -F 'METRO_GUEST_PAD context=10000001 user=0' | grep -F "buttons=0x$expected" >/dev/null; then
      pressed=1; break
    fi
    sleep 0.1
  done
  xdotool keyup "$key"
  held_key=""
  if ((pressed)); then
    for _ in $(seq 1 40); do
      kill -0 "$pid" 2>/dev/null || break
      if tail -n "+$((start+1))" "$out/boot.log" | awk -v wanted="$expected" '
        /METRO_GUEST_PAD context=10000001 user=0/ {
          if (index(tolower($0),"buttons=0x" wanted)) p=1
          else if(p && index(tolower($0),"buttons=0x0000")) r=1
        } END {exit !(p && r)}'; then released=1; break; fi
      sleep 0.1
    done
  fi
  printf 'pulse_key=%s mask=%s press=%s release=%s\n' "$key" "$expected" "$pressed" "$released" >> "$out/receipt.txt"
  ((pressed && released))
}
if [[ "$variant" == create-profile ]]; then
  profile_failed() {
    printf 'profile_creation_result=%s\n' "$1" | tee -a "$out/receipt.txt" >&2
    exit 1
  }
  profile_screen() {
    local name="$1"
    import -window "$win" "$out/$name.png" || return 1
    convert "$out/$name.png" -crop 900x560+190+80 +repage -colorspace gray -resize 180% png:- |
      tesseract stdin stdout -l eng --psm 11 2>/dev/null > "$out/$name.txt" || return 1
    printf 'profile_creation_ocr frame=%s labels=%s\n' "$name" "$(paste -sd '|' "$out/$name.txt")"
  }
  wait_profile_trace() {
    local trace="$1"
    for _ in $(seq 1 30); do
      if grep -Eq "$trace" "$out/boot.log"; then return 0; fi
      kill -0 "$pid" 2>/dev/null || return 1
      sleep 0.5
    done
    return 1
  }

  # The Guide frame appears before its menu entries are populated, so a
  # fixed frame count can capture an empty blade. Re-read the screen until
  # the original menu shows a profile option, with a bounded wait.
  guide_ready() {
    local name="$1" labels="$out/$1.txt"
    for _ in $(seq 1 10); do
      profile_screen "$name" || return 1
      grep -Eiq "$create_label|sign[[:space:]]+in" "$labels" && return 0
      kill -0 "$pid" 2>/dev/null || return 1
      local now; now="$(read_frame)"
      wait_frames "$now" 6 >/dev/null || return 1
    done
    return 0
  }
  create_label='create[[:space:]]+((new|gamer)[[:space:]]+)?profile'
  before="$(read_frame)"
  pulse_key F9 0400 || profile_failed guide_input_failed
  wait_frames "$before" 12 >/dev/null || profile_failed guide_frames_stalled
  guide_ready profile-guide || profile_failed guide_capture_failed
  guide_labels="$out/profile-guide.txt"
  if ! grep -Eiq "$create_label" "$guide_labels"; then
    grep -Eiq 'sign[[:space:]]+in' "$guide_labels" || profile_failed guide_profile_options_unrecognized
    before="$(read_frame)"
    pulse_key space 1000 || profile_failed profile_menu_input_failed
    wait_frames "$before" 12 >/dev/null || profile_failed profile_menu_frames_stalled
    guide_ready profile-selection || profile_failed profile_menu_capture_failed
    guide_labels="$out/profile-selection.txt"
    grep -Eiq "$create_label" "$guide_labels" || profile_failed create_profile_option_unrecognized
  fi
  # In the signed-out Guide, Create Profile follows Sign In.
  if awk 'tolower($0) ~ /create[[:space:]]+((new|gamer)[[:space:]]+)?profile/ {exit}
          tolower($0) ~ /^[[:space:]]*sign in/ {found=1} END {exit !found}' "$guide_labels"; then
    down_presses=1
    # The signed-out Guide can start on Xbox Home before Sign In.
    if grep -Eiq '^[[:space:]]*xbox[[:space:]]+home[[:space:]]*$' "$guide_labels"; then
      down_presses=2
    fi
    for ((move=0; move<down_presses; move++)); do
      before="$(read_frame)"
      pulse_key s 0002 || profile_failed create_profile_focus_failed
      wait_frames "$before" 5 >/dev/null || profile_failed create_profile_focus_frames_stalled
    done
  fi
  before="$(read_frame)"
  pulse_key space 1000 || profile_failed create_profile_input_failed
  wait_frames "$before" 8 >/dev/null || profile_failed create_profile_frames_stalled
  profile_screen profile-create || profile_failed create_profile_capture_failed
  wait_profile_trace 'api=XamShowCreateProfileUI |module=generated_createprofile ' ||
    profile_failed create_profile_entry_unobserved

  if ! grep -q 'METRO_PROFILE_TRACE module=generated_vk ' "$out/boot.log"; then
    if grep -Eiq 'hard[[:space:]]+(drive|disk)' "$out/profile-create.txt"; then
      pulse_key space 1000 || profile_failed local_device_input_failed
    fi
    wait_profile_trace 'METRO_PROFILE_TRACE module=generated_vk ' ||
      profile_failed keyboard_entry_unobserved
  fi
  before="$(read_frame)"
  wait_frames "$before" 5 >/dev/null || profile_failed keyboard_frames_stalled
  profile_screen profile-keyboard || profile_failed keyboard_capture_failed
  grep -Eiq 'gamertag|profile name|done|backspace' "$out/profile-keyboard.txt" ||
    profile_failed keyboard_unrecognized
  # The keyboard opens with the default Player1 selected. Type a random name
  # with the original on-screen keys: X (Backspace) clears the selection,
  # the D pad moves over the 10x4 character grid and A enters a character.
  profile_screen profile-default-name || profile_failed keyboard_text_capture_failed
  grid=(1234567890 qwertyuiop "asdfghjkl-" "zxcvbnm_@.")
  # Letters and digits OCR cannot confuse (no i, l, o, 0 or 1).
  letters=abcdefghjkmnpqrstuvwxyz
  pool=abcdefghjkmnpqrstuvwxyz23456789
  gamertag="${letters:RANDOM%${#letters}:1}"
  for _ in $(seq 1 7); do gamertag+="${pool:RANDOM%${#pool}:1}"; done
  printf 'profile_gamertag=%s\n' "$gamertag" >> "$out/receipt.txt"
  pulse_key x 4000 || profile_failed keyboard_clear_input_failed
  # Read the focused key from the screen: the keyboard spans 800x240
  # pixels at (238,332); the character grid inside it is 10x4 keys of 51x40
  # pixels from (384,332), with Left/Symbols/Caps to its left,
  # Right/Accents/Done to its right and Backspace/Space below. The focused
  # key is green. A held D pad can repeat, so every move is checked.
  focused_key() {
    import -window "$win" "$out/profile-keyboard-focus.png" 2>/dev/null || return 1
    convert "$out/profile-keyboard-focus.png" -crop 800x240+238+332 +repage -scale '200x60!' txt:- 2>/dev/null |
      python3 -c '
import re,sys
xs=[];ys=[]
for line in sys.stdin:
    m=re.match(r"(\d+),(\d+): \(([\d.]+),([\d.]+),([\d.]+)",line)
    if not m: continue
    x,y=int(m[1]),int(m[2]); red,green,blue=(float(v) for v in m.groups()[2:])
    if green-max(red,blue)>60: xs.append(x*4+238); ys.append(y*4+332)
if not xs: print("none"); sys.exit()
cx=sum(xs)/len(xs); cy=sum(ys)/len(ys)
if cx<384: print("left")
elif cx>892: print("right")
elif cy>492: print("below")
else: print(f"{int((cy-332)//40.5)} {int((cx-384)//50.8)}")'
  }
  # The focus highlight animates from key to key over several frames, and a read taken during
  # the move sees it still on the old key (run 49913007211 oscillated down-down-up-up and typed
  # s for x and o for p). Read until two reads a few frames apart agree.
  settled_key() {
    local last now pos
    last="$(focused_key)" || return 1
    for _ in $(seq 1 12); do
      now="$(read_frame)"; wait_frames "$now" 3 >/dev/null || true
      pos="$(focused_key)" || return 1
      [[ "$pos" == "$last" ]] && { printf '%s\n' "$pos"; return 0; }
      last="$pos"
    done
    printf '%s\n' "$pos"
  }
  type_gamertag() {
    for ((i=0;i<${#gamertag};i++)); do
      ch="${gamertag:i:1}"
      for r in 0 1 2 3; do
        line="${grid[r]}"; idx="${line%%"$ch"*}"
        if [[ "$idx" != "$line" ]]; then trow=$r;tcol=${#idx};break; fi
      done
      unfocused=0
      for _ in $(seq 1 40); do
        pos="$(settled_key)" || profile_failed keyboard_focus_capture_failed
        case "$pos" in
          # No green key: focus is above the keys, on the text field.
          none) ((++unfocused<=3)) || profile_failed keyboard_focus_not_found
                pulse_key s 0002 || profile_failed keyboard_move_failed; continue;;
          left) pulse_key d 0008 || profile_failed keyboard_move_failed; continue;;
          right) pulse_key a 0004 || profile_failed keyboard_move_failed; continue;;
          below) pulse_key w 0001 || profile_failed keyboard_move_failed; continue;;
        esac
        read -r row col <<< "$pos"
        if ((row<trow)); then pulse_key s 0002 || profile_failed keyboard_move_failed
        elif ((row>trow)); then pulse_key w 0001 || profile_failed keyboard_move_failed
        elif ((col<tcol)); then pulse_key d 0008 || profile_failed keyboard_move_failed
        elif ((col>tcol)); then pulse_key a 0004 || profile_failed keyboard_move_failed
        else break; fi
      done
      [[ "$pos" == "$trow $tcol" ]] || profile_failed keyboard_focus_unreached
      # Let the focus settle before selecting, so the press is not taken
      # while the keyboard is still moving.
      now="$(read_frame)"; wait_frames "$now" 3 >/dev/null || true
      pulse_key space 1000 || profile_failed keyboard_type_failed
      now="$(read_frame)"; wait_frames "$now" 2 >/dev/null || true
    done
  }
  typed=false
  for attempt in 1 2 3; do
    type_gamertag
    before="$(read_frame)"
    wait_frames "$before" 4 >/dev/null || profile_failed keyboard_frames_stalled
    profile_screen profile-name || profile_failed keyboard_text_capture_failed
    # Read the text field alone (712x42 at 238,256) as one line.
    convert "$out/profile-name.png" -crop 712x42+238+256 +repage -colorspace gray -resize 300% png:- |
      tesseract stdin stdout -l eng --psm 7 2>/dev/null > "$out/profile-name-field.txt" || true
    printf 'profile_name_field=%s\n' "$(tr -d '\n' < "$out/profile-name-field.txt")" >> "$out/receipt.txt"
    if grep -Fiq "$gamertag" "$out/profile-name-field.txt"; then typed=true; break; fi
    # A dropped or doubled character: erase what was typed and start again.
    for _ in $(seq 1 15); do pulse_key x 4000 || profile_failed keyboard_clear_input_failed; done
  done
  [[ "$typed" == true ]] || profile_failed keyboard_name_not_typed
  pulse_key F10 0010 || profile_failed keyboard_submit_input_failed
  printf 'profile_creation_submit=true\n' >> "$out/receipt.txt"

  before="$(read_frame)"
  wait_frames "$before" 8 >/dev/null || profile_failed profile_submit_frames_stalled
  profile_screen profile-submitted || profile_failed profile_submit_capture_failed
  if grep -Eiq 'must[[:space:]]+begin[[:space:]]+with[[:space:]]+a[[:space:]]+letter' "$out/profile-submitted.txt"; then
    profile_failed keyboard_name_rejected
  fi
  if grep -Eiq 'hard[[:space:]]+(drive|disk)' "$out/profile-submitted.txt"; then
    pulse_key space 1000 || profile_failed local_device_input_failed
  fi
  written=false
  for _ in $(seq 1 30); do
    for package in "$user_root"/metro-17559/profile-storage/Content/*/FFFE07D1/00010000/*; do
      if [[ -f "$package" && -s "$package" ]]; then written=true; fi
    done
    [[ "$written" == true ]] && break
    kill -0 "$pid" 2>/dev/null || profile_failed host_exited_after_submit
    sleep 0.5
  done
  if [[ "$written" != true ]]; then
    profile_screen profile-no-package || true
    profile_failed no_package_written
  fi
  printf 'profile_creation_result=guest_package_written\n' >> "$out/receipt.txt"

  # Signed in: the original UI shows the new gamertag. Read the whole screen
  # after the Guide settles, then on Home, then in the Guide again.
  full_screen() {
    local name="$1"
    import -window "$win" "$out/$name.png" || return 1
    { convert "$out/$name.png" -colorspace gray -resize 200% png:- |
        tesseract stdin stdout -l eng --psm 11 2>/dev/null
      convert "$out/$name.png" -colorspace gray -negate -resize 300% png:- |
        tesseract stdin stdout -l eng --psm 11 2>/dev/null; } > "$out/$name.txt" || return 1
    printf 'profile_signin_ocr frame=%s labels=%s\n' "$name" "$(paste -sd '|' "$out/$name.txt")"
  }
  signed_in=false
  shows_gamertag() { grep -Fiq "$gamertag" "$out/$1.txt" && signed_in=true; }
  # With the profile written, the original flow opens the avatar mini creator
  # (Guide.AvatarMiniCreator, run 49932696791: "Express yourself with an avatar"). It draws
  # nothing new while it waits for a choice, so take the highlighted avatar with A, as a player
  # would, and A again on any confirmation, until it closes.
  avatar_chosen=false
  for attempt in 1 2 3 4; do
    profile_screen "profile-avatar-$attempt" || profile_failed avatar_capture_failed
    grep -Eiq 'avatar|customi[sz]e' "$out/profile-avatar-$attempt.txt" || break
    pulse_key space 1000 || profile_failed avatar_input_failed
    avatar_chosen=true
    before="$(read_frame)"
    wait_frames "$before" 4 20 >/dev/null || profile_failed avatar_frames_stalled
  done
  printf 'profile_avatar_chosen=%s\n' "$avatar_chosen" >> "$out/receipt.txt"
  before="$(read_frame)"
  wait_frames "$before" 30 20 >/dev/null || profile_failed signin_frames_stalled
  full_screen profile-signed-in || profile_failed signin_capture_failed
  shows_gamertag profile-signed-in || true
  # The flow ends on its Save Profile summary (Join Xbox Live, Customize Profile, Done; run
  # 49941039646): take Done, two rows below the focused Join Xbox Live, as a player would.
  if grep -Fiq 'Customize Profile' "$out/profile-signed-in.txt"; then
    pulse_key s 0002 || profile_failed signin_done_input_failed
    pulse_key s 0002 || profile_failed signin_done_input_failed
    pulse_key space 1000 || profile_failed signin_done_input_failed
  else
    pulse_key BackSpace 2000 || profile_failed signin_back_input_failed
  fi
  before="$(read_frame)"
  wait_frames "$before" 30 20 >/dev/null || profile_failed home_frames_stalled
  full_screen profile-home || profile_failed home_capture_failed
  shows_gamertag profile-home || true
  pulse_key F9 0400 || profile_failed signin_guide_input_failed
  before="$(read_frame)"
  wait_frames "$before" 30 20 >/dev/null || profile_failed signin_guide_frames_stalled
  full_screen profile-guide-signed-in || profile_failed signin_guide_capture_failed
  shows_gamertag profile-guide-signed-in || true
  printf 'sign_in_verified=%s\n' "$signed_in" | tee -a "$out/receipt.txt"
  [[ "$signed_in" == true ]] || profile_failed gamertag_not_shown
  exit 0
fi

if [[ "$variant" == live-signin ]]; then
  live_failed() {
    printf 'live_signin_result=%s\n' "$1" | tee -a "$out/receipt.txt" >&2
    exit 1
  }
  printf 'live_gamertag=%s\n' "$gamertag" >> "$out/receipt.txt"
  grep -q '^METRO_LIVE pass account_saved' "$out/boot.log" || live_failed account_not_saved
  full_screen() {
    local name="$1"
    import -window "$win" "$out/$name.png" || return 1
    { convert "$out/$name.png" -colorspace gray -resize 200% png:- |
        tesseract stdin stdout -l eng --psm 11 2>/dev/null
      convert "$out/$name.png" -colorspace gray -negate -resize 300% png:- |
        tesseract stdin stdout -l eng --psm 11 2>/dev/null
      # Gamertags in the profile tiles are light grey on grey: stretch that band of the middle
      # of the screen before reading it.
      for stretch in "-resize 300% -level 55%,80%" "-resize 400% -level 60%,78%" \
                     "-resize 400% -level 55%,80% -negate"; do
        # shellcheck disable=SC2086
        convert "$out/$name.png" -crop 1280x420+0+200 +repage -colorspace gray $stretch png:- |
          tesseract stdin stdout -l eng --psm 11 2>/dev/null
      done
      # The Guide writes the signed-in gamertag down its profile blade, rotated a quarter turn:
      # turn that strip upright before reading it.
      convert "$out/$name.png" -crop 70x330+362+195 +repage -rotate -90 -colorspace gray \
        -resize 400% png:- | tesseract stdin stdout -l eng --psm 7 2>/dev/null; } \
      > "$out/$name.txt" || return 1
    printf 'live_signin_ocr frame=%s labels=%s\n' "$name" "$(paste -sd '|' "$out/$name.txt")"
  }
  # The software-rendered CI host presents as few as two frames a second while the sign-in UI and
  # Live logon load, so the live steps allow a minute for their frames.
  settle() { local now; now="$(read_frame)"; wait_frames "$now" "$1" 60 >/dev/null || live_failed "$2"; }
  # Provisioning's one sign-in with the member's Windows Live ID (the end of joining Xbox Live)
  # runs once the dashboard is up; wait for it before using the Guide.
  joined=""
  for _ in $(seq 1 300); do
    kill -0 "$pid" 2>/dev/null || live_failed runtime_exited
    joined="$(grep -m1 -E '^METRO_LIVE join live_signin=|^METRO_LIVE guide_ready=0' "$out/boot.log" || true)"
    [ -n "$joined" ] && break
    sleep 1
  done
  [ -n "$joined" ] || live_failed join_timeout
  grep -E '^METRO_LIVE join ' "$out/boot.log" | sed 's/^METRO_LIVE /live_/; s/ /_/g' >> "$out/receipt.txt"
  # OCR of the thin grey gamertag font drops or doubles a letter now and then: a word within two
  # edits of the gamertag counts.
  lists_gamertag() {
    python3 - "$gamertag" "$@" <<'PY'
import sys
def distance(a, b):
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (x != y))
    return row[-1]
want = sys.argv[1].lower()
words = []
for path in sys.argv[2:]:
    for line in open(path, errors="replace").read().lower().splitlines():
        words += line.split()
        # OCR sometimes splits the gamertag ("nyvtx pbf"): also try each line without spaces.
        words.append("".join(line.split()))
sys.exit(0 if any(distance(w, want) <= 2 for w in words) else 1)
PY
  }
  # When provisioning's join already signed the member in to Live (XamUserLogon with the Live
  # flags returned 0), the profile is on Live without the Guide's Sign In list: check the
  # dashboard and the Guide show the gamertag, and record what the service saw of the logon.
  if [[ "$joined" == "METRO_LIVE join live_signin=0x0" ]]; then
    settle 30 joined_frames_stalled
    # The top-right status alternates the gamertag with the friends, messages and gamerscore
    # counters for a few seconds at a time: keep each distinct look of that corner over 40 s.
    for n in $(seq 1 20); do
      import -window "$win" -crop 480x110+800+30 +repage "$out/live-status-$n.png" 2>/dev/null || break
      for k in $(seq 1 $((n - 1))); do
        if [ -f "$out/live-status-$k.png" ] && cmp -s <(convert "$out/live-status-$k.png" rgb:-) \
            <(convert "$out/live-status-$n.png" rgb:-); then rm -f "$out/live-status-$n.png"; break; fi
      done
      sleep 2
    done
    full_screen live-joined-home || live_failed joined_capture_failed
    # The dashboard greets a first Live sign-in with dialogs, answered as a user would: Data
    # Sharing (Learn More focused) takes Continue, below it; a Live service the project does not
    # answer yet brings a status popup (8b010002, "Some Xbox Live content is temporarily
    # unavailable"), whose code is noted before taking OK.
    answered=0
    answer_dialogs() {
      local frame="$1" n
      for n in 1 2 3 4 5 6; do
      dialog=$((answered + 1))
      # OCR runs the title together ("DataSharing") and puts the status code on a line of its
      # own (run 49185999565).
      if grep -qiE 'data[[:space:]]*sharing' "$out/$frame.txt"; then
        printf 'live_dialog_%d=data_sharing\n' "$dialog" >> "$out/receipt.txt"
        pulse_key s 0002 || live_failed dialog_focus_input_failed
        settle 4 dialog_frames_stalled
        pulse_key space 1000 || live_failed dialog_input_failed
      else
        grep -qiE 'status[[:space:]]*code' "$out/$frame.txt" || return 0
        code="$(grep -oiwE '[0-9a-f]{7,8}' "$out/$frame.txt" | head -n1 || true)"
        printf 'live_dialog_%d=status_%s\n' "$dialog" "$code" >> "$out/receipt.txt"
        pulse_key space 1000 || live_failed dialog_input_failed
      fi
      answered=$dialog
      settle 10 dialog_frames_stalled
      full_screen "$frame" || live_failed joined_capture_failed
      done
    }
    answer_dialogs live-joined-home
    # A signed-in dashboard goes on to ask Live for its content (profile sync, tokens, web
    # services). Give it until the service has been quiet for 30 s (3 min at most), then look
    # at the home screen again.
    if [ -f "$out/live.log" ]; then
      quiet=0; last="$(wc -l < "$out/live.log")"
      for _ in $(seq 1 180); do
        kill -0 "$pid" 2>/dev/null || live_failed runtime_exited
        sleep 1
        now="$(wc -l < "$out/live.log")"
        if [ "$now" = "$last" ]; then quiet=$((quiet + 1)); else quiet=0; last="$now"; fi
        ((quiet >= 30)) && break
      done
      settle 10 home_content_frames_stalled
      full_screen live-joined-home || live_failed joined_capture_failed
      answer_dialogs live-joined-home
    fi
    pulse_key F9 0400 || live_failed guide_input_failed
    settle 20 guide_frames_stalled
    full_screen live-joined-guide || live_failed guide_capture_failed
    # A popup that comes up over the Guide closes it once answered: open the Guide again.
    before=$answered
    answer_dialogs live-joined-guide
    if ((answered > before)); then
      pulse_key F9 0400 || live_failed guide_input_failed
      settle 20 guide_frames_stalled
      full_screen live-joined-guide || live_failed guide_capture_failed
    fi
    shown=false
    lists_gamertag "$out/live-joined-home.txt" "$out/live-joined-guide.txt" && shown=true
    printf 'live_signin_gamertag_shown=%s\n' "$shown" >> "$out/receipt.txt"
    if [ -f "$out/live.log" ]; then
      printf 'live_member_as_rep=%s\n' "$(grep -c 'AS-REP for member' "$out/live.log" || true)" >> "$out/receipt.txt"
      printf 'live_gateway_user_join=%s\n' "$(grep -c 'users now include' "$out/live.log" || true)" >> "$out/receipt.txt"
      printf 'live_presence_alive=%s\n' "$(grep -c 'presence Alive from' "$out/live.log" || true)" >> "$out/receipt.txt"
      printf 'live_service_requests=%s\n' "$(grep -c ' <- ' "$out/live.log" || true)" >> "$out/receipt.txt"
      grep -oE "(service port [0-9]+ request|web request): b?'[A-Z]+ [^ ]+" "$out/live.log" |
        sed -E "s/^.*'([A-Z]+) ([^ ]+)$/live_request=\1_\2/" | sort | uniq -c |
        awk '{print $2"="$1}' >> "$out/receipt.txt" || true
      grep -E 'no service implemented|has no handler yet' "$out/live.log" | sed -E 's/^.* (WARNING) /live_unanswered=/' |
        sort -u >> "$out/receipt.txt" || true
    fi
    [[ "$shown" == true ]] || live_failed gamertag_not_shown
    printf 'live_signin_result=signed_in_by_join\n' | tee -a "$out/receipt.txt"
    # Each other Epix layout the run names: switch the service to it, wait for the console's
    # next home request (it asks about once a minute), and capture the home it then shows.
    if [ -n "${X360_METRO_EPIX_SHOWCASE:-}" ] && [ -n "${X360_METRO_LIVE_CONTENT:-}" ]; then
      pulse_key BackSpace 2000 || true
      for layout in $X360_METRO_EPIX_SHOWCASE; do
        asked="$(grep -c 'GET /epix/' "$out/live.log" || true)"
        if ! python3 "$script_dir/../services/live/epix.py" --content "$X360_METRO_LIVE_CONTENT" \
            "$layout" > /dev/null; then
          printf 'live_layout_%s=not_staged\n' "$layout" >> "$out/receipt.txt"
          continue
        fi
        polled=false
        for _ in $(seq 1 150); do
          kill -0 "$pid" 2>/dev/null || live_failed runtime_exited
          sleep 1
          if (( $(grep -c 'GET /epix/' "$out/live.log" || true) > asked )); then polled=true; break; fi
        done
        settle 30 "layout_${layout}_frames_stalled"
        full_screen "live-layout-$layout" || live_failed layout_capture_failed
        printf 'live_layout_%s=%s\n' "$layout" "$([[ $polled == true ]] && echo captured || echo not_polled)" \
          >> "$out/receipt.txt"
      done
    fi
    exit 0
  fi
  # The signed-out Guide offers Sign In on X; the sign-in UI lists the one profile, chosen with A.
  pulse_key F9 0400 || live_failed guide_input_failed
  settle 20 guide_frames_stalled
  full_screen live-guide || live_failed guide_capture_failed
  pulse_key x 4000 || live_failed signin_input_failed
  # The sign-in UI (signin.xex) can take many seconds to load after X is taken: look again until
  # it lists the profile.
  # The Guide can also miss the press while it is busy (run 49066555319: the pad packet reached
  # the guest, the Guide stayed): when it still shows its Home list, press X again.
  listed=false
  for attempt in 1 2 3 4 5 6; do
    settle 20 signin_frames_stalled
    full_screen live-signin-ui || live_failed signin_capture_failed
    if grep -qx 'Sign In' "$out/live-signin-ui.txt" && lists_gamertag "$out/live-signin-ui.txt"; then
      listed=true
      printf 'live_signin_ui_attempt=%d\n' "$attempt" >> "$out/receipt.txt"
      break
    fi
    if grep -q '^Sign In (1 Profile)' "$out/live-signin-ui.txt"; then
      printf 'live_signin_repress=%d\n' "$attempt" >> "$out/receipt.txt"
      pulse_key x 4000 || live_failed signin_input_failed
    fi
  done
  "$listed" || live_failed profile_not_listed
  pulse_key space 1000 || live_failed profile_select_input_failed
  # A first connection asks for consent ("Do you want to connect, then check for and apply
  # updates?") with No focused: Up to Yes, then A. Then the original Live logon runs against
  # the project's service.
  consented=false
  reselected=0
  for wait in 1 2 3 4 5 6 7 8 9 10; do
    settle 20 signed_in_frames_stalled
    full_screen "live-signed-in-$wait" || live_failed signed_in_capture_failed
    # Choosing a profile closes the sign-in list. If the list is still up, the guest read the
    # press without the list taking it (the press can land between its input polls): press A
    # again, at most twice, and say so in the receipt.
    # The Guide list is titled "Sign In" on a line of its own; the dashboard page behind it
    # reads "sign in or out", so only the open list matches.
    if (( reselected < 2 )) && grep -qx 'Sign In' "$out/live-signed-in-$wait.txt" &&
        lists_gamertag "$out/live-signed-in-$wait.txt"; then
      reselected=$((reselected + 1))
      printf 'live_profile_reselect=%d\n' "$reselected" >> "$out/receipt.txt"
      pulse_key space 1000 || live_failed profile_select_input_failed
      continue
    fi
    if [[ "$consented" == false ]] && grep -Eiq 'want[[:space:]]+to[[:space:]]+connect' "$out/live-signed-in-$wait.txt"; then
      pulse_key w 0001 || live_failed consent_focus_input_failed
      settle 4 consent_frames_stalled
      full_screen live-consent || live_failed consent_capture_failed
      pulse_key space 1000 || live_failed consent_input_failed
      consented=true
      printf 'live_connect_consent=yes\n' >> "$out/receipt.txt"
    fi
  done
  pulse_key BackSpace 2000 || true
  settle 30 home_frames_stalled
  full_screen live-home || live_failed home_capture_failed
  pulse_key F9 0400 || live_failed guide_again_input_failed
  settle 30 guide_again_frames_stalled
  full_screen live-guide-signed-in || live_failed guide_again_capture_failed
  shown=false
  lists_gamertag "$out/live-home.txt" "$out/live-guide-signed-in.txt" && shown=true
  printf 'live_signin_gamertag_shown=%s\n' "$shown" | tee -a "$out/receipt.txt"
  if [ -f "$out/live.log" ]; then
    printf 'live_service_requests=%s\n' "$(grep -c ' <- ' "$out/live.log" || true)" >> "$out/receipt.txt"
  fi
  [[ "$shown" == true ]] || live_failed gamertag_not_shown
  exit 0
fi

if [[ "$variant" == system ]]; then
  capture_system_screen() {
    local name="$1"
    import -window "$win" "$out/$name.png" || return 1
    # Dark list text on the light System Settings panel reads only once thresholded; light
    # text on dark tiles reads only without it. Keep both readings.
    { convert "$out/$name.png" -crop 1280x520+0+160 +repage -colorspace gray -resize 200% png:- |
        tesseract stdin stdout -l eng --psm 11 2>/dev/null
      convert "$out/$name.png" -crop 1280x520+0+160 +repage -colorspace gray -resize 200% \
        -threshold 55% png:- | tesseract stdin stdout -l eng --psm 11 2>/dev/null; } \
      > "$out/$name.txt" || return 1
    printf 'system_probe_ocr frame=%s labels=%s\n' "$name" "$(paste -sd '|' "$out/$name.txt")"
  }
  settings_tiles_visible() {
    local labels="$1"
    grep -Eiq '^[[:space:]]*system[[:space:]]*$' "$labels" &&
      grep -Eiq '^[[:space:]]*(profile|preferences|kinect)[[:space:]]*$' "$labels"
  }
  system_probe_failed() {
    printf 'system_probe_result=%s\n' "$1" | tee -a "$out/receipt.txt" >&2
    if ! kill -0 "$pid" 2>/dev/null; then
      local status=0
      wait "$pid" || status=$?
      printf 'system_probe_host_exit=%s\n' "$status" >> "$out/receipt.txt"
    fi
    exit 1
  }

  settings_found=false
  for tab in $(seq 0 8); do
    capture_system_screen "system-tab-$tab" || system_probe_failed tab_capture_failed
    if settings_tiles_visible "$out/system-tab-$tab.txt"; then
      settings_found=true
      break
    fi
    if ((tab == 8)); then break; fi
    before="$(read_frame)"
    pulse_key e 0200 || system_probe_failed shoulder_input_failed
    wait_frames "$before" 20 >/dev/null || system_probe_failed tab_frames_stalled
  done
  if [[ "$settings_found" != true ]]; then system_probe_failed settings_tiles_unrecognized; fi

  # Keep the Settings hub's initial focus. Up/Left can leave the
  # Settings tiles, which would send Select to a different page.
  before="$(read_frame)"
  wait_frames "$before" 10 >/dev/null || system_probe_failed settings_frames_stalled
  capture_system_screen system-before-select || system_probe_failed before_capture_failed
  settings_tiles_visible "$out/system-before-select.txt" || system_probe_failed settings_tiles_lost
  before="$(read_frame)"
  printf 'system_probe_select_start_frame=%s\n' "$before" >> "$out/receipt.txt"
  if ! pulse_key space 1000; then
    system_probe_failed system_select_transition_incomplete
  fi

  system_screens=0
  for sample in $(seq 1 8); do
    before="$(wait_frames "$before" 5)" || system_probe_failed system_frames_stalled_after_select
    capture_system_screen "system-after-$sample" || system_probe_failed after_capture_failed
    labels="$out/system-after-$sample.txt"
    if grep -Eiq 'network[[:space:]]+settings' "$labels" &&
       grep -Eiq 'initial[[:space:]]+setup' "$labels"; then
      system_screens=$((system_screens+1))
    else
      system_screens=0
    fi
    if ((system_screens>=2)); then
      printf 'system_probe_result=system_menu_labels_observed\nsystem_probe_end_frame=%s\n' "$before" >> "$out/receipt.txt"
      exit 0
    fi
  done
  system_probe_failed system_menu_labels_unrecognized
fi

if [[ "$variant" == audio ]]; then
  for key in d a; do
    before="$(read_frame)"
    if [[ "$key" == d ]]; then expected=0008; else expected=0004; fi
    pulse_key "$key" "$expected"
    wait_frames "$before" 5 >/dev/null
  done
  printf 'dashboard_audio_navigation_completed=true\n' >> "$out/receipt.txt"
  exit 0
fi

difference() {
  local count status=0
  local -a options=()
  if [ "$#" -eq 3 ]; then options=(-extract "$3"); fi
  count="$(compare "${options[@]}" -fuzz 2% -metric AE "$1" "$2" null: 2>&1)" || status=$?
  if ((status>1)) || ! [[ "$count" =~ ^[0-9]+$ ]]; then return 1; fi
  printf '%s' "$count"
}
pad_observed=0
visual_changes=0
reversible_pairs=0
for axis in vertical horizontal; do
  if [[ "$axis" == vertical ]]; then first=s; second=w; else first=Right; second=Left; fi
  pair="$out/input-$axis"
  before="$(read_frame)"
  import -window "$win" "$pair-idle-a.png"
  wait_frames "$before" 5 >/dev/null || exit 1
  import -window "$win" "$pair-idle-b.png"
  idle="$(difference "$pair-idle-a.png" "$pair-idle-b.png")" || exit 1
  previous="$pair-idle-b.png"
  threshold=$((idle*3+64))
  first_settled=0
  for key in "$first" "$second"; do
    kill -0 "$pid" 2>/dev/null || exit 1
    line_start="$(wc -l < "$out/boot.log")"
    frame_before="$(read_frame)"
    case "$key" in
      Up|w) expected=0001;; Down|s) expected=0002;; Left|a) expected=0004;; Right|d) expected=0008;;
    esac
    pulse_key "$key" "$expected" || true
    frame_after="$(wait_frames "$frame_before" 10)" || exit 1
    image="$out/input-$key.png"
    import -window "$win" "$image"
    # Original animations can take longer than 15 frames, especially on
    # software Vulkan. Sample until two consecutive intervals are stable,
    # not a fixed delay. Preserve each real captured frame.
    settled_frame="$frame_after"
    stable="$out/input-$key-settled.png"
    prior="$image"
    streak=0
    motion=0
    for sample in $(seq 1 8); do
      settled_frame="$(wait_frames "$settled_frame" 5)" || exit 1
      next="$out/input-$key-motion-$sample.png"
      import -window "$win" "$next"
      motion="$(difference "$prior" "$next")" || exit 1
      if ((motion<=threshold)); then streak=$((streak+1)); else streak=0; fi
      prior="$next"
      if ((streak>=2)); then break; fi
    done
    cp "$prior" "$stable"
    changed="$(difference "$previous" "$stable")" || exit 1
    restored="$(difference "$pair-idle-b.png" "$stable")" || exit 1
    printf 'input_key=%s frames_before=%s frames_after=%s settled_frame=%s idle_noise=%s changed_pixels=%s settling_pixels=%s from_pair_baseline=%s threshold=%s stable_intervals=%s\n' \
      "$key" "$frame_before" "$frame_after" "$settled_frame" "$idle" "$changed" "$motion" "$restored" "$threshold" "$streak" >> "$out/receipt.txt"
    case "$key" in
      Up|w) expected=0001;; Down|s) expected=0002;; Left|a) expected=0004;; Right|d) expected=0008;;
    esac
    trace="$out/input-$key.log"
    tail -n "+$((line_start+1))" "$out/boot.log" | grep -F 'METRO_GUEST_PAD ' > "$trace" || true
    cat "$trace" >> "$out/receipt.txt"
    if awk -v wanted="$expected" '
      /context=10000001 user=0/ {
        if (index(tolower($0),"buttons=0x" wanted)) pressed=1
        else if (pressed && index(tolower($0),"buttons=0x0000")) released=1
      }
      END {exit !(pressed && released)}
    ' "$trace"; then pad_observed=$((pad_observed+1)); fi
    if ((streak>=2 && changed>threshold && motion<=threshold)); then
      visual_changes=$((visual_changes+1))
      if [[ "$key" == "$first" ]]; then first_settled=1; fi
    fi
    if [[ "$key" == "$second" ]] && ((first_settled && streak>=2 && changed>threshold && motion<=threshold && restored<=threshold)); then
      reversible_pairs=$((reversible_pairs+1))
    fi
    previous="$stable"
  done
done
for file in "$out"/input-*.png; do
  (cd "$out" && sha256sum "$(basename "$file")") >> "$out/receipt.txt"
done
printf 'input_probes_with_frame_progress_and_pad_transition=%s\ninput_probes_with_stable_visual_changes=%s\ninput_reversible_visual_pairs=%s\n' \
  "$pad_observed" "$visual_changes" "$reversible_pairs" >> "$out/receipt.txt"
cat "$out/receipt.txt"
navigation_status=0
if ((pad_observed!=4)); then
  echo "Not all four directions reached the original guest." >&2
  navigation_status=1
fi
if ((reversible_pairs<1)); then
  echo "No stable reversible visual navigation candidate yet." >&2
  navigation_status=1
fi
printf 'navigation_gate_exit=%s\n' "$navigation_status" >> "$out/receipt.txt"
# Guide is independently tested even if an unrelated direction failed.
# No sign-in API is injected, no account is created.
guide_status=0
if [ "${X360_METRO_PROFILE_PROBE:-0}" = 1 ]; then
  line_start="$(wc -l < "$out/boot.log")"
  baseline="$(read_frame)"
  import -window "$win" "$out/input-profile-before.png"
  pulse_key F9 0400 || guide_status=1
  after="$(wait_frames "$baseline" 10)" || exit 1
  for n in $(seq 1 4); do
    after="$(wait_frames "$after" 5)" || exit 1
    import -window "$win" "$out/input-profile-guide-$n.png"
  done
  change="$(difference "$out/input-profile-before.png" "$out/input-profile-guide-4.png")" || exit 1
  tail -n "+$((line_start+1))" "$out/boot.log" | grep -E 'METRO_GUEST_PAD|METRO_PROFILE_TRACE|METRO_PROFILE module=|METRO_GUIDE_TRACE|METRO_SYSREQ' > "$out/profile-guide.log" || true
  guide_callbacks="$(grep -c 'METRO_SYSREQ.*deliver' "$out/profile-guide.log" || true)"
  guide_original="$(grep -c 'METRO_GUIDE_TRACE module=xam pc=816F09E8' "$out/profile-guide.log" || true)"
  guide_worker="$(grep -c 'METRO_GUIDE_TRACE module=xam pc=816F0AE0' "$out/boot.log" || true)"
  guide_hud="$(grep -c 'METRO_GUIDE_TRACE module=hud' "$out/profile-guide.log" || true)"
  grep 'METRO_GUIDE_HW' "$out/boot.log" >> "$out/receipt.txt" || true
  printf 'guide_callback_delivery_traces=%s\nguide_original_callback_traces=%s\nguide_worker_entry_traces=%s\nguide_hud_traces=%s\n' "$guide_callbacks" "$guide_original" "$guide_worker" "$guide_hud" >> "$out/receipt.txt"
  # B is a cancel request. Never send A/confirm at an unknown account dialog.
  pulse_key BackSpace 2000 || guide_status=1
  after="$(wait_frames "$after" 10)" || exit 1
  for n in $(seq 1 3); do
    after="$(wait_frames "$after" 5)" || exit 1
    import -window "$win" "$out/input-profile-cancel-$n.png"
  done
  restore="$(difference "$out/input-profile-before.png" "$out/input-profile-cancel-3.png")" || exit 1
  tail -n "+$((line_start+1))" "$out/boot.log" | grep -E 'METRO_GUEST_PAD|METRO_PROFILE_TRACE|METRO_PROFILE module=|METRO_GUIDE_TRACE|METRO_SYSREQ' > "$out/profile-guide.log" || true
  cat "$out/profile-guide.log" >> "$out/receipt.txt"
  guide=0
  cancel=0
  if awk '/context=10000001 user=0/ {if (index(tolower($0),"buttons=0x0400")) p=1;else if (p && index(tolower($0),"buttons=0x0000")) r=1} END {exit !(p && r)}' "$out/profile-guide.log"; then guide=1; fi
  if awk '/context=10000001 user=0/ {if (index(tolower($0),"buttons=0x2000")) p=1;else if (p && index(tolower($0),"buttons=0x0000")) r=1} END {exit !(p && r)}' "$out/profile-guide.log"; then cancel=1; fi
  printf 'profile_guide_pad_transition=%s\nprofile_cancel_pad_transition=%s\nprofile_guide_changed_pixels=%s\nprofile_cancel_from_baseline=%s\nprofile_guest_ui_visually_verified=false\nprofile_signed_in=false\n' "$guide" "$cancel" "$change" "$restore" >> "$out/receipt.txt"
  for file in "$out"/input-profile-*.png; do
    (cd "$out" && sha256sum "$(basename "$file")") >> "$out/receipt.txt"
  done
  tail -n 8 "$out/receipt.txt"
  if ((guide!=1 || cancel!=1)); then
    echo "Guide or cancel did not reach original guest." >&2
    guide_status=1
  fi
  if [[ "$variant" == guide ]]; then
    # Ignore lower navigation prompts and uniform dimming behind the Guide.
    region=640x440+320+140
    guide_center="$(difference "$out/input-profile-before.png" "$out/input-profile-guide-4.png" "$region")" || exit 1
    cancel_center="$(difference "$out/input-profile-before.png" "$out/input-profile-cancel-3.png" "$region")" || exit 1
    guide_foreground="$(convert "$out/input-profile-guide-4.png" "$out/input-profile-before.png" \
      -crop "$region" +repage -colorspace gray -compose MinusSrc -composite \
      -threshold 4% -format '%[fx:round(mean*w*h)]' info:)" || exit 1
    [[ "$guide_foreground" =~ ^[0-9]+$ ]] || exit 1
    printf 'guide_center_changed_pixels=%s\nguide_center_after_cancel=%s\nguide_foreground_pixels=%s\n' \
      "$guide_center" "$cancel_center" "$guide_foreground" >> "$out/receipt.txt"
    if ((guide_callbacks==0 || guide_original==0 || guide_worker==0 ||
         guide_foreground==0 || guide_center==0 || cancel_center>=guide_center)); then
      echo "Guide capture did not show an original worker and a reversible central overlay." >&2
      guide_status=1
    fi
  fi
fi

if [[ "$variant" == guide ]]; then
  exit "$((navigation_status || guide_status))"
fi

# Separate, non-destructive tab-style sampling. Shoulder buttons switch
# pages on the original UI; record actual visual outcome, not an assumed state.
for tab in 1 2 3 4 5; do
  before="$(read_frame)"
  line_start="$(wc -l < "$out/boot.log")"
  if ! pulse_key e 0200; then
    printf 'tab_probe_incomplete=%s reason=pad_transition\n' "$tab" >> "$out/receipt.txt"
    break
  fi
  if ! after="$(wait_frames "$before" 15)"; then
    printf 'tab_probe_incomplete=%s reason=frame_progress\n' "$tab" >> "$out/receipt.txt"
    break
  fi
  prior="$out/next.png"
  import -window "$win" "$prior" || break
  streak=0
  for sample in $(seq 1 8); do
    if ! after="$(wait_frames "$after" 5)"; then break; fi
    next="$out/tab-motion.png"
    import -window "$win" "$next" || break
    motion="$(difference "$prior" "$next")" || break
    mv "$next" "$prior"
    if ((motion<=64)); then streak=$((streak+1)); else streak=0; fi
    if ((streak>=2)); then break; fi
  done
  if ((streak<2)); then
    printf 'tab_probe_incomplete=%s reason=not_settled\n' "$tab" >> "$out/receipt.txt"
    break
  fi
  mv "$prior" "$out/input-tab-$tab.png"
  line_end="$(wc -l < "$out/boot.log")"
  printf 'tab_sample=%s guest_frames_before=%s guest_frames_after=%s stable_intervals=%s log_line_start=%s log_line_end=%s\n' \
    "$tab" "$before" "$after" "$streak" "$((line_start+1))" "$line_end" >> "$out/receipt.txt"
  (cd "$out" && sha256sum "input-tab-$tab.png") >> "$out/receipt.txt"
done

# An unsuccessful input check must not suppress other evidence, but still fails CI.
exit "$((navigation_status || guide_status))"
