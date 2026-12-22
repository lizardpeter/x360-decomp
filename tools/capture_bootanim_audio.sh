#!/usr/bin/env bash
# Measure the actual native host audio output on a private PulseAudio sink.
# Original audio samples stay in ignored build/ and are never uploaded.
set -euo pipefail
if [[ "$#" -lt 3 || "$#" -gt 4 ]]; then
    echo "usage: $0 HOST_BUILD_DIR RUNTIME_ROOT OUTPUT_DIR [bootanim|dashboard]" >&2
    exit 2
fi
mode="${4:-bootanim}"
case "$mode" in bootanim|dashboard) ;; *) exit 2 ;; esac
native="$(realpath "$1")"
inputs="$(realpath "$2")"
out="$(realpath -m "$3")"
root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$out" "$out/xdg"
chmod 700 "$out/xdg"
export XDG_RUNTIME_DIR="$out/xdg"
export PULSE_RUNTIME_PATH="$out/xdg/pulse"
export PULSE_SERVER="unix:$PULSE_RUNTIME_PATH/native"
mkdir -p "$PULSE_RUNTIME_PATH"
# No default host audio device or unrelated stream is included in the capture.
pulseaudio --daemonize=no --use-pid-file=no --exit-idle-time=-1 --log-target="file:$out/pulse.log" -n \
    -L "module-native-protocol-unix socket=$PULSE_RUNTIME_PATH/native auth-anonymous=1" &
pulse_pid=$!
recorder=""
cleanup() {
    if [[ -n "$recorder" ]]; then
        kill -INT "$recorder" 2>/dev/null || true
        wait "$recorder" 2>/dev/null || true
    fi
    kill "$pulse_pid" 2>/dev/null || true
    wait "$pulse_pid" 2>/dev/null || true
    if [[ "$mode" == dashboard ]]; then rm -f "$out/output.f32le"; fi
}
trap cleanup EXIT
for _ in $(seq 1 30); do
    if pactl info > "$out/pulse-info.txt" 2>/dev/null; then break; fi
    sleep 0.2
done
if ! pactl info > "$out/pulse-info.txt"; then
    cat "$out/pulse.log" >&2 || true
    exit 1
fi
module="$(pactl load-module module-null-sink sink_name=metro_original_audio rate=48000 channels=2 sink_properties=device.description=MetroOriginalAudio)"
pactl set-default-sink metro_original_audio
pactl set-sink-mute metro_original_audio 0
pactl set-sink-volume metro_original_audio 100%
export PULSE_SINK=metro_original_audio
pactl list short sinks > "$out/sinks.txt"
pactl list short sink-inputs > "$out/before-inputs.txt"
test ! -s "$out/before-inputs.txt"
# parec records actual mixed host output, not reference-decoded audio.
# A wall-clock sleep is not a sample-clock baseline: PulseAudio may buffer
# initial monitor data. Require a full second of recorded silence BEFORE
# starting any guest process, preserving the original PCM validation gate.
pcm="$out/output.f32le"
parec --raw --format=float32le --rate=48000 --channels=2 --latency-msec=100 \
    --device=metro_original_audio.monitor > "$pcm" 2>"$out/parec.log" &
recorder=$!
baseline_bytes=$((48000 * 2 * 4))
for _ in $(seq 1 100); do
    kill -0 "$recorder"
    if [[ $(stat -c %s "$pcm") -ge $baseline_bytes ]]; then break; fi
    sleep 0.1
done
python - "$pcm" "$baseline_bytes" <<'PY'
import array, math, sys
from pathlib import Path
with Path(sys.argv[1]).open("rb") as f:
    data = f.read(int(sys.argv[2]))
if len(data) != int(sys.argv[2]):
    raise SystemExit("Monitor did not deliver one second of pre-launch PCM")
samples = array.array("f")
samples.frombytes(data)
if sys.byteorder != "little":
    samples.byteswap()
if any(not math.isfinite(v) or abs(v) >= 1e-5 for v in samples):
    raise SystemExit("Non-silent pre-launch monitor; refusing attribution")
print("Verified one second of captured pre-launch silence")
PY
pactl list short sink-inputs > "$out/before-inputs.txt"
test ! -s "$out/before-inputs.txt"
kill -0 "$recorder"
export X360_BOOTANIM_AUDIO_DRIVER=pulseaudio
set +e
if [[ "$mode" == dashboard ]]; then
    METRO_CAPTURE_VARIANT=audio X360_METRO_PROFILE_PROBE=0 \
        timeout --kill-after=3s 70s bash "$root/tools/capture_metro_boot.sh" "$native" "$inputs"
    boot_status=$?
else
    bash "$root/tools/capture_bootanim_live.sh" "$native" "$inputs" "$out/visual"
    boot_status=$?
fi
set -e
sleep 0.5
kill -INT "$recorder" 2>/dev/null || true
wait "$recorder" 2>/dev/null || true
recorder=""
pactl unload-module "$module"
# The animation's own sound is known (docs/system-audio.md): find it in what the host played.
reference=()
if [[ "$mode" == bootanim ]]; then
    reference=(--reference "$root/artifacts/audio/bootanim/bootanim_0007a000.wav")
fi
python "$root/tools/bootanim_pcm_evidence.py" "$out/output.f32le" "${reference[@]}" \
    --max-seconds "$((${METRO_CAPTURE_SECONDS:-60}+60))" \
    --boot-exit "$boot_status" --output "$out/pcm-evidence.json"
cat "$out/pcm-evidence.json"
# A silent run fails. The animation must also have played its own sound, whole and in time; for
# the dashboard, whose sounds depend on the navigation, only activity is established.
python - "$out/pcm-evidence.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
if not (d["baseline_silent"] and d["non_silent_output"] and d["finite_samples"] and d["boot_exit"]==0):
    raise SystemExit("Original native PCM output not established")
if "reference" in d and not d["reference"]["matched"]:
    raise SystemExit("The host output does not contain the original sound as decoded")
PY
