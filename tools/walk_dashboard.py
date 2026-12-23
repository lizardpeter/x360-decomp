#!/usr/bin/env python3
"""Walk the signed-in dashboard as a user would and record what each screen does.

usage: walk_dashboard.py NATIVE_DIR INPUTS OUT [--walk FILE] [--only SESSION ...]

Every session of tools/walks/signed_in.txt is one start of the packaged launcher
(tools/metro_live.py launch) with the keys the Windows package binds. The first creates the member;
the later ones sign the same profile in again. After each step the walker keeps a screenshot, its
text, and what the step added to the logs: Live requests the service refused or could not read,
guest exceptions, guest files not found, and whether the host is still running. A session ends at
its first crash; the next one starts fresh. Nothing here decides that a screen is right: the
screenshots are for looking at. Exit status 1 means a host died or a session never signed in.
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
KEYS = {"up": "w", "down": "s", "left": "a", "right": "d", "A": "space", "B": "BackSpace",
        "X": "x", "Y": "y", "LB": "q", "RB": "e", "LT": "1", "RT": "3", "back": "Tab",
        "start": "F10", "guide": "F9"}
# "hub" leaves whatever is open, by B or the Guide button, until the hub's tabs show again.
RESTARTED = "restarted"
HUB = "hub"
# "~sign_out" waits until the screen shows those words ("_" is a space), two minutes at most: how
# long a page takes depends on the runner.
SHOWS = "~"
# "@settings" goes to that hub page, reading which tab is lit after every press: a bumper press
# is lost now and then (run 51127576624 took the apps page for the settings).
TABS = ("bing", "home", "social", "games", "tv", "music", "apps", "settings")
TAB_ROW = "1280x60+0+110"
LIT = 190  # the lit name peaks at 218, the others below 160
REFUSED = re.compile(r"\b501\b|\b404\b|no handler|refused|unanswered|WARNING|ERROR|Traceback")
FAULT = re.compile(r"exception:|BUGCHECK|bugcheck|STOP:? 0x|METRO_BOOT exit_reason|SIGSEGV|"
                   r"unresolved|unregistered function|no function registered|METRO_BOOT fail", re.I)
# OCR rarely keeps the notice whole; no page of the dashboard has any of these.
DATA_SHARING = re.compile(r"data\s*sharing|party games and|privacy pract|with the publishers", re.I)
# The avatar chooser XAM opens for a member who has none (Guide.AvatarMiniCreator.xex).
AVATAR_CHOOSER = re.compile(r"express\s+yourself|select one here|customi[sz]e your own", re.I)
MISSING = re.compile(r"NtCreateFile failed path='([^']+)'")


def parse(text: str) -> list[tuple[str, list[tuple[str, list[str], float]]]]:
    """[session] headings, then "name: key key ... [seconds]" steps."""
    sessions = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sessions.append((line[1:-1], []))
            continue
        name, colon, rest = line.partition(":")
        words = rest.split()
        wait = 4.0
        if words and re.fullmatch(r"\d+(\.\d+)?", words[-1]):
            wait = float(words.pop())
        if not colon or not sessions or not re.fullmatch(r"[a-z0-9-]+", name):
            raise ValueError(f"line {number}: expected 'name: keys [seconds]' in a session")
        for word in words:
            if word not in KEYS and word not in (HUB, RESTARTED) and \
                    word[1:] not in (TABS if word[0] == "@" else ()) and \
                    not re.fullmatch(SHOWS + r"[a-z0-9_]+", word):
                raise ValueError(f"line {number}: unknown key {word}")
        if name in [step[0] for step in sessions[-1][1]]:
            raise ValueError(f"line {number}: {name} is used twice")
        sessions[-1][1].append((name, words, wait))
    return sessions


def input_arguments() -> list[str]:
    from package_metro_windows import LAUNCH
    line = next(x for x in LAUNCH.splitlines() if x.startswith('set "METRO_INPUT_ARGS='))
    return line.split("=", 1)[1].rstrip('"').split()


def lit_tab(shot: Path) -> str | None:
    """The hub page a 1280x720 screenshot shows: the one tab whose name is drawn bright."""
    row = subprocess.run(["convert", str(shot), "-crop", TAB_ROW, "+repage", "-colorspace", "Gray",
                          "-threshold", f"{LIT * 100 / 255:.1f}%", "-negate", "-resize", "200%",
                          "png:-"], capture_output=True).stdout
    words = subprocess.run(["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "7"], input=row,
                           capture_output=True).stdout.decode("utf-8", "replace").lower().split()
    found = [tab for tab in TABS if tab in words]
    return found[0] if len(found) == 1 else None


JOINED = r"^METRO_LIVE join live_signin=0x0$"


class Session:
    def __init__(self, name: str, native: Path, inputs: Path, out: Path):
        self.name, self.out = name, out
        out.mkdir(parents=True)
        self.log, self.live = ROOT / "metro-live.log", ROOT / "live-console" / "live-service.log"
        self.log.unlink(missing_ok=True)
        self.marks = {self.log: 0, self.live: 0}
        runtime = out.resolve() / "xdg"
        runtime.mkdir(mode=0o700)
        env = dict(os.environ, X360_METRO_AVATARS="1", X360_METRO_LUA_TRACE="1",
                   X360_METRO_LOG_FRAMES="1",
                   SDL_AUDIODRIVER="dummy", SDL_VIDEODRIVER="x11",
                   XDG_RUNTIME_DIR=str(runtime))
        self.launcher = subprocess.Popen(
            [sys.executable, str(ROOT / "tools" / "metro_live.py"), "launch", "--gamertag",
             "Walker", str(native / "dash_17559"), f"--title.game_root={inputs}",
             "--title.entry=dash.xex", "--ui.fullscreen=false", "--ui.window_width=1280",
             "--ui.window_height=720", "--ui.video_mode_width=1280", "--ui.video_mode_height=720",
             "--gpu.driver=vulkan", "--gpu.vulkan.sparse_shared_memory=false",
             "--gpu.resolution_scale_x=1", "--gpu.resolution_scale_y=1",
             "--gpu.xenos.async_shader_compilation=false", *input_arguments(),
             "--log.level=info", "--log.flush_level=info"],
            env=env, stdout=(out / "launcher.log").open("w"), stderr=subprocess.STDOUT)
        self.host = None
        self.window = None

    def frames(self) -> int:
        """How many frames the running program has shown."""
        if not self.log.exists():
            return 0
        with self.log.open("rb") as log:
            log.seek(max(0, log.seek(0, 2) - (1 << 17)))
            found = re.findall(rb"METRO_BOOT frames (\d+)", log.read())
        return int(found[-1]) if found else 0

    def next_frames(self, count: int) -> None:
        start = self.frames()
        end = time.monotonic() + 20
        # A program started in this one's place counts from the beginning again.
        while time.monotonic() < end and 0 <= self.frames() - start < count and self.alive():
            time.sleep(0.02)

    def alive(self) -> bool:
        return self.host is not None and Path(f"/proc/{self.host}/exe").exists() and \
            Path(f"/proc/{self.host}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"

    def wait_for(self, test, seconds: float) -> bool:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if test():
                return True
            if self.launcher.poll() is not None:
                return False
            time.sleep(0.5)
        return False

    def logged(self, pattern: str) -> int:
        return len(re.findall(pattern, self.log.read_text(errors="replace"), re.M)) \
            if self.log.exists() else 0

    def restarted(self) -> None:
        """Wait for the launcher to start the dashboard again (metro_live.RESTART_DASHBOARD)."""
        signed_in = self.logged(JOINED)
        if not self.wait_for(lambda: not self.alive(), 240):
            print(f"{self.name}: the dashboard did not start again", flush=True)
        elif not self.start(signed_in + 1):
            print(f"{self.name}: the second dashboard did not sign in", flush=True)

    def start(self, joins: int = 1) -> bool:
        def find():
            found = subprocess.run(["pgrep", "-P", str(self.launcher.pid), "-f", "dash_17559"],
                                   capture_output=True, text=True).stdout.split()
            self.host = int(found[0]) if found else None
            return self.host is not None
        if not self.wait_for(find, 90):
            return False
        if not self.wait_for(lambda: self.logged(JOINED) >= joins, 240):
            return False
        time.sleep(15)
        found = subprocess.run(["xdotool", "search", "--onlyvisible", "--pid", str(self.host)],
                               capture_output=True, text=True).stdout.split()
        if not found:
            return False
        self.window = found[0]
        try:
            subprocess.run(["xdotool", "windowfocus", "--sync", self.window], check=False, timeout=30)
        except subprocess.TimeoutExpired:
            return False
        return True

    def press(self, key: str) -> None:
        """Hold a key until the program has started one more frame. It reads the controller once a
        frame: a shorter press is lost when the software renderer is slow, and one held for two slow
        frames counts twice."""
        subprocess.run(["xdotool", "keydown", KEYS[key]], check=False)
        started = time.monotonic()
        self.next_frames(1)
        time.sleep(max(0.08, 0.2 - (time.monotonic() - started)))
        subprocess.run(["xdotool", "keyup", KEYS[key]], check=False)
        self.next_frames(3)
        time.sleep(0.4)

    def open_guide(self) -> None:
        """Press the Guide button and wait for the Guide itself: how long it takes to come up
        depends on what the software renderer is drawing (run 51030437474 pressed A too soon)."""
        shot = self.out / "guide.tmp.png"
        for _ in range(3):
            self.press("guide")
            for _ in range(6):
                time.sleep(2)
                text = self.text(shot).lower()
                shot.unlink(missing_ok=True)
                if "xbox guide" in text or "xbox home" in text:
                    time.sleep(1)
                    return

    def text(self, shot: Path) -> str:
        # import never returns for a window that is gone (run 51181980772, after a host crash).
        if not self.alive():
            return ""
        try:
            subprocess.run(["import", "-window", str(self.window), str(shot)], check=False,
                           capture_output=True, timeout=60)
        except subprocess.TimeoutExpired:
            return ""
        if not shot.exists():
            return ""
        big = subprocess.run(["convert", str(shot), "-colorspace", "Gray", "-resize", "200%",
                              "png:-"], capture_output=True).stdout
        return subprocess.run(["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "11"],
                              input=big, capture_output=True).stdout.decode("utf-8", "replace")

    def hub(self) -> None:
        shot = self.out / "hub.tmp.png"
        for _ in range(6):
            text = self.text(shot).lower()
            shot.unlink(missing_ok=True)
            if "xbox guide" in text:
                self.press("guide")
            elif sum(tab in text for tab in ("home", "social", "games", "settings", "apps")) >= 4:
                return
            else:
                self.press("B")
            time.sleep(3)

    def shows(self, words: str) -> None:
        shot = self.out / "shows.tmp.png"
        def seen():
            text = " ".join(self.text(shot).lower().split())
            shot.unlink(missing_ok=True)
            return words in text
        if not self.wait_for(seen, 120):
            print(f"{self.name}: the screen never showed {words!r}", flush=True)
        time.sleep(1)

    def go_to(self, tab: str) -> None:
        shot = self.out / "tab.tmp.png"
        for _ in range(2 * len(TABS)):
            self.text(shot)
            at = lit_tab(shot)
            shot.unlink(missing_ok=True)
            if at == tab:
                return
            if at:
                self.press("RB" if TABS.index(at) < TABS.index(tab) else "LB")
            time.sleep(1.5)
        print(f"{self.name}: did not reach the {tab} page", flush=True)

    def added(self, path: Path) -> str:
        if not path.exists():
            return ""
        with path.open("rb") as f:
            f.seek(self.marks[path])
            data = f.read()
            self.marks[path] = f.tell()
        return data.decode("utf-8", "replace")

    def look(self, name: str, keys: list[str]) -> dict:
        text = self.text(self.out / f"{name}.png")
        boot, live = self.added(self.log), self.added(self.live)
        return {"step": name, "keys": keys, "alive": self.alive(),
                "text": " | ".join(x.strip() for x in text.splitlines() if x.strip()),
                "live": [x[:400] for x in live.splitlines() if REFUSED.search(x)][:20],
                "requests": sorted({m for m in re.findall(r"(?:POST|GET) (/\S+)", live)
                                    if not m.startswith("/shaXam")})[:20],
                "faults": [x[:400] for x in boot.splitlines() if FAULT.search(x)][:20],
                "modules": sorted(set(re.findall(r"[\w.]+\.(?:xex|lex)", boot)))[:20],
                "missing": sorted(set(MISSING.findall(boot)))[:20]}

    def close(self) -> None:
        # The launcher may have started the dashboard again: every host it has, not only the first.
        for host in subprocess.run(["pgrep", "-P", str(self.launcher.pid), "-f", "dash_17559"],
                                   capture_output=True, text=True).stdout.split():
            os.kill(int(host), signal.SIGKILL)
        try:
            self.launcher.wait(40)
        except subprocess.TimeoutExpired:
            subprocess.run(["pkill", "-P", str(self.launcher.pid)], check=False)  # the service
            self.launcher.kill()
        for source, name in ((self.log, "boot.log"), (self.live, "live.log")):
            if source.exists():
                shutil.copy2(source, self.out / name)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("native", type=Path)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--walk", type=Path, default=ROOT / "tools" / "walks" / "signed_in.txt")
    parser.add_argument("--only", nargs="*", default=[])
    args = parser.parse_args()
    sessions = parse(args.walk.read_text())
    if args.only:
        sessions = [s for s in sessions if s[0] in args.only]
    shutil.rmtree(args.out, ignore_errors=True)
    shutil.rmtree(ROOT / "live-console", ignore_errors=True)
    failed, report = False, []
    for name, steps in sessions:
        session = Session(name, args.native.resolve(), args.inputs.resolve(), args.out / name)
        rows = []
        try:
            started = session.start()
            if started:
                rows.append(session.look("00-start", []))
                for _ in range(6):  # The notice takes a moment to accept keys.
                    if not DATA_SHARING.search(rows[-1]["text"]):
                        break
                    # B is Back. "down A" chose Learn More when the first key was lost.
                    session.press("B")
                    time.sleep(4)
                    if len(rows) > 1:
                        rows.pop()
                    rows.append(session.look("00-home", ["B"]))
                for number in range(5):  # A takes the highlighted avatar.
                    if not AVATAR_CHOOSER.search(rows[-1]["text"]):
                        if number or not session.logged(r"^METRO_LIVE avatar metadata=0x80990001$"):
                            break
                        session.wait_for(lambda: session.logged(r"^METRO_LIVE avatar chooser="), 30)
                        time.sleep(8)
                    else:
                        session.press("A")
                        time.sleep(10)
                    rows.append(session.look(f"00-avatar-{number}", ["A"]))
                for number, (step, keys, wait) in enumerate(steps, 1):
                    if not session.alive():
                        break
                    for key in keys:
                        if key[0] == "@":
                            session.go_to(key[1:])
                            continue
                        if key[0] == SHOWS:
                            session.shows(key[1:].replace("_", " "))
                            continue
                        {HUB: session.hub, "guide": session.open_guide,
                         RESTARTED: session.restarted}.get(
                            key, lambda: session.press(key))()
                    time.sleep(wait)
                    rows.append(session.look(f"{number:02d}-{step}", keys))
            died = started and not session.alive()
        finally:
            session.close()
        failed |= not started or died
        report.append({"session": name, "signed_in": started, "host_died": died, "steps": rows})
        (args.out / "report.json").write_text(json.dumps(report, indent=1) + "\n")
        print(f"[{name}] signed_in={started} host_died={died} steps={len(rows)}", flush=True)
        for row in rows:
            print(f"  {row['step']}: {row['text'][:160]}")
            for kind in ("live", "faults", "missing"):
                for line in row[kind]:
                    print(f"    {kind}: {line[:220]}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
