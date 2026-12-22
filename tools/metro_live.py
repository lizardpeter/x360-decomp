#!/usr/bin/env python3
"""Run the packaged dashboard as a complete console signed in to the project's Live service.

    metro_live.py prepare            get and stage the pinned originals (once, about 450 MB)
    metro_live.py check              start and stop the Live service without the dashboard
    metro_live.py layout [NAME]      list the home layouts or choose one (also while running)
    metro_live.py launch EXE ARGS    start the service, then the dashboard with ARGS
                                     (--intro before EXE: the boot animation first)

This is what tools/capture_metro_boot.sh does for the live-signin capture: the console gets the
system extended and auxiliary partitions of one updated to 17559 (fresh copies each launch, since
XAM deletes packages their manifest does not name), the hard drive's gamer pictures, and a member
account the service issues once. The first launch creates the profile and signs it in to Live;
later ones sign the same profile in. Everything it keeps is under live-console/ and
services/live/state/ in the package. The service listens on 127.0.0.1 only.
"""
import argparse
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "services" / "live"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(SERVICE))

BUILD = ROOT / "build"
SYSTEM_EXT, SYSTEM_AUX = BUILD / "system-ext-partition", BUILD / "system-aux-partition"
CONTENT, HDD = BUILD / "live-content", BUILD / "hdd-content"
CONSOLE = ROOT / "live-console"
OFFSET = 20000
DEFAULT_LAYOUT = "2013"
SOURCES = ("system_update", "system_online_manifest", "epix_current", "epix_classic", "epix_2012",
           "epix_2013", "epix_2011", "epix_pages", "system_online_modules", "hdd_gamer_pictures")


def prepare() -> int:
    from fetch_originals import acquire, check, config
    cfg = config()
    rows = {row["id"]: row for row in cfg["source"]}
    for ident in SOURCES:
        print(f"{ident} ({rows[ident]['bytes'] / 1e6:.1f} MB)", flush=True)
        check(acquire(rows[ident], ROOT / "originals", cfg["r2_public"]), rows[ident])
    receipts = BUILD / "receipts"
    for tool, output, receipt in (("stage_system_ext_partition", SYSTEM_EXT, True),
                                  ("stage_system_aux_partition", SYSTEM_AUX, True),
                                  ("stage_live_content", CONTENT, False),
                                  ("stage_hdd_content", HDD, True)):
        command = [sys.executable, str(ROOT / "tools" / f"{tool}.py"), "--output", str(output)]
        if receipt:
            command += ["--receipt", str(receipts / f"{tool}.json")]
        subprocess.run(command, check=True, cwd=ROOT, stdout=subprocess.DEVNULL)
        print("staged", output.relative_to(ROOT), flush=True)
    return 0


def require_prepared() -> None:
    try:
        import cryptography  # noqa: F401
    except ImportError:
        raise SystemExit("The cryptography package is missing. Run Prepare Live.cmd first.")
    missing = [p.name for p in (SYSTEM_EXT / "system.manifest", SYSTEM_AUX / "online",
                                CONTENT / "epix-pages", HDD / "Content") if not p.exists()]
    if missing:
        raise SystemExit(f"Missing prepared content ({', '.join(missing)}). "
                         "Run Prepare Live.cmd first.")


def online_manifest() -> Path:
    found = sorted((SYSTEM_AUX / "online").glob("system.online.manifest.*"))
    if len(found) != 1:
        raise SystemExit("expected one staged system online manifest; run Prepare Live.cmd again")
    return found[0]


def service_command(log: Path) -> list[str]:
    return [sys.executable, str(SERVICE / "server.py"), "--port-offset", str(OFFSET),
            "--log", str(log), "--system-manifest", str(SYSTEM_EXT / "system.manifest"),
            "--system-online-manifest", str(online_manifest()),
            "--live-content", str(CONTENT), "--epix-layout", DEFAULT_LAYOUT]


def start_service() -> subprocess.Popen:
    """Starts the service and waits until it accepts connections on its last port."""
    CONSOLE.mkdir(exist_ok=True)
    port = 443 + OFFSET
    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            raise SystemExit(f"127.0.0.1:{port} is already in use; is the Live service running?")
    log = CONSOLE / "live-service.log"
    log.unlink(missing_ok=True)
    with (CONSOLE / "live-service-console.log").open("w") as out:
        service = subprocess.Popen(service_command(log), stdout=out, stderr=subprocess.STDOUT)
    for _ in range(120):
        if service.poll() is not None:
            break
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return service
        time.sleep(0.25)
    stop(service)
    raise SystemExit("The Live service did not start:\n" +
                     (CONSOLE / "live-service-console.log").read_text(errors="replace")[-3000:])


def stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def check() -> int:
    require_prepared()
    service = start_service()
    try:
        request = urllib.request.Request(f"http://127.0.0.1:{80 + OFFSET}/epix/en-US/dashhome.xml",
                                         headers={"Host": "manifest.xboxlive.com"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        home = opener.open(request, timeout=30).read()
        if b"<" not in home[:4096]:
            raise SystemExit("the service answered no home manifest")
        print(f"Live service check passed: home manifest of {len(home)} bytes")
    finally:
        stop(service)
    return 0


def layout(name: str | None) -> int:
    import epix
    epix.CONTENT, epix.STATE, epix.DEFAULT_LAYOUT = CONTENT, SERVICE / "state", DEFAULT_LAYOUT
    if name:
        try:
            epix.use_layout(name)
        except LookupError as error:
            raise SystemExit(str(error))
    for known in epix.layouts():
        print(("* " if known == epix.current_layout() else "  ") + known)
    if name:
        print("A running dashboard shows it the next time it asks, within about a minute.")
    return 0


def account(record: Path, ask=input) -> None:
    """The member's account record, issued by the service's account store on the first launch."""
    if record.exists():
        return
    import accounts
    while True:
        gamertag = ask("Gamertag for the new profile (letters, digits, spaces; up to 15): ").strip()
        try:
            made = accounts.create(gamertag)
        except ValueError as error:
            print(error)
            continue
        record.write_bytes(accounts.account_info(made))
        print(f"Created {made['gamertag']} ({made['passport']}).")
        return


def console_arguments(user_root: Path) -> list[str]:
    """Fresh partition copies, the hard drive's content, and the arguments that mount them."""
    for source, name in ((SYSTEM_EXT, "system-ext"), (SYSTEM_AUX, "system-aux")):
        target = CONSOLE / name
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(source, target)
    shutil.copytree(HDD / "Content", user_root / "metro-17559" / "profile-storage" / "Content",
                    dirs_exist_ok=True)
    return [f"--kernel.live_port_offset={OFFSET}", f"--app.user_root={user_root}",
            f"--title.system_ext_root={CONSOLE / 'system-ext'}",
            f"--title.system_aux_root={CONSOLE / 'system-aux'}"]


def environment(record: Path, intro: bool = False) -> dict[str, str]:
    env = dict(os.environ)
    env.update({"X360_METRO_BOOT": "1", "X360_METRO_LOCAL_PROFILES": "1",
                "X360_METRO_GUIDE_LAUNCH": "1", "X360_METRO_GUIDE_UI": "1",
                "X360_METRO_LIVE_ACCOUNT": str(record),
                # Enhanced, opt-in (records/patches.tsv metro_unsigned_epix_home): the dashboard
                # takes the service's home without Microsoft's signature.
                "X360_METRO_UNSIGNED_EPIX": "1"})
    env.pop("X360_METRO_INTRO", None)
    if intro:
        env["X360_METRO_INTRO"] = "1"
    return env


# The host's exit code when XAM asked for the dashboard to be started again
# (metro_aot_boot.hpp, title_loader): a console does this in place, this program by a new start.
RESTART_DASHBOARD = 77


def run_dashboard(start) -> int:
    """start(first) until it ends for another reason. One that ends at once is not repeated."""
    first = True
    while True:
        begun = time.monotonic()
        code = start(first)
        if code != RESTART_DASHBOARD or time.monotonic() - begun < 15:
            return code
        print("The console went back to the dashboard: it is starting again. Xbox Video, Xbox Music "
              "and games are programs of their own, which this one cannot run.", flush=True)
        first = False


def launch(exe: Path, arguments: list[str], intro: bool = False,
           gamertag: str | None = None) -> int:
    require_prepared()
    CONSOLE.mkdir(exist_ok=True)
    record = CONSOLE / "account.bin"
    if gamertag is None:
        account(record)
    else:
        import accounts
        if not record.exists():
            record.write_bytes(accounts.account_info(accounts.create(gamertag)))
    user_root = CONSOLE / "user"
    user_root.mkdir(exist_ok=True)

    def start(first: bool) -> int:
        extra = console_arguments(user_root)
        with (ROOT / "metro-live.log").open("w" if first else "a") as log:
            return subprocess.run([str(exe), *arguments, *extra], cwd=exe.parent,
                                  env=environment(record, intro and first), stdout=log,
                                  stderr=subprocess.STDOUT).returncode

    service = start_service()
    try:
        print("The dashboard is starting. It signs the profile in about 20 seconds after Home "
              "appears; F9 opens the Guide.", flush=True)
        code = run_dashboard(start)
    finally:
        stop(service)
    print(f"Native host exit code: {code}. See metro-live.log and live-console\\live-service.log.")
    return code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare")
    commands.add_parser("check")
    commands.add_parser("layout").add_argument("name", nargs="?")
    run = commands.add_parser("launch")
    run.add_argument("--intro", action="store_true", help="play the original boot animation first")
    run.add_argument("--gamertag", help="create the first profile without asking")
    run.add_argument("exe", type=Path)
    run.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        parser.error("Python 3.11 or newer is required")
    if args.command == "prepare":
        return prepare()
    if args.command == "check":
        return check()
    if args.command == "layout":
        return layout(args.name)
    return launch(args.exe.resolve(), args.arguments, args.intro, args.gamertag)


if __name__ == "__main__":
    raise SystemExit(main())
