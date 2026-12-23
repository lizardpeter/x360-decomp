"""The packaged Live launcher (tools/metro_live.py), run from a package folder."""
import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from package_metro_windows import LIVE_SUPPORT, SUPPORT  # noqa: E402

FAKE_HOST = '''import json, os, sys, urllib.request
from pathlib import Path
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
home = opener.open(urllib.request.Request("http://127.0.0.1:20080/epix/en-US/dashhome.xml",
                   headers={"Host": "manifest.xboxlive.com"}), timeout=20).read()
print(json.dumps({"args": sys.argv[1:], "home": len(home),
    "env": {k: v for k, v in os.environ.items() if k.startswith("X360_")},
    "record": Path(os.environ["X360_METRO_LIVE_ACCOUNT"]).stat().st_size}))
'''


def signed_manifest(kind: bytes) -> bytes:
    data = bytearray(0x138 + 0x40)
    data[:4], data[0x138:0x13C] = b"XMNP", kind
    data[0x138 + 0x18:0x138 + 0x20] = bytes.fromhex("0D1C80138EC7534F")
    return bytes(data)


class MetroLiveTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        for rel in SUPPORT + LIVE_SUPPORT:
            target = self.folder / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, target)
        self.tool = self.folder / "tools" / "metro_live.py"

    def stage(self):
        build = self.folder / "build"
        for name, data in (("system-ext-partition/system.manifest", signed_manifest(b"xsym")),
                           ("system-aux-partition/online/system.online.manifest.0D1C80138EC7534F",
                            signed_manifest(b"xonm")),
                           ("live-content/epix/2013/dashhome.xml", b"<manifest>2013</manifest>"),
                           ("live-content/epix/2012/dashhome.xml", b"<manifest>2012</manifest>"),
                           ("live-content/epix-pages/exl-page.xml", b"<manifest>page</manifest>"),
                           ("hdd-content/Content/0000000000000000/p.GamerPicture", b"PIRS")):
            path = build / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def run_tool(self, *args, text=""):
        return subprocess.run([sys.executable, str(self.tool), *args], input=text, text=True,
                              capture_output=True, timeout=120)

    def test_needs_prepared_content(self):
        result = self.run_tool("check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Prepare Live.cmd", result.stderr)

    def test_launches_a_complete_console_against_the_service(self):
        self.stage()
        host = self.folder / "host.py"
        host.write_text(FAKE_HOST)
        first = self.run_tool("launch", sys.executable, str(host), "--log.level=info",
                              text="9bad\nTest Player\n")
        log = self.folder / "metro-live.log"
        self.assertEqual(first.returncode, 0,
                         first.stdout + first.stderr + (log.read_text() if log.exists() else ""))
        seen = json.loads((self.folder / "metro-live.log").read_text().splitlines()[-1])
        self.assertGreater(seen["home"], 0)
        self.assertEqual(seen["record"], 0x17C)
        self.assertEqual(seen["env"]["X360_METRO_UNSIGNED_EPIX"], "1")
        self.assertNotIn("X360_METRO_INTRO", seen["env"])
        self.assertEqual(seen["args"][0], "--log.level=info")
        options = dict(a[2:].split("=", 1) for a in seen["args"])
        for option, name in (("title.system_ext_root", "system.manifest"),
                             ("title.system_aux_root", "online")):
            self.assertTrue((Path(options[option]) / name).exists())
        self.assertTrue((Path(options["app.user_root"]) / "metro-17559/profile-storage/Content"
                         / "0000000000000000/p.GamerPicture").exists())
        # The next launch keeps the account and undoes what the console did to its partitions.
        (Path(options["title.system_ext_root"]) / "system.manifest").unlink()
        record = (self.folder / "live-console" / "account.bin").read_bytes()
        second = self.run_tool("launch", sys.executable, str(host))
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertEqual((self.folder / "live-console" / "account.bin").read_bytes(), record)
        self.assertTrue((Path(options["title.system_ext_root"]) / "system.manifest").exists())

    def test_full_boot_plays_the_animation_first(self):
        self.stage()
        host = self.folder / "host.py"
        host.write_text(FAKE_HOST)
        run = self.run_tool("launch", "--intro", "--gamertag", "Test Player", sys.executable, str(host))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        seen = json.loads((self.folder / "metro-live.log").read_text().splitlines()[-1])
        self.assertEqual(seen["env"]["X360_METRO_INTRO"], "1")
        self.assertEqual(seen["record"], 0x17C)

    def test_the_dashboard_is_started_again_when_the_console_asks(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import metro_live
        header = (ROOT / "tools/native/metro_aot_boot.hpp").read_text()
        self.assertIn(f"kRestartDashboard={metro_live.RESTART_DASHBOARD},"
                      f"kStartTitle={metro_live.START_TITLE};", header)
        def run(codes, seconds, wanted=lambda: None):
            asked, times = [], iter(t for n in range(9) for t in (n * 100, n * 100 + seconds))
            with mock.patch.object(metro_live.time, "monotonic", lambda: next(times)), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = metro_live.run_dashboard(lambda first, title: (
                    asked.append((first, title[0]) if title else first), codes.pop(0))[1], wanted)
            return code, asked
        self.assertEqual(run([77, 77, 0], 60), (0, [True, False, False]))
        self.assertEqual(run([1], 60), (1, [True]))
        self.assertEqual(run([77, 0], 3), (77, [True]))
        editor = ("AvatarEditor.xex", "00")
        self.assertEqual(run([78, 77, 0], 60, lambda: editor), (0, [True, (False, editor[0]), False]))
        # A title that crashes, even at once, goes back to the dashboard.
        self.assertEqual(run([78, -11, 0], 60, lambda: editor), (0, [True, (False, editor[0]), False]))

    def test_a_title_starts_in_the_dashboards_place(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import metro_live
        user, inputs, partition = (self.folder / n for n in ("u", "in", "ext"))
        for folder in (user, inputs, partition / "20449700"):
            folder.mkdir(parents=True)
        (partition / "20449700" / "AvatarEditor.xex").write_bytes(b"XEX2")
        (user / "next-title").write_text("AvatarEditor.xex\n0011\n")
        self.assertEqual(metro_live.next_title(user), ("AvatarEditor.xex", "0011"))
        self.assertIsNone(metro_live.next_title(user))
        (user / "next-title").write_text("Other.xex\n\n")
        self.assertIsNone(metro_live.next_title(user))
        with mock.patch.object(metro_live, "SYSTEM_EXT", partition):
            changed = metro_live.title_arguments(
                [f"--title.game_root={inputs}", "--title.entry=dash.xex", "--x=1"], "AvatarEditor.xex")
        self.assertEqual(changed[1:], ["--title.entry=sep\\20449700\\AvatarEditor.xex", "--x=1"])
        self.assertEqual((inputs / "sep/20449700/AvatarEditor.xex").read_bytes(), b"XEX2")
        self.assertIn('"' + changed[1].split("=")[1].replace("\\", "\\\\") + '"',
                      __import__("stage_metro_titles").header())

    def test_layout_choice(self):
        self.stage()
        self.assertIn("* 2013", self.run_tool("layout").stdout)
        self.assertIn("* 2012", self.run_tool("layout", "2012").stdout)
        self.assertNotEqual(self.run_tool("layout", "1999").returncode, 0)

    def test_same_console_as_the_ci_capture(self):
        """The options the live-signin capture gives the dashboard are the ones given here."""
        capture = (ROOT / "tools" / "capture_metro_boot.sh").read_text()
        tool = self.tool.read_text()
        for option in ("--kernel.live_port_offset", "--app.user_root", "--title.system_ext_root",
                       "--title.system_aux_root", "--system-manifest", "--system-online-manifest",
                       "--live-content", "--epix-layout"):
            self.assertIn(option, capture)
            self.assertIn(option, tool)
        for name in re.findall(r"export (X360_METRO_\w+)=", capture):
            if name in ("X360_METRO_TEXT_CLIP_TRACE", "X360_METRO_PROFILE_PROBE",
                        "X360_METRO_PROFILE_TRACE", "X360_METRO_GUIDE_TRACE"):
                continue  # diagnostics
            self.assertIn(name, tool)


if __name__ == "__main__":
    unittest.main()
