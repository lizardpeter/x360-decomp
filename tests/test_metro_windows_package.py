import struct
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from package_metro_windows import pe_identity,binary_files,REQUIRED,PROFILE_DLLS,SYSTEM_DLLS,LIVE_SUPPORT,LAUNCH,IMPORT_PROFILE,PREPARE,PREPARE_LIVE,START,package

def pe(path,machine=0x8664,magic=0x20b,dll=False):
    data=bytearray(128);data[:2]=b"MZ"
    struct.pack_into("<I",data,60,64)
    data[64:68]=b"PE\0\0"
    struct.pack_into("<H",data,68,machine)
    struct.pack_into("<H",data,86,0x2000 if dll else 0x2)
    struct.pack_into("<H",data,88,magic)
    path.write_bytes(data)
class TestWindowsPackage(unittest.TestCase):
    def test_architecture(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"dash_17559.exe";pe(p)
            self.assertEqual(pe_identity(p)["machine"],"AMD64")
            pe(p,0x14c,0x10b)
            with self.assertRaises(ValueError):pe_identity(p)
            pe(p,dll=True)
            with self.assertRaises(ValueError):pe_identity(p)
    def test_native_module_census(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            for name in REQUIRED:pe(root/name,dll=name.endswith(".dll"))
            (root/"dash.xex").write_bytes(b"original")
            self.assertEqual({p.name for p in binary_files(root)},REQUIRED)
            (root/"dash_17559_bootanim.dll").unlink()
            with self.assertRaises(ValueError):binary_files(root)
    def test_launcher_modes(self):
        self.assertIn("X360_METRO_BOOT=1",LAUNCH)
        self.assertIn("X360_METRO_INTRO=1",LAUNCH)
        self.assertIn(":preflight",LAUNCH)
        self.assertIn("inputs\\bootanim.xex",LAUNCH)
        self.assertNotIn("X360_METRO_TEXT_FIT",LAUNCH)

    def test_profile_module_census_is_all_or_nothing(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            for name in REQUIRED:pe(root/name,dll=name.endswith(".dll"))
            with self.assertRaisesRegex(ValueError,"missing original profile DLLs"):
                binary_files(root,True)
            for name in PROFILE_DLLS:pe(root/name,dll=True)
            with self.assertRaisesRegex(ValueError,"missing system module DLLs"):
                binary_files(root,True)
            for name in SYSTEM_DLLS:pe(root/name,dll=True)
            self.assertEqual({p.name for p in binary_files(root,True)},REQUIRED|PROFILE_DLLS|SYSTEM_DLLS)
            with self.assertRaisesRegex(ValueError,"unexpected original profile DLLs"):
                binary_files(root)
            (root/next(iter(PROFILE_DLLS))).unlink()
            with self.assertRaises(ValueError):binary_files(root,True)

    def test_diagnostic_mode_is_separate_from_normal_boot(self):
        self.assertIn('if /i "%~1"=="guide" goto guide',LAUNCH)
        self.assertIn(":guide\nset X360_METRO_GUIDE_UI=1\nset X360_METRO_GUIDE_TRACE=1\nset X360_METRO_PROFILE_TRACE=1",LAUNCH)
        self.assertIn("set X360_METRO_PROFILE_TRACE=1\nset X360_METRO_GUIDE_LAUNCH=1\n:boot",LAUNCH)
        self.assertIn("--hid.mnk_mode=true",LAUNCH)
        self.assertIn("--hid.guide_button=true --hid.keybind_guide=F9",LAUNCH)
        self.assertIn("set X360_METRO_GUIDE_UI=\n",LAUNCH)
        self.assertIn("%METRO_INPUT_ARGS% --log.level",LAUNCH)
        self.assertIn(":profilepreflight\nset X360_METRO_PROFILE_MODULE_PREFLIGHT=1",LAUNCH)
        self.assertIn("goto boot\n:guide",LAUNCH)
        self.assertNotIn("set X360_METRO_LOCAL_PROFILES=1",LAUNCH)

    def test_desktop_navigation_binds_apply_to_every_boot_mode(self):
        line=next(x for x in LAUNCH.splitlines() if x.startswith('set "METRO_INPUT_ARGS='))
        binds=dict(x.split("=",1) for x in line.split("=",1)[1].rstrip('"').split())
        self.assertEqual(binds["--hid.mnk_mode"],"true")
        self.assertEqual(binds["--hid.mnk_mouse"],"false")
        self.assertEqual(binds["--hid.mnk_passthrough"],"false")
        self.assertEqual(binds["--hid.keybind_a"],"Space,Return")
        self.assertEqual(binds["--hid.keybind_b"],"Escape,Backspace")
        for direction,key in zip(("up","down","left","right"),"WSAD"):
            self.assertIn(key,binds["--hid.keybind_dpad_"+direction].split(","))
            self.assertNotEqual(binds["--hid.keybind_lstick_"+direction],key)
        keys=[key for name,value in binds.items() if name.startswith("--hid.keybind_") for key in value.split(",")]
        self.assertEqual(len(keys),len(set(keys)))
        self.assertLess(LAUNCH.index('set "METRO_INPUT_ARGS='),LAUNCH.index('goto guide'))

    def test_guest_video_mode_and_hd_diagnostics_are_independent(self):
        self.assertIn('set "METRO_VIDEO_ARGS=--ui.video_mode_width=1280 --ui.video_mode_height=720"', LAUNCH)
        self.assertIn('set "METRO_SCALE_ARGS=--gpu.resolution_scale_x=1 --gpu.resolution_scale_y=1"', LAUNCH)
        self.assertIn('if /i "%~1"=="hd" (\n    set "METRO_SCALE_ARGS=--gpu.resolution_scale_x=2 --gpu.resolution_scale_y=2"\n    set "METRO_LOG=metro-hd.log"\n)', LAUNCH)
        self.assertIn('if /i "%~1"=="1080p" (\n    set "METRO_VIDEO_ARGS=--ui.video_mode_width=1920 --ui.video_mode_height=1080"\n    set "METRO_LOG=metro-1080p.log"\n)', LAUNCH)
        self.assertIn('%METRO_VIDEO_ARGS% %METRO_SCALE_ARGS% %METRO_INPUT_ARGS%', LAUNCH)
        self.assertIn('> "%METRO_LOG%" 2>&1', LAUNCH)

    def test_dashboard_never_requests_async_placeholder_draws(self):
        self.assertIn('set "METRO_RENDER_ARGS=--gpu.xenos.async_shader_compilation=false"', LAUNCH)
        self.assertIn('%METRO_RENDER_ARGS% %METRO_VIDEO_ARGS%', LAUNCH)
        self.assertNotIn('--gpu.xenos.async_shader_compilation=true', LAUNCH)
        capture=(Path(__file__).resolve().parents[1]/"tools"/"capture_metro_boot.sh").read_text()
        for flag in ('--ui.video_mode_width=1280','--ui.video_mode_height=720',
                     '--gpu.resolution_scale_x=1','--gpu.resolution_scale_y=1',
                     '--gpu.xenos.async_shader_compilation=false'):
            self.assertIn(flag,capture)
        self.assertIn('placeholder_draw_frames=',capture)

    def test_local_profile_import_isolated(self):
        self.assertIn('tools\\stage_metro_profile.py', IMPORT_PROFILE)
        self.assertIn('--storage-root "%CD%\\user\\metro-17559\\profile-storage"', IMPORT_PROFILE)
        self.assertNotIn("X360_METRO_LOCAL_PROFILES=1", LAUNCH)

    def test_quad_comparison_keeps_720p(self):
        self.assertIn('if /i "%~1"=="quad" (',LAUNCH)
        self.assertIn('--gpu.vulkan.force_convert_quad_lists_to_triangle_lists=true',LAUNCH)
        self.assertIn('set "METRO_LOG=metro-quad.log"',LAUNCH)
        capture=(Path(__file__).resolve().parents[1]/"tools"/"capture_metro_boot.sh").read_text()
        self.assertIn('quad) out="$native/metro-capture-quad"; quad=true;;',capture)
        self.assertIn('pulse_key F9 0400',capture)
        self.assertIn('pulse_key BackSpace 2000',capture)
        self.assertIn('exit "$((navigation_status || guide_status))"',capture)
        self.assertIn('--app.user_root="$user_root"',capture)

    def test_local_storage_check_does_not_launch_guest(self):
        self.assertIn('if /i "%~1"=="storage-preflight" goto storagepreflight',LAUNCH)
        self.assertIn(':storagepreflight\nset X360_METRO_PROFILE_MODULE_PREFLIGHT=\nrem Explicit verification requires at least one parsed imported package.\nset X360_METRO_PROFILE_STORAGE_PREFLIGHT=2\ngoto runpreflight',LAUNCH)
        self.assertIn(':runpreflight\nset X360_METRO_TEXT_PREFLIGHT=1\nset X360_METRO_BOOT=\nset X360_METRO_INTRO=',LAUNCH)

    def test_system_module_names_differ_without_case(self):
        from stage_system_ext_modules import library,modules
        self.assertEqual(len({library(n).lower() for n in modules()}),len(modules()))
        self.assertEqual(len(SYSTEM_DLLS),29)
        self.assertFalse(SYSTEM_DLLS&(REQUIRED|PROFILE_DLLS))

    def test_one_start_prepares_what_is_missing_then_boots(self):
        order=[START.index(x) for x in ('call "%~dp0Prepare Inputs.cmd"','call "%~dp0Prepare Live.cmd"',
                                        'call "%~dp0launch.cmd" fullboot')]
        self.assertEqual(order,sorted(order))
        for text in (PREPARE,PREPARE_LIVE):
            self.assertNotIn("\npause\n",text)
        # The marker stands only for a preparation that finished.
        self.assertLess(PREPARE_LIVE.index('del "live-python\\prepared.txt"'),PREPARE_LIVE.index("metro_live.py prepare"))
        self.assertLess(PREPARE_LIVE.index("metro_live.py check"),PREPARE_LIVE.index("echo prepared>"))
        source=(Path(__file__).resolve().parents[1]/"tools"/"prepare_windows_inputs.py").read_text()
        self.assertIn('"local-input-receipt.json"',source)

    def test_live_launcher_ships_its_service(self):
        self.assertIn('if /i "%~1"=="live" goto live',LAUNCH)
        self.assertIn('tools\\metro_live.py launch %METRO_LIVE_OPTIONS% "%CD%\\dash_17559.exe"',LAUNCH)
        self.assertIn('if /i "%~1"=="fullboot" set "METRO_LIVE_OPTIONS=--intro"',LAUNCH)
        for name in ("tools/metro_live.py","services/live/server.py","services/live/keys/xmacs_private.pem"):
            self.assertIn(name,LIVE_SUPPORT)
        self.assertFalse([n for n in LIVE_SUPPORT if "state" in n or "\\" in n])
