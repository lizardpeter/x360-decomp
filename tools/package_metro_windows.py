#!/usr/bin/env python3
"""Package only native Windows build products, launchers and local input preparation."""
import argparse
import hashlib
import json
import shutil
import struct
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
from stage_metro_titles import title_library
from stage_system_ext_modules import TITLES,library,modules

ROOT=Path(__file__).resolve().parents[1]
REQUIRED={"dash_17559.exe","dash_17559_xam.dll","dash_17559_hud.dll","dash_17559_bootanim.dll",
          "rexbase.dll","rexppc.dll","rexkernel.dll","rexapp.dll","rexfilesystem.dll",
          "rexapu.dll","rexhid.dll","rexui.dll","rexgpu.dll","rexxam.dll",
          "rexgpu-xenos-vulkan.dll","rexapu-sdl3.dll","rexhid-sdl3.dll","rexui-sdl3.dll","sdl3.dll"}
PROFILE_DLLS={f"dash_17559_{name}.dll" for name in ("signin","deviceselector","vk","gamerprofile","createprofile")}
# The system extended partition's and the online system modules (stage_system_ext_modules.py).
SYSTEM_DLLS={library(name).lower()+".dll" for name in modules()}|{title_library(name)+".dll" for name in TITLES}
# What Prepare Live.cmd and Launch Live.cmd need: the staging tools and the Live service.
LIVE_SUPPORT=("tools/metro_live.py","tools/online_modules.py","tools/stage_system_ext_partition.py","tools/stage_system_aux_partition.py",
              "tools/stage_live_content.py","tools/stage_hdd_content.py","analysis/archives/system_update.json",
              *sorted(str(p.relative_to(ROOT)).replace("\\","/") for p in (ROOT/"services"/"live").iterdir() if p.suffix in (".py",".json")),
              *sorted(str(p.relative_to(ROOT)).replace("\\","/") for p in (ROOT/"services"/"live"/"keys").glob("*.pem")))
SUPPORT=("target.toml","tools/fetch_originals.py","tools/prepare_recompilation.py","tools/pirs.py",
         "tools/stage_dashboard_runtime.py","tools/prepare_windows_inputs.py","tools/stage_metro_profile.py","docs/native-offline-profiles.md","analysis/pirs_17559/members.json")
def pe_identity(path):
    with path.open("rb") as f:
        dos=f.read(64)
        if len(dos)!=64 or dos[:2]!=b"MZ":raise ValueError(f"not PE: {path.name}")
        offset=struct.unpack_from("<I",dos,60)[0]
        if not 64<=offset<=path.stat().st_size-26:raise ValueError("invalid PE offset")
        f.seek(offset);head=f.read(26)
    if head[:4]!=b"PE\0\0":raise ValueError("invalid PE signature")
    machine=struct.unpack_from("<H",head,4)[0]
    magic=struct.unpack_from("<H",head,24)[0]
    dll=bool(struct.unpack_from("<H",head,22)[0]&0x2000)
    if (machine,magic)!=(0x8664,0x20b) or dll!=(path.suffix.lower()==".dll"):
        raise ValueError(f"wrong PE architecture or kind: {path.name}")
    return {"machine":"AMD64","format":"PE32+","dll":dll}
def binary_files(folder,profile_modules=False):
    matches=list(folder.rglob("dash_17559.exe"))
    if len(matches)!=1:raise ValueError("expected exactly one native host executable")
    files=[p for p in matches[0].parent.iterdir() if p.is_file() and
           (p.name.lower()=="dash_17559.exe" or p.suffix.lower()==".dll")]
    names={p.name.lower() for p in files}
    if len(names)!=len(files):raise ValueError("duplicate binary names")
    if REQUIRED-names:raise ValueError("missing native dependencies: "+", ".join(sorted(REQUIRED-names)))
    present=names & PROFILE_DLLS
    if profile_modules and present!=PROFILE_DLLS:
        raise ValueError("missing original profile DLLs: "+", ".join(sorted(PROFILE_DLLS-present)))
    if not profile_modules and present:
        raise ValueError("unexpected original profile DLLs in baseline package")
    system=names & SYSTEM_DLLS
    if profile_modules and system!=SYSTEM_DLLS:
        raise ValueError("missing system module DLLs: "+", ".join(sorted(SYSTEM_DLLS-system)))
    if not profile_modules and system:
        raise ValueError("unexpected system module DLLs in baseline package")
    return sorted(files,key=lambda p:p.name.lower())
LAUNCH=r"""@echo off
setlocal
cd /d "%~dp0"
if not exist "inputs\dash.xex" goto missing
if not exist "inputs\xam.xex" goto missing
if not exist "inputs\hud.xex" goto missing
if not exist "inputs\bootanim.xex" goto missing
set X360_METRO_BOOT=1
set X360_METRO_INTRO=
rem Customize keyboard/controller mappings here; comma separates alternate keys.
set "METRO_INPUT_ARGS=--hid.mnk_mode=true --hid.mnk_mouse=false --hid.mnk_passthrough=false --hid.guide_button=true --hid.keybind_guide=F9 --hid.keybind_dpad_up=W,Up,Shift+Up --hid.keybind_dpad_down=S,Down,Shift+Down --hid.keybind_dpad_left=A,Left,Shift+Left --hid.keybind_dpad_right=D,Right,Shift+Right --hid.keybind_a=Space,Return --hid.keybind_b=Escape,Backspace --hid.keybind_x=X --hid.keybind_y=Y --hid.keybind_left_shoulder=Q --hid.keybind_right_shoulder=E --hid.keybind_left_trigger=1 --hid.keybind_right_trigger=3 --hid.keybind_back=Tab --hid.keybind_start=F10 --hid.keybind_lstick_up=Shift+W --hid.keybind_lstick_down=Shift+S --hid.keybind_lstick_left=Shift+A --hid.keybind_lstick_right=Shift+D --hid.keybind_rstick_up=Ctrl+Up --hid.keybind_rstick_down=Ctrl+Down --hid.keybind_rstick_left=Ctrl+Left --hid.keybind_rstick_right=Ctrl+Right"
set X360_METRO_GUIDE_UI=
set X360_METRO_GUIDE_TRACE=
set X360_METRO_PROFILE_TRACE=
set X360_METRO_PROFILE_STORAGE_PREFLIGHT=
set X360_METRO_TEXT_PREFLIGHT=
rem Keep the original guest mode independent of the desktop window size.
set "METRO_VIDEO_ARGS=--ui.video_mode_width=1280 --ui.video_mode_height=720"
rem UI/font atlases can be persistent render targets; never discard their first draw.
set "METRO_RENDER_ARGS=--gpu.xenos.async_shader_compilation=false"
set "METRO_SCALE_ARGS=--gpu.resolution_scale_x=1 --gpu.resolution_scale_y=1"
set "METRO_LOG=metro.log"
if /i "%~1"=="hd" (
    set "METRO_SCALE_ARGS=--gpu.resolution_scale_x=2 --gpu.resolution_scale_y=2"
    set "METRO_LOG=metro-hd.log"
)
if /i "%~1"=="quad" (
    set "METRO_RENDER_ARGS=--gpu.xenos.async_shader_compilation=false --gpu.vulkan.force_convert_quad_lists_to_triangle_lists=true"
    set "METRO_LOG=metro-quad.log"
)
if /i "%~1"=="1080p" (
    set "METRO_VIDEO_ARGS=--ui.video_mode_width=1920 --ui.video_mode_height=1080"
    set "METRO_LOG=metro-1080p.log"
)
if /i "%~1"=="intro" set X360_METRO_INTRO=1
if /i "%~1"=="guide" goto guide
if /i "%~1"=="live" goto live
if /i "%~1"=="fullboot" set "METRO_LIVE_OPTIONS=--intro"
if /i "%~1"=="fullboot" goto live
if /i "%~1"=="profile-preflight" goto profilepreflight
if /i "%~1"=="storage-preflight" goto storagepreflight
if /i "%~1"=="preflight" goto preflight
goto boot
:guide
set X360_METRO_GUIDE_UI=1
set X360_METRO_GUIDE_TRACE=1
set X360_METRO_PROFILE_TRACE=1
set X360_METRO_GUIDE_LAUNCH=1
:boot
start "" /wait "%CD%\dash_17559.exe" --title.game_root="%CD%\inputs" --title.entry=dash.xex --gpu.driver=vulkan --ui.fullscreen=false --ui.window_width=1280 --ui.window_height=720 %METRO_RENDER_ARGS% %METRO_VIDEO_ARGS% %METRO_SCALE_ARGS% %METRO_INPUT_ARGS% --log.level=info --log.flush_level=info > "%METRO_LOG%" 2>&1
set "code=%ERRORLEVEL%"
echo Native host exit code: %code%. See %METRO_LOG%.
pause
exit /b %code%
:live
if not exist "live-python\Scripts\python.exe" goto missinglive
"%CD%\live-python\Scripts\python.exe" tools\metro_live.py launch %METRO_LIVE_OPTIONS% "%CD%\dash_17559.exe" --title.game_root="%CD%\inputs" --title.entry=dash.xex --gpu.driver=vulkan --ui.fullscreen=false --ui.window_width=1280 --ui.window_height=720 %METRO_RENDER_ARGS% %METRO_VIDEO_ARGS% %METRO_SCALE_ARGS% %METRO_INPUT_ARGS% --log.level=info --log.flush_level=info
set "code=%ERRORLEVEL%"
pause
exit /b %code%
:missinglive
echo Run Prepare Live.cmd first.
pause
exit /b 1
:storagepreflight
set X360_METRO_PROFILE_MODULE_PREFLIGHT=
rem Explicit verification requires at least one parsed imported package.
set X360_METRO_PROFILE_STORAGE_PREFLIGHT=2
goto runpreflight
:profilepreflight
set X360_METRO_PROFILE_MODULE_PREFLIGHT=1
goto runpreflight
:preflight
set X360_METRO_PROFILE_MODULE_PREFLIGHT=
:runpreflight
set X360_METRO_TEXT_PREFLIGHT=1
set X360_METRO_BOOT=
set X360_METRO_INTRO=
start "" /wait "%CD%\dash_17559.exe" --title.game_root="%CD%\inputs" --title.entry=dash.xex > local-preflight.log 2>&1
set "code=%ERRORLEVEL%"
type local-preflight.log
echo Preflight exit code: %code%
pause
exit /b %code%
:missing
echo Missing verified original input files. Run Prepare Inputs.cmd first.
pause
exit /b 1
"""
IMPORT_PROFILE=r"""@echo off
setlocal
cd /d "%~dp0"
if "%~1"=="" (
    echo Drag a copy of your original E-prefixed Xbox 360 CON profile file onto this launcher.
    echo The source file is never modified. This does not authenticate Xbox Live.
    pause
    exit /b 1
)
py -3 --version >nul 2>&1
if errorlevel 1 goto python
py -3 tools\stage_metro_profile.py "%~1" --storage-root "%CD%\user\metro-17559\profile-storage"
goto result
:python
python tools\stage_metro_profile.py "%~1" --storage-root "%CD%\user\metro-17559\profile-storage"
:result
set "code=%ERRORLEVEL%"
echo Profile staging exit code: %code%.
pause
exit /b %code%
"""
PREPARE=r"""@echo off
setlocal
cd /d "%~dp0"
py -3 --version >nul 2>&1
if errorlevel 1 goto python
py -3 tools\prepare_windows_inputs.py
goto result
:python
python tools\prepare_windows_inputs.py
:result
set "code=%ERRORLEVEL%"
echo Input preparation exit code: %code%
if not defined METRO_NO_PAUSE pause
exit /b %code%
"""
PREPARE_LIVE=r"""@echo off
setlocal
cd /d "%~dp0"
if exist "live-python\prepared.txt" del "live-python\prepared.txt"
if exist "live-python\Scripts\python.exe" goto packages
py -3 --version >nul 2>&1
if errorlevel 1 goto python
py -3 -m venv live-python
goto created
:python
python -m venv live-python
:created
if errorlevel 1 goto failed
:packages
"%CD%\live-python\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check cryptography
if errorlevel 1 goto failed
"%CD%\live-python\Scripts\python.exe" tools\metro_live.py prepare
if errorlevel 1 goto failed
"%CD%\live-python\Scripts\python.exe" tools\metro_live.py check
if errorlevel 1 goto failed
rem Written last: Start Xbox 360.cmd prepares again after an interrupted run.
echo prepared> "live-python\prepared.txt"
echo Ready. Run Start Xbox 360.cmd or Launch Live.cmd.
if not defined METRO_NO_PAUSE pause
exit /b 0
:failed
echo Live preparation failed; see the message above.
if not defined METRO_NO_PAUSE pause
exit /b 1
"""
# Everything in one: prepares whatever is not prepared yet, then boots from the animation to Live.
# Both markers are the last thing their preparation writes. "prepare" stops before the boot.
START=r"""@echo off
setlocal
cd /d "%~dp0"
set METRO_NO_PAUSE=1
if exist "local-input-receipt.json" if exist "live-python\prepared.txt" goto ready
py -3 -c "import sys; sys.exit(sys.version_info<(3,11))" >nul 2>&1
if not errorlevel 1 goto prepare
python -c "import sys; sys.exit(sys.version_info<(3,11))" >nul 2>&1
if not errorlevel 1 goto prepare
echo Python 3.11 or newer is needed. Install it from python.org, then run this again.
goto stop
:prepare
echo First start: getting the original files. This happens once.
if exist "local-input-receipt.json" goto live
call "%~dp0Prepare Inputs.cmd"
if errorlevel 1 goto stop
:live
if exist "live-python\prepared.txt" goto ready
call "%~dp0Prepare Live.cmd"
if errorlevel 1 goto stop
:ready
if /i "%~1"=="prepare" exit /b 0
call "%~dp0launch.cmd" fullboot
exit /b %ERRORLEVEL%
:stop
echo Not started; see the message above.
if /i not "%~1"=="prepare" pause
exit /b 1
"""
HOME_LAYOUT=r"""@echo off
setlocal
cd /d "%~dp0"
if not exist "live-python\Scripts\python.exe" (
    echo Run Prepare Live.cmd first.
    pause
    exit /b 1
)
set "METRO_LAYOUT=%~1"
if defined METRO_LAYOUT goto choose
"%CD%\live-python\Scripts\python.exe" tools\metro_live.py layout
set /p "METRO_LAYOUT=Layout to use (Enter keeps the current one): "
if not defined METRO_LAYOUT exit /b 0
:choose
"%CD%\live-python\Scripts\python.exe" tools\metro_live.py layout "%METRO_LAYOUT%"
set "code=%ERRORLEVEL%"
pause
exit /b %code%
"""
README="""# Metro 17559 native Windows x64 diagnostic build

This package contains native AMD64 PE32+ code, not an Xbox 360 emulator or a
video mockup. The current dashboard startup is experimental and may crash.
The CI Windows mapping result is in windows-preflight.json, if present.
A passed mapping preflight is not verification of a working interactive menu.

Requirements: Windows 10/11 x64, current Vulkan-capable GPU drivers, Microsoft
Visual C++ 2015–2022 x64 Redistributable if not installed. Python 3.11+ is only
needed to prepare the local original inputs.

1. Extract the complete artifact into its own folder; keep the DLLs beside
   dash_17559.exe.
2. Run Prepare Inputs.cmd to retrieve the exact locally authorized original
   firmware and fonts from the project's existing configured owner archive.
   Alternatively place your own already verified runtime input tree in inputs/.
   Original XEXs, flash resources, and fonts are not bundled.
3. Run Verify Inputs.cmd for the native mapping-only diagnostic.
4. Run Launch Metro.cmd for the original dashboard. Launch with Intro.cmd also
   runs the original boot animation on the same runtime first, with diagnostic
   timing. Keyboard-to-controller mode is enabled in both launchers.
   WASD/arrows: D-pad; Space/Enter: A; Escape/Backspace: B; Q/E: LB/RB;
   X/Y: X/Y; 1/3: LT/RT; Tab: Back; F10: Start; F9: Guide request.
   Shift+WASD moves the left stick; Ctrl+arrows move the right stick.
   Edit METRO_INPUT_ARGS in launch.cmd to customize bindings. Focus the window.
   Guide display still requires the separate diagnostic and is unverified.
   Normal and intro launchers compile graphics pipelines synchronously: the
   pinned Vulkan driver can silently skip draws while a pipeline is compiling,
   including draws into persistent UI textures. 720p/1x is the normal mode.
   The Home and Movies & TV tab labels draw complete with the 17559 font
   patches the launcher stages into flash (patch slot 1).
   Launch Metro 720p Quad Diagnostic.cmd changes only the native quad
   rendering path, not the original guest geometry or resolution. This is a
   comparison to isolate terminal text clipping, not a verified fix.
   Launch Metro HD.cmd preserves the 720p guest mode and requests 2x internal
   rendering on both axes (nominally 2560x1440). Launch Metro 1080p Diagnostic.cmd
   instead exposes a 1920x1080 guest mode at the default GPU scale, to distinguish
   guest text/layout behavior from host scaling. Both bypass the intro and write
   separate logs. These are unvalidated graphics diagnostics; normal and intro
   launch retain the original rendering-scale default.
5. If it closes or crashes, retain metro.log and the build commit in
   native-package.json for diagnosis.

Experimental local profile storage (not yet verified to sign in):
the normal launch mounts an isolated per-installation Content directory.
Drag a copy of your original E-prefixed CON profile onto Import Local Profile.cmd
or run python tools\\stage_metro_profile.py <profile-file> --storage-root
user\\metro-17559\\profile-storage. The source is never modified. This does
not authenticate Xbox Live or establish sign-in. Verify Local Profile Storage.cmd
tests the imported packages through the native guest VFS and read-only STFS parser
without starting XAM. An empty profile tree returns failure in this explicit check.
The current native STFS snapshot limit is 64 MiB. No profile names are printed by the check itself; keep the
log private because underlying filesystem diagnostics may contain paths. Set X360_METRO_LOCAL_PROFILES=0
to opt out. If your SDK user root is customized, stage to that root instead.
Keep profile packages and logs private; never upload them to GitHub or CI.

Direct command from cmd.exe, after preparing inputs:
set X360_METRO_BOOT=1
dash_17559.exe --title.game_root="%CD%\\inputs" --title.entry=dash.xex --gpu.driver=vulkan

No original firmware file is included in the downloadable artifact. The
local setup script checks exact sizes and SHA-256 digests before staging.
"""
LIVE_README="""
Everything in one (Start Xbox 360.cmd):
With Python 3.11+ installed, run Start Xbox 360.cmd and nothing else. The first
start gets the original files (steps 2 above and 1 below); every start then
plays the boot animation and signs the profile in to Live. If a preparation is
interrupted, run it again.

Signed in to Live (Launch Live.cmd):
Launch Live.cmd runs the dashboard as a complete 17559 console signed in to the
project's own Live service, which it starts on this computer (127.0.0.1 only; it
never contacts Microsoft's servers). After Prepare Inputs.cmd:

1. Run Prepare Live.cmd once. It makes a private Python environment in
   live-python, downloads the pinned system partition files, home layouts and
   gamer pictures (about 450 MB) and checks that the service starts.
2. Run Launch Live.cmd. The first launch asks for a gamertag, creates the
   profile and signs it in; later launches sign the same profile in. Sign-in
   takes a few seconds after Home appears, the first time about ten.
   Launch Full Boot.cmd is the same with the original boot animation and its
   sound first. The animation ignores updates over 100 ms apart, so on a
   machine that draws it slower than 10 frames a second it does not end; use
   Launch Live.cmd there.
3. Home Layout.cmd lists the home layouts and switches between them (2013,
   2012, 2011, classic, current, service), also while the dashboard runs.

The profile, account and partition copies are in live-console and
services\\live\\state; delete both to start over. The home is served without
Microsoft's signature, which this launcher alone allows (an enhanced-build
option). This path is verified in CI on Linux with software rendering; on
Windows only the build, the preparation and the service are checked, not the
dashboard on screen. If it fails, keep metro-live.log and
live-console\\live-service.log.
"""
def package(folder,output,commit,sdk_source,profile_modules=False):
    files=binary_files(folder,profile_modules)
    if output.exists():raise ValueError("package output must be fresh")
    output.mkdir(parents=True)
    rows=[]
    for src in files:
        info=pe_identity(src)
        dst=output/src.name
        shutil.copy2(src,dst)
        rows.append({"file":dst.name,"bytes":dst.stat().st_size,
                     "sha256":hashlib.sha256(dst.read_bytes()).hexdigest(),**info})
    for rel in SUPPORT+(LIVE_SUPPORT if profile_modules else ()):
        dst=output/rel;dst.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(ROOT/rel,dst)
    licenses=output/"licenses"
    licenses.mkdir()
    for name in ("LICENSE","LICENSE.md","LICENSE.txt","NOTICE","NOTICE.md","THIRD_PARTY_NOTICES"):
        for label,root in (("project",ROOT),("rexglue-sdk",sdk_source)):
            if (root/name).is_file():shutil.copy2(root/name,licenses/f"{label}-{name}")
    launchers={"Prepare Inputs.cmd":PREPARE,"Import Local Profile.cmd":IMPORT_PROFILE,"launch.cmd":LAUNCH,
                      "Verify Local Profile Storage.cmd":'@echo off\ncall "%~dp0launch.cmd" storage-preflight\n',
                      "Launch Metro.cmd":'@echo off\ncall "%~dp0launch.cmd"\n',
                      "Launch Metro 720p Quad Diagnostic.cmd":'@echo off\ncall "%~dp0launch.cmd" quad\n',
                      "Launch Metro HD.cmd":'@echo off\ncall "%~dp0launch.cmd" hd\n',
                      "Launch Metro 1080p Diagnostic.cmd":'@echo off\ncall "%~dp0launch.cmd" 1080p\n',
                      "Launch with Intro.cmd":'@echo off\ncall "%~dp0launch.cmd" intro\n',
                      "Verify Inputs.cmd":'@echo off\ncall "%~dp0launch.cmd" preflight\n'}
    if profile_modules:
        launchers.update({
            "Launch Guide Diagnostic.cmd":'@echo off\ncall "%~dp0launch.cmd" guide\n',
            "Start Xbox 360.cmd":START,
            "Prepare Live.cmd":PREPARE_LIVE,
            "Launch Live.cmd":'@echo off\ncall "%~dp0launch.cmd" live\n',
            "Launch Full Boot.cmd":'@echo off\ncall "%~dp0launch.cmd" fullboot\n',
            "Home Layout.cmd":HOME_LAYOUT,
            "Verify Profile Modules.cmd":'@echo off\ncall "%~dp0launch.cmd" profile-preflight\n'})
    for name,text in launchers.items():
        (output/name).write_bytes(text.replace("\r\n","\n").replace("\n","\r\n").encode("ascii"))
    details=README
    if profile_modules:
        details+=LIVE_README
        details+="\nThis diagnostic includes all five original native profile UI DLLs.\nVerify Profile Modules.cmd runs ten load/unload cycles without executing\ntheir entrypoints. Launch Guide Diagnostic.cmd enables the original XAM\nlaunch handshake and Guide traces. F9 requests the Guide. Guide display\nand profile sign-in are still under test.\n"
    (output/"README.txt").write_text(details,encoding="utf-8")
    (output/"windows-preflight.json").write_text(json.dumps({"passed":False,"status":"not_run","interactive_dashboard_verified":False},indent=2)+"\n")
    report={"commit":commit,"architecture":"Windows AMD64 PE32+","configuration":"Release",
            "original_inputs_included":False,"interactive_dashboard_verified":False,
            "profile_modules_included":profile_modules,"profile_module_dlls":sorted(PROFILE_DLLS) if profile_modules else [],
            "system_module_dlls":sorted(SYSTEM_DLLS) if profile_modules else [],"live_launcher_included":profile_modules,
            "guide_verified":False,"sign_in_verified":False,"binaries":rows}
    (output/"native-package.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"binaries":len(rows),"bytes":sum(r["bytes"] for r in rows),"commit":commit}))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder",type=Path)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--commit",required=True)
    p.add_argument("--sdk-source",type=Path,required=True)
    p.add_argument("--profile-modules",action="store_true")
    a=p.parse_args()
    if not all(x.resolve().is_relative_to(ROOT/"build") for x in (a.folder,a.output,a.sdk_source)):
        p.error("build paths only")
    package(a.folder,a.output,a.commit,a.sdk_source,a.profile_modules)
if __name__=="__main__":main()
