# Native Metro profile UI integration gates

The original dashboard, XAM and HUD use the 17559 resource tree. The new
profile UI staging is an isolated compile and registration trial, not a
replacement account implementation. It cannot mark a user signed in.

| Module | Original guest base | Loaded image bytes | PDATA entries | XAM imports |
|---|---:|---:|---:|---:|
| signin | 0x90100000 | 274432 | 456 | 232 |
| deviceselector | 0x916D0000 | 94208 | 129 | 87 |
| vk | 0x917D0000 | 114688 | 177 | 89 |
| gamerprofile | 0x90100000 | 319488 | 715 | 189 |
| createprofile | 0x90100000 | 114688 | 222 | 113 |

These totals (1,699 original PDATA functions; 710 bindings across 366 XAM
ordinals) are independently checked against original decoded metadata and then
against original PIRS bytes at staging time. They do not count native function
registrations or a completed sign-in.

The signin, gamerprofile and createprofile images occupy overlapping address
ranges. They cannot be simultaneously registered. The isolated native trials
require each original module entry and XAM import thunk to have a real host
function in its registration table. The SDK regression separately exercises
the real memory/dispatcher with synthetic callbacks at the original image
and text ranges, checking overlap refusal and repeated unregister/reload.

Before adding these modules to the working dashboard's live loader:

1. Require the native registration receipt for each module. Investigate
   missing entries, unresolved functions, and codegen errors rather than
   generating a stub to make a count pass.
2. Compare all exact required original XAM target addresses against the
   generated XAM mapping table. The integrated build writes this coverage in
   zero-address-mappings.json. PDATA membership alone is not sufficient.
3. Extend the native registry only for the verified original module paths;
   preserve original import slot/thunk ABI and require every XAM export
   target. Never route to a hosted XAM placeholder.
4. Test module lifetime, attach/detach, overlapping image release and
   dependency reference ownership on the live guest. The synthetic regression
   does not establish that the original profile UI transitions are safe.
5. Use original profile enumerators, storage-device state, account metadata
   and original sign-in state transitions. No online authentication,
   fabricated XUIDs, forced sign-in flags, or private keys.

The public font verification provider is separate from account handling. It
supplies only the genuine PIRS RSA public verification key requested by the
original signed-font reader. The guest's signature result is not modified.

## Opt-in integrated native build

The Linux dashboard workflow now exposes a `profile_modules` manual-run input.
The default build retains the established dashboard/bootanim baseline. The
opt-in path uses the same native dashboard host with five additional generated
DLLs, original flash resources, exact base/size/entry codegen checks, and
retail XAM dependency binding. It requires every original XAM target and
all five entrypoint/import thunk tables to be present before native linking.
The runtime refuses a profile UI load if its native shared library is not
registered, rather than attaching an uncompiled XEX. Alias paths normalize to
the read-only flash tree. No actual sign-in is asserted until a live test.

The dedicated integrated workflow calls the production Linux build with
`profile_modules: true`. Its additional load-only gate alternates each original
module's bare and flash alias across two cycles, verifies every original import
slot and native thunk, and checks 1,420 XAM bindings in ten real loader cycles.
It does not execute DllMain, alter the user's profile, or claim actual sign-in.
The ordinary build remains independent of this opt-in gate.

The isolated native module registration gate passed on run 46024434000.
The expanded original storage audit (46026155953) recovered 20 import
ordinals and 1,394 bounded leaf/tail wrappers. No direct path from the 41
local profile exports reaches a storage import: the original APIs cross
an indirect app-message/object dispatch boundary. The new integrated-only
Guide/cancel test uses the SDK's actual Guide button setting and the normal
guest pad bridge. It does not invoke sign-in or create an account. Status-only
trace markers identify local API entry, original UI module entry and storage
return categories without logging original account bytes or identities.
Screenshots and original frame progress are independent evidence; no visual
verification or sign-in result is claimed by the input test itself.

## Windows native integration

Windows main-branch CI now stages the same five original profile UI modules as Linux, checks all required original XAM target and module thunk mappings before linking, and requires the complete set of eight guest DLLs alongside the host EXE. A manual Windows workflow can still select the original four-module baseline. The integrated package adds Verify Profile Modules.cmd (ten load-only cycles) and Launch Guide Diagnostic.cmd (isolated hardware-flag experiment plus original trace probes). Neither enables local profile mounts or changes account state. The package's native PE32+ architecture, complete DLL census, load/unload preflight and actual interactive Guide remain separate gates. Native Windows validation is pending until the new workflow completes.

## Profile creation reaches the original keyboard (December 2026)

On the SDK fork build, integrated runs 47740400234 and 47745424006 (rerun) open the original Guide, select Create Profile and reach the original vk.xex keyboard showing "Player1". Pressing Start (Done) is consumed by the guest, but the two runs differ:

- 47740400234: vk.xex faulted in its XUI message-filter handler 917D7D68 at `lwz r11,4(r5)`, reached from its own chained call at 917D7E2C.
- 47745424006: no fault. The keyboard stayed on screen and no profile package was written (`no_package_written`).

The filter trace (tools/instrument_metro_profile.py, FILTER_TRACE) shows one install (917D93D8, object 404E24E0), original XAM XuiSetMessageFilter (817ACA80) returning a null previous filter, and about 262,000 handler calls with valid message pointers. So a double install is ruled out for the non-crashing run. The crash is nondeterministic and the Done action is not completing. Next: trace the keyboard's Start/Done handling and its completion back to createprofile, and repeat the crashing case with the filter trace on.

The harness previously captured the Guide on a fixed frame count and could OCR an empty blade (47745424006 first attempt). It now re-reads the screen, bounded, until a profile option is visible.

### Keystrokes, the keyboard filter race and the package writer (December 2026, continued)

- **Lost Start press (fixed in SDK fork 0f2a2832).** The keyboard reads Start through `XamInputGetKeystrokeHudEx`. The host synthesized keystrokes only at keystroke reads, so a press seen by a state read but released before the next keystroke read vanished. Every observed state now feeds a 16-entry per-user queue. With it, Done completes and original createprofile calls `XamProfileCreate` (runs 47751772809, 47759464118).
- **Keyboard filter recursion (open).** Names from the vk.dll reference build (docs/reference-builds.md): `CKeyboardControlScene::OnInit` (917D9600) creates a `CLargeButtonNavHelper`, whose `Init` (917D93D8) installs an XUI message filter; the helper's deleting destructor (917D63D0) restores the previous filter, and `_ControlNavigateFilter` (917D7D68) chains to it (917D7E2C). In run 47756553061 the next helper's `Init` ran before the previous helper was destroyed, so its previous filter was its own thunk 917D7E40 and the filter recursed until the stack faulted. In passing runs the destructor (called from original XAM 817AE178) comes first, on the same guest thread (r13 3002E000). The traces now carry real names, r13 and callers.
- **Profile package (STFS volume and console ID).** The host `StfsCreateDevice`/`StfsControlDevice` now follow the retail driver (docs/stfs-driver.md), and XAM's `\System??\_rand<hex>:` links resolve, so XAM creates, fills, commits and acknowledges the profile volume (0xE000-byte package in run 47932448936). Metadata version stayed 0 because XAM's `BuildStorageOrg` (8167EFC8) sets version 2 only after `XeKeysGetConsoleID` succeeds, and that export was a stub. It now returns the hosted console ID (`kernel.console_id`, or one generated once into the user root).
- **Profile created; sign-in needed obfuscation.** Run 48384977802 passed the storage check (`parsed=1`) and showed XAM's "Can't Sign In" dialog after creation. XAM keeps the Account file as `XeKeysObfuscate(roaming=1)` output (0x17C bytes of account info, plus a 16-byte HMAC and 8-byte confounder, 0x194 in all; 81686978). The write ignores the obfuscation status, but every read requires `XeKeysUnObfuscate` to succeed before `XamUserValidateAccountInfo`. Retail 80109628/801096F8 obfuscate with key vault key 0x19 (roamable; 0x17 for console-bound), through the hypervisor's `XeKeysHmacSha`, then RC4. Both exports are stubs and the host has no key vault, so no Account can be read back. Key 0x19 is the same on every retail console and the SDK already carries it, so both exports now follow retail with it; console-bound key 0x17 still needs a key vault and fails.
- **Sign-in checks the console signature.** With obfuscation in place, run 48397324584 showed the logon (`XamUserLogon`, 8199C630) find the package and call `XeKeysConsoleSignatureVerification`, still a stub. XAM signs a new package header with `XeKeysConsolePrivateKeySign`. Both now use a hosted console certificate (the hosted console ID, retail type) and console key, signed by a hosted master key; the keys are generated for the project, public, and the same in every install. Certificates from real consoles verify too: Microsoft's master public key (key 0x3C) is read from the 17559 hypervisor's constant key table at HV + 0x11318 (its key lookup at 7F64), sha256 1b279d05…1da05888.

## Integrated boot animation in CI

The original animation drops any update gap over 100 ms (9800EA30), so it only finishes when frames come faster than that. On the CI runner (4 cores, llvmpipe) frames take 120 to 150 ms:

- `gpu.vulkan.frame_stats` (run 48455674752): about 138 draws and 320,000 indices a frame, no tessellation, 6 to 9 EDRAM copies, and no command-processor fence waits. This is the original scene's geometry, not something the host adds.
- perf: one host thread runs llvmpipe's compiled vertex work at a full core, the serial part; the four llvmpipe raster threads are about 45% busy each. The original ring-buffer wait (98030058 → 98021200) spun a fifth core until the codegen turned Xenon `cctpl`/`db16cyc` into a host yield and pause. That is correct but did not shorten frames.

So in host time the step needs a real GPU (or a faster software one); the guest and host logic is behaving as on hardware. The gate is not relaxed.

Since December 2026 the CI steps run it with `METRO_GUEST_CLOCK=stepped` instead: guest time advances one 60 Hz vblank at a time and each vblank waits for the guest's frame (at most a second when it draws none), the clock the scene capture uses. Guest code, the control call and the gates are the same; the receipt names the clock. Standalone run 50953090319 is the first where the original animation ended by itself in CI: the update event, control argument zero with flag B, about 315 presented frames, `original_return r3=0x0` and exit code 0. This says nothing about speed in host time, which still needs a GPU.

Run 50956099348 then passed the integrated step whole: original animation, `original_completion`, XAM attach and dashboard entry on one runtime, and the original Home fading in on the frames after it.

The sound step, which no earlier run had reached, now looks for the original boot sound (`artifacts/audio/bootanim`) in what the host played: one lag for the whole sound, and every second of it must correlate at 0.95 or more there. Run 50956096975 found it at a correlation of 1.0 in every second (0.9999 in the last), 0.62 of the resource's level.

### The Guide press closed a message box (December 2026)

Profile creation through the Guide last passed in run 48748490321. From 08aa83d (the gateway key
exchange answered) the capture's Guide press no longer opened the Guide. Run 49903359465 shows why:
the console's machine logon ends 0x80151924, XAM's package manager finds no system update storage
(\Content\0000000000000000\FFFE07DF\00000002) and XAM loads a message box
(XamShowMessageBoxUI, app request at 816C56CC). With a system app loaded (81AA2188), XAM's Guide
button handler unloads the app stack (816CAF08, XamAppUnloadStackEx, at 816F0D1C) instead of
calling _ShowHudApp (816F0D40), as a console does with a message box up. The create-profile run had
no system partitions; it now gets the same system extended and auxiliary partitions as the Live
sign-in run, so it starts as a complete console with empty profile storage.

With the system partitions, run 49913007211 opened the Guide, chose Create Profile and reached the
keyboard again. Typing then missed: the capture read the focused key while the highlight was still
moving between keys, so it pressed down twice, then up twice, and entered s for x and o for p; the
third attempt ran out of the step's 360 seconds. The capture now waits until two reads a few
frames apart agree before moving again or entering a key, and the step has 720 seconds.

After the keyboard fix (run 49923088349) the original flow wrote the profile package, then opened
the avatar mini creator for it: XAM loaded \sep\20449700\Guide.AvatarMiniCreator.xex, which was not
recompiled, so the load was refused (C0000135), XAM called ExTerminateTitleProcess (a stub) and the
dashboard stopped presenting frames. The module is now recompiled with the other system extended
partition modules (tools/stage_system_ext_modules.py), its XAM imports routed to the original XAM.

With the module recompiled (run 49932696791) the avatar mini creator opens after the profile is
written ("Express yourself with an avatar. Select one here, or customize your own.") with the new
gamertag and gamer picture above it, and waits for a choice. The profile-create capture now takes
the highlighted avatar with A, as a player would, before checking the signed-in screens.

Run 49941039646 completed the original flow: after the avatar choice the Save Profile summary
shows "You now have your very own offline profile.", the new gamertag with the random default
gamer picture, and the gamertag signed in at the top right of Home. The capture leaves it with Done.

### Two capture faults in run 49965177629 (December 2026)

Both failing steps were the capture's, not the guest's:

- **Guide handshake.** The run still had no system partitions, so XAM's "Update Failed" message box
  ("A system update is required to sign in to Xbox Live") covered Home. All four direction probes
  reached the guest and changed nothing, and the Guide press closed the box: the fault already
  fixed for profile creation. The step now gets the same system extended and auxiliary partitions.
- **Profile name.** Moving down from 8 to x passes through "_", which is disabled for a profile
  name. A disabled key takes the focus but is highlighted grey (152,156,157), not green (0,126,0);
  the capture only knew green, read "no focus" and pressed down until it gave up
  (`keyboard_focus_not_found`). `tools/metro_keyboard_focus.py` judges every key by its median
  colour and knows both highlights; on that run's last frame it reads row 3, column 7. Whether a
  run failed depended on the random name, so earlier passes do not contradict this.

Integrated run 50935132035 confirms both: all four directions change Home (two reversible pairs),
the Guide opens over it and closes back to the same frame, and the profile flow ran from the typed
name through the avatar choice to the signed-in profile (`sign_in_verified=true`). Only the boot
animation transition step still fails, for the reason above.

Run 50956097060 (031aae9) is the first in which every step of the integrated workflow passed: System
settings, the Guide, creating a profile, the member's Live sign-in with all six layouts, and the
boot animation into the dashboard. Run 50959957533 shows the animation to its settled logo and Home
fully faded in after it. All of this is Linux with software rendering; the boot step uses the
frame-paced clock.

### A press between two frames (run 50959957568)

Profile creation is not as settled as that run suggested: the next one, with the same code, ended
in `no_package_written`. The name was typed, Start was logged as delivered, and the keyboard stayed
open. The screen's thread made 192 of that log's 200 pad readings, but the Start press was read
only by another thread and released 34 ms later, before the screen's next read; in the passing run
Start was held 333 ms. The original reads the pad once per frame, so at the software renderer's
110-170 ms a frame a short press can be missed. At 60 frames a second it would have to be shorter
than 17 ms. The capture now holds each press 200 ms past its first reading.

### One boot from the animation to the signed-in Home

`metro_live.py launch --intro` (`Launch Full Boot.cmd` in the Windows package) plays the original
boot animation, then starts XAM, the dashboard and the member's Live sign-in in the same process.
`tools/capture_full_boot.sh` runs that launcher in the integrated workflow and requires the
order animation complete, XAM attached, dashboard entered, Live sign-in result 0. It uses the
stepped clock, so it says nothing about speed.

Run 50974287365 passed every step, with profile creation (`guest_package_written`,
`sign_in_verified=true`) and this boot included. Its frames show the animation to the settled
logo, Home fading in, and the member's gamertag and picture at the top right. The last frame has the
original's "Data Sharing" notice over Home; the capture does not dismiss it.
