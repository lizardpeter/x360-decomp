# Xbox 360 system sounds (17559)

`tools/dump_system_audio.py` extracts every sound stored in the 17559 system files and decodes
it with FFmpeg. Run it over the staged inputs:

```
python3 tools/dump_system_audio.py artifacts/audio \
  build/fixed-imports/dash_17559/inputs build/system-ext-partition build/system-aux-partition \
  originals/x360/Xbox360-Metro-V2-17559/dashboard-archive \
  'originals/x360/Xbox360-Metro-V2-17559/SystemUpdate_17559_USB/$SystemUpdate'
```

It opens XEX2/LEX images (`tools/decode_image.py`), XUIZ (`.xzp`) archives, including ones linked
inside images, STFS packages (CON/LIVE/PIRS, such as the system update and the content packs on
the system-extended partition) and ZIP archives, recursively. In each one it reads RIFF WAVE
streams and big-endian XACT3 wave banks. Every distinct sound (by SHA-256 of its stored bytes)
is written once, under the input file it was first found in:

- `<name>.xma`: the stored RIFF, byte for byte. For a wave-bank entry, the entry's unchanged XMA2
  payload in a RIFF header built from the bank's own format word, play region and seek table.
- `<name>.wav`: 16-bit PCM decoded by FFmpeg.

Names come from the archive member, or for the dashboard's `UI_sounds` wave bank from the cue
names in its sound bank (`interaction`). A wave reached only through a variation list is named
`<cue>_<n>`; waves no cue plays keep `UI_sounds_<index>`. Sounds found only inside an image
without a name are called `<module>_<offset>`. `manifest.json` lists each sound with its format,
channels, rate, length, hash and every place it was found.

The 17559 files give 156 distinct sounds (750.7 s) from 1,060 copies: AvatarEditor 68, dash 52,
BiometricSetup 12, XAM 12, HUD 5, NuiTroubleshooter 3, FieldCalibration 2, the content pack
FFFE07DF00000006 1 (`Nielsen.xma`) and the boot animation 1. All are XMA: 120 XMA1 streams and the 36
XMA2 entries of the dashboard wave bank, all of which decode.

Facts worth knowing:

- The wave bank's format word is WAVEBANKMINIWAVEFORMAT read from bit 0 (tag:2, channels:3,
  rate:18, align:8, bits:1), the same layout vgmstream uses. Its rates are not round numbers
  (43,946 to 46,651 Hz); they are kept as stored, since that is the rate the bank gives XAudio.
- The bank's sounds are not the same recordings as the same-named `.xma` files in the dashboard's
  XZP archives (`snd_buttonback` and `snd_buttonback_2`, for example); both are kept.
- FFmpeg returns a few hundred samples fewer than each stream's encoded count. The `.xma` files
  are the exact originals.
- Not opened (listed in the manifest's notes): three encrypted images (Xna_TitleLauncher,
  mfgbootlauncher, install_extender), the `.xexp` delta patches and the Chinese IME dictionaries.
  None of them can be decoded with the tools here, so any sound in them is not included.
- The Live content videos (`build/live-content/epix`, `.wmv`) are marketing content, not system
  files, and are not scanned.
