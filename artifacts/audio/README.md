# Xbox 360 system sounds (17559)

Written by `tools/dump_system_audio.py` (see `docs/system-audio.md`). One folder per input file (named without its extension);
each sound is the stored original (`.xma`) and an FFmpeg decode (`.wav`, 16-bit PCM).
`manifest.json` lists formats, lengths, hashes and where each sound was found. The boot sound is
`bootanim/bootanim_0007a000`. The sounds are Microsoft's; they are committed here at the
repository owner's choice.
