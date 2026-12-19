# Working in x360-decomp

Target: the Xbox 360 OS (Xenon PowerPC, big endian); Metro V2 17559 is the first hosted profile. Follow architecture.toml and docs/architecture.md. Preserve the original behavior in the faithful build; do not confuse PC x64 with the original architecture.

| Path | Responsibility |
|---|---|
| target.toml | Original build identities, SHA-256, R2 keys, references |
| analysis/<build>/ | Generated metadata, function inventory, future Ghidra exports |
| src/, include/ | Authored faithful reconstruction, original bugs retained |
| enhanced/ | Optional intentional overrides only |
| runtime/ | Virtual machine, host adapters, interchangeable execution and profile composition |
| profiles/ | Firmware and boot configuration |
| src/os/ | Canonical boot, hypervisor, kernel, drivers, XAM and system applications |
| records/ | Function status, names, bugs, patches with evidence |
| tests/ | Format validation and future differential tests |
| tools/ | Reproducible fetching, analysis, status and Ghidra tooling |
| tools/sdk_pin.py | The pinned ReXGlue SDK fork commit; SDK changes go to the fork, see docs/sdk-fork.md |

Generated files are produced by tools, never manually promoted. Address format: uppercase hexadecimal without 0x, at least eight digits; always qualify by build/module. Function status: located → named → typed → decompiled → compiles → matches → integrated. Imports are not reconstructed functions. A differential match requires reproducible comparison with original code and explicit test evidence. Enhanced changes require a patches.tsv entry and must not modify faithful behavior.

Keep copyrighted input binaries, firmware, fonts, keys, and large original archives out of Git history. The exceptions, at the repository owner's choice, are `artifacts/bootanim/` (the built Blender scenes of the boot animation, Microsoft's artwork) and `artifacts/audio/` (the system sounds written by `tools/dump_system_audio.py`); both may be committed. Captures and other extracted assets still stay out. R2 contains the source packages; all local input bytes are verified against target.toml. Never fetch or execute unrelated payloads from transfer artifacts. External projects remain separately attributed; do not copy their generated code or claim their tests as ours. Missing original functionality must fail explicitly, not return invented success.

## Development workflow

All new work goes directly to `main`. Do not create development branches, and do not distribute startup fixes across separate branches. Keep commits focused and retain original-behavior evidence, but prioritize integrated native dashboard boot and real navigation on `main`. Existing historical branches and CI runs are reference evidence only. Never claim dashboard success until authentic guest-presented frames and guest-consumed navigation are verified.
