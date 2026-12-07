# Reference builds

R2 `x360/x360_kern/` holds Xbox 360 SDK builds from 2013-09-06 and 2015-04-22, each a PowerPC module with its PDB: the kernel (`xboxkrnlc`, `ct`, `d`, `dt`), debug XAM (`xamd`), `hud`, `signin`, `vk`, `connectx` and `xbdm`. They are pinned in `target.toml` (`[[source]]` and `[[reference]]`), fetched and verified like the other originals, unpacked under `build/` and never executed or committed.

The PDBs are stripped: they have no types, but they do have public names for nearly every function, internal ones included (the kernel's whole STFS driver, `CKeyboardControlScene`, `CLargeButtonNavHelper`, ...).

## Naming retail functions

`tools/reference_builds.py` (no Ghidra needed):

    python tools/reference_builds.py extract    # analysis/references/<id>/functions.tsv: va, size, PDB name
    python tools/reference_builds.py match      # analysis/<module>_17559/reference_names.tsv
    python tools/reference_builds.py validate   # analysis/references/validation.tsv

Retail and reference are the same architecture and compiler a year or two apart, so matching is by code:

1. **exact**: the instructions with branch displacements and image address immediates masked (`lis` and the D-form instruction using that register), unique on both sides;
2. **callee**: from a matched pair with the same number of direct calls, callees pair in call order when their own call counts agree, repeated until nothing changes.

Function extents come from `.pdata` on both sides. Sections are laid out through their headers as written, because pefile's mapping misreads Xbox 360 images.

## Precision

`validate` matches each 2015 build against its 2013 build blind and scores every pair by the 2015 PDB:

| Module | Exact (right / wrong) | Callee (right / wrong) |
|---|---|---|
| Kernel (`xboxkrnld`) | 3360 / 0 | 101 / 0 |
| XAM (`xamd`) | 15342 / 9 | 1052 / 0 |
| signin | 272 / 0 | 33 / 0 |
| xbdm | 1342 / 0 | 45 / 0 |
| connectx | 345 / 0 | 17 / 0 |

## Retail coverage (17559)

| Module | Named | Of | References, in priority order |
|---|---:|---:|---|
| Kernel (recovered) | 1639 | 3188 | xboxkrnlct, c, d 2015; dt, d, c, ct 2013 |
| XAM | 3739 | 13799 | xamd 2015, 2013 (debug builds, so less code is identical) |
| HUD | 397 | 595 | hud 2015 |
| signin | 367 | 456 | signin 2015, 2013 |
| Keyboard (vk) | 129 | 177 | vk 2013 |

The tables are generated analysis, not reviewed names: an entry goes to `records/names.tsv` with its evidence once reviewed. The `Reference build names` workflow regenerates them from the pinned sources and fails if the committed tables differ.
