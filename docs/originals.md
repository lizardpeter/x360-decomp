# Original source intake

All eight source objects are pinned in target.toml, representing the official update ZIP, standalone PIRS package, both dashboard encodings, shared resource archive, J-Runner and xeBuild reference ZIPs. The packages cover their extracted contents without storing duplicate copies in Git. Verify full files before use. The two complete font complements are local-only, hash-pinned in target.toml.

The PIRS payload contains full retail dash.xex and xam.xex as well as other modules. The .xexp and .xttp files are patches, not complete standalone executables/resources. Treat 17489 base data and modified xeBuild XAM variants as references, never as the retail 17559 target. No flash modification, credential material, or execution of downloaded tools is needed for intake.

The fetcher only extracts explicitly pinned members from a handoff ZIP, ignoring unrelated entries. The archive must be obtained through an authorized source. The source archives themselves remain intact. The initial PIRS reader is intentionally scoped to the observed contiguous, read-only, single-table layout, not a general STFS validator or signature verifier.


## Kernel source candidates for retail 17559

R2 inventory and direct object reads on 2026-11-28 established the following byte identities. Paths are relative to the houseofkublai bucket.

| Component | Source | Bytes | SHA-256 |
|---|---|---:|---|
| CE base | `x360/Xbox360-Metro-V2-17559/J-Runner-with-Extras/xeBuild/common/ce_1888.bin` | 352362 | `d3afd03378f4ce503690a8f228c1f02614a080eaadaae33ddf515ffdda8620db` |
| Update container | `x360/Xbox360-Metro-V2-17559/SystemUpdate_17559_USB/$SystemUpdate/su20076000_00000000` | 11862016 | `8119312192ad3ac41345336c6302a97bc471af2ab6689f04ffe92e9e07bc7c45` |
| Update member | `xboxupd.bin` inside that PIRS, physical logical start block 2743 | 507872 | `2f85e912775b12f0740dd86ab518d303c7ba6fe837a05cad7d951c433376d537` |

The CE header declares version 1888 and a complete extent of 352362 bytes. The existing J-Runner ZIP inventory independently lists xeBuild/common/ce_1888.bin at the same size (CRC32 FF9B60DF); a full archive-byte comparison is optional in the new audit. The update member starts with CF version 17559, declared extent 17760 bytes, followed at byte offset 17760 by CG version 17559, declared extent 490102 bytes. The two extents leave 10 nonzero-in-aggregate trailing bytes, retained as opaque data; their purpose is not established.

These observations establish source identities and outer header layout, not a decoded or authenticated CE executable, kernel delta compatibility, or a reconstructed 17559 kernel. In particular, the PIRS signature/hash-tree verification does not establish the independent authenticity of CE. The earlier 17489 SE component is not interchangeable with the retail 17559 target. DeviceAuth remains unimplemented and no authorization result is synthesized.

Reproduce the read-only audit (metadata only; no extraction to tracked paths, no firmware execution):
```sh
python tools/fetch_originals.py --only kernel_base_ce1888 --only pirs
python tools/verify_kernel_sources.py --receipt build/kernel-source-receipt.json
```
For optional full archive corroboration, fetch `jrunner` and add `--compare-archive`. The audit verifies the original PIRS signature and hash tree, exact member identity, expected bounded headers and archive member equality when requested. It never decodes protected bootloader payloads or modifies firmware. The receipt explicitly reports that no decoded kernel or driver semantics have been verified.
