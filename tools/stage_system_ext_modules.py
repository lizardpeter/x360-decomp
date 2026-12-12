#!/usr/bin/env python3
"""Add the system extended partition's executable modules to the integrated dashboard build.

With a valid system manifest, retail 17559 XAM loads system modules from the partition (the
\\sep link, \\sep\\20449700\\name) and treats any of them that fails to load as corrupt system
software: XDemUpd::ReportLoadFailure (817F4ED0) reaches the package manager, which deletes the
update and returns the console to firmware (816EB2A0, 816E8CC8). A module whose code is not
recompiled cannot be loaded here, so every partition module the hosted boot reaches is
recompiled with the dashboard: Xam.Community.xex (loaded by XAM at startup) and the modules the
dashboard loads (its codecs, dashnui, closed captions, the NUI pregame and search), and the
Guide's two-factor sign-in app the Live logon loads. Modules that run as titles in the
dashboard's place (AvatarEditor, BiometricSetup) are not part of this set.

Each module is read from the staged partition (tools/stage_system_ext_partition.py, already
checked against the system update catalog) and checked again here: source and decoded hashes,
base, size, entry, PDATA functions and import census. Xam.Community's XAM imports bind to the
retail XAM exports (SDK codegen checks each thunk and ordinal); imports of dash.xex bind to the
recompiled dashboard's exports by ordinal. The modules are added to the dashboard manifest after the profile modules, with
the partition-relative guest path XAM loads them by.
"""
import argparse
import collections
import json
import shutil
import tomllib
from pathlib import Path

from analyze_decoded import imports, ordinal_exports, pe_info
from decode_image import decode
from prepare_recompilation import ROOT, sha
from stage_metro_xam_aot import rows
from xex import parse as parse_xex

VERSION = "20449700"
DASH_SOURCE = "fc4ad90638a8fff7759734dee364a48964e164d567699ca7e7aca2dc06ebc8c2"

# name: source hash, decoded hash, base, size, entry, PDATA functions, import census by library
SPECS = {
    "Xam.Community": ("a5228c5628dc4eb86b02c16865abe1206ab8e4d596d6279402a8186f9ebe28ef",
                      "cc71d326bbadfe767a11ff615adbbdc2ef107bd6afea656cb417a3f2899da6e4",
                      0x91240000, 323584, 0x91246D88, 858, {"xam.xex": 103, "xboxkrnl.exe": 20}),
    "dash.ExtraAVCodecs": ("0b14919ab753784f95658b7bee388a1c75fc5d1d430f18090246bdb514acdec1",
                           "49bc7f375dfaeb1bcb5e6b7c93f7275bf513d7eed9446ef78d5106af74ac3645",
                           0x9F7E0000, 3497984, 0x9F897A58, 2882, {"xboxkrnl.exe": 65}),
    "dash.ExtraAVCodecs2": ("cd39ead58a5fe9943b2d0d73d06996cd258cf31a205cf3fa906e5e712a95ec05",
                            "a7f6e5246f5f3791fa33190873f1a1bf31427d1fc7d6fc6ab10fca052f4ab67c",
                            0x9C500000, 487424, 0x9C5180B8, 1041, {"xboxkrnl.exe": 57}),
    "dashnui": ("5cbccc32723f460d0c6009af8d3611576926bcecf51381e00de7ca0cb6273c0b",
                "bac0d2f711a3d54f81c23e9b895d823b63ad6bcad690e6593f9160ddf6fdac98",
                0x9E510000, 3424256, 0x9E78D458, 6339,
                {"dash.xex": 101, "xam.xex": 54, "xboxkrnl.exe": 124}),
    "dash.ClosedCaptionDll": ("d2eac198aba838e9507ce6a74cdca5b1005971578a8a4095fbd007bda8d0154c",
                              "d5137f1c246afc8da3647fea9da72026950d0def4c9a0c2426bbdbdbdb29a608",
                              0x9A9E0000, 1716224, 0x9AB26CC8, 7266,
                              {"dash.xex": 61, "xam.xex": 2, "xboxkrnl.exe": 60}),
    "dash.natalpregame": ("b23af6c3f645a38e52dd6c8faac2b391e3c666837a3e03ffbcc0323aa6b2b0dc",
                          "ec2995783999cb946e37bd7a0f8e7a415e22d92eca20ef8c8c7ab635c9eaeaff",
                          0x9C780000, 561152, 0x9C7833A0, 150,
                          {"dash.xex": 21, "xam.xex": 13, "xboxkrnl.exe": 47}),
    "Dash.Search": ("39a08db2f55947634a25edf800c1acb8743639d0a51fdca5a3721e92cb7f1611",
                    "f71e424dd72e22ed5cbe62397685591d159e09e33fdb04574488357a560dd83f",
                    0x9AD00000, 724992, 0x9AD123A0, 1556,
                    {"dash.xex": 170, "xam.xex": 40, "xboxkrnl.exe": 64}),
    # The Guide's two-factor sign-in app, which XAM loads when the Live logon asks for it.
    "Guide.TFA": ("37ab4391015c23f044719c806959be5fc87659d61cd5cec4c75ce288ede5a9e5",
                  "b9d284279a2d053e561966cf027e9ec938b0277cbcfcdb25d33c3438a840bffb",
                  0x90100000, 712704, 0x90116168, 1454, {"xam.xex": 245, "xboxkrnl.exe": 40}),
}

PREVIOUS = ["metro_xam", "metro_hud", "metro_bootanim", "metro_signin", "metro_deviceselector",
            "metro_vk", "metro_gamerprofile", "metro_createprofile"]


def project(name: str) -> str:
    return "metro_sep_" + name.lower().replace(".", "_")


def verify(name: str, raw: bytes, lzx: Path, exports: dict[str, set[int]]) -> dict:
    source, decoded, base, size, entry, pdata, census_spec = SPECS[name]
    if sha(raw) != source:
        raise ValueError(f"unexpected partition module {name}")
    image, meta = decode(raw, str(lzx))
    pe = pe_info(image, meta["image_base"])
    if (meta["sha256"], meta["image_base"], len(image), pe["entry_point"], len(pe["functions"])) != (
            decoded, base, size, entry, pdata):
        raise ValueError(f"unexpected decoded module {name}")
    records = imports(image, base, parse_xex(raw))
    census = collections.Counter(r["library"] for r in records)
    if dict(census) != census_spec:
        raise ValueError(f"unexpected import census {name}: {dict(census)}")
    decoded_xam = sorted((r["thunk_slots"][0], int(r["ordinal"], 16))
                         for r in records if r["library"] == "xam.xex")
    if decoded_xam != xam_bindings(name):
        raise ValueError(f"analysis/{analysis_name(name)}/imports.tsv differs from {name}")
    for r in records:
        if r["library"] in exports and (not r["thunk_slots"] or
                                        int(r["ordinal"], 16) not in exports[r["library"]]):
            raise ValueError(f"{name} imports {r['library']} ordinal {r['ordinal']} it lacks")
    return {"source_sha256": source, "decoded_sha256": decoded, "base": f"{base:08X}",
            "size": size, "entry": f"{entry:08X}", "pdata_functions": pdata,
            "imports": dict(census)}


def xam_bindings(name: str) -> list[tuple[int, int]]:
    """(thunk, ordinal) of a module's XAM imports, from its committed analysis."""
    path = ROOT / "analysis" / analysis_name(name) / "imports.tsv"
    return sorted((int(r["thunk_slots"], 16), int(r["ordinal"], 16))
                  for r in rows(path) if r["library"] == "xam.xex")


def analysis_name(name: str) -> str:
    return "sep_" + name.lower().replace(".", "_") + "_17559"


def codegen_partition_guard() -> tuple[str, str]:
    """The SDK codegen lines that route partition modules' XAM imports to the retail XAM: the
    exact image identity, and per image the exact thunk and ordinal of every import."""
    images = [(name, SPECS[name]) for name in SPECS if SPECS[name][6].get("xam.xex")]
    identities = [(f"binary.GetBaseAddress()==0x{s[2]:08X}u && binary.GetImageSize()=={s[3]}u && "
                   f"binary.GetEntryPoint()==0x{s[4]:08X}u") for _, s in images]
    condition = ("      // Exact system extended partition module identity and callable XAM slots.\n"
                 "      const bool metro_partition_module_import=lib_name==\"xam\" && (" +
                 " || ".join("(" + i + ")" for i in identities) + ");\n")
    lines = ["      } else if (metro_partition_module_import) {", "        const bool exact=[&]() {"]
    for (name, _), identity in zip(images, identities):
        lines += [f"          // {name}.xex", "          if (" + identity + ") {",
                  "            switch (sym.address) {"]
        lines += [f"              case 0x{t:08X}u: return ordinal==0x{o:04X}u;"
                  for t, o in xam_bindings(name)]
        lines += ["              default: return false;", "            }", "          }"]
    lines += ["          return false;", "        }();", "        if (!exact)",
              "          return Err(ErrorCategory::kValidation, "
              "\"Unverified system extended partition XAM import\");",
              "        resolved_name=std::format(\"sub_{:X}\", sym.address);",
              "        state.module_imports[sym.address]={lib_name,ordinal};",
              "        module_import_count++;"]
    return condition, "\n".join(lines) + "\n"


def export_ordinals(partition: Path, lzx: Path) -> dict[str, set[int]]:
    """Ordinals the modules may import: the retail XAM's exports, and the partition dashboard's
    (the same decoded image as the recompiled dashboard)."""
    raw = (partition / VERSION / "dash.xex").read_bytes()
    if sha(raw) != DASH_SOURCE:
        raise ValueError("unexpected partition dashboard")
    image, meta = decode(raw, str(lzx))
    return {"xam.xex": {int(r["ordinal"], 16) for r in rows(ROOT / "analysis/xam_17559/exports.tsv")},
            "dash.xex": {o for o, _ in ordinal_exports(image, meta["image_base"], raw)}}


def write_analysis(partition: Path, lzx: Path) -> None:
    """Commit-ready import tables of the partition modules (analysis/sep_*_17559/imports.tsv)."""
    exports = export_ordinals(partition, lzx)
    for name in SPECS:
        raw = (partition / VERSION / f"{name}.xex").read_bytes()
        if sha(raw) != SPECS[name][0]:
            raise ValueError(f"unexpected partition module {name}")
        image, meta = decode(raw, str(lzx))
        out = ROOT / "analysis" / analysis_name(name)
        out.mkdir(parents=True, exist_ok=True)
        lines = ["library\tordinal\tvalue_slots\tthunk_slots"]
        for r in imports(image, meta["image_base"], parse_xex(raw)):
            lines.append("\t".join((r["library"], r["ordinal"], " ".join(f"{v:08X}" for v in r["value_slots"]),
                                    " ".join(f"{t:08X}" for t in r["thunk_slots"]))))
        (out / "imports.tsv").write_text("\n".join(lines) + "\n")
        verify(name, raw, lzx, exports)


def manifest_blocks() -> str:
    return "".join(f'''
[[modules]]
project_name = "{project(name)}"
file_path = "inputs/sep/{VERSION}/{name}.xex"
guest_path = "sep/{VERSION}/{name}.xex"
out_directory_path = "generated_sep_{name.lower().replace(".", "_")}"
is_dll = true
''' for name in SPECS)


def integrated_manifest(text: str) -> str:
    parsed = tomllib.loads(text)
    previous = parsed.get("modules", [])
    if [m["project_name"] for m in previous] != PREVIOUS:
        raise ValueError("expected the dashboard manifest with XAM, HUD, bootanim and profile modules")
    result = text.rstrip() + "\n" + manifest_blocks()
    check = tomllib.loads(result)
    if check["modules"][:len(previous)] != previous:
        raise ValueError("partition modules changed the existing module graph")
    if len({m["out_directory_path"] for m in check["modules"]}) != len(check["modules"]):
        raise ValueError("shared native module output directory")
    return result


def stage(partition: Path, folder: Path, lzx: Path) -> dict:
    exports = export_ordinals(partition, lzx)
    report = {"modules": {}}
    for name in SPECS:
        raw = (partition / VERSION / f"{name}.xex").read_bytes()
        report["modules"][name] = verify(name, raw, lzx, exports)
        target = folder / "inputs" / "sep" / VERSION / f"{name}.xex"
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and sha(target.read_bytes()) != SPECS[name][0]:
            raise ValueError(f"staged module differs: {name}")
        if not target.exists():
            shutil.copyfile(partition / VERSION / f"{name}.xex", target)
    manifest = folder / "dash_17559_manifest.toml"
    manifest.write_text(integrated_manifest(manifest.read_text()))
    report["integrated_manifest_staged"] = True
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--partition", type=Path, required=True)
    p.add_argument("--analysis", action="store_true", help="write analysis/sep_*_17559/imports.tsv")
    p.add_argument("--integrated", type=Path)
    p.add_argument("--lzx", type=Path, required=True)
    p.add_argument("--receipt", type=Path)
    a = p.parse_args()
    if a.analysis:
        write_analysis(a.partition, a.lzx)
        return
    if not a.integrated or not a.receipt:
        p.error("--integrated and --receipt are required to stage")
    report = stage(a.partition, a.integrated, a.lzx)
    a.receipt.parent.mkdir(parents=True, exist_ok=True)
    a.receipt.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
