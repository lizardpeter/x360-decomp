#!/usr/bin/env python3
"""Add the system extended partition's executable modules to the integrated dashboard build.

With a valid system manifest, retail 17559 XAM loads system modules from the partition (the
\\sep link, \\sep\\20449700\\name) and treats any of them that fails to load as corrupt system
software: XDemUpd::ReportLoadFailure (817F4ED0) reaches the package manager, which deletes the
update and returns the console to firmware (816EB2A0, 816E8CC8). A module whose code is not
recompiled cannot be loaded here, so every partition module the hosted boot reaches is
recompiled with the dashboard: Xam.Community.xex (loaded by XAM at startup) and the modules the
dashboard loads (its codecs, dashnui, closed captions, the NUI pregame and search), the
Guide's two-factor sign-in app the Live logon loads, and the avatar mini creator a new profile
opens. AvatarEditor.xex, the Avatar Store and editor, runs as a title in the
dashboard's place (TITLES): it is checked and staged here, tools/stage_metro_titles.py makes its
library, and the host starts with it instead (metro_aot_boot.hpp, X360_METRO_TITLE). BiometricSetup is not part of this set.

Each module is read from the staged partition (tools/stage_system_ext_partition.py, already
checked against the system update catalog) and checked again here: source and decoded hashes,
base, size, entry, PDATA functions and import census. Xam.Community's XAM imports bind to the
retail XAM exports (SDK codegen checks each thunk and ordinal); imports of dash.xex bind to the
recompiled dashboard's exports by ordinal. The modules are added to the dashboard manifest after the profile modules, with
the partition-relative guest path XAM loads them by.

The online system extensions (ONLINE) are recompiled the same way. The system online manifest names
them; XAM's demand-update fetcher keeps them in the system auxiliary partition's online cache
(\\sap\\online\\<version>\\<name>, staged by tools/stage_system_aux_partition.py) and loads
them from there. They come from one pinned archive (tools/online_modules.py).
"""
import argparse
import collections
import json
import tomllib
from pathlib import Path

from analyze_decoded import imports, ordinal_exports, pe_info
from decode_image import decode
import online_modules
from pirs import parse as parse_pirs
from prepare_recompilation import ROOT, original, sha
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
    # The avatar mini creator, which the new-profile flow loads after createprofile writes the
    # profile (run 49923088349: refused as unrecompiled, then ExTerminateTitleProcess).
    "Guide.AvatarMiniCreator": ("1b93032f2cec407d75e6718204624675ef4886bac576a87c60b1f0dcfb81960d",
                                "047c9e9c2ec552b8f787e452a328d9b693e4bc8a3656e3afcdc726ae7d09c856",
                                0x90100000, 475136, 0x90104BB0, 143,
                                {"xam.xex": 79, "xboxkrnl.exe": 7}),
}

# Titles of the partition, which run in the dashboard's place at its own address, as SPECS. They
# are generated and linked apart from the dashboard's modules (tools/stage_metro_titles.py).
TITLES = {
    "AvatarEditor": ("4f322fe7b9956cf1faa74345b0c723b0ec92541d7b83655a3c823a3bdf4e2598",
                     "82c18ac5e1ab14ede4a44e67836564cfc6c2ca8380dde8deaad4744b390c0417",
                     0x92000000, 54738944, 0x920FEDB0, 7770,
                     {"xam.xex": 174, "xboxkrnl.exe": 174}),
}

# Modules of the dashboard's flash the menus load, as SPECS: the Guide's Select Music player
# (walk run 51004476008: XexLoadImage minimediaplayer.xex -> C0000034). XAM loads them by file name.
FLASH = {
    "minimediaplayer": ("98e3937157e58e880e87ae65aee5fa761a366f5429befde421a7ccd530fb805d",
                        "ac151e16592d142d797ec973f03f44dc6dfaa297f0ef4f956b53fd65f83f1d55",
                        0x90100000, 126976, 0x9010C360, 330, {"xam.xex": 81, "xboxkrnl.exe": 7}),
}

# Online system extensions (tools/online_modules.py): file name -> as SPECS.
ONLINE_VERSION = "20446700"
ONLINE = {
    "luaext.xex": ("3941cf2b71d147ebc3345afbbf658ef56fa65ae272740674158a089bab916aca",
        "53d41b1ff0c15851e169c4b374d44a648b65fd749ab1551ac6540ec10e094a3b",
        0x9ED30000, 241664, 0x9ED3EEA8, 456, {"dash.xex": 202, "xam.xex": 6, "xboxkrnl.exe": 52}),
    "Dash.Search.lex": ("80f42b98c48c0392bb034d53a5da17aa12ed10e98881f06fbd491e04bbd256ad",
        "ddd95686c4b1fa35dd4ed1e4eee9232de93771681112a8dacec0692543aee5a8",
        0x9B030000, 253952, 0x9B036000, 290, {"dash.xex": 16, "xam.xex": 5, "xboxkrnl.exe": 43}),
    "Dash.Social.lex": ("42c18026e9ec24ae54e1749f54fe327a91b4a9704ccbd1a31b74de5ad49dfa73",
        "a1c51628e919fc850830ca4685460925d0c2275ae175078db6fe39947e89d9f7",
        0x9AF00000, 888832, 0x9AF086B0, 473, {"dash.xex": 119, "xam.xex": 100, "xboxkrnl.exe": 68}),
    "Dash.MP.ContentExplorer.lex": ("6ef972c81031f2b557bf9510afeaddc42145bc29b9a0eeddefd980ca52d51ea1",
        "ffb64d56258c99317a836459b0c4438c408c5ee6c1ceb4e85c1f8c8174b1fa1f",
        0x9B100000, 1343488, 0x9B102000, 59, {"dash.xex": 3, "xboxkrnl.exe": 36}),
    "Dash.MP.Core.xex": ("b47f40d0e53fdb887b8a289c95e955fd81e2165354453a1becb129ec75829631",
        "3d94b453651177ed66a7e3a1dc9df1cffb7716c327333552f4583ba6566c4257",
        0x9EBF0000, 716800, 0x9EC00000, 1174, {"dash.xex": 132, "xam.xex": 100, "xboxkrnl.exe": 80}),
    "Dash.OnlineCommon.lex": ("2bb2a9142860d5f0c3c3a1b7ec638ebf78f3177c0787364c5ecc359f5d81bdc8",
        "39fef59e4e0a56b8c0bf21034f986de9e5741a16d815da61fa2560ad6e5256d9",
        0x9BB10000, 225280, 0x9BB18B08, 330, {"dash.xex": 84, "xam.xex": 21, "xboxkrnl.exe": 48}),
    "Dash.MP.AccountMgmt.lex": ("ddb9237d39e6da6ccc31d99ff3ceb2f4d1de9bf1568cfa58a006fc26c0c11979",
        "47ca007e4253b156570abd67d84f56137a9c04a29f0d6372ff71e24bcbcb43f5",
        0x9D430000, 438272, 0x9D433000, 182, {"dash.xex": 21, "xam.xex": 6, "xboxkrnl.exe": 51}),
    "Dash.MP.Purchase.lex": ("5733a3ef9ff726596bdc1d5a7606b7e1ca5256285339df2fc38ee90f6e6eb722",
        "a25759088d30d6fbd2fcb584cb42412abb176a23a1e5822ed3d20f7de1362d6c",
        0x9C400000, 262144, 0x9C402000, 63, {"dash.xex": 10, "xam.xex": 4, "xboxkrnl.exe": 36}),
    "Dash.FamilyCenter.xex": ("5819a67778044928d9e5f348080affced09b266d12c79b48cae466cd079c910a",
        "a054e7ac175517ee9d7c9a440b01dd32a4a72fc96771dcbeb358fa40b01ed7e9",
        0x9C900000, 212992, 0x9C9053C0, 310, {"dash.xex": 67, "xam.xex": 46, "xboxkrnl.exe": 50}),
    "Dash.PrivacyUI.xex": ("98cc4c43e877fe7e1b50a1bc417772208c427b1f0fd025d7f1ea4ebcedc35448",
        "49ac6b35d9d2f3371a7e36f9dcf41e16b8dd56f75498eaf32248859bf592e272",
        0x9CA00000, 532480, 0x9CA083C0, 604, {"dash.xex": 62, "xam.xex": 73, "xboxkrnl.exe": 63}),
    "Dash.LF.GamerTagChange.lex": ("f2463eb184cda258e2751fde9931859df8543890733f7b91817c2face5ef8839",
        "49c08483289654d987500c8791523411b80afde328958173cdf0b14cb8389202",
        0x9BC10000, 430080, 0x9BC12000, 70, {"dash.xex": 11, "xam.xex": 6, "xboxkrnl.exe": 43}),
    "Guide.ChatAndMessenger.xex": ("94498b4c0a379ac22312eedb2ec7997dc25c3a61c28d99406f8525ca664956f3",
        "d76dffd396bdc4a83e32bc26be53aab3b99f28938cc03c38bba504dd6379487b",
        0x90100000, 69632, 0x90106A98, 137, {"xam.xex": 104, "xboxkrnl.exe": 12}),
    "Guide.Friends.xex": ("da9a10caf3c39ad8bf591798dde6222b15e0c60c0dfa5cb6d153e0b2eb1ba61d",
        "470c42e38bb4220510b18238750665b3c24e9d6d1fa49e5ae1cc8cbbf0aede84",
        0x90100000, 471040, 0x9012DAC0, 1006, {"xam.xex": 209, "xboxkrnl.exe": 37}),
    "Guide.Beacons.xex": ("b0be93608b1be6899f8edbc9d495503ee8bb3e87104fe544579491b7a9c54193",
        "00a63bec85fa061cbfa12ac631f0c696b0d2f90f66826762dcef24aa031e268d",
        0x90100000, 569344, 0x901119E0, 1382, {"xam.xex": 245, "xboxkrnl.exe": 35}),
    "Guide.Voicemail.xex": ("819bac4593d5048eba3cccc2513dbc0eb700f6e69f43d09d02fb93c5b5e71d98",
        "37561c9c85b5353906a637a7706c6d6fcfedeb97903f3f06b9cf76ef43470632",
        0x90100000, 188416, 0x9010CA60, 247, {"xam.xex": 117, "xboxkrnl.exe": 22}),
    "Guide.PlayerFeedback.xex": ("de7a264f01481d70e08715d1f946b5f6c0c8dd403a4667434754017e2caecc58",
        "c9369857000ebaa7637997d7ff61e98e1d7be33926b29ca140906b0bfd153f40",
        0x90100000, 204800, 0x901088A8, 216, {"xam.xex": 95, "xboxkrnl.exe": 7}),
    "Guide.SocialPost.xex": ("f7ef09d9b297fd9243fd91aca7777116d784f3351cdda6afb747a4f4e97dda52",
        "92cefdad9a385056529c8e2b2dad5478474db643c5c65ada97c1c9e18b0a1561",
        0x90100000, 622592, 0x90115D20, 1468, {"xam.xex": 226, "xboxkrnl.exe": 31}),
    "Guide.NetworkStorage.xex": ("5aeaec8e9eee5766729f6e12bbdd7a689d5c3654849f8c3859be5603c780a9be",
        "fd2b907e947bb6e5aeaeb81b17872ad48a50cd4eade2dad03aa5af963bcd3e7e",
        0x90100000, 532480, 0x90113D50, 1390, {"xam.xex": 265, "xboxkrnl.exe": 37}),
    "Guide.MP.Download.xex": ("14777668fc4a3f991a182276a38b8cd8b594d6289b4594b6f0d26b5bd24f90a3",
        "3b7eac3d190f5ed1dffe0e2d0017e755b696641e1616cca46f5cfc00f9d2f5cd",
        0x90100000, 978944, 0x9011AC08, 2049, {"xam.xex": 312, "xboxkrnl.exe": 40}),
}


def spec(name: str) -> tuple:
    return next(table[name] for table in (SPECS, TITLES, FLASH, ONLINE) if name in table)


def modules() -> list[str]:
    return list(SPECS) + list(FLASH) + list(ONLINE)


def online_slug(name: str) -> str:
    return name.lower().replace(".", "_")


def input_path(name: str) -> str:
    """Where codegen reads a module, under inputs/. It names the native library after the file
    (DeriveTargetNameFromFilePath), so the online modules get a "sop." prefix: otherwise
    Dash.Search.xex and dash.search.lex differ only in case, one file on Windows."""
    if name in ONLINE:
        return f"sop/{ONLINE_VERSION}/sop.{name.lower()}"
    if name in FLASH:
        return f"{name}.xex"
    return f"sep/{VERSION}/{name}.xex"


def library(name: str) -> str:
    """The native library of a module, without the platform's prefix and extension."""
    return "dash_17559_" + Path(input_path(name)).stem.replace(".", "_")


PREVIOUS = ["metro_xam", "metro_hud", "metro_bootanim", "metro_signin", "metro_deviceselector",
            "metro_vk", "metro_gamerprofile", "metro_createprofile"]


def project(name: str) -> str:
    return "metro_sep_" + name.lower().replace(".", "_")


def verify(name: str, raw: bytes, lzx: Path, exports: dict[str, set[int]]) -> dict:
    source, decoded, base, size, entry, pdata, census_spec = spec(name)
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
    if name in ONLINE:
        return "sop_" + online_slug(name) + "_17559"
    if name in FLASH:
        return f"{name}_17559"
    return "sep_" + name.lower().replace(".", "_") + "_17559"


def codegen_partition_guard() -> tuple[str, str]:
    """The SDK codegen lines that route partition modules' XAM imports to the retail XAM: the
    exact image identity, and per image the exact thunk and ordinal of every import."""
    images = [(name, spec(name)) for name in modules() + list(TITLES) if spec(name)[6].get("xam.xex")]
    identities = [(f"binary.GetBaseAddress()==0x{s[2]:08X}u && binary.GetImageSize()=={s[3]}u && "
                   f"binary.GetEntryPoint()==0x{s[4]:08X}u") for _, s in images]
    condition = ("      // Exact system extended partition module identity and callable XAM slots.\n"
                 "      const bool metro_partition_module_import=lib_name==\"xam\" && (" +
                 " || ".join("(" + i + ")" for i in identities) + ");\n")
    lines = ["      } else if (metro_partition_module_import) {", "        const bool exact=[&]() {"]
    for (name, _), identity in zip(images, identities):
        label = name if name in ONLINE else f"{name}.xex"
        lines += [f"          // {label}", "          if (" + identity + ") {",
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


def module_bytes(partition: Path, name: str) -> bytes:
    if name in ONLINE:
        return online_modules.modules()[name][1]
    if name in FLASH:
        return parse_pirs(original("pirs"))[f"$flash_{name}.xex"]["payload"]
    return (partition / VERSION / f"{name}.xex").read_bytes()


def write_analysis(partition: Path, lzx: Path) -> None:
    """Commit-ready import tables of the partition modules (analysis/sep_*_17559/imports.tsv)."""
    exports = export_ordinals(partition, lzx)
    for name in modules() + list(TITLES):
        raw = module_bytes(partition, name)
        if sha(raw) != spec(name)[0]:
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
file_path = "inputs/{input_path(name)}"
guest_path = "sep/{VERSION}/{name}.xex"
out_directory_path = "generated_sep_{name.lower().replace(".", "_")}"
is_dll = true
''' for name in SPECS) + "".join(f'''
[[modules]]
project_name = "metro_flash_{name}"
file_path = "inputs/{input_path(name)}"
guest_path = "{name}.xex"
out_directory_path = "generated_flash_{name}"
is_dll = true
''' for name in FLASH) + "".join(f'''
[[modules]]
project_name = "metro_sop_{online_slug(name)}"
file_path = "inputs/{input_path(name)}"
guest_path = "sap/online/{ONLINE_VERSION}/{name.lower()}"
out_directory_path = "generated_sop_{online_slug(name)}"
is_dll = true
''' for name in ONLINE)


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
    for name in modules() + list(TITLES):
        raw = module_bytes(partition, name)
        report["modules"][name] = verify(name, raw, lzx, exports)
        target = folder / "inputs" / input_path(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and sha(target.read_bytes()) != spec(name)[0]:
            raise ValueError(f"staged module differs: {name}")
        if not target.exists():
            target.write_bytes(raw)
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
