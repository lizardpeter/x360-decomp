#!/usr/bin/env python3
"""Add the titles that run in the dashboard's place to its build.

    stage_metro_titles.py stage FOLDER       project, CMake target and host tables per title
    (rexglue codegen FOLDER/titles/NAME/title_NAME_manifest.toml)
    stage_metro_titles.py finish FOLDER --receipt FILE

The dashboard's Avatar Store starts AvatarEditor.xex, a title of its own at the dashboard's own
address (stage_system_ext_modules.TITLES). The recompiler cannot hold two images at one address, so
a title is generated from its own small project, and linked as one more library beside the
dashboard's modules. That library hands the host its code table (ReXGetModuleImage), and the host
starts it instead of the dashboard when X360_METRO_TITLE names it (metro_aot_boot.hpp). XAM and all
other modules are the dashboard build's.
"""
import argparse
import json
from pathlib import Path

from filter_zero_aot_mappings import process
from prepare_recompilation import ROOT, SDK_VERSION, sha
from stage_aot_host import write_exact
from stage_metro_xam_aot import rows
from stage_system_ext_modules import TITLES, VERSION, analysis_name, input_path

# The title ID in each image's execution info, which the launch names.
TITLE_IDS = {"AvatarEditor": 0x584D07D1}
STAMP = "# Titles that run in the dashboard's place (tools/stage_metro_titles.py)"


def slug(name: str) -> str:
    return name.lower()


def title_library(name: str) -> str:
    """The native library, without the platform's prefix and extension."""
    return f"dash_17559_title_{slug(name)}"


def manifest(name: str) -> str:
    return f'''# {name}.xex, a title of the system extended partition.
[project]
name = "title_{slug(name)}"
sdk_version = "{SDK_VERSION}"
game_root = "inputs"

[entrypoint]
file_path = "inputs/{name}.xex"
out_directory_path = "generated"
'''


def image_source(name: str) -> str:
    return f'''// The code table of {name}.xex, for the host.
#include "title_{slug(name)}_init.h"

#if defined(_WIN32)
#define METRO_TITLE_EXPORT __declspec(dllexport)
#else
#define METRO_TITLE_EXPORT __attribute__((visibility("default")))
#endif

extern "C" METRO_TITLE_EXPORT const rex::ppc::PPCImage* ReXGetModuleImage() {{
  return &kPPCImageConfig;
}}
'''


def cmake(names) -> str:
    text = STAMP + "\n"
    for name in names:
        target, folder = title_library(name), f"${{CMAKE_CURRENT_SOURCE_DIR}}/titles/{slug(name)}"
        text += f'''function (_metro_title_{slug(name)})
  if (NOT EXISTS "{folder}/generated/sources.cmake")
    return()
  endif ()
  include("{folder}/generated/sources.cmake")
  add_library({target} SHARED ${{GENERATED_SOURCES}} "{folder}/image.cpp")
  target_include_directories({target} PRIVATE "{folder}/generated")
  target_link_libraries({target} PRIVATE rex::sdk)
  rexglue_apply_recomp_settings({target} "{folder}/generated/${{GENERATED_PREFIX}}_pch.h")
  set_target_properties({target} PROPERTIES CXX_VISIBILITY_PRESET hidden)
  rexglue_configure_module_target({target} HOST dash_17559)
endfunction ()
_metro_title_{slug(name)}()
'''
    return text


def variables(name: str) -> list[tuple[int, int]]:
    """(ordinal, slot) of a title's kernel variables, from its committed analysis."""
    return [(int(r["ordinal"], 16), int(r["value_slots"], 16))
            for r in rows(ROOT / "analysis" / analysis_name(name) / "imports.tsv")
            if r["library"] == "xboxkrnl.exe" and not r["thunk_slots"]]


def header() -> str:
    """What the host checks a title by (src/metro_titles.hpp)."""
    text = '#pragma once\n#include <array>\n#include <span>\n#include "metro_kernel_variables.hpp"\n'
    for name in TITLES:
        values = variables(name)
        text += (f"inline constexpr std::array<KernelVariableBinding,{len(values)}> "
                 f"k{name}KernelVariables{{{{\n" +
                 "".join(f"    {{0x{o:04X}u, 0x{slot:08X}u}},\n" for o, slot in values) + "}};\n")
    text += ("struct MetroTitle {\n    const char* file; const char* entry; const char* library;\n"
             "    std::uint32_t id, base, size, entry_point, xam_imports;\n"
             "    std::span<const KernelVariableBinding> kernel_variables;\n};\n"
             "inline constexpr MetroTitle kMetroTitles[] = {\n")
    for name, (_, _, base, size, entry, _, census) in TITLES.items():
        guest = input_path(name).replace("/", "\\\\")
        text += (f'    {{"{name}.xex", "{guest}", "{title_library(name)}", 0x{TITLE_IDS[name]:08X}u, '
                 f'0x{base:08X}u, 0x{size:08X}u, 0x{entry:08X}u, {census["xam.xex"]}u,\n'
                 f'     k{name}KernelVariables}},\n')
    return text + "};\n"


def stage(folder: Path) -> None:
    for name in TITLES:
        raw = (folder / "inputs" / input_path(name)).read_bytes()
        if sha(raw) != TITLES[name][0]:
            raise ValueError(f"staged title differs: {name}")
        target = folder / "titles" / slug(name)
        (target / "inputs").mkdir(parents=True, exist_ok=True)
        (target / "inputs" / f"{name}.xex").write_bytes(raw)
        write_exact(target / f"title_{slug(name)}_manifest.toml", manifest(name))
        write_exact(target / "image.cpp", image_source(name))
    path = folder / "CMakeLists.txt"
    text = path.read_text()
    if STAMP in text:
        text = text[:text.index(STAMP)]
    path.write_text(text.rstrip() + "\n\n" + cmake(TITLES))


def finish(folder: Path) -> dict:
    """Check the generated code of every title and make its table usable (zero-address entries)."""
    report = {}
    for name, (_, _, base, size, entry, functions, census) in TITLES.items():
        generated = folder / "titles" / slug(name) / "generated"
        table = process(generated / f"title_{slug(name)}_init.cpp", (entry,))
        if table["retained_nonzero_mappings"] < functions:
            raise ValueError(f"{name}: {table['retained_nonzero_mappings']} functions, "
                             f"expected at least {functions}")
        routed = sum(path.read_text().count('ModuleImport target{"xam"')
                     for path in generated.glob("*.cpp"))
        if routed != census["xam.xex"]:
            raise ValueError(f"{name}: {routed} XAM imports reach the original XAM, "
                             f"expected {census['xam.xex']}")
        report[name] = {"base": f"{base:08X}", "size": size, "entry": f"{entry:08X}",
                        "functions": table["retained_nonzero_mappings"], "xam_imports": routed}
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("step", choices=("stage", "finish"))
    parser.add_argument("folder", type=Path)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    folder = args.folder.resolve()
    if not folder.is_relative_to((ROOT / "build").resolve()):
        parser.error("generated code must stay under ignored build/")
    if args.step == "stage":
        stage(folder)
        return
    if not args.receipt:
        parser.error("finish needs --receipt")
    report = finish(folder)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(report, indent=2) + "\n")
    print("Titles", report)


if __name__ == "__main__":
    main()
