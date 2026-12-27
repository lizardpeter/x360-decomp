#!/usr/bin/env python3
"""Check an SDK checkout is the pinned fork and its XAM routing matches the original images."""
import argparse
import re
import subprocess
from pathlib import Path
from sdk_pin import REVISION
from metro_bindings import catalog, original_inventory, hud_inventory, verify_variable_catalog
from stage_metro_profile_modules import inventory as profile_inventory, codegen_profile_guard
from stage_system_ext_modules import codegen_partition_guard
from shader_seeds import read as shader_seeds, store_versions

def routed(source, base):
    # The fork routes each import by (ordinal, thunk) inside a per-image switch.
    start = source.find(f"binary.GetBaseAddress() == 0x{base:08X} && lib_name == \"xam\"")
    if start < 0: raise ValueError(f"no XAM routing table for image {base:08X}")
    end = source.find("default: return false;", start)
    return {(int(o, 16), int(t, 16)) for o, t in
            re.findall(r"case 0x([0-9A-F]{4}): return sym\.address == 0x([0-9A-F]{8});", source[start:end])}

def verify(sdk):
    revision = subprocess.check_output(["git", "-C", str(sdk), "rev-parse", "HEAD"], text=True).strip()
    if revision != REVISION:
        raise ValueError(f"SDK checkout is {revision}, expected pinned fork {REVISION}")
    exports = (sdk/"src/kernel/xam/export_table.inc").read_text()
    verify_variable_catalog(exports)
    dash = original_inventory(catalog(exports))
    hud = hud_inventory()
    source = (sdk/"src/codegen/phase_register.cpp").read_text()
    for base, bindings in ((0x92000000, dash), (0x913E0000, hud)):
        want = {(x["ordinal"], x["thunk"]) for x in bindings if not x["data"]}
        have = routed(source, base)
        if have != want:
            raise ValueError(f"image {base:08X}: {len(want - have)} original bindings missing, "
                             f"{len(have - want)} unexpected in the fork")
    # The five profile UI modules: exact image identity and XAM slots.
    if any(part not in source for part in codegen_profile_guard(profile_inventory())):
        raise ValueError("fork's profile module XAM guard differs from the original images")
    # The system extended partition modules: exact identity and XAM slots from their analysis.
    if any(part not in source for part in codegen_partition_guard()):
        raise ValueError("fork's partition module XAM guard differs from the partition analysis")
    # The renderer drops a shader store of another version, and the first start stutters again.
    seeds = {row[1]: row[2] for row in shader_seeds() if row[0] == "header"}
    if seeds != store_versions(sdk):
        raise ValueError("records/shader_seeds.tsv is for another renderer version; make it again "
                         "with tools/shader_seeds.py")
    return len(dash) - 1, len(hud)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("sdk", type=Path)
    a = p.parse_args()
    d, h = verify(a.sdk)
    print(f"SDK fork {REVISION[:12]}: {d} dashboard and {h} HUD XAM imports routed to original XAM; profile module guard matches")
