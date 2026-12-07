#!/usr/bin/env python3
"""Generate records/host_services.tsv: every service the original modules import, and who provides it.

Provider is one of:
  original_xam   the import is routed to recompiled original XAM code (tools/metro_bindings.py)
  host           the pinned SDK fork implements it on the host (stand-in until decompiled)
  host_stub      the SDK fork declares it but has no implementation; calling it fails
  missing        the SDK fork does not catalogue it at all

Kernel services are host code by design in the hosted profile. Each row stays
here until an authored, differential-tested reconstruction replaces it.
"""
import argparse
import csv
import io
import re
from pathlib import Path
from prepare_recompilation import ROOT
from audit_metro_startup_imports import sdk_catalog
from metro_bindings import original_inventory, hud_inventory
from stage_metro_profile_modules import inventory as profile_inventory
from verify_sdk_fork import verify

MODULES = ("dash_17559", "xam_17559", "hud_17559", "bootanim_17559", "signin_17559", "deviceselector_17559",
           "vk_17559", "gamerprofile_17559", "createprofile_17559")
LIBS = {"xam.xex": "xam", "xboxkrnl.exe": "xboxkrnl"}
OUTPUT = ROOT/"records/host_services.tsv"
HEADER = ("library", "ordinal", "name", "provider", "importers")

def routed():
    """(importer, ordinal) pairs that resolve to original XAM rather than the host."""
    pairs = {("dash_17559", x["ordinal"]) for x in original_inventory()}
    pairs |= {("hud_17559", x["ordinal"]) for x in hud_inventory()}
    for name, m in profile_inventory()["modules"].items():
        pairs |= {(f"{name}_17559", b["ordinal"]) for b in m["xam_bindings"]}
    return pairs

def table(sdk):
    verify(sdk)
    exports, stubs = sdk_catalog(sdk)
    to_original = routed()
    rows = {}
    for module in MODULES:
        path = ROOT/"analysis"/module/"imports.tsv"
        with path.open(newline="", encoding="utf-8") as stream:
            for r in csv.DictReader(stream, delimiter="\t"):
                lib = LIBS.get(r["library"])
                if not lib:
                    raise ValueError(f"unexpected import library {r['library']} in {module}")
                ordinal = int(r["ordinal"], 16)
                if lib == "xam" and module == "xam_17559":
                    raise ValueError("XAM importing itself")
                if lib == "xam" and (module, ordinal) in to_original:
                    provider = "original_xam"
                else:
                    entry = exports.get((lib, ordinal))
                    if not entry:
                        provider = "missing"
                    elif (lib, entry[0]) in stubs:
                        provider = "host_stub"
                    else:
                        provider = "host"
                name = exports.get((lib, ordinal), ("",))[0]
                key = (lib, ordinal, name, provider)
                rows.setdefault(key, set()).add(module.removesuffix("_17559"))
    out = io.StringIO()
    w = csv.writer(out, delimiter="\t", lineterminator="\n")
    w.writerow(HEADER)
    for (lib, ordinal, name, provider), importers in sorted(rows.items()):
        w.writerow((lib, f"{ordinal:04X}", name, provider, ",".join(sorted(importers))))
    return out.getvalue()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("sdk", type=Path)
    p.add_argument("--check", action="store_true", help="fail if the committed ledger is stale")
    a = p.parse_args()
    text = table(a.sdk)
    if a.check:
        if not OUTPUT.exists() or OUTPUT.read_text() != text:
            raise SystemExit("records/host_services.tsv is stale; run tools/host_services.py")
    else:
        OUTPUT.write_text(text)
    counts = {}
    for line in text.splitlines()[1:]:
        provider = line.split("\t")[3]
        counts[provider] = counts.get(provider, 0) + 1
    print("host services:", ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))

if __name__ == "__main__":
    main()
