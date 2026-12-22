#!/usr/bin/env python3
"""Check that the probes installed in the generated sources reached the compiled binaries.

The instrument_metro_*.py tools edit generated sources, and some of what they insert is not a trace:
the host starts the dashboard only after XAM's probe at 816CEBC8 reports its interface ready, and the
enhanced overrides are inserted the same way. Generating the sources again after them drops all of it
without a build error. Each module here must still carry its probes in the source and their text in
the library compiled from it.
"""
import argparse
import json
import sys
from pathlib import Path

# generated folder, native library name, a text its probes print
MODULES = (("generated_xam", "dash_17559_xam", b"METRO_GUIDE_TRACE module="),
           ("generated_xam", "dash_17559_xam", b"METRO_UI pc="),
           ("generated_hud", "dash_17559_hud", b"METRO_UI pc="),
           ("generated", "dash_17559", b"METRO_ENHANCED unsigned_epix"))


def library(native: Path, name: str) -> Path:
    found = [p for p in native.rglob("*") if p.is_file() and
             p.name in (f"{name}.dll", f"lib{name}.so", f"{name}.exe", name)]
    if len(found) != 1:
        raise ValueError(f"{len(found)} binaries named {name} under {native}")
    return found[0]


def check(folder: Path) -> list[dict]:
    rows = []
    for generated, name, text in MODULES:
        sources = sum(text in p.read_bytes() for p in (folder / generated).glob("*.cpp"))
        binary = library(folder / "native", name)
        rows.append({"generated": generated, "binary": binary.name, "text": text.decode(),
                     "sources": sources, "compiled": text in binary.read_bytes()})
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("folder", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    rows = check(args.folder)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(rows, indent=2) + "\n")
    lost = [r for r in rows if not r["sources"] or not r["compiled"]]
    for row in rows:
        print(f"{row['binary']}: {row['text']!r} in {row['sources']} sources, "
              f"{'in' if row['compiled'] else 'NOT in'} the binary")
    return 1 if lost else 0


if __name__ == "__main__":
    sys.exit(main())
