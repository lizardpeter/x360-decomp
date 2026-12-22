#!/usr/bin/env python3
"""Log every call in a system application that comes back with a failure code.

An application such as Dash.Search reports one HRESULT for many causes. This writes a line after
each call in the named modules that returned a failure, so the first line is the cause. The
original instructions are untouched, and nothing is written unless X360_METRO_FAILURE_TRACE is
set. Only the result and the two call registers beside it are printed, never memory.
"""
import argparse
import collections
import json
import re
from pathlib import Path

from instrument_metro_heap import MARKER

MODULES = ("sep_dash_search", "sop_dash_mp_accountmgmt", "sop_dash_mp_core", "sop_dash_privacyui",
           "sop_dash_onlinecommon")
STAMP = "// METRO_FAILURE_TRACE_INSERTED"
CALL = re.compile(r"^[ \t]*// (bl|bctrl)\b(?: 0x([0-9a-fA-F]+))?")

HEADER = STAMP + """
#include <atomic>
#include <cstdio>
#include <cstdlib>
namespace {
// 8000 to 80FF hold the system's facilities and 8A00 to 8CFF the dashboard's; image addresses,
// which r3 may hold as well, are not among them.
inline void MetroFailure(std::atomic<unsigned>& count, const char* what, unsigned result,
                         unsigned r4, unsigned r5) {
  static const bool on = std::getenv("X360_METRO_FAILURE_TRACE") != nullptr;
  const unsigned facility = result >> 16;
  if (on && ((facility >= 0x8000 && facility <= 0x80FF) ||
             (facility >= 0x8A00 && facility <= 0x8CFF)) &&
      count.fetch_add(1, std::memory_order_relaxed) < 4) {
    std::fprintf(stderr, "METRO_FAILURE %s r3=%08X r4=%08X r5=%08X\\n", what, result, r4, r5);
  }
}
}  // namespace
"""
LINE = ('{p}{{ static std::atomic<unsigned> metro_failures{{0}}; MetroFailure(metro_failures, '
        '"{what}", ctx.r3.u32, ctx.r4.u32, ctx.r5.u32); }}\n')


def insert(source: str, module: str) -> tuple[str, collections.Counter]:
    if STAMP in source:
        raise ValueError("source already instrumented")
    out, hits, after, pc = [], collections.Counter(), None, None
    for line in source.splitlines(keepends=True):
        marker = MARKER.fullmatch(line.rstrip("\r\n"))
        if marker:
            pc = int(marker[2], 16)
            out.append(line)
            if after and pc == after[0] + 4:
                out.append(LINE.format(p=marker[1], what=f"{module} {after[0]:08X} {after[1]}"))
                hits[pc] += 1
            after = None
            continue
        call = CALL.match(line) if pc is not None else None
        if call:
            after = (pc, f"{int(call[2], 16):08X}" if call[2] else "virtual")
        out.append(line)
    if not hits:
        return source, hits
    return HEADER + "".join(out), hits


def instrument(root: Path) -> dict:
    report = {}
    for module in MODULES:
        folders = [d for d in sorted(root.glob(f"generated_{module}*")) if d.is_dir()]
        if not folders:
            raise ValueError(f"no generated code for {module}")
        calls = 0
        for folder in folders:
            for path in sorted(folder.rglob("*.cpp")):
                text, hits = insert(path.read_text(), module)
                if hits:
                    path.write_text(text)
                    calls += sum(hits.values())
        if not calls:
            raise ValueError(f"no calls found in {module}")
        report[module] = calls
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="the folder holding generated_<module>")
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    report = instrument(args.root)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(report, indent=2) + "\n")
    print("Failure trace", report)


if __name__ == "__main__":
    main()
