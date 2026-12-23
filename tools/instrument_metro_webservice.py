#!/usr/bin/env python3
"""Log what the original XAM web service and token functions return.

My Pins, search and My Activity left the console waiting without one request (docs/live-service.md,
walk run 51045179678). This writes a line when one of the functions below is entered and after every
call it makes, so the call that stops can be read off the log. Repeats of the same result are
dropped. The original instructions are untouched, and nothing is written unless
X360_METRO_WEB_TRACE is set. Only registers r3 to r6 are printed, never the memory they point at.
"""
import argparse
import collections
import json
import re
from pathlib import Path

from instrument_metro_heap import MARKER

# Retail function starts, from the image's own function table. The last entry of each run is where
# the run ends and is not traced itself.
RUNS = (
    # TokenRequest
    (0x816BF5F0, 0x816BF7D8, 0x816BF898),
    (0x816BFAC0, 0x816BFBA8, 0x816BFDC8, 0x816BFF58, 0x816BFFE8, 0x816C00A8, 0x816C0140, 0x816C0360,
     0x816C03D0, 0x816C0438, 0x816C06C0),
    # XOnlineCallWebService and its companions
    (0x81830218, 0x81830280, 0x818302E0, 0x81830340, 0x81830398, 0x818303D8),
    (0x81830638, 0x81830770, 0x81830800),
    # The title loader's post-load steps and XamUserStartAutoSignin, XamUserLogon and its task
    (0x8169ED78, 0x8169F348, 0x8169F4A8),
    (0x816DD308, 0x816DD470),
    (0x8199C630, 0x8199C730),
    (0x8199C838, 0x8199E148),
    # WebServiceTaskManager
    (0x818E1040, 0x818E10B0, 0x818E1128, 0x818E1180, 0x818E1228, 0x818E1358, 0x818E1450, 0x818E14F0,
     0x818E15E0, 0x818E1650, 0x818E16F0, 0x818E1790, 0x818E1828, 0x818E1B28),
    # WebServiceTask and WebServiceTaskRequest
    (0x818F5380, 0x818F5518, 0x818F55C8, 0x818F5750, 0x818F5870, 0x818F58B8, 0x818F58F8, 0x818F59C0,
     0x818F5A10, 0x818F5AF0, 0x818F5C00, 0x818F5D30, 0x818F5DC0, 0x818F5E30, 0x818F5FB0, 0x818F6018,
     0x818F6290, 0x818F6380),
    (0x818F6A90, 0x818F6B50),
    (0x818F6CB0, 0x818F6D88, 0x818F6FE8, 0x818F70D0),
    # The friends list (CXLiveFriendsLegacy): its enumerator and the rebuild from an Alive reply
    (0x818DDF40, 0x818DE0F0, 0x818DE2E0),
    (0x818DEA88, 0x818DEDF8, 0x818DF170),
    # The dashboard's own Xbox.User.GetFriends and the call it makes the enumerator with
    (0x929036F8, 0x92903978),
    (0x9288D1E8, 0x9288D348),
    # The state table made for one friend: its flags are in r4
    (0x929023D0, 0x92902780),
)
STARTS = {start for run in RUNS for start in run[:-1]}
# Reset and set of the "title signed in" event at 81A83018, from inside larger table entries.
EVENTS = {0x816DB0C8, 0x816DB6F8}
SPANS = [(run[0], run[-1]) for run in RUNS]
STAMP = "// METRO_WEB_TRACE_INSERTED"
CALL = re.compile(r"^[ \t]*// (bl|bctrl)\b(?: 0x([0-9a-fA-F]+))?")
# Register save and restore helpers called by every prologue.
HELPERS = (0x8172D000, 0x8172D600)

LINE = ('{p}if (std::getenv("X360_METRO_WEB_TRACE")) {{\n'
        '{p}  static std::atomic<unsigned long long> metro_web_last{{~0ull}};\n'
        '{p}  static std::atomic<unsigned> metro_web_count{{0}};\n'
        '{p}  if (metro_web_last.exchange(ctx.r3.u32, std::memory_order_relaxed) != ctx.r3.u32 ||\n'
        '{p}      metro_web_count.load(std::memory_order_relaxed) < 4) {{\n'
        '{p}    if (metro_web_count.fetch_add(1, std::memory_order_relaxed) < 200)\n'
        '{p}      std::fprintf(stderr, "METRO_WEB {what} r3=%08X r4=%08X r5=%08X r6=%08X\\n", '
        'ctx.r3.u32, ctx.r4.u32, ctx.r5.u32, ctx.r6.u32);\n'
        '{p}  }}\n'
        '{p}}}\n')


def traced(pc: int) -> bool:
    return any(low <= pc < high for low, high in SPANS)


def insert(source: str) -> tuple[str, collections.Counter]:
    if STAMP in source:
        raise ValueError("source already instrumented")
    out, hits, after = [], collections.Counter(), None
    pc = None
    for line in source.splitlines(keepends=True):
        marker = MARKER.fullmatch(line.rstrip("\r\n"))
        if marker:
            pc = int(marker[2], 16)
            out.append(line)
            if pc in STARTS or pc in EVENTS:
                out.append(LINE.format(p=marker[1], what=f"enter {pc:08X}"))
                hits[pc] += 1
            elif after and pc == after[0] + 4:
                out.append(LINE.format(p=marker[1], what=f"after {after[0]:08X} {after[1]}"))
                hits[pc] += 1
            after = None
            continue
        call = CALL.match(line) if pc is not None and traced(pc) else None
        if call:
            target = int(call[2], 16) if call[2] else None
            if target is None or not HELPERS[0] <= target < HELPERS[1]:
                after = (pc, f"{target:08X}" if target else "virtual")
        out.append(line)
    if not hits:
        return source, hits
    header = STAMP + "\n#include <atomic>\n#include <cstdio>\n#include <cstdlib>\n"
    return header + "".join(out), hits


def instrument(directory: Path) -> dict:
    if directory.name not in ("generated_xam", "generated") or not directory.is_dir():
        raise ValueError("expected the generated XAM or dashboard directory")
    # The dashboard is linked at 92000000, above XAM.
    starts = {pc for pc in STARTS if (pc >= 0x92000000) == (directory.name == "generated")}
    pending, hits = {}, collections.Counter()
    for path in sorted(directory.rglob("*.cpp")):
        text, found = insert(path.read_text())
        if found:
            pending[path] = text
            hits.update(found)
    missing = sorted(starts - hits.keys())
    if missing:
        raise ValueError("no generated code for " + ", ".join(f"{pc:08X}" for pc in missing))
    for path, text in pending.items():
        path.write_text(text)
    return {"entries": len(starts), "calls": len(hits) - len(starts)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    report = instrument(args.directory)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(report, indent=2) + "\n")
    print("Web service trace", report)


if __name__ == "__main__":
    main()
