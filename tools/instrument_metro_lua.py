#!/usr/bin/env python3
"""Log the messages the dashboard's own Lua scripts raise.

The dashboard's pages are Lua scripts. They call the console through "SafeCall", which hides every
error: a page then shows an empty list and nothing says why (the Friends page, walk run
51181980772). This writes a line with the message when a script raises an error (luaG_errormsg,
928E2C80, which every error passes with its message on top of the stack). The original instructions
are untouched, and nothing is written unless X360_METRO_LUA_TRACE is set. The scripts' print cannot
be followed the same way: the retail linker made it one empty function with many others (928C9F60),
whose callers pass something else than a script (walk run 51204131984 crashed reading it).
"""
import argparse
import json
from pathlib import Path

from instrument_metro_heap import MARKER

ERROR = 0x928E2C80
STAMP = "// METRO_LUA_TRACE_INSERTED"
# lua_State: the stack's top at 8. A value is 16 bytes with its type at 8 (4 a string); a string's
# length is at 0xC and its text at 0x10.
HELPER = STAMP + """
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
static void metro_lua_trace(const std::uint8_t* base, std::uint32_t state) {
  static const bool wanted = std::getenv("X360_METRO_LUA_TRACE") != nullptr;
  static std::atomic<unsigned> lines{0};
  if (!wanted || lines.fetch_add(1, std::memory_order_relaxed) >= 3000) return;
  const auto word = [base](std::uint32_t at) {
    const std::uint8_t* p = base + at;
    return std::uint32_t(p[0]) << 24 | std::uint32_t(p[1]) << 16 | std::uint32_t(p[2]) << 8 | p[3];
  };
  const std::uint32_t value = word(state + 8) - 16, type = word(value + 8);
  std::string text = "<type " + std::to_string(type) + ">";
  if (type == 4) {
    const std::uint32_t object = word(value), size = word(object + 12);
    text.assign(reinterpret_cast<const char*>(base + object + 16), size < 400 ? size : 400);
  }
  for (char& c : text)
    if (static_cast<unsigned char>(c) < 32) c = ' ';
  std::fprintf(stderr, "METRO_LUA error %s\\n", text.c_str());
}
"""


def insert(source: str) -> tuple[str, int]:
    if STAMP in source:
        raise ValueError("source already instrumented")
    out, hits = [], 0
    for line in source.splitlines(keepends=True):
        out.append(line)
        marker = MARKER.fullmatch(line.rstrip("\r\n"))
        if marker and int(marker[2], 16) == ERROR:
            out.append(f"{marker[1]}metro_lua_trace(base, ctx.r3.u32);\n")
            hits += 1
    if not hits:
        return source, 0
    text = "".join(out)
    # After the file's own first include, which has to stay first.
    first = text.index("\n", text.index("#include")) + 1
    return text[:first] + HELPER + text[first:], hits


def instrument(directory: Path) -> dict:
    if directory.name != "generated" or not directory.is_dir():
        raise ValueError("expected the generated dashboard directory")
    pending, found = {}, 0
    for path in sorted(directory.rglob("*.cpp")):
        text, hits = insert(path.read_text())
        if hits:
            pending[path] = text
            found += hits
    if found != 1:
        raise ValueError(f"expected luaG_errormsg once, found {found}")
    for path, text in pending.items():
        path.write_text(text)
    return {"entries": found}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    report = instrument(args.directory)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(report, indent=2) + "\n")
    print("Lua trace", report)


if __name__ == "__main__":
    main()
