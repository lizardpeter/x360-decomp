#!/usr/bin/env python3
"""Log the messages the dashboard's own Lua scripts raise and print.

The dashboard's pages are Lua scripts. They call the console through "SafeCall", which hides every
error: a page then shows an empty list and nothing says why (the Friends page, walk run
51181980772). This writes a line with the message when a script raises an error (luaG_errormsg,
928E2C80, which every error passes with its message on top of the stack) and when one calls print
(928C9F60, which does nothing in the retail dashboard). The original instructions are untouched,
and nothing is written unless X360_METRO_LUA_TRACE is set.
"""
import argparse
import json
from pathlib import Path

from instrument_metro_heap import MARKER

ERROR, PRINT = 0x928E2C80, 0x928C9F60
STAMP = "// METRO_LUA_TRACE_INSERTED"
# lua_State: the stack's top at 8 and the running function's base at 0xC. A value is 16 bytes with
# its type at 8 (3 a number, 4 a string); a string's length is at 0xC and its text at 0x10.
HELPER = STAMP + """
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
static void metro_lua_trace(const std::uint8_t* base, std::uint32_t state, bool error) {
  static const bool wanted = std::getenv("X360_METRO_LUA_TRACE") != nullptr;
  static std::atomic<unsigned> lines{0};
  if (!wanted || lines.fetch_add(1, std::memory_order_relaxed) >= 3000) return;
  const auto word = [base](std::uint32_t at) {
    const std::uint8_t* p = base + at;
    return std::uint32_t(p[0]) << 24 | std::uint32_t(p[1]) << 16 | std::uint32_t(p[2]) << 8 | p[3];
  };
  const std::uint32_t top = word(state + 8);
  std::uint32_t at = error ? top - 16 : word(state + 12);
  std::string text;
  for (int n = 0; n < 16 && at < top; ++n, at += 16) {
    const std::uint32_t type = word(at + 8);
    if (type == 4) {
      const std::uint32_t object = word(at), size = word(object + 12);
      text.append(reinterpret_cast<const char*>(base + object + 16), size < 400 ? size : 400);
    } else if (type == 3) {
      const std::uint64_t bits = std::uint64_t(word(at)) << 32 | word(at + 4);
      double number;
      std::memcpy(&number, &bits, sizeof number);
      text += std::to_string(number);
    } else {
      text += "<type " + std::to_string(type) + ">";
    }
    text += ' ';
  }
  for (char& c : text)
    if (static_cast<unsigned char>(c) < 32) c = ' ';
  std::fprintf(stderr, "METRO_LUA %s %s\\n", error ? "error" : "print", text.c_str());
}
"""


def insert(source: str) -> tuple[str, set[int]]:
    if STAMP in source:
        raise ValueError("source already instrumented")
    out, hits = [], set()
    for line in source.splitlines(keepends=True):
        out.append(line)
        marker = MARKER.fullmatch(line.rstrip("\r\n"))
        if marker and int(marker[2], 16) in (ERROR, PRINT):
            pc = int(marker[2], 16)
            out.append(f"{marker[1]}metro_lua_trace(base, ctx.r3.u32, "
                       f"{'true' if pc == ERROR else 'false'});\n")
            hits.add(pc)
    if not hits:
        return source, hits
    text = "".join(out)
    # After the file's own first include, which has to stay first.
    first = text.index("\n", text.index("#include")) + 1
    return text[:first] + HELPER + text[first:], hits


def instrument(directory: Path) -> dict:
    if directory.name != "generated" or not directory.is_dir():
        raise ValueError("expected the generated dashboard directory")
    pending, found = {}, []
    for path in sorted(directory.rglob("*.cpp")):
        text, hits = insert(path.read_text())
        if hits:
            pending[path] = text
            found += hits
    if sorted(found) != sorted((ERROR, PRINT)):
        raise ValueError("expected each function once, found " + str([hex(pc) for pc in found]))
    for path, text in pending.items():
        path.write_text(text)
    return {"entries": len(found)}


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
