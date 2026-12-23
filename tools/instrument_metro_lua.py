#!/usr/bin/env python3
"""Log the messages the dashboard's own Lua scripts raise.

The dashboard's pages are Lua scripts. They call the console through "SafeCall", which hides every
error: a page then shows an empty list and nothing says why (the Friends page, walk run
51181980772). This writes a line with the message when a script raises an error (luaG_errormsg,
928E2C80, which every error passes with its message on top of the stack). The original instructions
are untouched, and nothing is written unless X360_METRO_LUA_TRACE is set. The scripts' print cannot
be followed the same way: the retail linker made it one empty function with many others (928C9F60),
whose callers pass something else than a script (walk run 51204131984 crashed reading it). The
sentences they pass to it are made first, by luaS_newlstr (928E9AC8), and those are written too.
"""
import argparse
import json
from pathlib import Path

from instrument_metro_heap import MARKER

ERROR, NEW_STRING = 0x928E2C80, 0x928E9AC8
# Guide.TFA.xex, the Live logon's two-factor app, has a copy of the same Lua. An error none of its
# scripts catch ends the console (90120240 calls exit, then KeBugCheck(0): walk run 51212975924).
TFA_ERROR = 0x90123120
FUNCTIONS = {"generated": {ERROR, NEW_STRING}, "generated_sep_guide_tfa": {TFA_ERROR}}
STAMP = "// METRO_LUA_TRACE_INSERTED"
# lua_State: the stack's top at 8. A value is 16 bytes with its type at 8 (4 a string); a string's
# length is at 0xC and its text at 0x10.
HELPER = STAMP + """
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
[[maybe_unused]] static void metro_lua_trace(const std::uint8_t* base, std::uint32_t state) {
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
[[maybe_unused]] static void metro_lua_sentence(const std::uint8_t* base, std::uint32_t at, std::uint32_t size) {
  static const bool wanted = std::getenv("X360_METRO_LUA_TRACE") != nullptr;
  static std::atomic<unsigned> lines{0};
  if (!wanted || size < 24 || size > 400) return;
  const std::string text(reinterpret_cast<const char*>(base + at), size);
  unsigned spaces = 0;
  for (const char c : text) {
    if (static_cast<unsigned char>(c) < 32 || static_cast<unsigned char>(c) > 126) return;
    spaces += c == ' ';
  }
  if (spaces < 3 || lines.fetch_add(1, std::memory_order_relaxed) >= 6000) return;
  std::fprintf(stderr, "METRO_LUA text %s\\n", text.c_str());
}
"""


def insert(source: str) -> tuple[str, int]:
    if STAMP in source:
        raise ValueError("source already instrumented")
    out, hits = [], 0
    for line in source.splitlines(keepends=True):
        out.append(line)
        marker = MARKER.fullmatch(line.rstrip("\r\n"))
        call = {ERROR: "metro_lua_trace(base, ctx.r3.u32)",
                TFA_ERROR: "metro_lua_trace(base, ctx.r3.u32)",
                NEW_STRING: "metro_lua_sentence(base, ctx.r4.u32, ctx.r5.u32)"}.get(
                    int(marker[2], 16)) if marker else None
        if call:
            out.append(f"{marker[1]}{call};\n")
            hits += 1
    if not hits:
        return source, 0
    text = "".join(out)
    # After the file's own first include, which has to stay first.
    first = text.index("\n", text.index("#include")) + 1
    return text[:first] + HELPER + text[first:], hits


def instrument(directory: Path) -> dict:
    if directory.name not in FUNCTIONS or not directory.is_dir():
        raise ValueError("expected the generated dashboard or two-factor app directory")
    pending, found = {}, 0
    for path in sorted(directory.rglob("*.cpp")):
        text, hits = insert(path.read_text())
        if hits:
            pending[path] = text
            found += hits
    if found != len(FUNCTIONS[directory.name]):
        raise ValueError(f"expected {len(FUNCTIONS[directory.name])} functions, found {found}")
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
