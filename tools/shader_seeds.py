#!/usr/bin/env python3
"""Describe the shaders and pipelines the dashboard draws with, for the first start.

The renderer builds a GPU pipeline when a draw first needs it, which holds that frame up. It keeps
what it built in a store (app.cache_root), so only the first start of a new installation stutters.
This tool turns the store of a test run into records/shader_seeds.tsv: no shader code, only where
each shader is in the original images and the vertex fetch words Direct3D fills in when it binds a
vertex declaration. The host (tools/native/metro_shader_seeds.hpp) makes the store from that list
and the images it has loaded, before the first frame.

    python3 tools/shader_seeds.py STORE_FOLDER INPUTS_FOLDER LZX_ADAPTER
"""
import argparse
import re
import struct
import sys
from pathlib import Path

from decode_image import decode

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "records" / "shader_seeds.tsv"
TITLE = "FFFE07D1"
# The dashboard first: the boot animation is only loaded when it plays.
IMAGES = ("dash", "xam", "bootanim")
XSH_HEADER, XPSO_HEADER, XRTP_HEADER = 8, 12, 8
RENDER_TARGET_PIPELINE = 16


def shaders(data: bytes):
    """(hash, is_pixel, code) of each shader in an .xsh store."""
    at = XSH_HEADER
    while at < len(data):
        digest, word = struct.unpack_from("<QI", data, at)
        size = 4 * (word & 0x7FFFFFFF)
        at += 12
        if at + size > len(data):
            raise ValueError("truncated shader store")
        yield digest, bool(word >> 31), data[at:at + size]
        at += size


def words(data: bytes) -> tuple[int, ...]:
    return struct.unpack(f">{len(data) // 4}I", data)


def locate(code: bytes, image: bytes) -> tuple[int, dict[int, int]] | None:
    """Where the code is in the image, and the words that differ from it there."""
    at = image.find(code)
    if at >= 0 and at % 4 == 0:
        return at, {}
    wanted = words(code)
    # Direct3D changes fetch instructions only: some run of three words, one instruction, is intact.
    best = None
    for index in range(0, len(wanted) - 2, 3):
        piece = code[4 * index:4 * index + 12]
        if len(set(piece)) < 4:
            continue
        found = image.find(piece)
        while found >= 0:
            start = found - 4 * index
            if start >= 0 and start % 4 == 0 and start + len(code) <= len(image):
                there = words(image[start:start + len(code)])
                changed = {i: w for i, (w, t) in enumerate(zip(wanted, there)) if w != t}
                if best is None or len(changed) < len(best[1]):
                    best = start, changed
            found = image.find(piece, found + 1)
    return best if best and len(best[1]) <= len(wanted) // 3 else None


def table(store: Path, images: dict[str, tuple[int, bytes]]) -> tuple[list[str], list[str]]:
    code = (store / f"{TITLE}.xsh").read_bytes()
    pipelines = (store / f"{TITLE}.fbo.vk.xpso").read_bytes()
    targets = (store / f"{TITLE}.fbo.vk.xrtp").read_bytes()
    rows, missing = [], []
    rows.append("\t".join(("header", "xsh", code[:XSH_HEADER].hex())))
    rows.append("\t".join(("header", "xpso", pipelines[:XPSO_HEADER].hex())))
    rows.append("\t".join(("header", "xrtp", targets[:XRTP_HEADER].hex())))
    known = set()
    for digest, pixel, data in sorted(shaders(code)):
        places = [(len(place[1]), order, name, base + place[0], place[1])
                  for order, (name, (base, image)) in enumerate(images.items())
                  if (place := locate(data, image))]
        if not places:
            missing.append(f"{digest:016X}")
            continue
        _, _, name, address, changed = min(places, key=lambda place: place[:2])
        known.add(digest)
        rows.append("\t".join(("shader", f"{digest:016X}", "pixel" if pixel else "vertex",
                               str(len(data) // 4), name, f"{address:08X}",
                               ",".join(f"{i}={w:08X}" for i, w in sorted(changed.items())) or "-")))
    size = pipeline_size(pipelines)
    for at in sorted(range(XPSO_HEADER, len(pipelines), size), key=lambda a: pipelines[a:a + size]):
        row = pipelines[at:at + size]
        vertex, _, pixel = struct.unpack_from("<QQQ", row, 8)
        if vertex in known and (not pixel or pixel in known):
            rows.append(f"pipeline\t{row.hex()}")
    for row in sorted({targets[a:a + RENDER_TARGET_PIPELINE]
                       for a in range(XRTP_HEADER, len(targets), RENDER_TARGET_PIPELINE)}):
        rows.append(f"target\t{row.hex()}")
    return rows, missing


def pipeline_size(data: bytes) -> int:
    """The stored description's size, which the file does not say: the hashes only fit one."""
    import xxhash
    for size in range(32, 256, 4):
        if (len(data) - XPSO_HEADER) % size:
            continue
        if all(xxhash.xxh3_64_intdigest(data[a + 8:a + size]) == struct.unpack_from("<Q", data, a)[0]
               for a in range(XPSO_HEADER, len(data), size)):
            return size
    raise ValueError("unknown pipeline description")


def store_versions(sdk: Path) -> dict[str, str]:
    """The headers the renderer writes, from its source. It drops a store with other versions."""
    xenos = sdk / "src" / "gpu" / "xenos"

    def number(path: Path, pattern: str) -> int:
        return int(re.search(pattern, path.read_text(), re.S)[1], 0)

    cache = xenos / "vulkan" / "pipeline_cache.h"
    code = number(cache, r"ShaderStoredHeader, \{.*?kVersion = (\w+);")
    pipeline = max(number(cache, r"PipelineDescription, \{.*?kVersion = (\w+);"),
                   number(xenos / "pipeline" / "shader" / "spirv_translator.h",
                          r"kVersion = (\w+);"))
    target = number(xenos / "vulkan" / "render_target_pipeline_storage.h", r"version = (\w+);")
    return {"xsh": (b"XESH" + struct.pack(">I", code)).hex(),
            "xpso": (b"XEPS" + struct.pack("<I", 0) + struct.pack(">I", pipeline)).hex(),
            "xrtp": (b"XERT" + struct.pack("<I", target)).hex()}


def header(entries: list[list[str]]) -> str:
    """The list as C++ tables, for the host."""
    patches, code = [], []
    blobs = {"xsh": "", "xpso": "", "xrtp": ""}
    for entry in entries:
        if entry[0] == "header":
            blobs[entry[1]] = entry[2] + blobs[entry[1]]
        elif entry[0] == "pipeline":
            blobs["xpso"] += entry[1]
        elif entry[0] == "target":
            blobs["xrtp"] += entry[1]
        elif entry[0] == "shader":
            _, digest, kind, size, image, address, changed = entry
            first = len(patches)
            if changed != "-":
                patches += [f"{{{i},0x{w}u}}" for i, w in
                            (part.split("=") for part in changed.split(","))]
            code.append(f"    {{0x{digest}ull,{size}u,{str(kind == 'pixel').lower()},"
                        f"{str(image == 'bootanim').lower()},0x{address}u,{first}u,"
                        f"{len(patches) - first}u}},")
        else:
            raise ValueError(f"unknown entry {entry[0]}")
    out = ["#pragma once", "// Generated by tools/shader_seeds.py from records/shader_seeds.tsv.",
           "#include <cstdint>", "namespace metro_shader_seeds {",
           "struct Patch {std::uint32_t index, word;};",
           "struct Shader {std::uint64_t hash; std::uint32_t words; bool pixel, bootanim;",
           "    std::uint32_t address, first_patch, patches;};",
           "inline constexpr Patch kPatches[] = {" + ",".join(patches or ["{0,0u}"]) + "};",
           "inline constexpr Shader kShaders[] = {", *code, "};"]
    for name, blob in blobs.items():
        data = bytes.fromhex(blob)
        out.append(f"inline constexpr unsigned char k{name.capitalize()}[] = {{")
        out += ["    " + ",".join(map(str, data[i:i + 32])) + "," for i in range(0, len(data), 32)]
        out.append("};")
    return "\n".join(out + ["}", ""])


def read(path: Path = TABLE) -> list[list[str]]:
    return [line.split("\t") for line in path.read_text().splitlines()
            if line and not line.startswith("#")]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("store", type=Path)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("lzx", type=Path)
    args = parser.parse_args()
    images = {}
    for name in IMAGES:
        image, facts = decode((args.inputs / f"{name}.xex").read_bytes(), args.lzx)
        images[name] = facts["image_base"], image
    rows, missing = table(args.store, images)
    TABLE.write_text("# Generated by tools/shader_seeds.py from the store of a test run.\n" +
                     "\n".join(rows) + "\n")
    kinds = [row.split("\t")[0] for row in rows]
    print(f"{kinds.count('shader')} shaders, {kinds.count('pipeline')} pipelines, "
          f"{kinds.count('target')} render target pipelines")
    for digest in missing:
        print(f"not in the images: {digest}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
