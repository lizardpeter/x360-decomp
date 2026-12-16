#!/usr/bin/env python3
"""Stage the content a retail console's hard drive carries before any download.

From verified originals (target.toml):
  Content/0000000000000000/FFFE07D1/00020000/FFFE07D110nn.GamerPicture
      hdd_gamer_pictures: the dashboard's gamer pictures (title FFFE07D1, content type
      00020000). XAM picks a new profile's picture from them (Tiles::WriteGamerTile-
      MessageHandler with picture -1, as createprofile calls it).
Each package is checked as a PIRS package of that title and type whose content id is the
SHA-1 of its header. The tree is copied into a console's profile-storage Content directory
(tools/capture_metro_boot.sh, X360_METRO_HDD_CONTENT).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import shutil
import struct
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare_recompilation import ROOT, config, original  # noqa: E402

GAMER_PICTURES = Path("Content", "0000000000000000", "FFFE07D1", "00020000")
PICTURE = re.compile(r"(?:^|/)(FFFE07D1\d{4}\.GamerPicture)$")
DASHBOARD = 0xFFFE07D1
GAMER_PICTURE_TYPE = 0x00020000


def check_package(name: str, data: bytes) -> None:
    if data[:4] != b"PIRS":
        raise ValueError(f"{name}: not a PIRS package")
    if struct.unpack_from(">I", data, 0x344)[0] != GAMER_PICTURE_TYPE:
        raise ValueError(f"{name}: not a gamer picture package")
    if struct.unpack_from(">I", data, 0x360)[0] != DASHBOARD:
        raise ValueError(f"{name}: not a dashboard package")
    size = (struct.unpack_from(">I", data, 0x340)[0] + 0xFFF) & ~0xFFF
    if data[0x32C:0x340] != hashlib.sha1(data[0x344:size]).digest():
        raise ValueError(f"{name}: header does not match its content id")


def pictures(archive: zipfile.ZipFile) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    for member in archive.namelist():
        match = PICTURE.search(member)
        if not match:
            continue
        name = match.group(1)
        if name in found:
            raise ValueError(f"{name}: more than one copy")
        data = archive.read(member)
        check_package(name, data)
        found[name] = data
    if not found:
        raise ValueError("no gamer picture packages")
    return found


def stage(output: Path) -> dict:
    item = next(s for s in config()["source"] if s["id"] == "hdd_gamer_pictures")
    with zipfile.ZipFile(io.BytesIO(original(item["id"]))) as archive:
        found = pictures(archive)
    if output.exists():
        shutil.rmtree(output)
    target = output / GAMER_PICTURES
    target.mkdir(parents=True)
    for name, data in sorted(found.items()):
        (target / name).write_bytes(data)
    return {"source": item["id"], "sha256": item["sha256"],
            "gamer_pictures": {n: hashlib.sha256(d).hexdigest() for n, d in sorted(found.items())}}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=ROOT / "build" / "hdd-content")
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    receipt = stage(args.output)
    if args.receipt:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"staged {len(receipt['gamer_pictures'])} gamer pictures into {args.output / GAMER_PICTURES}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
