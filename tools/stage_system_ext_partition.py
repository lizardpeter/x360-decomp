#!/usr/bin/env python3
"""Stage the console's system extended partition from the verified 17559 system update.

A console whose hard disk holds a system extended partition keeps the system update's
$SystemUpdate files there as loose files ("full $systemupdate directory format"): the signed
system.manifest at the root, and each item it names where the package manager's
CXamUpdateManifestPackageIterator looks for it: a file in the folder of its own build
("%08x/name", BuildFilePath; most are 20449700, a few kept from older builds), a content package
under Content/0000000000000000/<title>/<content type>/name (BuildXContentPackagePath). XAM's
package manager (CXamPackageManager::LocateAuthoritativeManifest) reads that manifest from
\\Device\\Harddisk0\\SystemExtPartition;
CXLiveLogon::CheckStoragePackageTask needs it for a Live logon. The su* packages are the flash
update itself and are not partition files.

Every file comes from the hash-verified system update archive and is checked against the
archive catalog in analysis/archives/system_update.json. The output stays under build/.
"""
import argparse
import io
import json
import zipfile
import struct
import zlib
from pathlib import Path

from fetch_originals import ROOT
from prepare_recompilation import original

PREFIX = "$SystemUpdate/"
MANIFEST = "system.manifest"


ITEM_TABLE = 0x30
ITEM_SIZE = 0x60
ITEM_FILE = 3
ITEM_CONTENT = 2


def manifest_items(manifest: bytes) -> dict[str, str]:
    """Where each item of a signed system.manifest lives on the partition. The body's item table
    (count at +0x2C, 0x60-byte items from +0x30) gives per item: +0 the name (an offset into the
    body to a u16 length and the characters), +0xC an offset to its build (u32), +0x18 its kind
    (3 file, 2 content package), +0x4C content type and +0x50 title ID. Items with nowhere on the
    partition (the flash image) map to an empty string."""
    manifest_system_version(manifest)
    body = manifest[0x138:]
    count = struct.unpack_from(">I", body, 0x2C)[0]
    places = {}
    for index in range(count):
        item = ITEM_TABLE + index * ITEM_SIZE
        name_at, = struct.unpack_from(">I", body, item)
        length, = struct.unpack_from(">H", body, name_at)
        name = body[name_at + 2:name_at + 2 + length].split(b"\0")[0].decode("ascii")
        build_at, = struct.unpack_from(">I", body, item + 0xC)
        build, = struct.unpack_from(">I", body, build_at)
        kind, = struct.unpack_from(">I", body, item + 0x18)
        content_type, title = struct.unpack_from(">II", body, item + 0x4C)
        if kind == ITEM_FILE:
            places[name] = f"{build:08x}/{name}"
        elif kind == ITEM_CONTENT and title:
            places[name] = f"Content/0000000000000000/{title:08X}/{content_type:08X}/{name}"
        else:
            places[name] = ""
    return places


def manifest_system_version(manifest: bytes) -> int:
    """The system version a signed system.manifest expects: its body (at 0x138, "xsym" or
    "xonm") holds it at +0x14 (CXamUpdateManifest::ValidateAndAssignBody)."""
    if manifest[:4] != b"XMNP" or manifest[0x138:0x13C] not in (b"xsym", b"xonm"):
        raise ValueError("system.manifest is not a signed system manifest")
    return struct.unpack_from(">I", manifest, 0x138 + 0x14)[0]


def stage(archive: bytes, catalog: list[dict], destination: Path) -> dict:
    expected = {row["path"]: row for row in catalog}
    staged = []
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        try:
            manifest = zf.read(PREFIX + MANIFEST)
        except KeyError:
            raise ValueError("the system update has no system.manifest") from None
        folder = f"{manifest_system_version(manifest):08X}"
        places = manifest_items(manifest)
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            row = expected.get(name)
            if row is None or row["bytes"] != info.file_size:
                raise ValueError(f"{name} is not in the archive catalog")
            if not name.startswith(PREFIX):
                continue
            leaf = name[len(PREFIX):]
            if "/" in leaf or not leaf or leaf.lower().startswith("su"):
                continue
            data = zf.read(info)
            if f"{zlib.crc32(data):08X}" != row["crc32"]:
                raise ValueError(f"{name} does not match the archive catalog")
            if leaf == MANIFEST:
                relative = leaf
            elif places.get(leaf):
                relative = places[leaf]
            else:
                raise ValueError(f"{leaf} is not an item of system.manifest")
            path = destination / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            staged.append({"path": relative, "bytes": len(data), "crc32": row["crc32"]})
    return {"system_version": folder,"files": sorted(staged, key=lambda e: e["path"]), "file_count": len(staged),
            "total_bytes": sum(e["bytes"] for e in staged)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=ROOT / "build/system-ext-partition")
    p.add_argument("--receipt", type=Path, default=ROOT / "build/receipts/system-ext-partition.json")
    a = p.parse_args()
    for path in (a.output, a.receipt):
        if not path.resolve().is_relative_to((ROOT / "build").resolve()):
            p.error("the partition and its receipt must remain under ignored build/")
    catalog = json.loads((ROOT / "analysis/archives/system_update.json").read_text())
    result = stage(original("system_update"), catalog, a.output.resolve())
    a.receipt.parent.mkdir(parents=True, exist_ok=True)
    a.receipt.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "files"}))


if __name__ == "__main__":
    main()
