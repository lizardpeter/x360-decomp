#!/usr/bin/env python3
"""Stage the console's system extended partition from the verified 17559 system update.

A console whose hard disk holds a system extended partition keeps the system update's
$SystemUpdate files there as loose files ("full $systemupdate directory format"): the signed
system.manifest at the root and the files it names in a folder named for the system version the
manifest expects (8 hex digits, 20449700 for 17559), where the package manager looks for them. XAM's package manager (CXamPackageManager::
LocateAuthoritativeManifest) reads that manifest from \\Device\\Harddisk0\\SystemExtPartition;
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
            relative = leaf if leaf == MANIFEST else f"{folder}/{leaf}"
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
