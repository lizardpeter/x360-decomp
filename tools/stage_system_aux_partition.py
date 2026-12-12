#!/usr/bin/env python3
"""Stage the console's system auxiliary partition with a cached system online manifest.

Live names a system online manifest (Live Hive value SOMRevision). XAM keeps the one it last
downloaded in the online folder of its system auxiliary partition (\\sap, at
\\Device\\Harddisk0\\SystemAuxPartition) as system.online.manifest.<revision>, and at each logon
loads it from there (8168C280) unless Live names another revision. A manifest is signed (an XMNP
header, an "xonm" body at 0x138 whose u64 revision is at +0x18), with the same system key 0 as the
system update's system.manifest; only Microsoft can make one.

The manifest is a pinned original (target.toml system_online_manifest), copied from a console's
cache. The output stays under build/: online/system.online.manifest.<revision>.
"""
import argparse
import json
import struct
from pathlib import Path

from prepare_recompilation import original, sha

BODY = 0x138


def revision(data: bytes) -> int:
    """The revision of a signed system online manifest."""
    if data[:4] != b"XMNP" or data[BODY:BODY + 4] != b"xonm":
        raise ValueError("not a system online manifest")
    return struct.unpack_from(">Q", data, BODY + 0x18)[0]


def stage(output: Path) -> dict:
    data = original("system_online_manifest")
    name = f"system.online.manifest.{revision(data):016X}"
    target = output / "online" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and target.read_bytes() != data:
        raise ValueError(f"staged {name} differs")
    target.write_bytes(data)
    return {"file": f"online/{name}", "revision": f"{revision(data):016X}", "bytes": len(data),
            "sha256": sha(data)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--receipt", type=Path, required=True)
    a = p.parse_args()
    report = stage(a.output)
    a.receipt.parent.mkdir(parents=True, exist_ok=True)
    a.receipt.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
