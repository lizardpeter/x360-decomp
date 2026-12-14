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

The same folder holds the online system extensions the manifest names, in a folder per version
(online/<version>/<name>, the name lower case), which XAM's demand-update fetcher loads from
(XDemUpd, 17559 817F5518: NtQueryFullAttributesFile, then XexLoadImage). A file it does not have
it downloads from download.xbox.com by SHA-1 into that folder and loads only the next time it is
asked (run 49376935927: luaext.xex, Dash.Search.lex, Dash.Social.lex, Dash.MP.ContentExplorer.lex
each reported 80070490, were downloaded, and none was loaded). A console that has been on Live
keeps them; the staged partition is such a console's, with the pinned extensions (each checked
against the SHA-1 its key and the manifest name) at the version the manifest gives them.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from prepare_recompilation import config, original, sha

BODY = 0x138


def revision(data: bytes) -> int:
    """The revision of a signed system online manifest."""
    if data[:4] != b"XMNP" or data[BODY:BODY + 4] != b"xonm":
        raise ValueError("not a system online manifest")
    return struct.unpack_from(">Q", data, BODY + 0x18)[0]


# The extensions the 17559 home loads (target.toml system_online_*).
EXTENSIONS = ("system_online_luaext", "system_online_dash_search", "system_online_dash_social",
              "system_online_dash_contentexplorer", "system_online_dash_mp_core")


def extension_version(manifest: bytes, name: str) -> int:
    """The version folder the manifest gives a file: the u32 after its name in the file's entry,
    the first occurrence of the name, prefixed with its length counting the NUL (its string table repeats it)."""
    entry = bytes([len(name) + 1]) + name.encode() + b"\0"
    at = manifest.find(entry)
    if at < 0:
        raise ValueError(f"{name} is not in the system online manifest")
    version = struct.unpack_from(">I", manifest, at + len(entry))[0]
    if version >> 28 != 2:
        raise ValueError(f"{name}: no system version after its entry ({version:08X})")
    return version


def stage_extensions(manifest: bytes, output: Path) -> list[dict]:
    staged = []
    for ident in EXTENSIONS:
        row = next(r for r in config()["source"] if r["id"] == ident)
        digest, name = row["key"].split("/")[-2:]
        data = original(ident)
        if hashlib.sha1(data).hexdigest().upper() != digest or digest.encode() not in \
                manifest.hex().upper().encode():
            raise ValueError(f"{name} does not have the SHA-1 the manifest names")
        version = extension_version(manifest, name)
        target = output / "online" / f"{version:08X}" / name.lower()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        staged.append({"file": f"online/{version:08X}/{name.lower()}", "sha1": digest,
                       "sha256": sha(data)})
    return staged


def stage(output: Path) -> dict:
    data = original("system_online_manifest")
    name = f"system.online.manifest.{revision(data):016X}"
    target = output / "online" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and target.read_bytes() != data:
        raise ValueError(f"staged {name} differs")
    target.write_bytes(data)
    return {"file": f"online/{name}", "revision": f"{revision(data):016X}", "bytes": len(data),
            "sha256": sha(data), "extensions": stage_extensions(data, output)}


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
