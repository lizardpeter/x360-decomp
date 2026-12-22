#!/usr/bin/env python3
"""Collect the avatars a run printed (X360_METRO_AVATARS=1) into services/live/avatars.json.

The original XAM makes them (XamAvatarGetMetadataRandom): each is an XAVATAR_METADATA, a list of the
console's own hair, clothes and colours by id. The service gives them to its own members, who show
as friends."""
import argparse
import base64
import gzip
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "services" / "live" / "avatars.json"
LINE = re.compile(rb"METRO_AVATAR body=([12]) metadata=([0-9A-F]{2000})\b")
BODIES = {b"1": "male", b"2": "female"}


def collect(log: bytes) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {name: [] for name in BODIES.values()}
    for body, data in LINE.findall(log):
        encoded = base64.b64encode(bytes.fromhex(data.decode())).decode()
        if encoded not in found[BODIES[body]]:
            found[BODIES[body]].append(encoded)
    if not all(found.values()):
        raise SystemExit("the log has no avatars of both bodies")
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log", type=Path, help="metro-live.log or a walk's boot.log.gz")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    data = args.log.read_bytes()
    made = collect(gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data)
    args.output.write_text(json.dumps(made, indent=1) + "\n")
    print({name: len(rows) for name, rows in made.items()})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
