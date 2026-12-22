#!/usr/bin/env python3
"""Fetch the Epix pages the staged home layouts open, with the files they show, into one tar.

A home's tiles open further Epix XML by name (epix:DashGamesMP-London.xml, exl-welcomeFreebird.xml
...), which the console asks for beside dashhome.xml. epix.xbox.com still answers with most of them,
XSigner-signed ("YTGR"), so the dashboard's own check passes on them. This starts from the names in
the layouts' XML and follows the pages' own names; a name the server no longer has is reported and
left out. Assets are kept by id, as in the layout archives. The tar is an original for R2
(target.toml epix_pages); nothing here goes into git.
"""
import argparse
import concurrent.futures
import io
import re
import tarfile
import urllib.error
import urllib.request
from pathlib import Path

ROOT = "http://epix.xbox.com/epix/en-US/"
PAGE = re.compile(rb"(?<![/\w.-])([A-Za-z][\w.-]*\.xml)")
ASSET = re.compile(rb"https?://[\w.-]+(/shaxam/[0-9]{4}/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f-]{36}\.\w+)",
                   re.I)


# Named by the modules themselves: Dash.Search's settings and the sign-up pages.
ALSO = ["searchsettings.xml", "signup_landing.xml", "GoldRequired.xml", "GoldUpsell.xml",
        "SilverCongrats.xml"]


def names(data: bytes) -> tuple[set[str], set[str]]:
    """The pages and the assets (host-relative paths) an Epix XML names."""
    return ({m.decode() for m in PAGE.findall(data)}, {m.decode() for m in ASSET.findall(data)})


class TooBig(Exception):
    pass


def get(url: str, limit: int = 1 << 24) -> bytes | None:
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=60) as answer:
                if int(answer.headers.get("Content-Length") or 0) > limit:
                    raise TooBig(url)
                return answer.read(limit + 1)
        except urllib.error.HTTPError as error:
            if error.code in (403, 404):
                return None
        except OSError:
            pass
    raise SystemExit(f"{url}: no answer")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("output", type=Path)
    parser.add_argument("layouts", nargs="+", type=Path, help="layout tars or XML files")
    parser.add_argument("--also", nargs="*", default=ALSO, help="pages named outside the layouts")
    parser.add_argument("--max-asset", type=int, default=1_500_000)
    args = parser.parse_args()
    queue: set[str] = set(args.also)
    for path in args.layouts:
        if path.suffix == ".tar":
            with tarfile.open(path) as archive:
                for member in archive.getmembers():
                    if member.isfile() and member.name.endswith(".xml"):
                        queue |= names(archive.extractfile(member).read())[0]
        else:
            queue |= names(path.read_bytes())[0]
    pages: dict[str, bytes] = {}
    gone: set[str] = {"dashhome.xml", "dashhome-offline.xml"}
    assets: set[str] = set()
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        while queue := {n for n in queue if n not in pages and n not in gone}:
            found: set[str] = set()
            for name, data in zip(queue, pool.map(lambda n: get(ROOT + n), queue)):
                if data is None:
                    gone.add(name)
                    continue
                pages[name] = data
                more, shown = names(data)
                found |= more
                assets |= shown
            queue = found
    big, missing, kept = [], 0, 0

    def fetch(path: str):
        try:
            return get("http://epix.xbox.com" + path, args.max_asset)
        except TooBig:
            return path

    def add(archive: tarfile.TarFile, name: str, data: bytes) -> None:
        info = tarfile.TarInfo(name)
        info.size, info.mode = len(data), 0o644
        archive.addfile(info, io.BytesIO(data))

    paths = sorted(assets, key=str.lower)
    with tarfile.open(args.output, "w") as archive:
        for name, data in sorted(pages.items()):
            add(archive, name, data)
        # In batches, written as they come: the whole set does not fit in memory.
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            for at in range(0, len(paths), 32):
                batch = paths[at:at + 32]
                for path, data in zip(batch, pool.map(fetch, batch)):
                    if data is None:
                        missing += 1
                    elif isinstance(data, str):
                        big.append(path)
                    else:
                        kept += 1
                        add(archive, f"assets/{path.rsplit('/', 1)[1].lower()}", data)
    signed = sum(d[:4] == b"YTGR" for d in pages.values())
    print(f"{len(pages)} pages ({signed} signed), {kept} of {len(paths)} assets, "
          f"{args.output.stat().st_size} bytes")
    print("not served:", ", ".join(sorted(gone - {"dashhome.xml", "dashhome-offline.xml"})))
    print(f"assets over the size limit: {len(big)}, not served: {missing}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
