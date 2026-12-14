#!/usr/bin/env python3
"""Stage the genuine Live content the project's Live service serves (services/live --live-content).

From verified originals (target.toml):
  epix/current/...            epix_current: the home epix.xbox.com served in 2026 and its images
  epix/classic/...            epix_classic: the classic hub (bing, home, social, games,
                              movies & tv, apps, settings), its other Epix XML and its images
                              (konroi/XboxArchive, dashboard/)
  epix/2012/...               epix_2012: a 2012 hub (Elijiahwrapper/metro.early.io) and its assets
  epix/2013/...               epix_2013: the retail US hub of September 2013 and its assets
  epix/2011/...               epix_2011: a 2011 hub (the Xbox companion app's stub data) and its assets
Each layout archive holds dashhome.xml, assets/<asset id>.<ext> and files/<path>.
  system-online/<SHA-1>/<name>  the system online extensions the console downloads by hash
"""
from __future__ import annotations

import argparse
import io
import shutil
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare_recompilation import ROOT, config, original  # noqa: E402

LAYOUT_FILES: dict[str, tuple[str, str]] = {}
LAYOUT_ARCHIVES = {"epix_current": "current", "epix_classic": "classic", "epix_2012": "2012",
                   "epix_2013": "2013", "epix_2011": "2011"}
SYSTEM_ONLINE = ("system_online_luaext", "system_online_dash_search", "system_online_dash_social",
                 "system_online_dash_contentexplorer", "system_online_dash_mp_core")


def source(ident: str) -> dict:
    return next(s for s in config()["source"] if s["id"] == ident)


def stage(output: Path) -> list[str]:
    if output.exists():
        shutil.rmtree(output)
    staged = []
    for ident, (layout, name) in LAYOUT_FILES.items():
        target = output / "epix" / layout / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(original(ident))
        staged.append(f"epix/{layout}/{name}")
    for ident, layout in LAYOUT_ARCHIVES.items():
        folder = output / "epix" / layout
        with tarfile.open(fileobj=io.BytesIO(original(ident))) as archive:
            for member in archive.getmembers():
                parts = Path(member.name).parts
                if not member.isfile() or member.name.startswith("/") or ".." in parts:
                    raise ValueError(f"{ident}: unexpected member {member.name!r}")
                target = folder / member.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
                staged.append(f"epix/{layout}/{member.name}")
    for ident in SYSTEM_ONLINE:
        key = source(ident)["key"]
        sha1, name = key.split("/")[-2:]
        target = output / "system-online" / sha1 / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(original(ident))
        staged.append(f"system-online/{sha1}/{name}")
    return staged


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=ROOT / "build" / "live-content")
    args = parser.parse_args()
    if not args.output.resolve().is_relative_to(ROOT / "build"):
        parser.error("the output must be under build/")
    for line in stage(args.output):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
