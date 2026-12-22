#!/usr/bin/env python3
"""The system online extensions this project runs, from one pinned archive.

The system online manifest names 33 of them (the hub's Lua runtime, the Guide's Friends, Messages
and Beacons pages, the family and privacy settings, the store's pages ...) by name, version and
SHA-1. download.xbox.com still served all 33 in December 2026; the archive (target.toml
system_online_modules) holds them as <SHA-1>/<name>, each checked against the manifest's hash.

RECOMPILED are the ones a member reaches on this service. The rest stay in the archive, unserved:
the payment and purchase pages, account sign-up titles and Kinect community pages have no service
behind them, and a module that is not recompiled cannot be loaded.
"""
import functools
import hashlib
import io
import re
import tarfile

from prepare_recompilation import original

SOURCE = "system_online_modules"
RECOMPILED = ("luaext.xex", "Dash.Search.lex", "Dash.Social.lex", "Dash.MP.ContentExplorer.lex",
              "Dash.MP.Core.xex", "Dash.OnlineCommon.lex", "Dash.MP.AccountMgmt.lex",
              "Dash.MP.Purchase.lex", "Dash.FamilyCenter.xex", "Dash.PrivacyUI.xex",
              "Dash.LF.GamerTagChange.lex", "Guide.ChatAndMessenger.xex", "Guide.Friends.xex",
              "Guide.Beacons.xex", "Guide.Voicemail.xex", "Guide.PlayerFeedback.xex",
              "Guide.SocialPost.xex", "Guide.NetworkStorage.xex", "Guide.MP.Download.xex")


@functools.cache
def modules() -> dict[str, tuple[str, bytes]]:
    """name -> (SHA-1, bytes) of every module in the archive."""
    modules = {}
    with tarfile.open(fileobj=io.BytesIO(original(SOURCE))) as tar:
        for member in tar.getmembers():
            digest, _, name = member.name.partition("/")
            data = tar.extractfile(member).read()
            if hashlib.sha1(data).hexdigest().upper() != digest:
                raise ValueError(f"{name} does not have the SHA-1 it is filed under")
            modules[name] = (digest, data)
    return modules


def manifest_hashes(manifest: bytes) -> dict[str, str]:
    """name -> SHA-1 as the manifest pairs them: 0x60-byte records from 0x1A0 in the order of its
    name table."""
    names = []
    for match in re.finditer(rb"\0([\x05-\x40])([A-Za-z0-9._]+\.(?:xex|lex))\0", manifest):
        name = match[2].decode()
        if match[1][0] == len(name) + 1 and name not in names:
            names.append(name)
    return {name: manifest[0x1A0 + 0x60 * i:][:20].hex().upper() for i, name in enumerate(names)}
