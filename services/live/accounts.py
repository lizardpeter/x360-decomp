#!/usr/bin/env python3
"""Xbox Live accounts kept by the project's own Live service.

An account is what Live would know about a member: the gamertag, the online XUID, the Kerberos
domain and realm, and the 16-byte key that both the console and the service use for the user's
Kerberos logon. `create` makes one and writes the console's copy of it as an XAMACCOUNTINFO
record (0x17C bytes, big-endian) for the hosted runtime to save into a profile
(X360_METRO_LIVE_ACCOUNT), as the original sign-up flow does with XamProfileSaveAccountInfo.

XAMACCOUNTINFO, as XamUserValidateAccountInfo (2015 reference 817A8A20) checks it:
  +0x00 flags: 0x20000000 Live enabled (0x40000000 recovering)
  +0x08 gamertag, 15 UTF-16 characters and a terminator
  +0x28 online XUID, 0x0009 in its top 16 bits
  +0x30 what Live last said of the member (USER_FLAGS)
  +0x34 service network ID ('PROD')
  +0x3C online domain, 20 bytes;  +0x50 Kerberos realm, 24 bytes
  +0x68 online key, 16 bytes, not all zero
  +0x78 Windows Live ID member name, 114 bytes;  +0xEA its password, 32 bytes
  +0x10A the owner's member name (a child account's parent), 114 bytes

Every Live account of this dashboard has a Windows Live ID. The project's test identity is
test@xboxlivetest.com with the password testing123 (TEST_MEMBER, TEST_PASSWORD; override with
--member and --password). Only the project's own Live service ever checks it. (Guide.TFA's
XamProfileLoadWindowsLiveCredentials does not read these fields: run 49059101469 still found
no stored credentials. Those are saved separately when a member signs in to Windows Live.)

Usage: accounts.py create GAMERTAG OUT.bin    accounts.py show GAMERTAG
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from pathlib import Path

STATE = Path(__file__).resolve().parent / "state"
ACCOUNT_INFO_SIZE = 0x17C
FLAG_LIVE_ENABLED = 0x20000000
# What Live says of a member, as XAM reads it (816DDFD8): the language in bits 25-29, the
# subscription tier in bits 20-23 (0 none, 3 Silver, 6 Gold) and the country in bits 8-15. The
# dashboard greys out Account and Privacy, and more, for a member of no tier
# (<condition>!EcoLiveTier(None)</condition>).
TIER_GOLD, COUNTRY_US, LANGUAGE_ENGLISH = 6, 0x67, 1
USER_FLAGS = LANGUAGE_ENGLISH << 25 | TIER_GOLD << 20 | COUNTRY_US << 8
ONLINE_XUID_BASE = 0x0009000000000000
DOMAIN = "xbox.com"
REALM = "XBOX.COM"
NETWORK_ID = 0x50524F44  # 'PROD'
TEST_MEMBER = "test@xboxlivetest.com"
TEST_PASSWORD = "testing123"
GAMERTAG = re.compile(r"[A-Za-z][A-Za-z0-9 ]{0,14}")


def accounts_path() -> Path:
    return STATE / "accounts.json"


def load() -> dict:
    path = accounts_path()
    return json.loads(path.read_text()) if path.exists() else {}


def save(accounts: dict) -> None:
    STATE.mkdir(exist_ok=True)
    accounts_path().write_text(json.dumps(accounts, indent=2))


def create(gamertag: str, member: str = TEST_MEMBER, password: str = TEST_PASSWORD) -> dict:
    if GAMERTAG.fullmatch(gamertag) is None or gamertag != gamertag.strip():
        raise ValueError("a gamertag is 1 to 15 letters, digits or spaces, starting with a letter")
    accounts = load()
    if any(a["gamertag"].lower() == gamertag.lower() for a in accounts.values()):
        raise ValueError(f"the gamertag {gamertag} is taken")
    xuid = ONLINE_XUID_BASE | (int.from_bytes(os.urandom(6), "big") & 0xFFFFFFFFFFFF)
    account = {"gamertag": gamertag, "xuid": f"{xuid:016X}", "domain": DOMAIN, "realm": REALM,
               "key": os.urandom(16).hex(), "passport": member,
               "passport_password": password}
    accounts[account["xuid"]] = account
    save(accounts)
    return account


def find(xuid: int) -> dict | None:
    return load().get(f"{xuid:016X}")


def account_info(account: dict) -> bytes:
    """The console's XAMACCOUNTINFO for the account."""
    record = bytearray(ACCOUNT_INFO_SIZE)
    struct.pack_into(">I", record, 0x00, FLAG_LIVE_ENABLED)
    record[0x08:0x08 + 2 * len(account["gamertag"])] = account["gamertag"].encode("utf-16-be")
    struct.pack_into(">Q", record, 0x28, int(account["xuid"], 16))
    struct.pack_into(">I", record, 0x30, USER_FLAGS)
    struct.pack_into(">I", record, 0x34, NETWORK_ID)
    record[0x3C:0x3C + len(account["domain"])] = account["domain"].encode("ascii")
    record[0x50:0x50 + len(account["realm"])] = account["realm"].encode("ascii")
    record[0x68:0x78] = bytes.fromhex(account["key"])
    member = account.get("passport", "").encode("ascii")
    password = account.get("passport_password", "").encode("ascii")
    if len(member) > 113 or len(password) > 31:
        raise ValueError("the Windows Live ID member name or password is too long")
    record[0x78:0x78 + len(member)] = member
    record[0xEA:0xEA + len(password)] = password
    return bytes(record)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    made = commands.add_parser("create", help="create an account and write the console's record")
    made.add_argument("gamertag")
    made.add_argument("out", type=Path)
    made.add_argument("--member", default=TEST_MEMBER, help="the Windows Live ID member name")
    made.add_argument("--password", default=TEST_PASSWORD, help="the Windows Live ID password")
    shown = commands.add_parser("show", help="print an account")
    shown.add_argument("gamertag")
    args = parser.parse_args()
    if args.command == "create":
        account = create(args.gamertag, args.member, args.password)
        args.out.write_bytes(account_info(account))
        print(f"created {account['gamertag']} online XUID {account['xuid']} "
              f"Windows Live ID {account['passport']}")
        return 0
    for account in load().values():
        if account["gamertag"].lower() == args.gamertag.lower():
            print(json.dumps({k: v for k, v in account.items()
                              if k not in ("key", "passport_password")}, indent=2))
            return 0
    print(f"no account {args.gamertag}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
