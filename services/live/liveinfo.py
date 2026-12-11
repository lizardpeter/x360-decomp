"""The Live configuration service the console reaches through the gateway (XON over HTTP).

XAM's XOnline requests are HTTP/1.0 POSTs with a "Content-Type: xon/<service>" body marshalled
by the schema in XAM (XOnlineGetSchema; little-endian, values in schema order). Read from the
original 2015 XAM:

  POST /liveinfo/GetLiveConfig.ashx (_XLiveHiveGetConfig, schema ordinal 0x1300)
    request   u16 length (including the terminating NUL) and the platform name ("xenon")
    response  u32 total length of the blocks, u16 block count (1 to 10), then each block as
              u16 length and that many bytes

A response with an HTTP status below 400 is unmarshalled; at 400 and above XAM reads the X-Err
header instead. CLiveHiveTable::ContinueDownload joins the blocks (at most 0x7530 bytes, NUL
after them) and reads them as "name=value;" pairs, '^' escaping the next character. The values
are the console's Live Hive (XamGetLiveHiveValue).
"""
from __future__ import annotations

import logging
import struct

LOG = logging.getLogger("live.liveinfo")

GET_LIVE_CONFIG = b"/liveinfo/GetLiveConfig.ashx"
MAX_HIVE = 0x7530
MAX_BLOCK = 0xFFFF


class XonError(Exception):
    pass


def escape(text: str) -> str:
    return "".join("^" + c if c in "=;^" else c for c in text)


def hive_text(values: dict[str, str]) -> bytes:
    return "".join(f"{escape(k)}={escape(v)};" for k, v in values.items()).encode("ascii")


def parse_platform(body: bytes) -> str:
    if len(body) < 2:
        raise XonError("GetLiveConfig request too short")
    length = struct.unpack_from("<H", body)[0]
    name = body[2:2 + length]
    if len(name) != length or not name.endswith(b"\0"):
        raise XonError("GetLiveConfig platform name is malformed")
    return name[:-1].decode("ascii")


def get_live_config_response(values: dict[str, str]) -> bytes:
    text = hive_text(values)
    if not 1 <= len(text) <= MAX_HIVE:
        raise XonError(f"Live Hive of {len(text)} bytes does not fit")
    blocks = [text[i:i + MAX_BLOCK] for i in range(0, len(text), MAX_BLOCK)]
    body = struct.pack("<IH", len(text), len(blocks))
    for block in blocks:
        body += struct.pack("<H", len(block)) + block
    return body


def http_response(status: str, body: bytes, service: int = 19) -> bytes:
    return (f"HTTP/1.0 {status}\r\nContent-Type: xon/{service}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body
