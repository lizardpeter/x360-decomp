import io
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import stage_system_ext_partition as sep  # noqa: E402


def archive(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    catalog = [{"path": n, "bytes": len(d), "crc32": f"{zlib.crc32(d):08X}"}
               for n, d in files.items()]
    return buffer.getvalue(), catalog


def manifest(items=(("dash.xex", 0x20449700, 3, 0, 0),), version=0x20449700):
    """A signed-manifest layout (signature not checked here) with an item table: name, build,
    kind, content type and title ID per item."""
    body = bytearray(0x30 + 0x60 * len(items))
    body[:4] = b"xsym"
    body[0x14:0x18] = version.to_bytes(4, "big")
    struct.pack_into(">I", body, 0x2C, len(items))
    for index, (name, build, kind, content_type, title) in enumerate(items):
        item = 0x30 + index * 0x60
        name_at = len(body)
        body += struct.pack(">H", len(name) + 1) + name.encode() + b"\0"
        build_at = len(body)
        body += struct.pack(">I", build)
        struct.pack_into(">I", body, item, name_at)
        struct.pack_into(">I", body, item + 0xC, build_at)
        struct.pack_into(">I", body, item + 0x18, kind)
        struct.pack_into(">II", body, item + 0x4C, content_type, title)
    return b"XMNP" + bytes(0x134) + bytes(body)


class StageTest(unittest.TestCase):
    def test_each_item_goes_where_the_manifest_places_it(self):
        items = (("dash.xex", 0x20449700, 3, 0, 0), ("PlayReady.xex", 0x2506FD00, 3, 0, 0),
                 ("FFFE07DF00000001", 0x20449700, 2, 0x8000, 0xFFFE07DF),
                 ("flash", 0x20449700, 2, 0, 0))
        data, catalog = archive({"$SystemUpdate/system.manifest": manifest(items),
                                 "$SystemUpdate/dash.xex": b"XEX2",
                                 "$SystemUpdate/PlayReady.xex": b"XEX2",
                                 "$SystemUpdate/FFFE07DF00000001": b"LIVE",
                                 "$SystemUpdate/su20076000_00000000": b"flash"})
        with tempfile.TemporaryDirectory() as out:
            result = sep.stage(data, catalog, Path(out))
            self.assertEqual(sorted(str(p.relative_to(out)) for p in Path(out).rglob("*")
                                    if p.is_file()),
                             ["20449700/dash.xex", "2506fd00/PlayReady.xex",
                              "Content/0000000000000000/FFFE07DF/00008000/FFFE07DF00000001",
                              "system.manifest"])
        self.assertEqual((result["file_count"], result["system_version"]), (4, "20449700"))

    def test_a_file_the_manifest_does_not_name_is_refused(self):
        data, catalog = archive({"$SystemUpdate/system.manifest": manifest(),
                                 "$SystemUpdate/extra.xex": b"XEX2"})
        with tempfile.TemporaryDirectory() as out, self.assertRaises(ValueError):
            sep.stage(data, catalog, Path(out))

    def test_a_file_unlike_the_catalog_is_refused(self):
        data, catalog = archive({"$SystemUpdate/system.manifest": manifest()})
        catalog[0]["crc32"] = "00000000"
        with tempfile.TemporaryDirectory() as out, self.assertRaises(ValueError):
            sep.stage(data, catalog, Path(out))

    def test_an_update_without_a_manifest_is_refused(self):
        data, catalog = archive({"$SystemUpdate/dash.xex": b"XEX2"})
        with tempfile.TemporaryDirectory() as out, self.assertRaises(ValueError):
            sep.stage(data, catalog, Path(out))


if __name__ == "__main__":
    unittest.main()
