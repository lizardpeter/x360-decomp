import io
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


def manifest(version=0x20449700):
    data = bytearray(0x150)
    data[:4] = b"XMNP"
    data[0x138:0x13C] = b"xsym"
    data[0x14C:0x150] = version.to_bytes(4, "big")
    return bytes(data)


class StageTest(unittest.TestCase):
    def test_partition_holds_the_manifest_and_a_version_folder_but_not_the_flash_update(self):
        data, catalog = archive({"$SystemUpdate/system.manifest": manifest(),
                                 "$SystemUpdate/dash.xex": b"XEX2",
                                 "$SystemUpdate/su20076000_00000000": b"flash"})
        with tempfile.TemporaryDirectory() as out:
            result = sep.stage(data, catalog, Path(out))
            self.assertEqual(sorted(str(p.relative_to(out)) for p in Path(out).rglob("*")
                                    if p.is_file()),
                             ["20449700/dash.xex", "system.manifest"])
        self.assertEqual((result["file_count"], result["system_version"]), (2, "20449700"))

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
