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


class StageTest(unittest.TestCase):
    def test_partition_holds_the_loose_files_but_not_the_flash_update(self):
        data, catalog = archive({"$SystemUpdate/system.manifest": b"XMNP",
                                 "$SystemUpdate/dash.xex": b"XEX2",
                                 "$SystemUpdate/su20076000_00000000": b"flash"})
        with tempfile.TemporaryDirectory() as out:
            result = sep.stage(data, catalog, Path(out))
            self.assertEqual(sorted(p.name for p in Path(out).iterdir()),
                             ["dash.xex", "system.manifest"])
        self.assertEqual(result["file_count"], 2)

    def test_a_file_unlike_the_catalog_is_refused(self):
        data, catalog = archive({"$SystemUpdate/system.manifest": b"XMNP"})
        catalog[0]["crc32"] = "00000000"
        with tempfile.TemporaryDirectory() as out, self.assertRaises(ValueError):
            sep.stage(data, catalog, Path(out))

    def test_an_update_without_a_manifest_is_refused(self):
        data, catalog = archive({"$SystemUpdate/dash.xex": b"XEX2"})
        with tempfile.TemporaryDirectory() as out, self.assertRaises(ValueError):
            sep.stage(data, catalog, Path(out))


if __name__ == "__main__":
    unittest.main()
