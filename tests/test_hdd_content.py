import hashlib
import io
import struct
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import stage_hdd_content as hdd  # noqa: E402


def package(title=0xFFFE07D1, kind=0x20000, magic=b"PIRS", digest=True):
    data = bytearray(0xC000)
    data[:4] = magic
    struct.pack_into(">I", data, 0x340, 0xAD0E)
    struct.pack_into(">I", data, 0x344, kind)
    struct.pack_into(">I", data, 0x360, title)
    if digest:
        data[0x32C:0x340] = hashlib.sha1(bytes(data[0x344:0xB000])).digest()
    return bytes(data)


def archive(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return zipfile.ZipFile(io.BytesIO(buffer.getvalue()))


class HddContentTest(unittest.TestCase):
    def test_takes_only_dashboard_gamer_pictures(self):
        found = hdd.pictures(archive({
            "pics/Halo/FFFE07D11020.GamerPicture": package(),
            "pics/Halo/64_FFFE07D10002102000011020.PNG": b"png",
            "pics/Hexic HD/584107d1": package(title=0x584107D1)}))
        self.assertEqual(list(found), ["FFFE07D11020.GamerPicture"])

    def test_rejects_altered_or_foreign_packages(self):
        for bad in (package(digest=False), package(kind=0x30000), package(title=0x584107D1),
                    package(magic=b"CON ")):
            with self.assertRaises(ValueError):
                hdd.pictures(archive({"FFFE07D11000.GamerPicture": bad}))

    def test_source_is_pinned(self):
        item = next(s for s in hdd.config()["source"] if s["id"] == "hdd_gamer_pictures")
        self.assertEqual(item["bytes"], 1002451)
        self.assertTrue(item["key"].startswith("x360/Xbox360-Metro-V2-17559/hdd/"))


if __name__ == "__main__":
    unittest.main()
