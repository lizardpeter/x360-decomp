import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "services" / "live"))
import stage_system_aux_partition as sap  # noqa: E402
import server  # noqa: E402


def manifest(kind: bytes, revision: int) -> bytes:
    data = bytearray(0x138 + 0x40)
    data[:4] = b"XMNP"
    data[0x138:0x13C] = kind
    struct.pack_into(">Q", data, 0x138 + 0x18, revision)
    return bytes(data)


class SystemAuxPartitionTest(unittest.TestCase):
    def test_revision_of_an_online_manifest(self):
        self.assertEqual(sap.revision(manifest(b"xonm", 0x0D1C80138EC7534F)), 0x0D1C80138EC7534F)
        with self.assertRaises(ValueError):
            sap.revision(manifest(b"xsym", 1))

    def test_server_names_the_cached_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "system.online.manifest.0D1C80138EC7534F"
            path.write_bytes(manifest(b"xonm", 0x0D1C80138EC7534F))
            self.assertEqual(f"{server.online_manifest_revision(str(path)):016X}",
                             "0D1C80138EC7534F")


if __name__ == "__main__":
    unittest.main()


class UpdateDownloadTest(unittest.TestCase):
    def test_serves_only_known_files(self):
        server.UPDATE_FILES["/content/fffe07d1/manifests/0D1C80138EC7534F/system.online.manifest"] = b"som"
        answer = server.update_request(
            b"GET /content/fffe07d1/manifests/0D1C80138EC7534F/system.online.manifest HTTP/1.1\r\n"
            b"Host: download.xbox.com\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 200 OK"))
        self.assertTrue(answer.endswith(b"\r\n\r\nsom"))
        missing = server.update_request(b"GET /content/other HTTP/1.1\r\n\r\n")
        self.assertTrue(missing.startswith(b"HTTP/1.1 404"))
