import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import dump_system_audio as A  # noqa: E402


def riff(tag, payload=b"\0" * 2048):
    fmt = struct.pack("<HHIIHH", tag, 2, 48000, 0, 2048, 16)
    body = b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(payload)) + payload
    return b"RIFF" + struct.pack("<I", len(body)) + body


class RiffTests(unittest.TestCase):
    def test_finds_wave_and_tag(self):
        data = b"junk" + riff(0x165) + b"tail"
        got = A.riff_wave(data, 4)
        self.assertEqual(got[1], 0x165)
        self.assertEqual(len(got[0]), len(riff(0x165)))

    def test_rejects_truncated_and_non_wave(self):
        r = riff(0x165)
        self.assertIsNone(A.riff_wave(r[:-10], 0))
        self.assertIsNone(A.riff_wave(b"RIFF" + r[4:8] + b"AVI " + r[12:], 0))


class StfsTests(unittest.TestCase):
    def stfs(self, separation):
        s = A.Stfs.__new__(A.Stfs)
        s.sex = (~separation) & 1
        s.first = 0xB000
        s.step = (0xAB, 0x718F) if s.sex == 0 else (0xAC, 0x723A)
        return s

    def test_read_only_layout(self):
        s = self.stfs(1)
        # [L0][blocks 0..169][L1][L0][blocks 170..]
        self.assertEqual(s.block_offset(0), 0xB000 + 0x1000)
        self.assertEqual(s.block_offset(0xA9), 0xB000 + 0xAA * 0x1000)
        self.assertEqual(s.block_offset(0xAA), 0xB000 + 0xAD * 0x1000)
        self.assertEqual(s.hash_entry(0), 0xB000)
        self.assertEqual(s.hash_entry(0xAB), 0xB000 + 0xAC * 0x1000 + 0x18)


class WaveBankTests(unittest.TestCase):
    def bank(self, fmt, samples, payload):
        count = 1
        bank = struct.pack(">II", 0x80000, count) + b"UI_sounds".ljust(64, b"\0") + struct.pack(">IIII", 24, 0, 2048, 0) + b"\0" * 8
        meta = struct.pack(">IIIIII", samples << 4, fmt, 0, len(payload), 0, 0)
        seek = struct.pack(">I", 0) + struct.pack(">II", 1, samples)
        head = 12 + 40
        segs, cursor, blobs = [], head, []
        for blob in (bank, meta, seek, b""):
            segs.append((cursor if blob else 0, len(blob))); blobs.append(blob); cursor += len(blob)
        cursor = (cursor + 2047) // 2048 * 2048
        segs.append((cursor, len(payload)))
        data = b"DNBW" + struct.pack(">II", 43, 42) + b"".join(struct.pack(">II", *s) for s in segs) + b"".join(blobs)
        return data.ljust(cursor, b"\0") + payload

    def test_mini_format_and_xma2_header(self):
        # tag 1 (XMA), 1 channel, 44136 Hz, align 2, 16-bit: the dashboard bank's first entry.
        fmt = 0x81158D05
        data = self.bank(fmt, 32768, b"\x11" * 6144)
        name, entries = A.xwb_entries(data, 0)
        e = entries[0]
        self.assertEqual(name, "UI_sounds")
        self.assertEqual((e["tag"], e["channels"], e["rate"], e["block_align"], e["bits"]), (1, 1, 44136, 2, 1))
        self.assertEqual(e["samples"], 32768)
        self.assertEqual(e["seek"], [32768])
        r = A.xma2_riff(e)
        got, tag = A.riff_wave(r, 0)
        self.assertEqual(tag, 0x166)
        self.assertTrue(got.endswith(b"\x11" * 6144))
        ch, rate, cb = struct.unpack("<HI", r[22:28])[0], struct.unpack("<I", r[24:28])[0], struct.unpack("<H", r[36:38])[0]
        self.assertEqual((ch, rate, cb), (1, 44136, 34))
        samples_encoded = struct.unpack("<I", r[44:48])[0]
        self.assertEqual(samples_encoded, 32768)

    def test_non_xma_entry_fails(self):
        data = self.bank(0x81158D06, 32768, b"\x11" * 2048)
        with self.assertRaises(ValueError):
            A.xma2_riff(A.xwb_entries(data, 0)[1][0])


if __name__ == "__main__":
    unittest.main()
