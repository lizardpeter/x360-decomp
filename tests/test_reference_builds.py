import csv
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from reference_builds import Image, match, TARGETS, OUT  # noqa: E402

BASE = 0x82000000
NOP = 0x60000000
BLR = 0x4E800020


def bl(src, dst):
    return 0x48000001 | ((dst - src) & 0x03FFFFFC)


def lis(rd, value):
    return (15 << 26) | (rd << 21) | (value & 0xFFFF)


def addi(rd, ra, value):
    return (14 << 26) | (rd << 21) | (ra << 16) | (value & 0xFFFF)


def build(functions, base=BASE):
    """functions: list of (va, [words]) -> Image."""
    end = max(va + 4 * len(w) for va, w in functions)
    image = bytearray(end - base)
    for va, words in functions:
        struct.pack_into(f">{len(words)}I", image, va - base, *words)
    return Image(bytes(image), base, [(va, 4 * len(w)) for va, w in functions])


class ReferenceBuilds(unittest.TestCase):
    def test_mask_ignores_addresses_and_branch_targets(self):
        a = build([(BASE, [lis(11, 0x8200), addi(3, 11, 0x1234), bl(BASE + 8, BASE + 0x100), BLR]),
                   (BASE + 0x100, [BLR])])
        b = build([(BASE, [lis(11, 0x9000), addi(3, 11, 0x0010), bl(BASE + 8, BASE + 0x200), BLR]),
                   (BASE + 0x200, [BLR])])
        self.assertEqual(a.masked_hash(BASE, 16), b.masked_hash(BASE, 16))
        # A different register or opcode is a different function.
        c = build([(BASE, [lis(11, 0x8200), addi(4, 11, 0x1234), bl(BASE + 8, BASE + 0x100), BLR]),
                   (BASE + 0x100, [BLR])])
        self.assertNotEqual(a.masked_hash(BASE, 16), c.masked_hash(BASE, 16))

    def test_plain_immediates_are_compared(self):
        a = build([(BASE, [addi(3, 0, 5), BLR])])
        b = build([(BASE, [addi(3, 0, 6), BLR])])
        self.assertNotEqual(a.masked_hash(BASE, 8), b.masked_hash(BASE, 8))

    def test_calls_are_direct_bl_to_function_starts(self):
        img = build([(BASE, [bl(BASE, BASE + 0x20), NOP, bl(BASE + 8, BASE + 0x24), BLR]),
                     (BASE + 0x20, [BLR])])
        self.assertEqual(img.calls(BASE, 16), [BASE + 0x20])  # BASE+0x24 is not a function start

    def test_callees_propagate_from_an_exact_pair(self):
        # The callers are unique; the two callees are identical to each other (ambiguous by code),
        # so only call order can name them.
        def module(base, unique_tag):
            caller = base
            c1, c2 = base + 0x40, base + 0x80
            return build([(caller, [addi(3, 0, unique_tag), bl(caller + 4, c1), bl(caller + 8, c2), BLR]),
                          (c1, [addi(3, 0, 1), BLR]), (c2, [addi(3, 0, 1), BLR])], base)
        retail, reference = module(BASE, 77), module(0x83000000, 77)
        pairs = match(retail, reference)
        self.assertEqual(pairs[BASE], (0x83000000, "exact"))
        self.assertEqual(pairs[BASE + 0x40], (0x83000040, "callee"))
        self.assertEqual(pairs[BASE + 0x80], (0x83000080, "callee"))

    def test_duplicates_are_never_matched_exactly(self):
        retail = build([(BASE, [addi(3, 0, 1), BLR]), (BASE + 0x40, [addi(3, 0, 1), BLR])])
        reference = build([(0x83000000, [addi(3, 0, 1), BLR])], 0x83000000)
        self.assertEqual(match(retail, reference), {})

    def test_committed_tables(self):
        validation = OUT / "validation.tsv"
        if not validation.exists():
            self.skipTest("reference tables not generated")
        with validation.open(newline="") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                self.assertGreaterEqual(float(row["precision"]), 0.999, row)
        for target in TARGETS:
            path = ROOT / "analysis" / target / "reference_names.tsv"
            with path.open(newline="") as f:
                rows = list(csv.DictReader(f, delimiter="\t"))
            self.assertTrue(rows)
            self.assertEqual(len({r["va"] for r in rows}), len(rows))
            self.assertTrue(all(r["name"] and r["method"] in ("exact", "callee") for r in rows))


if __name__ == "__main__":
    unittest.main()
