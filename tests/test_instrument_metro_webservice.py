import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import instrument_metro_webservice as web  # noqa: E402

SOURCE = """\t// METRO_GUEST_PC 816C0140
\t// mflr r12
\tctx.r12.u64 = ctx.lr;
\t// METRO_GUEST_PC 816C0144
\t// bl 0x8172d3c4
\tcall();
\t// METRO_GUEST_PC 816C0148
\t// bl 0x81739668
\tcall();
\t// METRO_GUEST_PC 816C014C
\t// cmpwi r3,0
\tcompare();
"""


class WebServiceTraceTest(unittest.TestCase):
    def test_entries_and_call_results_are_logged_and_the_original_code_is_kept(self):
        text, hits = web.insert(SOURCE)
        self.assertEqual(sorted(hits), [0x816C0140, 0x816C014C])
        self.assertIn("METRO_WEB enter 816C0140", text)
        self.assertIn("METRO_WEB after 816C0148 81739668", text)
        self.assertNotIn("8172D3C4", text)
        kept = iter(text.splitlines())
        self.assertTrue(all(line in kept for line in SOURCE.splitlines()))
        with self.assertRaises(ValueError):
            web.insert(text)

    def test_other_code_is_left_alone(self):
        other = SOURCE.replace("816C01", "816D01")
        self.assertEqual(web.insert(other)[0], other)


if __name__ == "__main__":
    unittest.main()
