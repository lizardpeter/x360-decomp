import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import instrument_metro_failures as failures  # noqa: E402
from test_instrument_metro_webservice import SOURCE  # noqa: E402


class FailureTraceTest(unittest.TestCase):
    def test_every_call_is_followed_by_a_check_and_the_original_code_is_kept(self):
        text, hits = failures.insert(SOURCE, "search")
        self.assertEqual(sorted(hits), [0x816C0148, 0x816C014C])
        self.assertIn('"search 816C0148 81739668"', text)
        kept = iter(text.splitlines())
        self.assertTrue(all(line in kept for line in SOURCE.splitlines()))
        with self.assertRaises(ValueError):
            failures.insert(text, "search")

    def test_a_missing_module_is_an_error(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(failures, "MODULES", ("one", "two")):
            root = Path(folder)
            (root / "generated_one_xex").mkdir()
            (root / "generated_one_xex/a.cpp").write_text(SOURCE)
            with self.assertRaisesRegex(ValueError, "two"):
                failures.instrument(root)


if __name__ == "__main__":
    unittest.main()
