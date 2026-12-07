import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from sdk_pin import REPOSITORY, REVISION  # noqa: E402


class SdkPin(unittest.TestCase):
    def test_every_workflow_uses_the_pinned_fork(self):
        checkouts = 0
        for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
            text = path.read_text()
            self.assertNotIn("repository: rexglue/rexglue-sdk", text, path.name)
            for repository, ref in re.findall(r"repository: (\S+)\n\s+ref: (\S+)", text):
                if repository == REPOSITORY:
                    checkouts += 1
                    self.assertEqual(ref, REVISION, path.name)
            for key in re.findall(r"key: rexglue-\S+", text):
                self.assertIn(REVISION[:12], key, path.name)
        self.assertGreater(checkouts, 10)

    def test_no_sdk_source_patching_remains(self):
        self.assertEqual(sorted(p.name for p in (ROOT / "tools").glob("patch_*.py")), [])
        self.assertFalse((ROOT / "tests/sdk").exists())


if __name__ == "__main__":
    unittest.main()
