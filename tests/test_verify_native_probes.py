import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import verify_native_probes as probes


class NativeProbesTest(unittest.TestCase):
    def folder(self, root: Path, compiled: bool) -> Path:
        for generated, name, text in probes.MODULES:
            (root / generated).mkdir(exist_ok=True)
            with (root / generated / "funcs.0.cpp").open("ab") as source:
                source.write(b'fprintf(stderr,"' + text + b'")\n')
            (root / "native").mkdir(exist_ok=True)
            suffix = ".exe" if name == "dash_17559" else ".dll"
            with (root / "native" / (name + suffix)).open("ab") as binary:
                binary.write(b"MZ" + (text if compiled else b""))
        return root

    def test_probes_in_the_binaries_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            rows = probes.check(self.folder(Path(folder), True))
        self.assertTrue(all(r["sources"] and r["compiled"] for r in rows))

    def test_sources_generated_again_are_found(self):
        with tempfile.TemporaryDirectory() as folder:
            rows = probes.check(self.folder(Path(folder), False))
        self.assertFalse(any(r["compiled"] for r in rows))


if __name__ == "__main__":
    unittest.main()
