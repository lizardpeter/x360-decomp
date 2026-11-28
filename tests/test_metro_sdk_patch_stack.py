import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from check_metro_sdk_patch_stack import commands,WORKFLOWS

class PatchStackTests(unittest.TestCase):
    def test_production_stacks_agree(self):
        linux=commands((WORKFLOWS/"aot-fixed-imports.yml").read_text())
        self.assertEqual(linux,commands((WORKFLOWS/"metro-windows-native.yml").read_text()))
        self.assertEqual([c for c in linux if c[1]!="tools/patch_metro_stfs_mount.py"],
                         commands((WORKFLOWS/"metro-bootanim-native.yml").read_text()))
        self.assertIn("tools/patch_metro_gpu_ring.py",[c[1] for c in linux])

    def test_unknown_shell_command_refused(self):
        source=(WORKFLOWS/"aot-fixed-imports.yml").read_text()
        source=source.replace("python tools/patch_rexglue_imports.py build/sdk-source",
                              "python tools/patch_rexglue_imports.py build/sdk-source && false")
        with self.assertRaises(ValueError):commands(source)

    def test_missing_step_refused(self):
        with self.assertRaises(ValueError):commands("jobs: {}")

if __name__=="__main__":
    unittest.main()
