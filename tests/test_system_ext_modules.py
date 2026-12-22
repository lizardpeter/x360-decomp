import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import stage_system_ext_modules as sem  # noqa: E402


def manifest(projects):
    text = '[project]\nname = "dash_17559"\n\n[entrypoint]\nfile_path = "inputs/dash.xex"\n'
    for name in projects:
        text += (f'\n[[modules]]\nproject_name = "{name}"\nfile_path = "inputs/{name}.xex"\n'
                 f'guest_path = "{name}.xex"\nout_directory_path = "generated_{name}"\nis_dll = true\n')
    return text


class SystemExtModulesTest(unittest.TestCase):
    def test_modules_follow_the_profile_modules(self):
        result = tomllib.loads(sem.integrated_manifest(manifest(sem.PREVIOUS)))
        added = result["modules"][len(sem.PREVIOUS):]
        self.assertEqual([m["guest_path"] for m in added],
                         [f"sep/20449700/{name}.xex" for name in sem.SPECS] +
                     [f"{name}.xex" for name in sem.FLASH] +
                     [f"sap/online/20446700/{name.lower()}" for name in sem.ONLINE])
        self.assertIn("sep/20449700/Xam.Community.xex", [m["guest_path"] for m in added])
        self.assertTrue(all(m["is_dll"] for m in added))
        self.assertEqual(len({m["out_directory_path"] for m in result["modules"]}),
                         len(result["modules"]))

    def test_unexpected_module_graph_is_refused(self):
        with self.assertRaises(ValueError):
            sem.integrated_manifest(manifest(sem.PREVIOUS[:3]))


if __name__ == "__main__":
    unittest.main()
