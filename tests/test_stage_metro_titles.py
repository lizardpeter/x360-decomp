import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import stage_metro_titles as titles  # noqa: E402
import stage_system_ext_modules as sem  # noqa: E402


class TitlesTest(unittest.TestCase):
    def test_every_title_has_its_own_project_library_and_host_entry(self):
        header, cmake = titles.header(), titles.cmake(sem.TITLES)
        for name in sem.TITLES:
            project = tomllib.loads(titles.manifest(name))
            self.assertNotIn("modules", project)
            self.assertEqual(project["entrypoint"]["file_path"], f"inputs/{name}.xex")
            self.assertIn(f"add_library({titles.title_library(name)} SHARED", cmake)
            self.assertIn(f'{{"{name}.xex", ', header)
            self.assertIn(f"0x{titles.TITLE_IDS[name]:08X}u", header)
            self.assertIn(f'"title_{name.lower()}_init.h"', titles.image_source(name))
            # Never one of the dashboard's own modules: both live at the same address.
            self.assertNotIn(name, sem.modules())

    def test_a_title_reaches_the_original_xam_and_names_its_kernel_variables(self):
        for name, spec in sem.TITLES.items():
            self.assertEqual(len(sem.xam_bindings(name)), spec[6]["xam.xex"])
            base, size = spec[2], spec[3]
            values = titles.variables(name)
            self.assertTrue(values)
            self.assertTrue(all(base <= slot < base + size for _, slot in values))
            self.assertIn(name, sem.codegen_partition_guard()[1])


if __name__ == "__main__":
    unittest.main()
