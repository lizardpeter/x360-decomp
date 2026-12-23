import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import instrument_metro_lua as lua  # noqa: E402

SOURCE = """#include "pch.h"
\t// METRO_GUEST_PC 928E2C80
\t// mflr r12
\t// METRO_GUEST_PC 928C9F60
\t// li r3,0
"""

PROGRAM = """
int main() {
  static std::uint8_t memory[0x1000];
  auto put = [](std::uint32_t at, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) memory[at + i] = std::uint8_t(v >> (24 - 8 * i));
  };
  put(0x108, 0x220); put(0x10C, 0x200);            // top, base
  put(0x200, 0x300); put(0x208, 4);                // a string
  put(0x210, 0x40180000); put(0x218, 3);           // the number 6
  put(0x30C, 5); std::memcpy(memory + 0x310, "pages", 5);
  metro_lua_trace(memory, 0x100, false);
  put(0x108, 0x210);
  metro_lua_trace(memory, 0x100, true);
}
"""


class LuaTraceTest(unittest.TestCase):
    def test_both_functions_are_probed_and_the_original_code_is_kept(self):
        text, hits = lua.insert(SOURCE)
        self.assertEqual(hits, {lua.ERROR, lua.PRINT})
        self.assertTrue(text.startswith('#include "pch.h"\n'))
        self.assertIn("metro_lua_trace(base, ctx.r3.u32, true);", text)
        self.assertIn("metro_lua_trace(base, ctx.r3.u32, false);", text)
        kept = iter(text.splitlines())
        self.assertTrue(all(line in kept for line in SOURCE.splitlines()))
        self.assertEqual(lua.insert("// METRO_GUEST_PC 92000000\n")[1], set())

    @unittest.skipUnless(shutil.which("c++"), "needs a C++ compiler")
    def test_the_probe_reads_strings_and_numbers(self):
        with tempfile.TemporaryDirectory() as folder:
            source, program = Path(folder, "t.cpp"), Path(folder, "t")
            source.write_text(lua.HELPER + PROGRAM)
            subprocess.run(["c++", "-std=c++17", str(source), "-o", str(program)], check=True)
            out = subprocess.run([str(program)], env={"X360_METRO_LUA_TRACE": "1"}, check=True,
                                 capture_output=True, text=True).stderr
        self.assertEqual(out, "METRO_LUA print pages 6.000000 \nMETRO_LUA error pages \n")


if __name__ == "__main__":
    unittest.main()
