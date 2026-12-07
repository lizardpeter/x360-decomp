import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from filter_zero_aot_mappings import filter_text  # noqa: E402
from stage_metro_xam_aot import BINDINGS  # noqa: E402
from metro_bindings import (  # noqa: E402
    VALUE_SLOTS, VARIABLE_ORDINAL, VARIABLE_SLOT, VARIABLE_THUNK_SLOT, VARIABLE_TARGET,
    rows, verify_slots, verify_skin_inventory, verify_variable_catalog, verify_import_records,
    header, inventory, original_inventory, hud_inventory,
)
from verify_sdk_fork import routed  # noqa: E402


class MetroBindings(unittest.TestCase):
    def setUp(self):
        self.im=rows(ROOT/"analysis/dash_17559/imports.tsv")
        self.ex=rows(ROOT/"analysis/xam_17559/exports.tsv")
        self.dash,self.xam=(json.loads((ROOT/"analysis"/m/"decoded.json").read_text())
                           for m in ("dash_17559","xam_17559"))
    def test_zero_address_mapping_is_removed_but_null_sentinel_is_preserved(self):
        source = '''const PPCFuncMapping kPPCFuncMappings[] = {\n  { 0x0, &sub_00000000 },\n  { 0x92196610, &xstart },\n  { 0, nullptr }\n};\n'''
        updated, removed, retained = filter_text(source, (0x92196610,))
        self.assertEqual(removed, ["&sub_00000000"])
        self.assertEqual(retained, 1)
        self.assertNotIn("&sub_00000000", updated)
        self.assertIn("{ 0, nullptr }", updated)
        again, removed_again, retained_again = filter_text(updated, (0x92196610,))
        self.assertEqual(again, updated)
        self.assertEqual(removed_again, [])
        self.assertEqual(retained_again, 1)

    def test_zero_address_filter_rejects_missing_required_entrypoint(self):
        source = '''const PPCFuncMapping kPPCFuncMappings[] = {\n  { 0x1000, &sub_1000 },\n  { 0, nullptr }\n};\n'''
        with self.assertRaises(ValueError):
            filter_text(source, (0x92196610,))
    def test_original_dashboard_slots_match_exact_xam_ordinals(self):
        imports = rows(ROOT / "analysis/dash_17559/imports.tsv")
        exports = rows(ROOT / "analysis/xam_17559/exports.tsv")
        verify_slots(imports, exports)
        self.assertEqual(set(BINDINGS), set(VALUE_SLOTS))
        self.assertEqual(len(VALUE_SLOTS), 5)

    def test_rejects_wrong_value_slot(self):
        imports = rows(ROOT / "analysis/dash_17559/imports.tsv")
        exports = rows(ROOT / "analysis/xam_17559/exports.tsv")
        changed = copy.deepcopy(imports)
        target = next(
            item for item in changed
            if item["library"] == "xam.xex"
            and int(item["ordinal"], 16) == next(iter(VALUE_SLOTS))
        )
        target["value_slots"] = "92000000"
        with self.assertRaises(ValueError):
            verify_slots(changed, exports)

    def test_hud_skin_inventory(self):
        verify_skin_inventory()

    def test_g_xui_automation_data_binding_is_exact(self):
        imports = rows(ROOT / "analysis/dash_17559/imports.tsv")
        exports = rows(ROOT / "analysis/xam_17559/exports.tsv")
        verify_slots(imports, exports)
        item = next(r for r in imports if r["library"] == "xam.xex" and
                    int(r["ordinal"], 16) == VARIABLE_ORDINAL)
        self.assertEqual(item["value_slots"], f"{VARIABLE_SLOT:08X}")
        self.assertEqual(item["thunk_slots"], f"{VARIABLE_THUNK_SLOT:08X}")
        item = next(r for r in exports if int(r["ordinal"], 16) == VARIABLE_ORDINAL)
        self.assertEqual(int(item["address"], 16), VARIABLE_TARGET)


    def test_variable_catalog(self):
        verify_variable_catalog("REX_EXPORT(xam, 0x000003DB, g_XuiAutomation, kVariable)")
        with self.assertRaises(ValueError):
            verify_variable_catalog("REX_EXPORT(xam, 0x000003DB, g_XuiAutomation, kFunction)")

    def test_original_import_records(self):
        verify_import_records()

    def test_complete_set(self):
        bindings = original_inventory()
        self.assertEqual(len(bindings), 522)
        self.assertEqual(sum(x["data"] for x in bindings), 1)
        self.assertEqual(len({x["slot"] for x in bindings}), 522)
        self.assertEqual(len({x["thunk"] for x in bindings}), 522)
        self.assertIn("array<Binding, 521>", header(bindings))

    def test_hud_route_census(self):
        hud = hud_inventory()
        self.assertEqual(len(hud), 233)
        self.assertTrue(all(not r["data"] for r in hud))

    def test_metadata_fail_closed(self):
        for im,ex,dash,xam in [
            (self.im[:-1],[],self.dash,self.xam),
            (self.im+self.im,self.ex,self.dash,self.xam),
            (self.im,self.ex,self.dash,{**self.xam,"source_sha256":"0"*64}),
        ]:
            with self.assertRaises(ValueError):inventory(im,ex,dash,xam)
        with self.assertRaises(ValueError):
            inventory(self.im,self.ex,self.dash,self.xam,{0x03DB:("bad","kFunction")})
        bad=copy.deepcopy(self.im)
        item=next(x for x in bad if x["library"]=="xam.xex")
        item["thunk_slots"]=item["value_slots"]
        with self.assertRaises(ValueError):inventory(bad,self.ex,self.dash,self.xam)

    def test_fork_routing_table_parser(self):
        source = ('binary.GetBaseAddress() == 0x92000000 && lib_name == "xam" && [&]() {\n'
                  "            case 0x0001: return sym.address == 0x92001000;\n"
                  "            default: return false;\n"
                  "            case 0x0002: return sym.address == 0x92002000;\n")
        self.assertEqual(routed(source, 0x92000000), {(1, 0x92001000)})
        with self.assertRaises(ValueError):
            routed(source, 0x913E0000)


if __name__ == "__main__":
    unittest.main()
