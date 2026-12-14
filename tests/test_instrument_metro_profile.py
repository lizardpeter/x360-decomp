import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from instrument_metro_profile import ENUMERATION_RESULTS, insert,points,EXPORTS,STORAGE_CALLS,verify_export_join,verify_storage_join

class ProfileTrace(unittest.TestCase):
    def test_original_entry_and_status_markers(self):
        p=points()["generated_xam"]
        self.assertEqual(len(EXPORTS),41)
        self.assertEqual(len(STORAGE_CALLS),24)
        source="// METRO_GUEST_PC 816DB860\nentry();\n// METRO_GUEST_PC 81680A74\ncall();\n// METRO_GUEST_PC 81680A78\nnext();\n"
        out,hits=insert(source,"generated_xam",p)
        self.assertEqual(sum(hits.values()),3)
        self.assertIn("api=XamProfileCreateEnumerator phase=entry",out)
        self.assertIn("api=StfsCreateDevice phase=return",out)
        self.assertIn("api=StfsCreateDevice phase=return count=%u result=0x%08X",out)
        self.assertIn("static_cast<unsigned>(ctx.r3.u32)",out)
        for token in ("ctx.r4","GetGuestMemory","base +"):
            self.assertNotIn(token,out)
        with self.assertRaises(ValueError):insert(out,"generated_xam",p)

    def test_enumeration_records_status_codes_only(self):
        source="".join(f"// METRO_GUEST_PC {pc:08X}\nnext();\n" for pc in ENUMERATION_RESULTS)
        out,hits=insert(source,"generated_xam",points()["generated_xam"])
        self.assertEqual(set(hits),set(ENUMERATION_RESULTS))
        for name,phase in ENUMERATION_RESULTS.values():
            self.assertIn(f"api={name} phase={phase} count=%u result=0x%08X",out)
        self.assertEqual(out.count("static_cast<unsigned>(ctx.r3.u32)"),len(hits))
        self.assertEqual(out.count("ctx.r29.u32==0xFEu && ctx.r28.u32==0x23001u"),2)
        self.assertNotIn("base +",out)

    def test_original_identity_and_call_join(self):
        verify_export_join(EXPORTS)
        with self.assertRaises(ValueError):verify_export_join({})
        sites={}
        for pc,n in STORAGE_CALLS.items():
            sites.setdefault(n,[]).append({"site":f"{pc:08X}","linked":True})
        verify_storage_join({"boundary_sites":sites})
        sites["StfsCreateDevice"].pop()
        with self.assertRaises(ValueError):verify_storage_join({"boundary_sites":sites})

    def test_instrument_covers_every_planned_point(self):
        import tempfile
        import instrument_metro_profile as m
        with tempfile.TemporaryDirectory() as d:
            d=Path(d)
            for module,plan in m.points().items():
                (d/module).mkdir()
                extra="DEFINE_REX_FUNC(sub_816DDB20)\n// METRO_GUEST_PC 816DDD20\n" if module=="generated_xam" else ""
                (d/module/"a.cpp").write_text(extra+"".join(f"\t// METRO_GUEST_PC {a:08X}\n\tx;\n" for a in plan))
            report=m.instrument(d)
        for module,plan in m.points().items():
            self.assertEqual(report[module]["covered"],len(plan))
        self.assertIn("CLargeButtonNavHelper::_ControlNavigateFilter",[x["api"] for x in report["generated_vk"]["points"]])


class UnsignedEpixOverride(unittest.TestCase):
    def test_opt_in_override_before_the_epix_reader_call(self):
        from instrument_metro_profile import insert_unsigned_epix
        source="\t// METRO_GUEST_PC 9231E864\n\tctx.r4.u64 = ctx.r31.u64;\n"
        out=insert_unsigned_epix(source)
        self.assertIn('std::getenv("X360_METRO_UNSIGNED_EPIX")',out)
        self.assertIn("void metro_allow_unsigned_epix(PPCContext& ctx)",out)
        self.assertLess(out.index("// METRO_GUEST_PC 9231E864"),out.index("metro_allow_unsigned_epix(ctx);"))
        self.assertLess(out.index("metro_allow_unsigned_epix(ctx);"),out.index("ctx.r4.u64 = ctx.r31.u64;"))
        with self.assertRaises(ValueError):
            insert_unsigned_epix(out)
        self.assertEqual(insert_unsigned_epix("// METRO_GUEST_PC 9231E868\n"),"// METRO_GUEST_PC 9231E868\n")

    def test_digest_hook_where_an_unsigned_download_is_accepted(self):
        from instrument_metro_profile import insert_unsigned_epix
        source="\t// METRO_GUEST_PC 9231CCBC\n\tctx.r3.s64 = 0;\n"
        out=insert_unsigned_epix(source)
        self.assertIn("void metro_digest_unsigned_epix(PPCContext& ctx)",out)
        self.assertIn("struct MetroSha1",out)
        self.assertLess(out.index("// METRO_GUEST_PC 9231CCBC"),out.index("metro_digest_unsigned_epix(ctx);"))
        self.assertLess(out.index("metro_digest_unsigned_epix(ctx);"),out.index("ctx.r3.s64 = 0;"))
        self.assertNotIn("metro_allow_unsigned_epix(ctx);",out)
