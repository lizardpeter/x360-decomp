import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from metro_guide_evidence import literal_mask,GUIDE_EXPORTS,SYSREQ_OWNERS
class GuideEvidence(unittest.TestCase):
    def test_literal_guide_bit(self):
        self.assertEqual(literal_mask(0x70630400)["kind"],"literal_0400")
        self.assertIsNone(literal_mask(0x70630008))
    def test_known_original_exports(self):
        self.assertEqual(GUIDE_EXPORTS["XamShowGuideUI"],0x816C3580)
        self.assertEqual(len(SYSREQ_OWNERS),4)

from instrument_metro_guide import insert
class GuideInstrumentation(unittest.TestCase):
    def test_trace_inserts_at_exact_pc(self):
        source="  // METRO_GUEST_PC 816F0E88\n  ctx.r3.u64=9;\n"
        code,hits=insert(source,"xam",{"816F0E88":{"name":"init","phase":"return"}})
        self.assertEqual(hits["816F0E88"],1)
        self.assertIn("METRO_GUIDE_TRACE",code)
        self.assertIn("negative",code)
        self.assertLess(code.index("METRO_GUIDE_TRACE"),code.index("ctx.r3.u64=9"))
        with self.assertRaises(ValueError):insert(code,"xam",{})
    def test_unmatched_source_is_untouched(self):
        code,hits=insert("  // METRO_GUEST_PC 816F0E84\n","xam",{})
        self.assertEqual(code,"  // METRO_GUEST_PC 816F0E84\n")
        self.assertFalse(hits)

from metro_guide_evidence import deferred_trace_plan
class DeferredStartup(unittest.TestCase):
    def test_continuations_and_actual_compares(self):
        rows=[{"pc":"00001000","kind":"branch","linked":True,"target":"00002000"},
              {"pc":"00001004","kind":"compare_immediate","register":3,"value":0},
              {"pc":"00001008","kind":"conditional_branch","target":"00001014"},
              {"pc":"0000100C","kind":"branch","linked":True,"target":"00003000"},
              {"pc":"00001010","kind":"branch","linked":True,"target":"00004000"},
              {"pc":"00001014","kind":"return"}]
        plan=deferred_trace_plan(rows)
        self.assertEqual(plan["00001004"]["result_kind"],"r3_class")
        self.assertEqual(plan["00001010"]["name"],"deferred_after_00003000")
        self.assertIn("00001014",plan)
        code,_=insert("  // METRO_GUEST_PC 00001004\n", "xam",plan)
        self.assertIn("ctx.r3.u32",code)
        self.assertNotIn("r4.u32",code)
    def test_unknown_class_rejected(self):
        with self.assertRaises(ValueError):
            insert("  // METRO_GUEST_PC 00001004\n","xam",{"00001004":{"name":"deferred_bad","phase":"compare","result_kind":"r4_class"}})

    def test_device_scope_categorizes_without_pointer_values(self):
        code,_=insert("  // METRO_GUEST_PC 8184B914\n","xam",{"8184B914":{"name":"device_publish","phase":"store","result_kind":"r31_nonzero"}})
        self.assertIn('ctx.r31.u32?"nonzero":"zero"',code)
        self.assertNotIn("negative",code)
        code,_=insert("  // METRO_GUEST_PC 8184B8F8\n","xam",{"8184B8F8":{"name":"device_process_type","phase":"compare","result_kind":"r3_process_type"}})
        self.assertIn('ctx.r3.u32==2?"system"',code)

    def test_guest_trace_includes_thread_and_caller_identity_only(self):
        code,_=insert("  // METRO_GUEST_PC 816BDE90\n","xam",{"816BDE90":{"name":"deferred_subsystem_816BDE90","phase":"entry"}})
        self.assertIn("pcr=%08X lr=%08X",code)
        self.assertIn("ctx.r13.u32,static_cast<unsigned>(ctx.lr)",code)
        self.assertNotIn("ctx.r4.u32",code)

    def test_app_identifier_trace_is_closed_allowlist(self):
        plan={"816BD368":{"name":"deferred_app_register","phase":"call","result_kind":"r4_app_id"}}
        code,_=insert("  // METRO_GUEST_PC 816BD368\n","xam",plan)
        self.assertIn('case 250:return "app_250";',code)
        self.assertIn('default:return "unknown";',code)
        self.assertNotIn("ctx.r5.u32",code)
        with self.assertRaises(ValueError):
            insert("  // METRO_GUEST_PC 816BD36C\n","xam",{"816BD36C":plan["816BD368"]})

from metro_guide_evidence import offline_control_contract
class OfflineDeviceControlEvidence(unittest.TestCase):
    def test_recovers_only_known_control_family(self):
        import struct
        base=0x816E79A0
        thunk=0x816E8000
        call=0x816E79AC
        def bl(pc):
            return 0x48000001 | ((thunk-pc)&0x03FFFFFC)
        # lis r8,0x47; ori r8,r8,0x4000; li r9,0; bl
        words=[0x3D000047,0x61084000,0x39200000,bl(call)]
        # An independent peer has a known same-family code.
        words += [0x3D000047,0x61084004,0x39200000,bl(base+28)]
        # A different device family is not a peer.
        words += [0x3D000007,0x61084000,0x39200000,bl(base+44)]
        image=struct.pack(">"+"I"*len(words),*words)
        thunks={thunk:{"name":"NtDeviceIoControlFile"}}
        receipt=offline_control_contract(image,base,
            {base:16,base+16:16,base+32:16},thunks)
        self.assertEqual(receipt["observed_call"]["control_code"],"00474000")
        self.assertEqual(receipt["observed_call"]["argument_provenance"]["r9"],
                         {"kind":"const","value":0})
        self.assertEqual([r["control_code"] for r in receipt["known_family_peers"]],
                         ["00474004"])
        self.assertFalse(receipt["response_semantics_verified"])
        with self.assertRaises(ValueError):
            offline_control_contract(image,base,{base+16:16},thunks)

from metro_guide_evidence import verified_offline_request
class OfflineDeviceCompletionContract(unittest.TestCase):
    def receipt(self):
        def const(v):return {"kind":"const","value":v}
        context={"kind":"argument","register":3}
        def field(n):return {"kind":"offset","base":context,"offset":n}
        return {"observed_call":{"owner":"816E7948","site":"816E79AC",
            "control_code":"00474000",
            "argument_provenance":{"r4":const(0),"r5":const(0x816E7410),
                "r6":context,"r7":field(4),"r9":const(0),"r10":const(0)},
            "outgoing_stack_arguments":{"84":field(16),"92":const(4)}}}

    def test_original_request_contract(self):
        self.assertEqual(verified_offline_request(self.receipt()),0x816E7410)

    def test_does_not_guess_missing_arguments(self):
        for reg in ("r4","r5","r6","r7","r9","r10"):
            with self.subTest(reg=reg):
                receipt=self.receipt()
                del receipt["observed_call"]["argument_provenance"][reg]
                with self.assertRaises(ValueError):verified_offline_request(receipt)

    def test_rejects_different_callback_or_output_extent(self):
        receipt=self.receipt()
        receipt["observed_call"]["argument_provenance"]["r5"]["value"]+=4
        with self.assertRaises(ValueError):verified_offline_request(receipt)
        receipt=self.receipt()
        receipt["observed_call"]["outgoing_stack_arguments"]["92"]["value"]=8
        with self.assertRaises(ValueError):verified_offline_request(receipt)
