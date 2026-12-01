#!/usr/bin/env python3
"""Verify pointer candidates and missing XAM export entries against original images."""
import argparse
import bisect
import collections
import hashlib
import json
import re
import struct
import tomllib
from pathlib import Path
from analyze_decoded import pe_info, ordinal_exports
from decode_image import decode
from pirs import parse as parse_pirs
from prepare_recompilation import ROOT, EXPECTED, original, sha
from patch_metro_retail_routing import original_inventory,hud_inventory
from stage_metro_profile_modules import inventory as profile_inventory
from stage_metro_xam_aot import manifest
from verify_aot_hints import verified_manifest

DASH_JUMPS={"setjmp_address":0x9291C760,"longjmp_address":0x9291C330}
JUMP_CALLS={0x9291C760:0x928E4028,0x9291C330:0x928E4A00}

def branch(pc,word):
    if word>>26!=18:return None
    d=word&0x03fffffc
    if d&0x02000000:d-=0x04000000
    return (d if word&2 else pc+d)&0xffffffff

def terminal(word):
    return word in (0x4e800020,0x4e800420) or (word>>26==18 and not word&1)

def sections(pe,base,executable):
    return [(base+s["rva"],base+s["rva"]+s["loaded_bytes"])
            for s in pe["sections"] if bool(s["flags"]&0x20000000)==executable and
            s["loaded_bytes"]>=4 and (executable or s["name"] in (".rdata",".data"))]

def inside(a,ranges):
    return any(lo<=a and a+4<=hi for lo,hi in ranges)

def in_function(a,funcs,starts):
    i=bisect.bisect_right(starts,a)-1
    return i>=0 and a<funcs[i][0]+funcs[i][1]

def word(image,base,a):
    if a<base or a+4>base+len(image) or a&3:
        raise ValueError("invalid image word")
    return struct.unpack_from(">I",image,a-base)[0]

def verify_layout_and_signin_probes(dash, dash_base, xam, xam_base):
    from instrument_metro_ui import DRAW_LAYOUT, HEADER_FIT
    from instrument_metro_profile import ENUMERATION_RESULTS, SIGNIN_RETURN
    # Verify the draw's width and selected line operands, and the three
    # original sign-in outcomes before r29 moves into the return register.
    checks = (
        (dash, dash_base, {0x92228234: 0x7DE94050, 0x922283D4: 0x4BFFF425,
                          0x922283E0: 0x82E10068, 0x922284A4: 0x82C10070,
                          0x922284A8: 0x8341006C, DRAW_LAYOUT: 0x566B056B,
                          0x922277F8: 0x7D8802A6, 0x922277FC: 0x4BF713FD,
                          0x92198C38: 0x9181FFF8, 0x92227800: 0x9421FF20,
                          0x92227808: 0x7C972378, 0x92227810: 0x7CF83B78,
                          0x92227A5C: 0x7D63D214, HEADER_FIT: 0x7F0BC000,
                          0x92227A64: 0x41990024, 0x92227A68: 0xA3BF0000}),
        (xam, xam_base, {0x816DD130: 0x3BA00000, 0x816DD154: 0x3BA00002,
                        0x816DD1DC: 0x3BA00001, SIGNIN_RETURN: 0x7FA3EB78}),
    )
    enumeration = {0x816DB8A8: 0x28030000, 0x816DB8F4: 0x7C7F1B79,
                   0x816DB934: 0x38210070, 0x816D7888: 0x38210060,
                   0x816F0FBC: 0x7C7F1B79, 0x816F1008: 0x7C7F1B79}
    if enumeration.keys() != ENUMERATION_RESULTS.keys():
        raise ValueError("original profile enumeration trace sites differ")
    enumeration.update({0x816DB8A4: 0x480156D5, 0x816DB8F0: 0x4BFC7699,
                        0x816DB914: 0x38600000, 0x816DB930: 0x3860065B,
                        0x816D7884: 0x480197ED, 0x816DB898: 0x60A53001,
                        0x816DB89C: 0x388000FE, 0x816F0F8C: 0x7C9D2378,
                        0x816F0F90: 0x7CBC2B78, 0x816F0FB8: 0x48381BBD,
                        0x816F1004: 0x48381B61})
    checks += ((xam, xam_base, enumeration),)
    for image, base, sites in checks:
        for pc, instruction in sites.items():
            if word(image,base,pc)!=instruction:
                raise ValueError(f"original layout or profile probe differs at {pc:08X}")

def pointer_sites(image,base,pe,candidates):
    out=collections.defaultdict(list)
    for lo,hi in sections(pe,base,False):
        for i,(v,) in enumerate(struct.iter_unpack(">I",image[lo-base:hi-base-(hi-lo)%4])):
            if v in candidates:out[v].append(lo+4*i)
    # Independent adjacent lis rN,hi; addi/ori rN,rN,lo evidence.
    # Nonadjacent construction is deliberately not assumed.
    for lo,hi in sections(pe,base,True):
        prev=None
        for i,(v,) in enumerate(struct.iter_unpack(">I",image[lo-base:hi-base-(hi-lo)%4])):
            if prev is not None and prev>>26==15 and (prev>>16)&31==0:
                reg=(prev>>21)&31
                op=v>>26;rt=(v>>21)&31;ra=(v>>16)&31
                if rt==ra==reg and op in (14,24):
                    low=v&65535
                    if op==14 and low&32768:low-=65536
                    target=(((prev&65535)<<16)+low)&0xffffffff
                    if target in candidates:out[target].append(lo+4*(i-1))
            prev=v
    return out

def verify_candidates(image,base,pe,candidates):
    code=sections(pe,base,True)
    funcs=pe["functions"];starts=[a for a,_,_ in funcs]
    sites=pointer_sites(image,base,pe,candidates)
    accepted=[];rejected=[]
    for a in sorted(candidates):
        why=None
        if not inside(a,code) or a&3:why="outside_code"
        elif in_function(a,funcs,starts):why="pdata_covered"
        elif not sites[a]:why="no_independent_pointer"
        elif not inside(a-4,code) or (word(image,base,a-4)!=0 and not terminal(word(image,base,a-4))):
            why="previous_word_not_boundary"
        else:
            boundary=bisect.bisect_right(starts,a)
            next_start=starts[boundary] if boundary<len(starts) else base+len(image)
            end=None
            for pc in range(a,min(a+64*4,next_start),4):
                if not inside(pc,code):break
                v=word(image,base,pc)
                if not v:break
                if terminal(v):
                    end=pc+4;break
            if end is None:why="no_bounded_terminal"
        if why:rejected.append({"address":f"{a:08X}","reason":why})
        else:accepted.append({"address":f"{a:08X}","sites":[f"{v:08X}" for v in sites[a]]})
    return accepted,rejected

def verify_jumps(image,base,pe):
    code=sections(pe,base,True)
    funcs=pe["functions"];starts=[a for a,_,_ in funcs]
    result={}
    for name,target in DASH_JUMPS.items():
        caller=JUMP_CALLS[target]
        if not inside(target,code):raise ValueError("nonexecutable CRT address")
        i=bisect.bisect_right(starts,caller)-1
        lo,hi=caller,caller+0x100
        if i>=0 and in_function(caller,funcs,starts):
            lo=funcs[i][0];hi=lo+funcs[i][1]
        matches=[]
        for pc in range(lo,hi,4):
            if inside(pc,code) and word(image,base,pc)&1 and branch(pc,word(image,base,pc))==target:
                matches.append(pc)
        if not matches:raise ValueError("unverified CRT direct call "+name)
        result[name]={"target":f"{target:08X}","calls":[f"{x:08X}" for x in matches]}
    return result

def xam_hints(image,base,pe,raw):
    exports=dict(ordinal_exports(image,base,raw))
    code=sections(pe,base,True)
    funcs=pe["functions"];starts=[a for a,_,_ in funcs];known=set(starts)
    result=[];interior=[];seen=set()
    # Every dependent original module needs callable XAM export coverage,
    # not just the dashboard. Keep unresolved interior targets explicit.
    profiles=profile_inventory()["modules"]
    bindings=original_inventory()+hud_inventory()+[dict(b,data=False) for m in profiles.values() for b in m["xam_bindings"]]
    for b in bindings:
        if b["data"]:continue
        a=b["target"]
        if exports.get(b["ordinal"])!=a or a&3 or not inside(a,code):
            raise ValueError("retail export proof failed")
        if a in seen:continue
        seen.add(a)
        if a in known:continue
        if in_function(a,funcs,starts):
            interior.append(f"{a:08X}");continue
        result.append(f"{a:08X}")
    return sorted(result),sorted(interior)

CUSTOM_OBJECT_DESCRIPTORS = {
    0x81A821E0: (0x81A72B54,0x81A72734,0,0x816A7EE0,0,0xC,0x66746F4E),
    0x81A82574: (0x816E6CE0,0x816E6B10,0,0x816BB030,0,0x81A85484,7),
    0x81A85494: (0x816E6CE0,0x816E6B10,0x816F1200,0,0,0x81A85484,6),
    0x81A93738: (0x81897C50,0x8188B380,0x8188B388,0,0,0x81A85484,0x5370744D),
}
CUSTOM_OBJECT_IMPORT_CALLBACKS = {0x81A72B54:0x000B,0x81A72734:0x000F}

def custom_callback_hints(image,base,pe,descriptors=CUSTOM_OBJECT_DESCRIPTORS,
                          imports=CUSTOM_OBJECT_IMPORT_CALLBACKS):
    code=sections(pe,base,True)
    data=sections(pe,base,False)
    funcs=pe["functions"]; starts=[a for a,_,_ in funcs]
    report={}
    for address,expected in descriptors.items():
        if not all(inside(address+i*4,data) for i in range(7)):
            raise ValueError("custom descriptor outside original data")
        words=tuple(word(image,base,address+i*4) for i in range(7))
        if words!=expected:raise ValueError("original custom descriptor mismatch")
        for i,target in enumerate(words[:5]):
            if not target:continue
            if not inside(target,code) or not word(image,base,target):
                raise ValueError("custom callback not executable")
            if target in imports:
                kind="kernel_import"
            elif target in starts:
                kind="pdata_entry"
            else:
                if in_function(target,funcs,starts):
                    raise ValueError("interior custom callback")
                # A direct descriptor pointer is stronger evidence than a
                # generic data scan. Still require a nonzero bounded leaf
                # ending in an unconditional branch/return/CTR tail call.
                stop=bisect.bisect_right(starts,target)
                bound=starts[stop] if stop<len(starts) else base+len(image)
                for pc in range(target,min(target+64*4,bound),4):
                    if not inside(pc,code) or not word(image,base,pc):
                        raise ValueError("custom callback without bounded terminal")
                    if terminal(word(image,base,pc)):
                        break
                else:raise ValueError("custom callback without bounded terminal")
                kind="descriptor_entry"
            record=report.setdefault(target,{"address":f"{target:08X}","kind":kind,"slots":[]})
            record["slots"].append(f"{address+i*4:08X}")
    return sorted((v for v in report.values()),key=lambda r:r["address"])

def guide_callback_hints(image,base,pe,raw):
    """Independent original registration and tail-wrapper identity proofs."""
    from metro_import_contracts import variable_reference,branch as ppc_branch
    from metro_profile_evidence import linear_export_extent
    from analyze_decoded import imports
    from xex import parse as parse_xex
    code=sections(pe,base,True)
    expected={0x816F05E8,0x816F0DB8,0x816F0DCC,0x816F0E54}
    rows=imports(image,base,parse_xex(raw))
    if not any(r["library"].lower()=="xboxkrnl.exe" and int(r["ordinal"],16)==0x20c
               and r["thunk_slots"]==[0x81A72FF4] for r in rows):
        raise ValueError("original system request import")
    for pc in sorted(expected):
        if ppc_branch(pc,word(image,base,pc))!=(0x81A72FF4,True):
            raise ValueError("original Guide registration call")
        ref=variable_reference(word(image,base,pc-8),word(image,base,pc-4))
        if ref!=(0x816F09E8,"address_construction"):
            raise ValueError("original Guide callback operand")
    # Original three-register driver callback and its guest worker wrapper.
    # Both targets are referenced by actual instructions, not guessed roots.
    if ppc_branch(0x816F09FC,word(image,base,0x816F09FC))!=(0x816F06E8,False):
        raise ValueError("original system request callback tail")
    if ppc_branch(0x816F0DE8,word(image,base,0x816F0DE8))!=(0x816F0AE0,False):
        raise ValueError("original system request worker tail")
    if ppc_branch(0x816F0F28,word(image,base,0x816F0F28))!=(0x816F0E70,False):
        raise ValueError("original Guide initializer tail")
    # The public XamShowGuideUI and SendXenonButtonPress wrappers are actual
    # export entries even if neither is imported by the existing dashboard.
    byordinal=dict(ordinal_exports(image,base,raw))
    if byordinal.get(0x304)!=0x816C3580 or byordinal.get(0x506)!=0x816F2E60:
        raise ValueError("original Guide public export identity")
    if ppc_branch(0x816F2E6C,word(image,base,0x816F2E6C))!=(0x816F0400,False):
        raise ValueError("original Guide input export tail")
    launch_entries = {
        0x816A0964: 0x3D60816A, 0x816A0968: 0x386B0400,
        0x816A0404: 0x806BF850, 0x816A0408: 0x4BFFFDA0,
        0x816A0398: 0x387F0330, 0x816A039C: 0x483D1E99,
        0x816A03B0: 0x387F0340, 0x816A03B4: 0x483D1E91,
        0x8169CAF8: 0x387F0330, 0x8169CAFC: 0x483D5749,
        0x8169CBA8: 0x387F0340, 0x8169CBAC: 0x483D5689,
        0x816A14C8: 0x3BC00001, 0x816A14E4: 0x3BA00000,
        0x816A166C: 0x9BDF0330, 0x816A1674: 0x93BF0334,
        0x816A168C: 0x9BDF0340, 0x816A1694: 0x93BF0344,
    }
    if any(word(image,base,a)!=insn for a,insn in launch_entries.items()):
        raise ValueError("original XAM executable-start handshake differs")
    if not any(a==0x8169CAB8 for a,_,_ in pe["functions"]):
        raise ValueError("original XAM loader peer is not a function entry")
    candidates={0x816F09E8,0x816F0DE0,0x816F0F28,0x816C3580,0x816F2E60,
                0x816F0400,0x816A0400}
    result=[]
    for a in sorted(candidates):
        if not inside(a,code) or not linear_export_extent(image,base,pe,a):
            raise ValueError("original Guide target is not an independent bounded wrapper")
        result.append(f"{a:08X}")
    return result

def resource_integrity_header(modules):
    """Digest each pinned original resource independently before native loading."""
    out=["#pragma once", "#include <cstdint>",
         "struct MetroResourceProof { const char* name; std::uint32_t address, size; std::uint64_t digest; };"]
    for label,raw,image,meta in modules:
        pin=json.loads((ROOT/"analysis"/f"{label.lower()}_17559"/"resource_hashes.json").read_text())
        if len(pin)!=len({r["id"] for r in pin}):raise ValueError("duplicate resource")
        out.append(f"inline constexpr MetroResourceProof k{label}Resources[] = {{")
        base=meta["image_base"]
        for r in pin:
            name=r["id"];addr=int(r["address"],16);size=r["bytes"]
            if not re.fullmatch(r"[A-Za-z0-9_]{1,8}",name) or not base<=addr<=base+len(image)-size or not size:
                raise ValueError("invalid original resource record")
            payload=image[addr-base:addr-base+size]
            if hashlib.sha256(payload).hexdigest()!=r["sha256"]:
                raise ValueError("original resource digest mismatch "+name)
            # FNV-1a is a fast memory-corruption check, not a security hash.
            # SHA-256 above authenticates the source against the pinned census.
            digest=0xcbf29ce484222325
            for byte in payload:digest=((digest^byte)*0x100000001b3)&0xffffffffffffffff
            out.append(f'    {{"{name}",0x{addr:08X}u,{size}u,0x{digest:016X}ull}},')
        out.append("};")
    return "\n".join(out)+"\n"

def storage_callback_hint(image,base,pe,raw):
    """Prove the registered content-storage callback, including its leaf extent."""
    from metro_profile_evidence import linear_export_extent
    from analyze_decoded import imports
    from xex import parse
    start=0x8167B700
    if word(image,base,0x8167EE2C)!=0x3D608168 or word(image,base,0x8167EE30)!=0x386BB700:
        raise ValueError("content storage callback construction changed")
    site=0x8167EE34
    if not (word(image,base,site)&1) or branch(site,word(image,base,site))!=0x81A72614:
        raise ValueError("content storage callback registration changed")
    if not any(r["library"]=="xboxkrnl.exe" and int(r["ordinal"],16)==0x20E and
               0x81A72614 in r["thunk_slots"] for r in imports(image,base,parse(raw))):
        raise ValueError("content storage registration import differs")
    extent=linear_export_extent(image,base,pe,start,limit=24)
    if not extent:
        raise ValueError("content storage callback leaf not independently verified")
    return start,extent

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder",type=Path)
    p.add_argument("--lzx",type=Path,required=True)
    p.add_argument("--reference",type=Path,required=True)
    p.add_argument("--receipt",type=Path,required=True)
    a=p.parse_args()
    for path in (a.folder,a.receipt):
        if not path.resolve().is_relative_to((ROOT/"build").resolve()):
            p.error("generated hints and receipt must remain under build/")
    image,info=decode(original("dash_basic"))
    base=info["image_base"]
    if info["sha256"]!="06a8446849184331dc1b513a894c08ad3f160dcec8473f70cdcae9f54b7c86f9":
        raise ValueError("dashboard decoded identity differs")
    pe=pe_info(image,base)
    ref=a.reference.read_text()
    candidates={int(x,16) for x in re.findall(r"(?m)^\s*(0x[0-9A-Fa-f]+)\s*=\s*\{\}",ref)}
    if len(candidates)!=515:raise ValueError("unexpected pinned candidate census")
    accepted,rejected=verify_candidates(image,base,pe,candidates)
    if "92394200" not in {x["address"] for x in accepted}:
        raise ValueError("previously demonstrated indirect entry not independently verified")
    jumps=verify_jumps(image,base,pe)
    base_hints,_,_=verified_manifest()
    prior=tomllib.loads(base_hints)["functions"]
    additions={int(x["address"],16) for x in accepted}-{int(x,16) for x in prior}
    dash_text="".join(f"{name} = 0x{addr:08X}\n" for name,addr in DASH_JUMPS.items())
    dash_text+=base_hints+"".join(f"0x{x:08X} = {{}}\n" for x in sorted(additions))
    xam_raw=parse_pirs(original("pirs"))["$flash_xam.xex"]["payload"]
    if sha(xam_raw)!=EXPECTED["xam_17559"]:raise ValueError("XAM source identity differs")
    xi,xm=decode(xam_raw,a.lzx.resolve())
    if xm["sha256"]!="f9e44cd6f4b04875ddc5a3b8fd519785ba2b0488b1c4622f818b740ba4064313":
        raise ValueError("XAM decoded identity differs")
    xpe=pe_info(xi,xm["image_base"])
    exports,interior=xam_hints(xi,xm["image_base"],xpe,xam_raw)
    # 17559 explicitly constructs the callback passed to DrvSetUserBindingCallback.
    # Verify both instructions and its exact import call; do not scan arbitrary pointers.
    xb=xm["image_base"]
    verify_layout_and_signin_probes(image,base,xi,xb)
    callback=0x816D9060
    hi=word(xi,xb,0x8169690C);lo=word(xi,xb,0x81696910)
    if hi>>26!=15 or (hi>>21)&31!=11 or (hi>>16)&31!=0 or lo>>26!=14 or (lo>>21)&31!=3 or (lo>>16)&31!=11:
        raise ValueError("unexpected binding callback construction")
    low=lo&65535
    if low&0x8000:low-=65536
    if (((hi&65535)<<16)+low)&0xffffffff!=callback or branch(0x81696914,word(xi,xb,0x81696914))!=0x81A72984:
        raise ValueError("original binding callback mismatch")
    if not inside(callback,sections(xpe,xb,True)):
        raise ValueError("callback not executable")
    starts=[a for a,_,_ in xpe["functions"]]
    if in_function(callback,xpe["functions"],starts) and callback not in starts:
        raise ValueError("callback is an interior PDATA address")
    custom_callbacks=custom_callback_hints(xi,xb,xpe)
    # Independently verify both callback import thunk ordinals against the
    # committed original import census, rather than forcing them into codegen.
    from stage_metro_xam_aot import rows
    xam_imports=rows(ROOT/"analysis/xam_17559/imports.tsv")
    for addr,ordinal in CUSTOM_OBJECT_IMPORT_CALLBACKS.items():
        if not any(r["library"]=="xboxkrnl.exe" and int(r["ordinal"],16)==ordinal and
                   f"{addr:08X}" in r["thunk_slots"].split(",") for r in xam_imports):
            raise ValueError("custom allocator/release import proof failed")
    # Verify the original graphics callback address independently of the
    # evidence report. A PDATA entry needs no additional inferred extent.
    from metro_xam_fault_evidence import operand
    from metro_import_contracts import branch as original_branch
    from metro_profile_evidence import linear_export_extent
    from analyze_decoded import imports as original_imports
    from xex import parse as original_xex
    graphics_callback=0x816CBFD8
    high=operand(0x816CE968,word(xi,xb,0x816CE968))
    low=operand(0x816CE978,word(xi,xb,0x816CE978))
    if (high.get("writes")!=11 or low.get("writes")!=3 or low.get("base")!=11 or
        (high["value"]+low["value"])&0xffffffff!=graphics_callback):
        raise ValueError("original graphics callback pointer mismatch")
    call=original_branch(0x816CE980,word(xi,xb,0x816CE980))
    if not call or not call[1]:
        raise ValueError("original graphics callback registration branch missing")
    # The import is independently joined in metro_guide_graphics_evidence;
    # here require a genuine kernel import thunk rather than a nearby branch.
    if call[0]!=0x81A72EA4 or not any(r["library"]=="xboxkrnl.exe" and int(r["ordinal"],16)==0x1CE and call[0] in r["thunk_slots"]
               for r in original_imports(xi,xb,original_xex(xam_raw))):
        raise ValueError("original graphics callback registration import missing")
    if not inside(graphics_callback,sections(xpe,xb,True)) or (
        graphics_callback not in starts and
        (in_function(graphics_callback,xpe["functions"],starts) or
         not linear_export_extent(xi,xb,xpe,graphics_callback))):
        raise ValueError("original graphics callback is not an independent entry")
    storage_callback,storage_extent=storage_callback_hint(xi,xb,xpe,xam_raw)
    guide_callbacks=guide_callback_hints(xi,xb,xpe,xam_raw)
    guide_callbacks=sorted(set(guide_callbacks)|{f"{graphics_callback:08X}",f"{storage_callback:08X}"})
    exports=sorted(set(exports)|set(guide_callbacks)|{f"{callback:08X}"}|
                   {r["address"] for r in custom_callbacks if r["kind"]=="descriptor_entry"})
    hud_raw=parse_pirs(original("pirs"))["$flash_hud.xex"]["payload"]
    from stage_metro_xam_aot import HUD_SHA
    if sha(hud_raw)!=HUD_SHA:raise ValueError("HUD source identity")
    hi,hm=decode(hud_raw,a.lzx.resolve())
    proofs=resource_integrity_header([("Dash",original("dash_basic"),image,info),
                                     ("Xam",xam_raw,xi,xm),("Hud",hud_raw,hi,hm)])
    (a.folder/"src/metro_resource_proofs.hpp").write_text(proofs)
    target=a.folder/"dash_17559_manifest.toml"
    if target.read_text()!=manifest():raise ValueError("unexpected paired manifest")
    updated=target.read_text().replace('out_directory_path = "generated_xam"','out_directory_path = "generated_xam"\nincludes = ["verified-xam-export-entries.toml"]')
    (a.folder/"verified-entries.toml").write_text(dash_text)
    (a.folder/"verified-xam-export-entries.toml").write_text("[functions]\n"+"".join(f"0x{x} = {{}}\n" for x in exports))
    target.write_text(updated)
    a.receipt.parent.mkdir(parents=True,exist_ok=True)
    a.receipt.write_text(json.dumps({"reference_sha256":hashlib.sha256(ref.encode()).hexdigest(),
        "dashboard_candidates":len(candidates),"accepted":accepted,"rejected":rejected,
        "new_dashboard_entries":len(additions),"crt_calls":jumps,
        "xam_non_pdata_export_entries":exports,"xam_interior_exports_unresolved":interior,
        "custom_object_callbacks":custom_callbacks,"guide_callback_entries":guide_callbacks,
        "content_storage_callback":{"address":f"{storage_callback:08X}","extent":storage_extent}},indent=2)+"\n")
    print("Verified entries:",len(additions),"dashboard pointer starts,",len(exports),"XAM export starts;",
          len(rejected),"reference candidates rejected,",len(interior),"interior XAM targets")

if __name__=="__main__":main()
