#!/usr/bin/env python3
"""Original Metro Guide/HUD lifecycle and system-request callback evidence."""
import argparse
import collections
import json
import struct
from pathlib import Path
from analyze_decoded import imports,pe_info,ordinal_exports
from decode_image import decode
from metro_import_contracts import DIGESTS,branch,hx,library,sdk_catalog,context,variable_reference,registers
from metro_xam_fault_evidence import bounded_entry,operand,conditional_details
from metro_profile_evidence import linear_export_extent
from metro_stfs_abi_evidence import flow,render
from metro_live_slot_and_input_evidence import executable
from metro_ui_font_graph import forward
from metro_ui_startup_evidence import ancestors
from pirs import parse
from prepare_recompilation import ROOT,EXPECTED,sha,original
from stage_metro_xam_aot import HUD_SHA
from xex import parse as parse_xex

GUIDE_EXPORTS={"XamShowGuideUI":0x816C3580,"XamInputSendXenonButtonPress":0x816F2E60,
 "XamIsGuideDisabled":0x816E16F0,"XamSetHudContext":0x816E1768,
 "XamGetHudContext":0x816E1778,"XamOverrideHudOpenType":0x81692418,
 "XamHudGetUserIndex":0x81692440,"XamHudSetUserIndex":0x81693B28,
 "XamInputGetState":0x816F14E8,"XamInputGetKeystrokeHud":0x816F4AE0,
 "XamInputGetKeystrokeHudEx":0x816F4C78}
SYSREQ_OWNERS={0x816F0368,0x816F0410,0x816F0AE0,0x816F0DF0}
INPUT_OWNERS={0x816F14E8,0x816F28A8,0x816F19C0,0x816F2A70,0x816F2B98,
 0x816F2C50,0x816F2D88,0x816DA550,0x816F17E0,0x81696068,0x816D9060,0x816F06E8,0x816F0E70,0x816F3C48,0x816D8AA8,0x816F0400,0x816F0DE0,0x816C7D78,0x816CAF08,0x816E16E0,0x816C2AF0,0x81696AF0,0x816CE8B0,0x816F0F28,0x816968A8,0x816F4088,0x81696558,0x816C9EA0,0x816CEBD8}
KERNEL={"DrvSetSysReqCallback","DrvSetUserBindingCallback","XInputdReadState",
 "XInputdRawState","XInputdNotify","XInputdGetCapabilities"}
UI={"XamShowGuideUI","XamInputSendXenonButtonPress","XamIsGuideDisabled",
 "XamSetHudContext","XamGetHudContext","XamOverrideHudOpenType","XamHudGetUserIndex",
 "XamHudSetUserIndex","XamInputGetKeystrokeHud","XamInputGetKeystrokeHudEx",
 "XamShowSigninUI","XamShowSigninUIEx","XamShowSigninUIp"}

def body_words(image,base,a,n):
    return [w for w, in struct.iter_unpack(">I",image[a-base:a-base+n])]

def literal_mask(w):
    op=w>>26
    if op in (24,25,26,27,28,29):
        mask=(w&65535)<<(16 if op in (25,27,29) else 0)
        if mask==0x400:return {"kind":"literal_0400","primary":op}
    if op in (20,21):
        mb,me=(w>>6)&31,(w>>1)&31
        shift=(w>>11)&31
        if mb==me and ((31-mb-shift)%32)==10:
            return {"kind":"single_original_bit_10","shift":shift,"mask_start":mb,"mask_end":me}
    return None

# Independently recovered original D3D device publication and retirement
# routines. Both modules select the system slot only for process type 2.
DEVICE_PATHS={
    "xam":((0x8184B8F4,0x8184B900,0x8184B90C,0x8184B914,31),
           (None,0x8184B5A0,0x8184B5C4,0x8184B5CC,30)),
    "dash":((0x921B6E54,0x921B6E60,0x921B6E6C,0x921B6E74,31),
            (None,0x921B6B00,0x921B6B24,0x921B6B2C,30)),
}

def device_trace_plan(label,image,base,raw,thunks):
    if label not in DEVICE_PATHS:return {}
    variable_slots={}
    for row in imports(image,base,parse_xex(raw)):
        if library(row["library"])=="xboxkrnl" and int(row["ordinal"],16) in (0x1be,0x1bf):
            if row["thunk_slots"] or len(row["value_slots"])!=1:raise ValueError("graphics device variable layout")
            variable_slots[int(row["ordinal"],16)]=row["value_slots"][0]
    if set(variable_slots)!={0x1be,0x1bf}:raise ValueError("missing original graphics device slots")
    def word(pc):return struct.unpack_from(">I",image,pc-base)[0]
    def op(pc):return operand(pc,word(pc))
    def slot(pc,ordinal):
        ref=variable_reference(word(pc),word(pc+4))
        if not ref or ref[0]!=variable_slots[ordinal]:
            raise ValueError(f"graphics device slot mismatch {pc:08X}")
    plan={}
    def add(pc,name,phase,kind="observed"):
        plan[hx(pc)]={"name":name,"phase":phase,"result_kind":kind}
    for call,title,system,store,reg in DEVICE_PATHS[label]:
        slot(system,0x1bf)
        # Publication selects one of the two variables. Retirement may
        # clear the user slot at a distinct store, before the system path.
        phase="publish" if reg==31 else "retire"
        if call is not None:
            b=branch(call,word(call))
            if not b or not b[1] or thunks.get(b[0],{}).get("name")!="KeGetCurrentProcessType":
                raise ValueError("device process type import mismatch")
            compare=op(call+4)
            if compare.get("kind")!="compare_immediate" or compare.get("register")!=3 or compare.get("value")!=2:
                raise ValueError("device process selection compare mismatch")
            slot(title,0x1be)
            add(call+4,"device_process_type","compare","r3_process_type")
            add(title,"device_title_slot","select")
        add(system,"device_system_slot_"+phase,"select")
        row=op(store)
        if any(row.get(k)!=v for k,v in {"kind":"memory_store","source":reg,"base":11,"offset":0,"width":4}.items()):
            raise ValueError("device publication store mismatch")
        add(store,"device_"+phase,"store","r"+str(reg)+"_nonzero")
    return plan

def deferred_trace_plan(rows):
    """Trace all bounded direct calls, actual compares, and branch exits.

    A continuation may coincide with the next call: keep its return marker
    first. Only classify registers at an actual original comparison.
    """
    by_pc={int(r["pc"],16):r for r in rows}
    if not by_pc:return {}
    plan={}
    def add(pc,name,phase,result_kind="observed"):
        if pc in by_pc:plan.setdefault(hx(pc),{"name":name,"phase":phase,"result_kind":result_kind})
    for pc,r in by_pc.items():
        if r["kind"]=="compare_immediate" and r.get("value")==0 and r.get("register") in (3,29,30):
            add(pc,"deferred_compare_"+hx(pc),"compare","r"+str(r["register"])+"_class")
    for pc,r in by_pc.items():
        if r["kind"]=="branch" and r.get("linked"):
            add(pc+4,"deferred_after_"+r["target"],"continuation")
    for pc,r in by_pc.items():
        if r["kind"]=="branch" and r.get("linked"):
            add(pc,"deferred_call_"+r["target"],"call")
        elif r["kind"]=="conditional_branch":
            add(pc+4,"deferred_branch_"+hx(pc),"fallthrough")
            add(int(r["target"],16),"deferred_branch_"+hx(pc),"target")
    return plan

# Run 46037966784 reached this exact original call and did not return.
STALL_OWNER=0x816BDE90
STALL_CHILDREN={0x816BDEE8:0x816BCCA8,0x816BDEF4:0x816BD270,0x816BDEFC:0x816E0250}
KEY_OWNER=0x81899538
KEY_CALL=0x8189956C

def stalled_initializer_evidence(image,base,pe,funcs,thunks):
    def word(pc):return struct.unpack_from(">I",image,pc-base)[0]
    if branch(0x816966A4,word(0x816966A4))!=(STALL_OWNER,True):
        raise ValueError("observed stalled initializer edge changed")
    for site,target in STALL_CHILDREN.items():
        if branch(site,word(site))!=(target,True):
            raise ValueError("original stalled initializer child changed")
    b=branch(KEY_CALL,word(KEY_CALL))
    if not b or not b[1] or thunks.get(b[0],{}).get("name")!="XeKeysExGetKey":
        raise ValueError("observed extended key import changed")
    compare=operand(KEY_CALL+4,word(KEY_CALL+4))
    detail=conditional_details(KEY_CALL+8,word(KEY_CALL+8))
    if (compare.get("kind")!="compare_immediate" or compare.get("register")!=3 or
        compare.get("unsigned") or compare.get("value")!=0 or ((word(KEY_CALL+4)>>23)&7)!=0 or
        detail["cr_test"]!={"field":0,"bit":"lt","sense":"set"} or
        detail["linked"] or detail["target"]!="81899610"):
        raise ValueError("original extended key signed failure edge changed")
    # First-level callees are enough to identify the next stalled subcall.
    # Keep exact-entry extents and independently bounded wrappers distinct.
    selected={STALL_OWNER,*STALL_CHILDREN.values(),KEY_OWNER,0x81899BB8}
    sizes={}
    for a in sorted(selected):
        if a in funcs:sizes[a]=funcs[a]
        elif extent:=linear_export_extent(image,base,pe,a):sizes[a]=extent[0]
        else:raise ValueError("missing original stalled initializer extent "+hx(a))
    # Include one level of exact PDATA children, but never instrument an
    # unbounded target or guess an indirect call destination.
    for a in sorted(selected):
        for pc in range(a,a+sizes[a],4):
            b=branch(pc,word(pc))
            if b and b[1] and b[0] in funcs and b[0] not in thunks and funcs[b[0]]<=2048:
                sizes.setdefault(b[0],funcs[b[0]])
    if len(sizes)>96:raise ValueError("unexpected stalled initializer graph size")
    plan={};bodies={}
    for a,n in sorted(sizes.items()):
        if n>8192:raise ValueError("unexpected stalled initializer extent")
        body=bounded_entry(image,base,pe,a,thunks,n)
        bodies[hx(a)]=body
        rows=body["operands"]
        for pc,entry in deferred_trace_plan(rows).items():
            plan.setdefault(pc,entry)
        plan[hx(a)]={"name":"deferred_subsystem_"+hx(a),"phase":"entry"}
        for row in rows:
            pc=int(row["pc"],16)
            if row["kind"]=="return":
                plan[hx(pc)]={"name":"deferred_subsystem_"+hx(a),"phase":"exit"}
            elif row["kind"]=="indirect_branch" and row.get("linked"):
                plan[hx(pc)]={"name":"deferred_indirect_"+hx(pc),"phase":"call"}
                if pc+4<a+n:plan.setdefault(hx(pc+4),{"name":"deferred_indirect_"+hx(pc),"phase":"continuation"})
    # Explicitly classify the original failure and success edge, not a
    # fabricated service outcome. This is control-flow observation only.
    plan["81899610"]={"name":"deferred_key_service","phase":"failure_path"}
    plan["81899578"]={"name":"deferred_key_service","phase":"nonnegative_path"}
    print("DEFERRED_STALL_OWNER",hx(STALL_OWNER),"functions",len(bodies),"probes",len(plan))
    return {"owner":hx(STALL_OWNER),"caller":"816966A4","children":{hx(k):hx(v) for k,v in STALL_CHILDREN.items()},
            "extended_key_gate":{"call":hx(KEY_CALL),"negative":"81899610","nonnegative":"81899578"},
            "bodies":bodies,"trace_points":plan}

# The next live run executed the original failure path and entered a
# subsequent fallback call on the same system worker. Trace control flow,
# not cryptographic input, output, seed, intermediate state or key data.
CALLBACK_ROOTS={0x818C9940:252,0x819018A0:253,0x81906808:251,
 0x816FF868:250,0x81996FB8:247,0x81965AC0:242,0x81981740:243,
 0x8198B8F0:241,0x8198C918:240}
LIVE_STALL_ROOTS={0x81700C70,0x8189A4F0,0x8189A3D8,0x8189A170,
                  0x818A6FC8,0x818A5428,0x818A6E98}

def callback_stall_trace(image,base,pe,funcs,thunks):
    def word(pc):return struct.unpack_from(">I",image,pc-base)[0]
    for site,target in ((0x81700CA4,0x81899BB8),(0x818984D0,0x8189A4F0),
                        (0x8189A520,0x8189A3D8),(0x8189A4C8,0x8189A170),
                        (0x8189A588,0x818A6FC8),(0x8189A5AC,0x818A5428),
                        (0x818A7034,0x818A6E98),(0x818A6F50,0x818A6D50),
                        (0x818A6F74,0x818A6DA8),(0x818A6F90,0x818A07F8)):
        if branch(site,word(site))!=(target,True):
            raise ValueError("live fallback edge changed "+hx(site))
    # Verify original app registration operand r4 is the public app ID,
    # and each static callback address is in its original table record.
    row=operand(0x816BD314,word(0x816BD314))
    if any(row.get(k)!=v for k,v in {"kind":"memory_load","base":31,"offset":0,"width":4,"writes":4}.items()):
        raise ValueError("app identifier load changed")
    if branch(0x816BD368,word(0x816BD368))!=(0x816BCC38,True):
        raise ValueError("app registration site changed")
    table={}
    for i in range(15):
        ptr,app_id=word(0x815F91F8+16*i),word(0x815F91F4+16*i)
        if executable(pe,base,ptr):table[ptr]=app_id
    if table!=CALLBACK_ROOTS:raise ValueError("original app callback table changed")
    plan={"816BD368":{"name":"deferred_app_register","phase":"call","result_kind":"r4_app_id"}}
    for a,app_id in table.items():
        plan[hx(a)]={"name":"deferred_app_callback_"+str(app_id),"phase":"entry"}
    for a in sorted(LIVE_STALL_ROOTS):
        if a not in funcs:raise ValueError("live fallback exact extent missing "+hx(a))
        rows=bounded_entry(image,base,pe,a,thunks,funcs[a])["operands"]
        by_pc={int(r["pc"],16):r for r in rows}
        # Status and all nonvolatile/temporary register values are omitted
        # for this entire subtree. The original code is not modified.
        def add(pc,name,phase):
            if pc in by_pc:plan.setdefault(hx(pc),{"name":name,"phase":phase})
        for row in rows:
            pc=int(row["pc"],16)
            if row["kind"]=="branch" and row.get("linked") or row["kind"]=="indirect_branch" and row.get("linked"):
                add(pc+4,"deferred_fallback_after_"+hx(pc),"continuation")
        for row in rows:
            pc=int(row["pc"],16)
            if row["kind"]=="branch" and row.get("linked") or row["kind"]=="indirect_branch" and row.get("linked"):
                add(pc,"deferred_fallback_call_"+hx(pc),"call")
            elif row["kind"]=="conditional_branch" and int(row["target"],16)<pc:
                # Sparse counter sampling at the actual original backedge
                # instruction; the next instruction proves loop exit.
                add(pc,"deferred_fallback_loop_"+hx(pc),"backedge")
                add(pc+4,"deferred_fallback_loop_"+hx(pc),"exit")
            elif row["kind"]=="return":
                add(pc,"deferred_fallback_"+hx(a),"return")
        plan[hx(a)]={"name":"deferred_fallback_"+hx(a),"phase":"entry"}
    print("LIVE_CALLBACK_STALL_TRACE",len(plan),"points",len(LIVE_STALL_ROOTS),"exact function extents")
    return plan

def offline_control_contract(image,base,funcs,thunks):
    """Inventory statically known device-family control calls and their ABI.

    Only instruction-derived values are reported. An unresolved register is
    unknown, not a default; no live output or authentication data is read.
    """
    found=[]
    for entry,size in sorted(funcs.items()):
        if size>8192 or size%4:
            continue
        words=body_words(image,base,entry,size)
        sites=[]
        for i,w in enumerate(words):
            pc=entry+4*i
            dst=branch(pc,w)
            if dst and dst[1] and thunks.get(dst[0],{}).get("name")=="NtDeviceIoControlFile":
                sites.append(pc)
        if not sites:
            continue
        _,states=flow(words,entry)
        for pc in sites:
            regs,spills=states.get(pc,({},{}))
            code=regs.get(8)
            # The observed original call uses the sixth argument (r8).
            # Unresolved codes are not classified as peers.
            if pc!=0x816E79AC and not (code and code[0]=="const" and code[1]>>16==0x47):
                continue
            sp=regs.get(1)
            stack_args={}
            if sp and sp[0]=="stack":
                for off in (84,92):
                    stack_args[str(off)]=render(spills.get((sp[1]+off,4)))
            found.append({"owner":hx(entry),"site":hx(pc),
                          "control_code":hx(code[1]) if code and code[0]=="const" else None,
                          "argument_provenance":{f"r{k}":render(regs.get(k)) for k in range(3,11)},
                          "outgoing_stack_arguments":stack_args})
    observed=[r for r in found if r["site"]=="816E79AC"]
    if len(observed)!=1:
        raise ValueError("missing unique observed original device-control call")
    return {"observed_call":observed[0],
            "known_family_peers":[r for r in found if r is not observed[0]],
            "scope":"direct import calls in bounded functions; indirect and unresolved codes not classified",
            "response_semantics_verified":False}

def verified_offline_request(contract):
    """Require the independently recovered request shape, not its response."""
    call=contract["observed_call"]
    args=call["argument_provenance"]
    stack=call["outgoing_stack_arguments"]
    context={"kind":"argument","register":3}
    def const(v):return {"kind":"const","value":v}
    def field(n):return {"kind":"offset","base":context,"offset":n}
    if (call["owner"]!="816E7948" or call["site"]!="816E79AC"
        or call["control_code"]!="00474000"
        or args.get("r4")!=const(0) or args.get("r6")!=context
        or args.get("r7")!=field(4) or args.get("r9")!=const(0)
        or args.get("r10")!=const(0) or stack.get("84")!=field(16)
        or stack.get("92")!=const(4)):
        raise ValueError("original device-control ABI differs")
    cb=args.get("r5")
    if cb!=const(0x816E7410):
        raise ValueError("original device-control completion callback differs")
    return cb["value"]

def offline_request_lifecycle(image,base,pe,funcs,thunks):
    """Recover bounded consumer/worker bodies connected to the observed request.

    Addresses are anchored in the verified original initializer and the
    independently recovered second device-family call. This is static
    lifecycle evidence, not proof of an absent driver's return contract.
    """
    # The original initializer invokes the consumer at 816E8094 and passes
    # the worker pointer to a distinct registration routine at 816E8064.
    init=0x816E7FE8
    def word(pc):return struct.unpack_from(">I",image,pc-base)[0]
    def require_call(pc,target):
        if branch(pc,word(pc))!=(target,True):
            raise ValueError("original device lifecycle call differs at "+hx(pc))
    require_call(0x816E8094,0x816E7440)
    require_call(0x816E8064,0x816BA440)
    require_call(0x816E79AC,next(a for a,v in thunks.items()
        if v.get("name")=="NtDeviceIoControlFile" and branch(0x816E79AC,word(0x816E79AC))==(a,True)))
    # Validate the worker address construction from the actual instructions,
    # rather than treating any nearby executable constant as a callback.
    hi=operand(0x816E804C,word(0x816E804C))
    lo=operand(0x816E8060,word(0x816E8060))
    if (hi.get("kind")!="immediate" or hi.get("writes")!=11
        or lo.get("kind")!="register_offset" or lo.get("base")!=11 or lo.get("writes")!=3
        or (hi["value"]+lo["value"])&0xffffffff!=0x816E7A80):
        raise ValueError("original device worker pointer differs")
    roots={"initial_consumer":0x816E7440,"registered_worker":0x816E7A80,
           "second_family_request":0x816E7760}
    out={}
    for role,a in roots.items():
        extent=funcs.get(a)
        source="pdata_or_inventory"
        if extent is None:
            candidate=linear_export_extent(image,base,pe,a)
            if candidate:
                extent,source=candidate
            else:
                extent,source=512,"bounded_prefix_only"
        if extent>8192:
            extent,source=8192,"bounded_prefix_only"
        body=bounded_entry(image,base,pe,a,thunks,extent)
        if not body["operands"]:raise ValueError("empty device lifecycle body")
        targets=sorted({int(row["target"],16) for row in body["operands"]
            if row["kind"]=="branch" and row.get("target") and not row.get("import")
            and int(row["target"],16)!=a and int(row["target"],16) in funcs
            and funcs[int(row["target"],16)]<=8192})
        out[role]={"entry":hx(a),"boundary_kind":source,"body":body,
            "direct_bodies":{hx(t):bounded_entry(image,base,pe,t,thunks,funcs[t]) for t in targets}}
    return {"initializer":hx(init),"roles":out,"driver_semantics_verified":False}


def offline_notification_state(image,base,pe,funcs,thunks):
    """Prove the state-zero branch and inventory original device handle retirement.

    Only the original client control flow is classified; this is not a driver
    implementation and does not assign any authenticated result.
    """
    def op(pc):
        return operand(pc,struct.unpack_from(">I",image,pc-base)[0])
    # Recover both tables from the worker's actual address construction.
    def address(hi,lo,reg):
        h,l=op(hi),op(lo)
        if (h.get("kind")!="immediate" or h.get("writes")!=reg
            or l.get("kind")!="register_offset" or l.get("base")!=reg
            or l.get("writes")!=reg):
            raise ValueError("device state table materialization differs")
        return (h["value"]+l["value"])&0xffffffff
    state_table=address(0x816E7B30,0x816E7B34,12)
    code_table=address(0x816E7B40,0x816E7B48,12)
    load=op(0x816E7B38);rotate=op(0x816E7B3C)
    if (load.get("kind")!="indexed_load" or load.get("width")!=1
        or load.get("base")!=12 or load.get("index")!=11 or load.get("writes")!=0
        or rotate.get("kind")!="rotate_mask" or rotate.get("source")!=0
        or rotate.get("writes")!=0 or rotate.get("shift_or_reg")!=2
        or rotate.get("mask_start")!=0 or rotate.get("mask_end")!=29
        or op(0x816E7B54).get("via")!="ctr"):
        raise ValueError("device state dispatch differs")
    start=state_table-base
    if not 0<=start<=len(image)-13:raise ValueError("device state table outside image")
    targets=[code_table+4*i for i in image[start:start+13]]
    worker=0x816E7A80
    if worker not in funcs or any(not worker<=a<worker+funcs[worker]
                                  or not executable(pe,base,a) for a in targets):
        raise ValueError("device state destination outside worker")
    if targets[0]!=0x816E7B58:
        raise ValueError("device initial state destination differs")
    required={
        0x816E7AE0:{"kind":"memory_load","offset":-1956,"width":4},
        0x816E7AE8:{"kind":"compare_immediate","value":1},
        0x816E7B08:{"kind":"conditional_branch","target":"816E7FD0"},
        0x816E7B58:{"kind":"memory_load","base":31,"offset":8,"width":4},
        0x816E7B5C:{"kind":"compare_immediate","value":4},
        0x816E7B64:{"kind":"memory_load","base":31,"offset":16,"width":4},
        0x816E7B68:{"kind":"compare_immediate","value":0},
        0x816E7B84:{"kind":"branch","target":"816E7948","linked":True},
    }
    for pc,want in required.items():
        actual=op(pc)
        if any(actual.get(k)!=v for k,v in want.items()):
            raise ValueError("device notification gate differs "+hx(pc))
    # Recover nearby original users of the actual device-handle global
    # (not unrelated NtClose/cancellation calls in the rest of XAM).
    slot=0x81AAC0F8
    candidates=[]
    for a,n in sorted(funcs.items()):
        if n>8192 or n%4 or not 0x816E5000<=a<0x816EA000:continue
        words=body_words(image,base,a,n)
        if not any(w>>26==15 and not ((w>>16)&31)
                   and (w&65535)==0x81AB for w in words):continue
        _,states=flow(words,a)
        accesses=[];calls=[]
        for i,w in enumerate(words):
            pc=a+4*i;row=operand(pc,w)
            regs=states.get(pc,({},{}))[0]
            if row["kind"] in ("memory_load","memory_store"):
                r=regs.get(row["base"])
                if r and r[0]=="const" and (r[1]+row["offset"])&0xffffffff==slot:
                    accesses.append({"pc":hx(pc),"kind":row["kind"],
                                     "width":row["width"],"value":render(regs.get(row.get("source")))})
            dest=branch(pc,w)
            imp=thunks.get(dest[0],{}) if dest else {}
            if imp.get("name") in ("NtClose","NtCancelIoFile","NtCancelIoFileEx"):
                calls.append({"pc":hx(pc),"import":imp["name"],
                              "arguments":{f"r{k}":render(regs.get(k)) for k in range(3,6)}})
        if accesses and calls:
            candidates.append({"owner":hx(a),"slot_accesses":accesses,"calls":calls,
                               "body":bounded_entry(image,base,pe,a,thunks,n)})
    return {"state_table":hx(state_table),"branch_base":hx(code_table),
            "state_targets":[hx(a) for a in targets],
            "state_zero_requires_completed_nonzero_four_byte_record":True,
            "retirement_candidates":candidates,"driver_semantics_verified":False}

def guide_readiness_points(image, base, pe, thunks):
    # The original request handler tests readiness before performing the
    # hardware and application checks. Trace each branch's fallthrough and
    # the direct writers so a registered callback cannot be mistaken for
    # a ready Guide.
    sites = {
        0x816F0710: (0x419A0088, "readiness_check", "r11_class"),
        0x816F0714: (0x3D60815F, "readiness_passed", "observed"),
        0x816F0724: (0x40820074, "hardware_check", "r11_class"),
        0x816F0728: (0x38600000, "hardware_passed", "observed"),
        0x816F0734: (0x40820064, "application_check", "r3_class"),
        0x816F0738: (0x57AB063E, "application_passed", "observed"),
        0x81693AC8: (0x93AAC264, "write_81693AC8", "r29_class"),
        0x81694040: (0x916AC264, "write_81694040", "r11_class"),
        0x8169462C: (0x93C9C264, "write_8169462C", "r30_class"),
        0x816947F0: (0x916AC264, "write_816947F0", "r11_class"),
        0x81694E5C: (0x916AC264, "write_81694E5C", "r11_class"),
        0x816A02BC: (0x916AC264, "write_816A02BC", "r11_class"),
        0x816BDC58: (0x916AC264, "write_816BDC58", "r11_class"),
        0x816F0988: (0x2C030000, "reserve_ui_result", "r3_class"),
        0x816F09B0: (0x7C7F1B78, "submit_scene_result", "r3_class"),
        0x816F0D44: (0x7C781B78, "worker_result", "r3_class"),
        0x816CDDB4: (0x7C7A1B79, "scene_object_result", "r3_class"),
        0x816CDEEC: (0x4BFEA1AD, "scene_queued", "observed"),
        0x816CD7D4: (0x7C7E1B78, "scene_start_result", "r3_class"),
        0x816C9EEC: (0x3D6081AA, "system_buffer_allocation_result", "r3_class"),
        0x816C9F2C: (0x7C7A1B79, "system_device_creation_result", "r3_class"),
        0x816C9F3C: (0x907C1B00, "system_graphics_context", "r3_class"),
        0x816CD70C: (0x2C030000, "system_command_query_result", "r3_class"),
        0x816CD714: (0x807C1B18, "system_render_path", "observed"),
    }
    scene_calls = {0x816F0984: 0x4BFDA2DD, 0x816F09AC: 0x4BFDD3AD,
                   0x816F0D40: 0x4BFFFBC9, 0x816CDEE8: 0x4BFFFD99}
    if any(struct.unpack_from(">I", image, pc-base)[0] != insn
           for pc, insn in scene_calls.items()):
        raise ValueError("original Guide scene calls differ")
    scanout = {0x81842B18: 0x7CBF2B78, 0x81842B7C: 0x811F0020,
               0x81842B98: 0x550806BE, 0x81842B9C: 0x90E10058,
               0x81842BA8: 0x9101005C, 0x81842BF4: 0x38610050,
               0x81842BF8: 0x48230B7D}
    if (any(struct.unpack_from(">I", image, pc-base)[0] != insn
            for pc, insn in scanout.items()) or
        thunks.get(0x81A73774,{}).get("name")!="VdSetSystemCommandBuffer"):
        raise ValueError("original Guide scanout source or kernel export differs")
    if struct.unpack_from(">I", image, 0x816F0708 - base)[0] != 0x816BC264:
        raise ValueError("original Guide readiness load differs")
    start = 0x816A096C
    destination = branch(start, struct.unpack_from(">I", image, start-base)[0])
    if (not destination or not destination[1] or
        thunks.get(destination[0], {}).get("name") != "XexStartExecutable" or
        struct.unpack_from(">II", image, start-base-8) != (0x3D60816A, 0x386B0400)):
        raise ValueError("original executable-start callback differs")
    sites[start] = (0x483D2169, "executable_start_call", "observed")
    sites[0x816A0400] = (0x3D6081AA, "executable_start_callback", "observed")
    ui_completion = {
        0x816CEBB0: 0x917F00B0, 0x816CEBB8: 0x915F00B4,
        0x816CEBC0: 0x387F00C4, 0x816CEBC4: 0x483A3671,
    }
    if any(struct.unpack_from(">I", image, pc-base)[0] != insn
           for pc, insn in ui_completion.items()):
        raise ValueError("original XAM UI completion signal differs")
    sites[0x816CEBC8] = (0x38600000, "ui_initialized", "observed")
    trace = {}
    for pc, (insn, name, kind) in sites.items():
        if not executable(pe, base, pc) or struct.unpack_from(">I", image, pc-base)[0] != insn:
            raise ValueError("original Guide readiness site differs at " + hx(pc))
        trace[hx(pc)] = {"name": "guide_readiness_" + name,
                         "phase": "observed", "result_kind": kind}
    return trace


def scan(label,raw,image,meta,catalog,stubs):
    base=meta["image_base"];pe=pe_info(image,base);thunks={}
    for row in imports(image,base,parse_xex(raw)):
        lib=library(row["library"]);o=int(row["ordinal"],16)
        n,_=catalog.get((lib,o),("", "unknown"))
        for a in row["thunk_slots"]:thunks[a]={"name":n,"library":lib,"ordinal":f"{o:04X}","sdk_stub":n in stubs}
    funcs={a:n for a,n,_ in pe["functions"]}
    exports={}
    if label=="xam":
        for o,a in ordinal_exports(image,base,raw):
            name,_=catalog.get(("xam",o),("", "unknown"))
            if name in GUIDE_EXPORTS:exports[name]=a
        if exports!=GUIDE_EXPORTS:raise ValueError("original Guide export join differs")
        for a in exports.values():
            if a not in funcs and (extent:=linear_export_extent(image,base,pe,a)):
                funcs[a]=extent[0]
    # Include exact bounded tail wrappers for the observed callback dispatch
    # and startup path. These are not promoted to PDATA.
    if label=="xam":
        for a in INPUT_OWNERS:
            if a not in funcs and (extent:=linear_export_extent(image,base,pe,a)):
                funcs[a]=extent[0]
    inbound=collections.defaultdict(set);outbound=collections.defaultdict(set)
    by_owner=collections.defaultdict(list);call_sites=[];pointer_refs=[]
    roots=set(exports.values()) if label=="xam" else set()
    if label=="xam":roots|=SYSREQ_OWNERS|INPUT_OWNERS
    for a,n in sorted(funcs.items()):
        words=body_words(image,base,a,n)
        for i,w in enumerate(words):
            pc=a+4*i;dest=branch(pc,w)
            if dest:
                target,linked=dest
                if target in funcs and target!=a:
                    inbound[target].add((a,pc,linked))
                    outbound[a].add((target,pc,linked))
                imp=thunks.get(target)
                if imp and (imp["name"] in KERNEL|UI or
                            imp["name"] in {"XexLoadImage","XexUnloadImage","XexGetProcedureAddress"} and label=="hud"):
                    item={"owner":hx(a),"site":hx(pc),"target":hx(target),"linked":linked,"import":imp,**context(words,i,linked)}
                    call_sites.append(item);by_owner[a].append(item)
                    if imp["name"] in {"DrvSetSysReqCallback","XInputdNotify"}|UI:
                        roots.add(a)
            if i and label=="xam":
                ref=variable_reference(words[i-1],w)
                if ref and ref[0] in exports.values():
                    pointer_refs.append({"owner":hx(a),"site":hx(pc-4),"target":hx(ref[0]),"kind":ref[1]})
                    roots.add(a)
    if label=="xam":
        actual={int(c["owner"],16) for c in call_sites if c["import"]["name"]=="DrvSetSysReqCallback"}
        if actual!=SYSREQ_OWNERS:raise ValueError("system request owner set differs")
    # Capture registration arguments, callback candidate references, and full
    # exact owners. Non-PDATA export wrappers remain explicitly bounded.
    callbacks=[];extra=set();mask_sites=[]
    for a in sorted(roots):
        if a not in funcs:continue
        words=body_words(image,base,a,funcs[a])
        _,states=flow(words,a)
        for c in by_owner[a]:
            if c["import"]["name"] not in KERNEL:continue
            pc=int(c["site"],16);regs=states.get(pc,({},{}))[0]
            c["argument_provenance"]={f"r{k}":render(regs.get(k)) for k in range(3,9)}
            # Local address materialization may survive a conservative CFG
            # loss; keep candidates separate, never call them based on this.
            if c["import"]["name"]=="DrvSetSysReqCallback":
                candidates=[]
                i=(pc-a)//4
                for j in range(max(1,i-24),i):
                    ref=variable_reference(words[j-1],words[j])
                    if ref and ref[1]=="address_construction" and executable(pe,base,ref[0]):
                        candidates.append({"site":hx(a+4*(j-1)),"candidate":hx(ref[0])})
                        extra.add(ref[0])
                for k in range(3,9):
                    v=regs.get(k)
                    if v and v[0]=="const" and executable(pe,base,v[1]):
                        extra.add(v[1])
                callbacks.append({**c,"nearby_code_address_constructions":candidates})
        for i,w in enumerate(words):
            m=literal_mask(w)
            if m:mask_sites.append({"owner":hx(a),"site":hx(a+i*4),**m})
    roots|=extra
    lifecycle_refs=[]
    data_refs=[]
    nonadjacent_refs=[]
    startup_arguments=[]
    if label=="xam":
        targets=SYSREQ_OWNERS|extra|{0x816F0E70,0x816F0DE0,0x816F0AE0,0x816F3C48,0x816F0400,0x816F0F28,0x816CE8B0}
        global_slots={0x81AAC260,0x81AAC264}
        # A constructor may be reached from a callback table, not via bl.
        # Find exact data words and original code materializations separately.
        for sec in pe["sections"]:
            if sec["flags"]&0x20000000:continue
            lo=sec["rva"];hi=lo+sec["loaded_bytes"]
            for off in range(lo,hi-3,4):
                w=struct.unpack_from(">I",image,off)[0]
                if w in targets:
                    data_refs.append({"slot":hx(base+off),"target":hx(w),"section":sec["name"],
                      "neighbor_pointer_candidates":[{"slot":hx(base+j),"target":hx(v)}
                       for j in range(max(lo,off-24),min(hi-3,off+28),4)
                       if executable(pe,base,(v:=struct.unpack_from(">I",image,j)[0]))]})
        slot_targets={int(r["slot"],16) for r in data_refs if r["section"]!=".pdata"}
        # Unwind records are not callback registration tables. Search for
        # actual computed code pointers across intervening instructions and
        # CFG edges, with the existing conservative register transfer model.
        focus={0x816CE8B0,0x816F0F28,0x816F0DE0}
        for a,n in sorted(funcs.items()):
            words=body_words(image,base,a,n)
            lows={v&65535 for v in focus}
            his={((v+0x8000)>>16)&65535 for v in focus}|{v>>16 for v in focus}
            if not any(w>>26==15 and ((w>>16)&31)==0 and (w&65535) in his for w in words):continue
            if not any(w>>26 in (14,24) and (w&65535) in lows for w in words):continue
            _,states=flow(words,a)
            for i,w in enumerate(words):
                pc=a+4*i
                if pc not in states or w>>26 not in (14,24) or (w&65535) not in lows:continue
                rt,ra,_=registers(w)
                regs=states[pc][0]
                v=regs.get(ra if w>>26==14 else rt)
                if not v or v[0]!="const":continue
                low=w&65535
                if w>>26==14 and low&0x8000:low-=65536
                address=((v[1]+low) if w>>26==14 else (v[1]|low))&0xffffffff
                if address in focus:
                    nonadjacent_refs.append({"owner":hx(a),"site":hx(pc),"target":hx(address),
                        "register":rt if w>>26==14 else ra,"prior_constant":hx(v[1]&0xffffffff)})
                    roots.add(a)
        # Recover the actual original XAM startup work items, which are
        # registered through the common 816BA440 queue instead of called.
        for owner in (0x816968A8,0x816F0DF0,0x816CE8B0):
            words=body_words(image,base,owner,funcs[owner])
            _,states=flow(words,owner)
            for i,w in enumerate(words):
                pc=owner+4*i
                b=branch(pc,w)
                if not b or b[0]!=0x816BA440:continue
                regs=states.get(pc,({},{}))[0]
                startup_arguments.append({"owner":hx(owner),"site":hx(pc),
                    "registers":{f"r{k}":render(regs.get(k)) for k in range(3,7)}})
                for v in regs.values():
                    if v and v[0]=="const" and executable(pe,base,v[1]&0xffffffff):
                        roots.add(v[1]&0xffffffff)

        for a,n in sorted(funcs.items()):
            words=body_words(image,base,a,n)
            for i in range(1,len(words)):
                ref=variable_reference(words[i-1],words[i])
                if ref and ref[0] in targets|global_slots|slot_targets:
                    lifecycle_refs.append({"owner":hx(a),"pc":hx(a+4*(i-1)),"address":hx(ref[0]),"kind":ref[1]})
                    roots.add(a)
        # Explicitly identify original callers (including non-PDATA direct
        # branches) of the selected entrypoints; bounded owner evidence only.
        for sec in pe["sections"]:
            if not sec["flags"]&0x20000000:continue
            lo=sec["rva"];hi=lo+sec["loaded_bytes"]
            for off in range(lo,hi-3,4):
                w=struct.unpack_from(">I",image,off)[0]
                b=branch(base+off,w)
                if not b or b[0] not in targets:continue
                owners=[a for a,n,_ in pe["functions"] if a<=base+off<a+n]
                if len(owners)==1:
                    roots.add(owners[0])
                    lifecycle_refs.append({"owner":hx(owners[0]),"pc":hx(base+off),
                                           "address":hx(b[0]),"kind":"direct_branch"})
                else:lifecycle_refs.append({"owner":None,"pc":hx(base+off),"address":hx(b[0]),"kind":"unowned_direct_branch"})

    # Include the adjacent original leaf/tail targets and first two levels
    # of exact direct calls from the narrowly chosen input/Guide roots.
    chosen,truncated=forward(roots,outbound,limit=300,depth=2)
    focused=set(roots)|{a for a in chosen if a in funcs and chosen[a]<=1}
    if label=="hud":
        # Original HUD entry and guide-related imported UI calls.
        focused.add(0x913F8D00)
    bodies={hx(a):bounded_entry(image,base,pe,a,thunks,min(8192,funcs.get(a,256)))
            for a in sorted(focused) if executable(pe,base,a)}
    # Trace point selection: exact original exports and registration owners,
    # calls and continuations, and only actual branch outcomes in those owners.
    trace={}
    def mark(a,name,phase):
        if executable(pe,base,a):trace.setdefault(hx(a),{"name":name,"phase":phase})
    hardware_gate={};stalled_initializer={};offline_device={};waitable_storage_calls={}
    if label=="xam":
        # Live run 46082436669: first open succeeds, then the exact
        # unsupported device operation terminates the guest. Recover the
        # enclosing original call chain, not a guessed response value.
        site=0x816E7A38
        dst=branch(site,struct.unpack_from(">I",image,site-base)[0])
        if not dst or not dst[1] or thunks.get(dst[0],{}).get("name")!="NtOpenFile":
            raise ValueError("observed DeviceAuth open site differs")
        owners=[(a,n) for a,n in funcs.items() if a<=site<a+n]
        if len(owners)!=1:raise ValueError("ambiguous DeviceAuth owner")
        entry,extent=owners[0]
        body=bounded_entry(image,base,pe,entry,thunks,extent)
        owner_set={entry}
        # Direct callees contain any intermediate ioctl or bugcheck wrapper.
        for callee,_,_ in outbound[entry]:
            if callee in funcs and funcs[callee]<=8192:owner_set.add(callee)
        caller_set={a for a,_,_ in inbound[entry] if a in funcs and funcs[a]<=8192}
        offline_device={"observed_run":46082436669,"open_site":hx(site),"ioctl":"00474000",
                        "observed_input_bytes":0,"observed_output_bytes":4,
                        "owner":hx(entry),"body":body,
                        "callee_bodies":{hx(a):bounded_entry(image,base,pe,a,thunks,funcs[a]) for a in sorted(owner_set-{entry})},
                        "caller_bodies":{hx(a):bounded_entry(image,base,pe,a,thunks,funcs[a]) for a in sorted(caller_set)},
                        "response_semantics_verified":False,
                        "control_contract":offline_control_contract(image,base,funcs,thunks)}
        completion=verified_offline_request(offline_device["control_contract"])
        # The request supplies an APC callback and context even though it has
        # no input bytes. Recover the actual completion path and its direct
        # callees before assigning any semantics to the four-byte result.
        # A verified bounded callback does not establish driver behavior.
        # A verified callback pointer is not a verified function boundary.
        # Retail leaf/conditional callbacks may be absent from PDATA. Keep
        # the bounded executable prefix as evidence, not a complete body.
        completion_extent=funcs.get(completion)
        boundary_kind="inventory"
        if completion_extent is None:
            linear=linear_export_extent(image,base,pe,completion)
            if linear:
                completion_extent=linear[0]
                boundary_kind=linear[1]
            else:
                completion_extent=256
                boundary_kind="bounded_prefix_only"
        if completion_extent>8192:
            raise ValueError("oversized device completion callback")
        completion_body=bounded_entry(image,base,pe,completion,thunks,completion_extent)
        if not completion_body["operands"]:
            raise ValueError("empty device completion evidence")
        completion_targets=set()
        for row in completion_body["operands"]:
            if row["kind"]=="branch" and row.get("target") and not row.get("import"):
                target=int(row["target"],16)
                if target!=completion and target in funcs and funcs[target]<=8192:
                    completion_targets.add(target)
        offline_device["completion_contract"]={
            "entry":hx(completion),"body":completion_body,
            "boundary_kind":boundary_kind,
            "complete_body_verified":boundary_kind!="bounded_prefix_only",
            "direct_bodies":{hx(a):bounded_entry(image,base,pe,a,thunks,funcs[a])
                             for a in sorted(completion_targets)},
            "response_semantics_verified":False}
        offline_device["request_lifecycle"]=offline_request_lifecycle(image,base,pe,funcs,thunks)
        offline_device["notification_state"]=offline_notification_state(image,base,pe,funcs,thunks)
        print("OFFLINE_DEVICE owner",hx(entry),"bytes",extent,"direct callers",len(caller_set))
        # Integrated live run 46098090321 exposed these additional missing
        # kernel contracts. Recover the original caller's complete extent
        # and post-call result use, not an assumed handle/status signature.
        for callsite,name in ((0x816B7970,"ObGetWaitableObject"),
                              (0x8167EE34,"DrvSetContentStorageCallback"),
                              (0x8167EB90,"DrvGetContentStorageNotification")):
            target=branch(callsite,struct.unpack_from(">I",image,callsite-base)[0])
            if not target or not target[1] or thunks.get(target[0],{}).get("name")!=name:
                raise ValueError("observed kernel contract site differs: "+name)
            owners=[(a,n) for a,n in funcs.items() if a<=callsite<a+n]
            if len(owners)!=1:raise ValueError("ambiguous contract owner: "+name)
            address,size=owners[0]
            waitable_storage_calls[name]={"site":hx(callsite),"continuation":hx(callsite+4),
                "owner":hx(address),"body":bounded_entry(image,base,pe,address,thunks,size),
                "observed_run":46098090321,"abi_verified":False}
            print("ORIGINAL_CONTRACT",name,hx(address),size)
        from verify_metro_entries import storage_callback_hint
        callback,extent=storage_callback_hint(image,base,pe,raw)
        waitable_storage_calls["content_storage_callback"]={
            "entry":hx(callback),"linear_extent":extent,
            "body":bounded_entry(image,base,pe,callback,thunks,extent[0]),
            "registration_site":"8167EE34",
            "invocation_abi_verified":False,
        }
        def check(pc,**want):
            actual=operand(pc,struct.unpack_from(">I",image,pc-base)[0])
            if any(actual.get(k)!=v for k,v in want.items()):
                raise ValueError(f"hardware UI gate mismatch {pc:08X}: {actual}")
        # Original retail XAM uses this one hosted kernel variable in both
        # graphics startup and deferred system-UI initialization.
        hw=[r for r in imports(image,base,parse_xex(raw))
            if library(r["library"])=="xboxkrnl" and int(r["ordinal"],16)==0x156]
        if len(hw)!=1 or 0x815F0480 not in hw[0]["value_slots"]:
            raise ValueError("XboxHardwareInfo import slot mismatch")
        for pc,reg,offset in ((0x816C9EB0,11,1152),(0x816C9EB4,11,0),
                              (0x816966F4,28,1152),(0x816966F8,11,0)):
            check(pc,kind="memory_load",base=reg,offset=offset,writes=11,width=4)
        for pc,dest,sense in ((0x816C9EBC,0x816C9EC8,4),(0x81696700,0x81696748,12)):
            w=struct.unpack_from(">I",image,pc-base)[0]
            check(pc,kind="conditional_branch",target=hx(dest))
            if ((w>>21)&31,(w>>16)&31)!=(sense,2):
                raise ValueError(f"Guide hardware conditional mismatch {pc:08X}")
        for pc in (0x816C9EB8,0x816966FC):
            check(pc,kind="rotate_mask",mask_start=22,mask_end=22,shift_or_reg=0,source=11,writes=11)
        for pc,dest in ((0x81696724,0x816CEBD8),(0x816CEC70,0x816BA6B0),(0x816CEB58,0x816F0F28)):
            if branch(pc,struct.unpack_from(">I",image,pc-base)[0])!=(dest,True):
                raise ValueError(f"Guide initialization edge mismatch {pc:08X}")
        hardware_gate={"import_slot":"815F0480","ordinal":"0156","tested_mask":"00000200",
                       "graphics_test":"816C9EB8","startup_test":"816966FC",
                       "startup_branch":"81696700","skip_target":"81696748",
                       "ui_registrar":"816CEBD8","ui_worker":"816CE8B0"}
        for pc in (0x816C9EB8,0x816966FC):mark(pc,"hw_gate","test")
        for pc in (0x816C9EC0,0x816C9EC8,0x81696704,0x81696748):
            mark(pc,"hw_gate_path","observed")
        # The original UI initializer registers a graphics callback and
        # opens a resource-only XEX before reaching the Guide worker.
        for site,name,expected_import in (
            (0x816CE980,"graphics_register","VdRegisterXamGraphicsNotification"),
            (0x816CEA04,"hud_skin_load","XexLoadImage")):
            b=branch(site,struct.unpack_from(">I",image,site-base)[0])
            if not b or not b[1] or thunks.get(b[0],{}).get("name")!=expected_import:
                raise ValueError("original Guide graphics/skin trace site mismatch")
            mark(site,name,"call")
            mark(site+4,name,"return")
        mark(0x816CBFD8,"graphics_notification_callback","entry")
        # Verify original halfword switch entries before instrumenting the
        # two independently observed producers. The callback event is r4.
        for event,target in ((1,0x816CC01C),(9,0x816CC358)):
            entry=struct.unpack_from(">H",image,0x815FA3F0-base+2*(event-1))[0]
            if 0x816CC01C+entry!=target:
                raise ValueError("original graphics switch case mismatch")
            mark(target,"graphics_notification_event_"+str(event),"entry")
        for pc in (0x816C9EA0,0x81696558,0x816CEBD8):
            mark(pc,"guide_boot_"+hx(pc),"entry")
        for pc in (0x81696714,0x81696724,0x816CEC28,0x816CEC38,0x816CEC70,0x816CEC78):
            mark(pc,"guide_boot_"+hx(pc),"call")
            mark(pc+4,"guide_boot_"+hx(pc),"return")
    for name,a in exports.items():mark(a,name,"entry")
    for a in SYSREQ_OWNERS|extra if label=="xam" else ():
        mark(a,"sysreq_"+hx(a),"entry")
    if label=="xam":
        for a in (0x816CE8B0,0x816F0F28,0x816F0E70,0x816F0DF0,0x816F0AE0,0x816F06E8,0x816F3C48,0x816F0400,0x816F0DE0,
                  0x816D8AA8,0x816F0E84,0x816F0E88,0x816F0EC8,0x816F0ED0,0x816F0E40,0x816F0E44,
                  0x816F0710,0x816F0724,0x816F0734,0x816F0760,0x816F0764,0x816F0794,0x816F0C8C,0x816F0C90,
                  0x816F0D08,0x816F0DAC,0x816F0DCC,0x816F03F0):
            mark(a,"guide_lifecycle_"+hx(a),"observed")
        trace.update(guide_readiness_points(image, base, pe, thunks))
        for row in nonadjacent_refs:
            mark(int(row["owner"],16),"guide_init_registrar","entry")
            mark(int(row["site"],16),"guide_init_callback_materialized","observed")
        for row in startup_arguments:
            mark(int(row["site"],16),"startup_work_item","call")
            mark(int(row["site"],16)+4,"startup_work_item","return")
        # Live run 46033912824 entered this worker but did not reach the
        # hardware gate or registrar. Preserve earlier named gate markers.
        for pc,entry in deferred_trace_plan(bodies[hx(0x81696558)]["operands"]).items():
            trace.setdefault(pc,entry)
        stalled_initializer=stalled_initializer_evidence(image,base,pe,funcs,thunks)
        for pc,entry in stalled_initializer["trace_points"].items():trace.setdefault(pc,entry)
        for pc,entry in callback_stall_trace(image,base,pe,funcs,thunks).items():trace[pc]=entry
        # Verify the last observed import, and record a return only if the
        # original call actually returns. No key bytes or output are logged.
        site=0x8189956C
        b=branch(site,struct.unpack_from(">I",image,site-base)[0])
        if b and b[1] and thunks.get(b[0],{}).get("name")=="XeKeysExGetKey":
            trace[hx(site)]={"name":"deferred_key_service","phase":"call"}
            trace[hx(site+4)]={"name":"deferred_key_service","phase":"return"}
        # The sole original direct caller of the init wrapper is the UI
        # subsystem initializer. Probe every direct call/return in that
        # bounded original body to locate the first failing stage.
        for row in bodies[hx(0x816CE8B0)]["operands"]:
            if row["kind"]=="branch" and row["linked"]:
                a=int(row["pc"],16)
                mark(a,"ui_init_"+row["target"],"call")
                mark(a+4,"ui_init_"+row["target"],"return")
            elif row["kind"]=="conditional_branch":
                a=int(row["pc"],16)
                mark(a+4,"ui_init_branch_"+hx(a),"fallthrough")
                mark(int(row["target"],16),"ui_init_branch_"+hx(a),"taken_target")
    for c in callbacks:
        pc=int(c["site"],16)
        mark(pc,"DrvSetSysReqCallback","call")
        if c["linked"]:mark(pc+4,"DrvSetSysReqCallback","return")
        owner=int(c["owner"],16)
        for row in bodies[hx(owner)]["operands"]:
            if row["kind"]=="conditional_branch":
                a=int(row["pc"],16)
                mark(a+4,"sysreq_branch_"+hx(a),"fallthrough")
                target=int(row["target"],16)
                if owner<=target<owner+funcs[owner]:mark(target,"sysreq_branch_"+hx(a),"taken_target")
    for c in call_sites:
        if c["import"]["name"] in UI|{"XInputdNotify","XInputdRawState"}:
            a=int(c["site"],16);mark(a,c["import"]["name"],"call")
            if c["linked"]:mark(a+4,c["import"]["name"],"return")
    if label=="hud":mark(0x913F8D00,"HUD","entry")
    for pc,entry in device_trace_plan(label,image,base,raw,thunks).items():trace.setdefault(pc,entry)
    return {"exports":{k:hx(v) for k,v in exports.items()},"sysreq_registrations":callbacks,
      "input_and_ui_calls":call_sites,"possible_guide_bit_tests":mask_sites,
      "export_address_references":pointer_refs,"lifecycle_refs":lifecycle_refs,"data_pointer_refs":data_refs,"computed_callback_refs":nonadjacent_refs,"startup_work_items":startup_arguments,"callback_candidates":[hx(a) for a in sorted(extra)],
      "reverse_graph":ancestors(roots,inbound,max_depth=3,max_nodes=1000),
      "forward_graph":{"nodes":{hx(a):n for a,n in chosen.items()},"truncated":truncated},
      "bodies":bodies,"trace_points":trace,"hardware_gate":hardware_gate,"stalled_initializer":stalled_initializer,"offline_device":offline_device,"waitable_storage_calls":waitable_storage_calls}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sdk",type=Path,required=True)
    p.add_argument("--lzx",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    if not a.output.resolve().is_relative_to(ROOT/"build"):p.error("build output only")
    catalog,stubs=sdk_catalog(a.sdk);members=parse(original("pirs"))
    result={"scope":"Verified original image metadata; static candidates are not invoked.","modules":{}}
    for label,raw in (("xam",members["$flash_xam.xex"]["payload"]),("hud",members["$flash_hud.xex"]["payload"]),("dash",original("dash_basic"))):
        if label=="xam" and sha(raw)!=EXPECTED["xam_17559"] or label=="hud" and sha(raw)!=HUD_SHA:raise ValueError("original XEX identity")
        image,meta=decode(raw,a.lzx.resolve())
        if label in DIGESTS and meta["sha256"]!=DIGESTS[label]:raise ValueError("decoded image identity")
        row=scan(label,raw,image,meta,catalog,stubs);result["modules"][label]=row
        print(label,"sysreq",len(row["sysreq_registrations"]),"callback candidates",row["callback_candidates"],
            "trace points",len(row["trace_points"]),"bodies",len(row["bodies"]))
        for c in row["sysreq_registrations"]:print(c["site"],c["argument_provenance"],c["nearby_code_address_constructions"])
        print("lifecycle pointer references",row["data_pointer_refs"],"code refs",len(row["lifecycle_refs"]))
        print("computed callback refs",row["computed_callback_refs"],"startup work items",row["startup_work_items"])
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
