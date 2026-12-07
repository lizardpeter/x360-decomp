#!/usr/bin/env python3
"""Original 17559 dashboard, HUD and XAM import bindings, derived from the verified images.

The SDK fork (tools/sdk_pin.py) carries the routing tables generated from this
inventory. tools/verify_sdk_fork.py checks the two still agree.
"""
import json
import re
from prepare_recompilation import ROOT, EXPECTED
from stage_metro_xam_aot import rows, HUD_SHA, verify_bindings

MATCH = re.compile(r"REX_EXPORT\(xam,\s*0x([0-9a-fA-F]+),\s*(\w+),\s*(kFunction|kVariable)\)")

DATA_ORDINAL = 0x03DB

def one_address(s):
    if not re.fullmatch(r"[0-9A-Fa-f]{8}",s):
        raise ValueError("expected one original address: "+s)
    n=int(s,16)
    if not n or n&3:raise ValueError("unaligned or null address")
    return n

def section(meta, a, size=4):
    sections=[s for s in meta["pe"]["sections"]
              if meta["image_base"]+s["rva"]<=a and
              a+size<=meta["image_base"]+s["rva"]+s["loaded_bytes"]]
    if len(sections)!=1:raise ValueError(f"address not uniquely in original section {a:08X}")
    return sections[0]["flags"]

def catalog(source):
    result={}
    for ordinal,name,kind in MATCH.findall(source):
        n=int(ordinal,16)
        if n in result:raise ValueError("duplicate SDK ordinal")
        result[n]=(name,kind)
    if len(result)<100:raise ValueError("incomplete SDK export catalog")
    return result

def inventory(imports,exports,dash,xam,sdk=None):
    for name,meta in (("dash_17559",dash),("xam_17559",xam)):
        if meta["state"]!="verified" or meta["source_sha256"]!=EXPECTED[name]:
            raise ValueError("unverified image "+name)
    targets={}
    for e in exports:
        o=int(e["ordinal"],16)
        if o in targets:raise ValueError("duplicate retail export ordinal")
        targets[o]=e["address"]
    out=[]
    slots=set();thunks=set();ordinals=set()
    for r in imports:
        if r["library"]!="xam.xex":continue
        o=int(r["ordinal"],16)
        v=one_address(r["value_slots"])
        t=one_address(r["thunk_slots"])
        if o in ordinals or t in thunks or v in slots:
            raise ValueError("ambiguous original import")
        if o not in targets:raise ValueError(f"missing retail export {o:04X}")
        a=one_address(targets[o])
        flags=section(xam,a)
        data=not bool(flags&0x20000000)
        if data!=(o==DATA_ORDINAL) or (data and not flags&0x80000000):
            raise ValueError(f"unexpected original export kind {o:04X}")
        if not section(dash,t,16)&0x20000000 or section(dash,v)&0x20000000:
            raise ValueError(f"unexpected import slot/thunk section {o:04X}")
        item={"ordinal":o,"slot":v,"thunk":t,"target":a,"data":data}
        if sdk is not None:
            name,kind=sdk.get(o,("", "missing"))
            if kind!="missing" and (kind=="kVariable")!=data:
                raise ValueError(f"SDK/retail export type mismatch {o:04X}")
            item.update(sdk_symbol=name,sdk_kind=kind)
        out.append(item);slots.add(v);thunks.add(t);ordinals.add(o)
    if len(out)!=522 or sum(x["data"] for x in out)!=1:
        raise ValueError("unexpected import census")
    return sorted(out,key=lambda x:x["ordinal"])

def original_inventory(sdk=None):
    return inventory(rows(ROOT/"analysis/dash_17559/imports.tsv"),
                     rows(ROOT/"analysis/xam_17559/exports.tsv"),
                     json.loads((ROOT/"analysis/dash_17559/decoded.json").read_text()),
                     json.loads((ROOT/"analysis/xam_17559/decoded.json").read_text()),sdk)

def hud_inventory():
    hud=json.loads((ROOT/"analysis/hud_17559/decoded.json").read_text())
    xam=json.loads((ROOT/"analysis/xam_17559/decoded.json").read_text())
    if hud["state"]!="verified" or hud["source_sha256"]!=HUD_SHA or hud["image_base"]!=0x913E0000:
        raise ValueError("unverified HUD identity")
    if xam["state"]!="verified" or xam["source_sha256"]!=EXPECTED["xam_17559"]:
        raise ValueError("unverified XAM identity")
    exports={int(r["ordinal"],16):one_address(r["address"]) for r in rows(ROOT/"analysis/xam_17559/exports.tsv")}
    out=[]
    for r in rows(ROOT/"analysis/hud_17559/imports.tsv"):
        if r["library"]!="xam.xex":continue
        o=int(r["ordinal"],16)
        v,t=one_address(r["value_slots"]),one_address(r["thunk_slots"])
        a=exports[o]
        if not section(hud,t,16)&0x20000000 or section(hud,v)&0x20000000 or not section(xam,a)&0x20000000:
            raise ValueError("HUD import section mismatch")
        out.append({"ordinal":o,"slot":v,"thunk":t,"target":a,"data":False})
    if len(out)!=233 or any(len({r[k] for r in out})!=233 for k in ("ordinal","slot","thunk")):
        raise ValueError("HUD import census mismatch")
    return sorted(out,key=lambda r:r["ordinal"])

def header(bindings):
    code=[x for x in bindings if not x["data"]]
    return ("#pragma once\n#include <array>\n"
            "inline constexpr std::array<Binding, 521> kRetailFunctionBindings{{\n"+
            "".join(f"    {{0x{x['ordinal']:04X}u, 0x{x['thunk']:08X}u, 0x{x['target']:08X}u, 0x{x['slot']:08X}u}},\n" for x in code)+"}};\n")

VALUE_SLOTS = {
    0x0546: 0x92000BC4,
    0x0547: 0x92000BCC,
    0x0548: 0x92000BC8,
    0x0549: 0x92000BD0,
    0x054B: 0x920005D0,
}

VARIABLE_ORDINAL = 0x03DB

VARIABLE_SLOT = 0x92000550

VARIABLE_THUNK_SLOT = 0x9293D11C

VARIABLE_TARGET = 0x81A87F20

def verify_slots(imports, exports):
    verify_bindings(imports, exports)
    for ordinal, slot in VALUE_SLOTS.items():
        matches = [r for r in imports if r["library"] == "xam.xex" and
                   int(r["ordinal"], 16) == ordinal]
        if len(matches) != 1 or matches[0]["value_slots"] != f"{slot:08X}":
            raise ValueError(f"unexpected Metro value slot {ordinal:04X}")

    # This is a data import, not a thunk. Verify both ends against the
    # hash-verified retail images and require a writable, non-executable XAM
    # section before hard-wiring the guest address.
    imports_3db = [r for r in imports if r["library"] == "xam.xex" and
                   int(r["ordinal"], 16) == VARIABLE_ORDINAL]
    exports_3db = [r for r in exports if int(r["ordinal"], 16) == VARIABLE_ORDINAL]
    if (len(imports_3db) != 1 or imports_3db[0]["value_slots"] != f"{VARIABLE_SLOT:08X}" or
            imports_3db[0]["thunk_slots"] != f"{VARIABLE_THUNK_SLOT:08X}" or len(exports_3db) != 1 or
            int(exports_3db[0]["address"], 16) != VARIABLE_TARGET):
        raise ValueError("unexpected Metro g_XuiAutomation import/export binding")
    meta = json.loads((ROOT/"analysis/xam_17559/decoded.json").read_text())
    if meta.get("state") != "verified" or meta.get("source_sha256") != EXPECTED["xam_17559"]:
        raise ValueError("unverified retail XAM image for data import")
    in_writable_data = any(
        (section["flags"] & 0x80000000) and not (section["flags"] & 0x20000000) and
        meta["image_base"] + section["rva"] <= VARIABLE_TARGET and
        VARIABLE_TARGET + 4 <= meta["image_base"] + section["rva"] + section["loaded_bytes"]
        for section in meta["pe"]["sections"]
    )
    if VARIABLE_TARGET & 3 or not in_writable_data:
        raise ValueError("g_XuiAutomation is not in a verified writable XAM data section")

def verify_variable_catalog(source):
    if not re.search(
            r"REX_EXPORT\(xam,\s*0x000003DB,\s*g_XuiAutomation,\s*kVariable\)",
            source):
        raise ValueError("SDK XAM catalog does not identify 03DB as g_XuiAutomation variable")

def verify_skin_inventory():
    meta=json.loads((ROOT/"analysis/huduiskin_17559/decoded.json").read_text())
    if (meta.get("state")!="verified" or meta.get("pe") is not None or
        meta.get("source_sha256")!="fdbe68d20fa6b013282ce8f21cebddc34fe4e3a92a71c28983d63f288d2252cc" or
        meta.get("sha256")!="d7cc1f96a9ac09853d325c9522ba257e5e23c43c819de5007f36fb49e33cedf4" or
        meta.get("image_base")!=0x90F90000 or meta.get("image_bytes")!=233472 or
        meta.get("distinct_imports")!=0 or meta.get("resource_count")!=2):
        raise ValueError("original HUD skin inventory mismatch")
    records=json.loads((ROOT/"analysis/huduiskin_17559/resource_hashes.json").read_text())
    if [(r["id"],r["address"],r["bytes"],r["magic"]) for r in records]!=[
            ("skin","90F90000",75851,"5855495a"),("xam","90FA2880",156069,"5855495a")]:
        raise ValueError("original HUD skin resource layout mismatch")


def verify_import_records():
    metadata=json.loads((ROOT/"analysis/dash_17559/xex.json").read_text())
    libraries=metadata["imports"]
    if len(libraries)!=3 or [x["slot_count"] for x in libraries]!=[623,421,584]:
        raise ValueError("unexpected original record inventory")
    if any(libraries[0][k]!=libraries[1][k] for k in
           ("library","library_id","version","minimum_version")):
        raise ValueError("repeated library identities differ")
    addresses=[a for r in libraries for a in r["slot_addresses"]]
    if len(set(addresses))!=1628 or len(addresses)!=1628:
        raise ValueError("original record addresses are not unique")
