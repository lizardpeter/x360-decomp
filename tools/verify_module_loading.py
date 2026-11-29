#!/usr/bin/env python3
"""Validate native mapping and ordinal resolution using both original loaded images."""
import argparse
import csv
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from analyze_decoded import pe_info, imports, ordinal_exports
from decode_image import decode
from fetch_originals import ROOT, config
from audit_kernel_candidate import inventory
from pirs import parse as parse_pirs
from verify_xui_resources import source
from xex import parse

def write_module(temp,name,ident,raw,lzx,summary):
    image,info=decode(raw,lzx)
    expected=summary[ident]
    assert info["sha256"]==expected["sha256"] and info["image_base"]==expected["image_base"]
    pe=pe_info(image,info["image_base"])
    assert pe["entry_point"]==expected["pe"]["entry_point"]
    assert pe["sections"]==expected["pe"]["sections"]
    rows=imports(image,info["image_base"],parse(raw))
    recorded=list(csv.DictReader((ROOT/"analysis"/ident/"imports.tsv").open(),delimiter="\t"))
    actual=[dict(library=r["library"],ordinal=r["ordinal"],value_slots=",".join(f"{x:08X}" for x in r["value_slots"]),thunk_slots=",".join(f"{x:08X}" for x in r["thunk_slots"])) for r in rows]
    assert actual==recorded
    output=[f"M {name} {ident} {info['image_base']} {len(image)} {pe['entry_point']}"]
    output.extend(f"S {info['image_base']+r['rva']} {r['loaded_bytes']} {r['flags']}" for r in pe["sections"] if r["loaded_bytes"])
    for r in rows:
        for kind,key in enumerate(("value_slots","thunk_slots")):
            output.extend(f"I {a} {r['library']} {int(r['ordinal'],16)} {kind}" for a in r[key])
    if ident=="xam_17559":
        exports=ordinal_exports(image,info["image_base"],raw)
        recorded=list(csv.DictReader((ROOT/"analysis"/ident/"exports.tsv").open(),delimiter="\t"))
        assert [(f"{o:04X}",f"{a:08X}") for o,a in exports]==[(r["ordinal"],r["address"]) for r in recorded]
        output.extend(f"E {o} {a}" for o,a in exports)
    binary=temp/(ident+".bin");manifest=temp/(ident+".tsv")
    binary.write_bytes(image);manifest.write_text("\n".join(output)+"\n")
    return [str(manifest),str(binary)]

def write_kernel(temp,path):
    image=path.read_bytes()
    spec=config()["recovered_kernel"]
    if len(image)!=spec["bytes"] or hashlib.sha256(image).hexdigest()!=spec["sha256"]:
        raise ValueError("not the pinned recovered retail kernel")
    with (ROOT/"analysis/modules/kernel-import-catalog.tsv").open() as f:
        catalog={int(r["ordinal"],16):r for r in csv.DictReader(f,delimiter="\t")}
    info=inventory(image,spec["sha256"],catalog)
    if info["matching_export_kinds"]!=519 or len(info["exports"])!=921:
        raise ValueError("unexpected recovered kernel exports")
    base=info["image_base"]
    pe=info["pe"]
    output=[f"M xboxkrnl.exe kernel_17559 {base} {len(image)} {pe['entry_point']}"]
    output.extend(f"S {base+r['rva']} {r['loaded_bytes']} {r['flags']}" for r in pe["sections"] if r["loaded_bytes"])
    output.extend(f"E {int(r['ordinal'],16)} {int(r['address'],16)}" for r in info["exports"] if r["address"] is not None)
    manifest=temp/"kernel_17559.tsv"
    manifest.write_text("\n".join(output)+"\n")
    # The native probe maps original bytes without patching or executing them.
    return [str(manifest),str(path.resolve())]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("probe",type=Path);p.add_argument("--lzx",required=True,type=Path);p.add_argument("--kernel",type=Path);a=p.parse_args()
    summary=json.loads((ROOT/"analysis/decoded_summary.json").read_text())
    pirs=parse_pirs(source("pirs"))
    with tempfile.TemporaryDirectory() as d:
        temp=Path(d)
        dash=write_module(temp,"dash.xex","dash_17559",source("dash_basic"),None,summary)
        xam=write_module(temp,"xam.xex","xam_17559",pirs["$flash_xam.xex"]["payload"],a.lzx.resolve(),summary)
        kernel=write_kernel(temp,a.kernel) if a.kernel else []
        output=subprocess.check_output([str(a.probe.resolve()),*dash,*xam,*kernel],text=True)
    counts=dict((k,int(v)) for k,v in (token.split("=") for token in output.split()))
    expected=dict(slots=2534,xam_ordinals=522,resolved_slots=1043,nonexec_thunks=1,kernel_missing_slots=1490,kernel_ordinals=519,xam_exports=1606,exec_exports=1604,data_exports=2)
    if a.kernel:
        expected.update(kernel_missing_slots=0,kernel_resolved_slots=1490,kernel_exports=921,kernel_exec_exports=886,kernel_data_exports=35)
    assert counts==expected,counts
    print("Verified dashboard/XAM native image mapping and ordinal resolution:",output.strip())

if __name__=="__main__":main()
