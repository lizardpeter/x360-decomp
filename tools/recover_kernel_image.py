#!/usr/bin/env python3
"""Apply the pinned original system update to its base using a separate reference tool.

Only the receipt is published. Firmware output is local, unmodified, never executed.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from fetch_originals import ROOT
from prepare_recompilation import original
from pirs import parse
from verify_kernel_sources import audit
from audit_kernel_candidate import inventory, BASE, MAX_IMAGE

REFERENCE="e780331d0a561405f756f75be81c66f1b6a12fa5"
HV_BYTES=0x40000

def digest(data):return hashlib.sha256(data).hexdigest()

def ce_blocks(data):
    if len(data)<48 or data[:4]!=b"CE\x07\x60" or int.from_bytes(data[12:16],"big")!=len(data):
        raise ValueError("invalid CE extent or identity")
    size=int.from_bytes(data[40:44],"big")
    if size!=1179648 or data[44:48]!=bytes(4):
        raise ValueError("unexpected CE plaintext layout")
    off=48;decoded=0;count=0
    while decoded<size:
        if off>len(data)-4:raise ValueError("truncated CE block")
        c=int.from_bytes(data[off:off+2],"big")
        n=int.from_bytes(data[off+2:off+4],"big")
        if not c or not 0<n<=0x8000 or off+4+c>len(data) or decoded+n>size:
            raise ValueError("invalid CE block extent")
        off+=4+c;decoded+=n;count+=1
    if off!=len(data):raise ValueError("unexpected CE tail")
    return {"blocks":count,"decoded_bytes":decoded,"consumed_bytes":off}

def run_reference(tool,args,signature=False):
    # Upstream prints key material. Never forward its stdout/stderr into CI logs.
    result=subprocess.run([str(tool),*map(str,args)],stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT,timeout=90,check=False)
    log=result.stdout.decode("utf-8","replace")
    if result.returncode:
        safe_errors=["base kernel hash did not match expected","updated kernel hash did not match expected",
                     "CG checksum does not match CF header","failed to decrypt CF","failed to decrypt CG",
                     "decompression failed","mismatching base kernel version","failed to apply the kernel patch"]
        reason=next((s for s in safe_errors if s in log),"unclassified reference tool failure")
        raise ValueError(f"{args[0]} exit {result.returncode}: {reason}")
    if signature and "CF signature: signed" not in log:
        raise ValueError("reference tool did not confirm retail CF signature")

def split_loaded_image(data):
    if not HV_BYTES+64<=len(data)<=HV_BYTES+MAX_IMAGE:
        raise ValueError("unexpected combined firmware extent")
    if data[:2]!=b"NN" or data[HV_BYTES:HV_BYTES+2]!=b"MZ":
        raise ValueError("unexpected HV or kernel header")
    p=HV_BYTES+int.from_bytes(data[HV_BYTES+0x3c:HV_BYTES+0x40],"little")
    if p<HV_BYTES+64 or p>len(data)-0x60 or data[p:p+4]!=b"PE\0\0":
        raise ValueError("unexpected combined kernel PE header")
    size=int.from_bytes(data[p+24+56:p+24+60],"little")
    if not 0<size<=len(data)-HV_BYTES:raise ValueError("incomplete loaded kernel")
    return data[HV_BYTES:HV_BYTES+size]

def recover(tool,output):
    report={"state":"source-audited","reference_revision":REFERENCE}
    sources=audit()
    ce=original("kernel_base_ce1888")
    update=parse(original("pirs"))["xboxupd.bin"]["payload"]
    report["sources"]=sources;report["ce_blocks"]=ce_blocks(ce)
    with tempfile.TemporaryDirectory(dir=output) as td:
        folder=Path(td);ce_path=folder/"ce.bin";update_path=folder/"update.bin"
        # Upstream aligns CE length and reads from its payload pointer; provide
        # bounded zero guard bytes in a temporary copy, not the pinned original.
        ce_path.write_bytes(ce+bytes(64));update_path.write_bytes(update)
        base=folder/"base.bin";target=folder/"target.bin"
        run_reference(tool,["decompress",ce_path,base])
        base_bytes=base.read_bytes()
        if len(base_bytes)!=report["ce_blocks"]["decoded_bytes"] or base_bytes[:4]!=b"NN\x07\x60":
            raise ValueError("unexpected decompressed base identity")
        report["base_hv_kernel_sha256"]=digest(base_bytes)
        run_reference(tool,["xboxupd",update_path,base,target],signature=True)
        if target.stat().st_size>HV_BYTES+MAX_IMAGE:raise ValueError("recovered output too large")
        result=target.read_bytes()
        report.update(state="delta-recovered",cf_signature_verified_by_reference=True,
                      base_and_target_hashes_verified_by_reference=True,
                      recovered_bytes=len(result),recovered_sha256=digest(result),
                      hv_header_version=int.from_bytes(result[2:4],"big"))
        # Keep byte-verified combined output even if the structural candidate
        # parser requires adjustments for the actual retail kernel layout.
        (output/"hv_kernel_17559.bin").write_bytes(result)
        (output/"recovery.json").write_text(json.dumps(report,indent=2)+"\n")
        image=split_loaded_image(result)
        with (ROOT/"analysis/modules/kernel-import-catalog.tsv").open() as f:
            catalog={int(r["ordinal"],16):r for r in csv.DictReader(f,delimiter="\t")}
        candidate=inventory(image,digest(image),catalog)
        version=next((r for r in candidate["exports"] or [] if r["ordinal"]=="0158" and r["kind"]=="variable"),None)
        if version is None:raise ValueError("kernel version export absent")
        offset=int(version["address"],16)-BASE
        if offset>len(image)-8:raise ValueError("truncated version export")
        fields=[int.from_bytes(image[offset+i:offset+i+2],"big") for i in range(0,8,2)]
        if fields[:3]!=[2,0,17559]:raise ValueError("unexpected XboxKrnlVersion")
        report.update(state="kernel-inventoried",kernel_version=fields,kernel_sha256=digest(image),
                      kernel_bytes=len(image),pdata_functions=candidate["pdata_functions"],
                      matching_export_kinds=candidate["matching_export_kinds"],
                      reference_ordinals=candidate["reference_ordinals"])
        (output/"xboxkrnl_17559.image.bin").write_bytes(image)
        (output/"candidate.json").write_text(json.dumps(candidate,indent=2)+"\n")
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reference",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();reference=a.reference.resolve();output=a.output.resolve()
    if not output.is_relative_to((ROOT/"build").resolve()):p.error("output must be ignored build/")
    if subprocess.check_output(["git","-C",str(reference),"rev-parse","HEAD"],text=True).strip()!=REFERENCE:
        p.error("unexpected reference revision")
    output.mkdir(parents=True,exist_ok=True)
    receipt=output/"recovery.json"
    for name in ("recovery.json","candidate.json","hv_kernel_17559.bin","xboxkrnl_17559.image.bin"):
        (output/name).unlink(missing_ok=True)
    try:report=recover(reference/"xenon-bltool",output)
    except (ValueError,subprocess.TimeoutExpired) as e:
        report=json.loads(receipt.read_text()) if receipt.exists() else {"state":"recovery-failed","reference_revision":REFERENCE}
        report["error"]=str(e) if isinstance(e,ValueError) else "reference tool timed out"
        receipt.write_text(json.dumps(report,indent=2)+"\n")
        print(json.dumps(report,indent=2))
        raise SystemExit(1)
    receipt.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    main()
