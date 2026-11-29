#!/usr/bin/env python3
"""Inventory an independently supplied, already decoded, loaded kernel PE candidate.

This is structural analysis only. It does not establish firmware provenance,
decrypt boot firmware, apply updates, or promote a candidate to verified status.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
from analyze_decoded import pe_info, le
from decode_image import span
from fetch_originals import ROOT

BASE=0x80040000
MAX_IMAGE=32*1024*1024

def exports(image, pe, opt, catalog):
    # Standard little-endian PE export directory candidate. Other formats
    # remain unsupported until observed in an independently validated kernel.
    if le(image,opt+92)<1:
        return None
    rva,size=le(image,opt+96),le(image,opt+100)
    if not rva and not size:
        return None
    if size<40:raise ValueError("truncated export directory")
    span(image,rva,size)
    first,count,table=le(image,rva+16),le(image,rva+20),le(image,rva+28)
    if not count or count>65536 or first+count>65536:
        raise ValueError("invalid export ordinal range")
    span(image,table,count*4)
    rows=[]
    for i in range(count):
        value=le(image,table+4*i)
        if not value:continue
        ordinal=first+i
        ref=catalog.get(ordinal,{})
        if rva<=value<rva+size:
            # Forwarders are not callable addresses.
            end=image.find(b"\0",value,rva+size)
            if end<0:raise ValueError("unterminated export forwarder")
            kind="forwarder";address=None
        else:
            sections=[s for s in pe["sections"] if s["rva"]<=value<s["rva"]+s["loaded_bytes"]]
            if len(sections)!=1:raise ValueError("export not in unique loaded section")
            kind="function" if sections[0]["flags"]&0x20000000 else "variable"
            if kind=="function" and value%4:raise ValueError("unaligned function export")
            address=f"{BASE+value:08X}"
        rows.append({"ordinal":f"{ordinal:04X}","address":address,"kind":kind,
                     "reference_name":ref.get("name"),"reference_kind":ref.get("reference_kind")})
    return rows

def inventory(image,expected_sha,catalog):
    if not 0<len(image)<=MAX_IMAGE:
        raise ValueError("kernel candidate size outside supported bounds")
    digest=hashlib.sha256(image).hexdigest()
    if digest!=expected_sha:raise ValueError("candidate SHA-256 mismatch")
    if image[:2]!=b"MZ":raise ValueError("expected already decoded loaded PE, not CE/CF/CG")
    p=le(image,0x3c);opt=p+24
    if le(image,p+20,2)<0xe0:raise ValueError("incomplete PE32 optional header")
    n=le(image,p+6,2)
    if not 1<=n<=96:raise ValueError("unsupported section count")
    if le(image,opt+28)!=BASE:raise ValueError("unexpected kernel preferred address")
    if le(image,opt+56)!=len(image):raise ValueError("not a complete loaded PE image")
    pe=pe_info(image,BASE)
    sections=sorted((s for s in pe["sections"] if s["virtual_bytes"]),key=lambda s:s["rva"])
    end=le(image,opt+60)
    for s in sections:
        if s["rva"]<end or s["loaded_bytes"]!=s["virtual_bytes"]:
            raise ValueError("overlapping or incomplete loaded section")
        end=s["rva"]+s["virtual_bytes"]
        if end>len(image):raise ValueError("section outside image")
    if not any(s["flags"]&0x20000000 and BASE+s["rva"]<=pe["entry_point"]<BASE+s["rva"]+s["loaded_bytes"] for s in sections):
        raise ValueError("entry outside executable section")
    funcs=pe.pop("functions")
    rows=exports(image,pe,opt,catalog)
    matched=[] if rows is None else [r for r in rows if r["reference_kind"]==r["kind"]]
    return {"state":"structural-candidate","sha256":digest,"image_bytes":len(image),"image_base":BASE,
            "pe":pe,"pdata_functions":len(funcs),
            "functions":[{"address":f"{a:08X}","size":s,"packed":f"{p:08X}"} for a,s,p in funcs],
            "exports":rows,"reference_ordinals":len(catalog),"matching_export_kinds":len(matched),
            "unmatched_reference_ordinals":sorted(set(f"{o:04X}" for o in catalog)-{r["ordinal"] for r in matched}),
            "retail_17559_identity_verified":False,"original_driver_semantics_verified":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("image",type=Path)
    p.add_argument("--sha256",required=True,help="Expected digest supplied independently of the image")
    p.add_argument("--receipt",type=Path,required=True)
    a=p.parse_args()
    out=a.receipt.resolve()
    if not out.is_relative_to((ROOT/"build").resolve()):p.error("receipt must be under ignored build/")
    if a.image.stat().st_size>MAX_IMAGE:p.error("candidate exceeds supported size")
    with (ROOT/"analysis/modules/kernel-import-catalog.tsv").open() as f:
        catalog={int(r["ordinal"],16):r for r in csv.DictReader(f,delimiter="\t")}
    report=inventory(a.image.read_bytes(),a.sha256.lower(),catalog)
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(report,indent=2)+"\n")
    print("Candidate only:",report["pdata_functions"],"PDATA functions;",report["matching_export_kinds"],"reference ordinal/kind matches")

if __name__=="__main__":
    main()
