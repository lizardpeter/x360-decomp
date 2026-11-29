#!/usr/bin/env python3
"""Read-only identity and extent audit of pinned kernel source candidates."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile
from fetch_originals import ROOT, config
from prepare_recompilation import original
from pirs import parse
from verify_retail_firmware import authenticate

UPDATE_SHA="2f85e912775b12f0740dd86ab518d303c7ba6fe837a05cad7d951c433376d537"
def sha(data):
    return hashlib.sha256(data).hexdigest()

def header(data,offset,magic,version,size):
    if offset<0 or offset>len(data)-16:
        raise ValueError("truncated firmware component header")
    declared=int.from_bytes(data[offset+12:offset+16],"big")
    if (data[offset:offset+2]!=magic or
        int.from_bytes(data[offset+2:offset+4],"big")!=version or
        declared!=size or declared<16 or declared>len(data)-offset):
        raise ValueError("unexpected firmware component identity or extent")
    return {"offset":offset,"magic":magic.decode("ascii"),"version":version,"declared_bytes":declared}

def layout(ce,update):
    if len(ce)!=352362 or len(update)!=507872:
        raise ValueError("unexpected source length")
    base=header(ce,0,b"CE",1888,352362)
    cf=header(update,0,b"CF",17559,17760)
    cg=header(update,cf["declared_bytes"],b"CG",17559,490102)
    tail=update[cg["offset"]+cg["declared_bytes"]:]
    if len(tail)!=10:
        raise ValueError("unexpected update trailer length")
    return {"base_header":base,"update_headers":[cf,cg],
            "unclassified_trailer_bytes":len(tail),"trailer_all_zero":not any(tail)}

def audit(compare_archive=False):
    ce=original("kernel_base_ce1888")
    pirs=original("pirs")
    auth=authenticate(pirs)
    if not auth["authenticated"]:
        raise ValueError("PIRS signature or hash tree failed")
    member=parse(pirs)["xboxupd.bin"]
    if member["sha256"]!=UPDATE_SHA or member["start_block"]!=2743:
        raise ValueError("unexpected kernel update member")
    update=member["payload"]
    report=layout(ce,update)
    report.update(base_sha256=sha(ce),pirs_sha256=sha(pirs),
                  update_sha256=sha(update),pirs_authenticated=True,
                  archive_comparison=None,ce_independently_authenticated=False,
                  decoded_kernel_verified=False,delta_compatibility_verified=False,
                  driver_semantics_verified=False)
    if compare_archive:
        spec=next(s for s in config()["source"] if s["id"]=="jrunner")
        from fetch_originals import check,safe_key
        path=ROOT/"originals"/safe_key(spec["key"])
        check(path,spec)
        with zipfile.ZipFile(path) as archive:
            matches=[i for i in archive.infolist() if i.filename=="xeBuild/common/ce_1888.bin"]
            if len(matches)!=1 or matches[0].file_size!=len(ce) or archive.read(matches[0])!=ce:
                raise ValueError("CE archive member differs")
        report["archive_comparison"]=True
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--receipt",type=Path,required=True)
    p.add_argument("--compare-archive",action="store_true")
    a=p.parse_args()
    receipt=a.receipt.resolve()
    if not receipt.is_relative_to((ROOT/"build").resolve()):
        p.error("receipt must remain under ignored build/")
    result=audit(a.compare_archive)
    receipt.parent.mkdir(parents=True,exist_ok=True)
    receipt.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    main()
