#!/usr/bin/env python3
"""Stage authenticated recovered kernel metadata for the existing Xenon Ghidra pipeline."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
from fetch_originals import ROOT,config
from audit_kernel_candidate import inventory
from analyze_decoded import tsv
from recover_kernel_image import REFERENCE

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--recovery",type=Path,default=ROOT/"build/kernel-recovery")
    a=p.parse_args()
    spec=config()["recovered_kernel"]
    receipt=json.loads((a.recovery/"recovery.json").read_text())
    if (receipt["state"]!="kernel-inventoried" or receipt["reference_revision"]!=REFERENCE or
        not receipt["cf_signature_verified_by_reference"] or not receipt["base_and_target_hashes_verified_by_reference"] or
        receipt["kernel_version"]!=[2,0,17559,0] or receipt["recovered_sha256"]!=spec["combined_sha256"]):
        raise ValueError("recovery evidence mismatch")
    image=(a.recovery/"xboxkrnl_17559.image.bin").read_bytes()
    if hashlib.sha256(image).hexdigest()!=spec["sha256"] or len(image)!=spec["bytes"]:
        raise ValueError("original recovered kernel digest mismatch")
    with (ROOT/"analysis/modules/kernel-import-catalog.tsv").open() as f:
        catalog={int(r["ordinal"],16):r for r in csv.DictReader(f,delimiter="\t")}
    data=inventory(image,spec["sha256"],catalog)
    if data["matching_export_kinds"]!=519 or len(data["exports"])!=921 or data["pdata_functions"]!=3188:
        raise ValueError("unexpected recovered kernel inventory")
    # This promotion is for the exact independently pinned recovered image,
    # not for arbitrary structural candidates or for original driver semantics.
    data["state"]="verified"
    data["retail_17559_identity_verified"]=True
    data["verification"]="signed PIRS and CF, CG integrity and original/updated SHA-1 checked by pinned reference, SHA-256 pinned from successful recovery"
    data["import_inventory_complete"]=False
    out=ROOT/"analysis/kernel_17559";out.mkdir(parents=True,exist_ok=True)
    image_dir=ROOT/"originals/decoded";image_dir.mkdir(parents=True,exist_ok=True)
    (image_dir/"kernel_17559.image.bin").write_bytes(image)
    functions=data.pop("functions");exports=data.pop("exports")
    (out/"decoded.json").write_text(json.dumps(data,indent=2)+"\n")
    tsv(out/"functions.tsv",["address","size","packed","evidence"],
        ((r["address"],r["size"],r["packed"],"pdata") for r in functions))
    tsv(out/"exports.tsv",["ordinal","address"],
        ((r["ordinal"],r["address"]) for r in exports if r["address"] is not None))
    tsv(out/"export_kinds.tsv",["ordinal","address","kind","reference_name","reference_kind"],
        ((r["ordinal"],r["address"],r["kind"],r["reference_name"],r["reference_kind"]) for r in exports))
    # Existing Ghidra seeder expects an import manifest. No import symbols
    # are seeded until this image's PE import format has been audited.
    tsv(out/"imports.tsv",["library","ordinal","value_slots","thunk_slots"],[])
    print("Staged verified retail kernel:",spec["sha256"],len(functions),"PDATA ranges,",len(exports),"exports")

if __name__=="__main__":main()
