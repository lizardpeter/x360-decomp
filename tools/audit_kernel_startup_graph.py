#!/usr/bin/env python3
"""Inventory original kernel startup call-graph evidence without assuming a boot root."""
import argparse
from collections import defaultdict, deque
import hashlib
import json
from pathlib import Path
import struct

from fetch_originals import config

ANCHORS={
    "000D":"ExCreateThread",
    "006D":"KeInitializeApc",
    "006F":"KeInitializeDpc",
    "0070":"KeInitializeEvent",
    "0074":"KeInitializeSemaphore",
    "0075":"KeInitializeTimerEx",
    "0198":"XexLoadExecutable",
    "0199":"XexLoadImage",
    "01A0":"XexStartExecutable",
    "02A6":"AniStartBootAnimation",
}
def direct_edges(image,base,functions):
    starts={int(f["address"],16) for f in functions}
    edges=defaultdict(set)
    sites=defaultdict(list)
    for f in functions:
        start=int(f["address"],16);size=f["size"]
        for i,(word,) in enumerate(struct.iter_unpack(">I",image[start-base:start-base+size])):
            if word>>26!=18:continue
            site=start+4*i;disp=word&0x03fffffc
            if disp&0x02000000:disp-=0x04000000
            target=(disp if word&2 else site+disp)&0xffffffff
            if target not in starts or target==start:continue
            # Keep unconditional tail branches only when they terminate a
            # PDATA function. A branch within a body is not necessarily a call.
            if not word&1 and site+4!=start+size:continue
            edges[start].add(target)
            sites[start,target].append(site)
    return edges,sites

def distances(edges,target,max_depth=12):
    reverse=defaultdict(set)
    for caller,callees in edges.items():
        for callee in callees:reverse[callee].add(caller)
    out={target:0};queue=deque([target])
    while queue:
        callee=queue.popleft()
        if out[callee]>=max_depth:continue
        for caller in sorted(reverse[callee]):
            if caller not in out:
                out[caller]=out[callee]+1;queue.append(caller)
    return out

def audit(image,meta):
    base=meta["image_base"];functions=meta["functions"]
    edges,sites=direct_edges(image,base,functions)
    entry=meta["pe"]["entry_point"]
    sections=[s for s in meta["pe"]["sections"] if s["flags"]&0x20000000]
    starts={int(f["address"],16):f for f in functions}
    exports={r["ordinal"]:int(r["address"],16) for r in meta["exports"] if r["kind"]=="function" and r["address"]}
    named={exports[o]:name for o,name in ANCHORS.items() if o in exports}
    paths={name:distances(edges,addr) for addr,name in named.items()}
    # Roots are candidates, not proof: indirect calls and non-PDATA code
    # are intentionally excluded, and a root can be an externally called API.
    callers={target for targets in edges.values() for target in targets}
    exported=set(exports.values())
    def rank(f):
        a=int(f["address"],16)
        hits={name:ds[a] for name,ds in paths.items() if a in ds}
        launch=sum(name.startswith("Xex") or name=="AniStartBootAnimation" for name in hits)
        return (launch,len(hits),-sum(hits.values()),-a),hits
    candidates=[]
    for f in functions:
        a=int(f["address"],16)
        if a in callers or a in exported or a==entry:continue
        key,hits=rank(f)
        if key[0] and key[1]>=2:
            candidates.append((key,{"address":f["address"],"size":f["size"],"anchor_distances":hits}))
    candidates.sort(key=lambda x:x[0],reverse=True)
    # Calls from executable bytes outside PDATA can be important at boot.
    # Scan only direct linked branches and label every hit unclassified.
    outside=[]
    ranges=sorted((a,a+f["size"]) for a,f in starts.items())
    for s in sections:
        begin=base+s["rva"];end=begin+s["loaded_bytes"]
        covered=[(max(begin,a),min(end,b)) for a,b in ranges if a<end and b>begin]
        cursor=begin
        for a,b in covered+[(end,end)]:
            for site in range(cursor,a-3,4):
                word=int.from_bytes(image[site-base:site-base+4],"big")
                if word>>26!=18 or not word&1:continue
                disp=word&0x03fffffc
                if disp&0x02000000:disp-=0x04000000
                target=(disp if word&2 else site+disp)&0xffffffff
                if target in starts:
                    hits={name:ds[target] for name,ds in paths.items() if target in ds}
                    if any(n.startswith("Xex") or n=="AniStartBootAnimation" for n in hits):
                        outside.append({"site":f"{site:08X}","target":f"{target:08X}","anchor_distances":hits})
            cursor=max(cursor,b)
    return {"entry":f"{entry:08X}","entry_is_zero_return":image[entry-base:entry-base+8]==bytes.fromhex("386000004e800020"),
            "executable_sections":[{"name":s["name"],"start":f"{base+s['rva']:08X}","size":s["loaded_bytes"]} for s in sections],
            "pdata_functions":len(functions),"direct_edges":sum(map(len,edges.values())),
            "anchors":{name:{"address":f"{a:08X}","direct_callers":sum(a in t for t in edges.values()),
                             "reachable_pdata_callers":len(paths[name])-1} for a,name in named.items()},
            "root_candidates":[row for _,row in candidates[:20]],"outside_pdata_link_candidates":outside[:40],
            "outside_pdata_link_candidate_count":len(outside),"boot_root_verified":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("image",type=Path);p.add_argument("inventory",type=Path);p.add_argument("--output",required=True,type=Path)
    a=p.parse_args();image=a.image.read_bytes();meta=json.loads(a.inventory.read_text());spec=config()["recovered_kernel"]
    if hashlib.sha256(image).hexdigest()!=spec["sha256"] or meta["sha256"]!=spec["sha256"]:
        raise ValueError("kernel identity mismatch")
    if len(meta["functions"])!=3188 or len(meta["exports"])!=921:raise ValueError("incomplete inventory")
    result=audit(image,meta)
    a.output.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":main()
