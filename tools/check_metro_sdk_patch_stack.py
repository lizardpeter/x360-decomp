#!/usr/bin/env python3
"""Apply the actual production SDK source patch stack before expensive builds."""
import argparse
from pathlib import Path
import re
import shlex
import subprocess
import sys
from patch_rexglue_imports import REVISION

ROOT=Path(__file__).resolve().parents[1]
WORKFLOWS=ROOT/".github/workflows"
STEP="Correct import record walker"

def commands(source):
    # This intentionally understands only the exact simple production step,
    # not general YAML or shell. A future syntax change must fail explicitly.
    lines=source.splitlines()
    matches=[i for i,l in enumerate(lines) if l.strip()==f"- name: {STEP}"]
    if len(matches)!=1:raise ValueError("missing unique production SDK patch step")
    i=matches[0]
    indent=len(lines[i])-len(lines[i].lstrip())
    if lines[i+1]!=" "*(indent+2)+"run: |":
        raise ValueError("unexpected patch step structure")
    prefix=" "*(indent+4)
    result=[]
    for line in lines[i+2:]:
        if not line.strip():continue
        if not line.startswith(prefix):break
        args=shlex.split(line.strip())
        if (len(args)<3 or args[0]!="python"
                or not re.fullmatch(r"tools/(?:patch_[a-z0-9_]+|stage_metro_xam_aot)\.py",args[1])
                or args.count("build/sdk-source")!=1
                or any(not re.fullmatch(r"[a-zA-Z0-9_./-]+",arg) for arg in args[1:])):
            raise ValueError("unsupported command in SDK patch stack: "+line.strip())
        result.append(tuple(args))
    if len(result)<20 or len({c[1] for c in result})!=len(result):
        raise ValueError("incomplete or duplicate SDK patch stack")
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk",type=Path,default=ROOT/"build/sdk-source")
    args=parser.parse_args()
    sdk=args.sdk.resolve()
    if not sdk.is_relative_to(ROOT/"build"):
        parser.error("SDK preflight must use an isolated checkout under build/")
    if subprocess.check_output(["git","-C",str(sdk),"rev-parse","HEAD"],text=True).strip()!=REVISION:
        raise ValueError("unexpected SDK revision")
    if subprocess.check_output(["git","-C",str(sdk),"status","--porcelain"],text=True).strip():
        raise ValueError("preflight requires a clean SDK checkout")
    linux=commands((WORKFLOWS/"aot-fixed-imports.yml").read_text())
    windows=commands((WORKFLOWS/"metro-windows-native.yml").read_text())
    if linux!=windows:raise ValueError("Windows and Linux production patch stacks differ")
    intro=commands((WORKFLOWS/"metro-bootanim-native.yml").read_text())
    # The standalone boot animation does not mount profile snapshots.
    if intro!=[c for c in linux if c[1]!="tools/patch_metro_stfs_mount.py"]:
        raise ValueError("standalone boot animation patch stack differs unexpectedly")
    for cmd in linux:
        print("SDK patch preflight:",cmd[1],flush=True)
        argv=[sys.executable]+[str(sdk) if a=="build/sdk-source" else a for a in cmd[1:]]
        subprocess.run(argv,cwd=ROOT,check=True)
    subprocess.run(["git","-C",str(sdk),"diff","--check"],check=True)
    files=subprocess.check_output(["git","-C",str(sdk),"diff","--name-only"],text=True).splitlines()
    if not files:raise ValueError("SDK patch stack produced no changes")
    print(f"Applied {len(linux)} production patches to {len(files)} tracked SDK files")
    print("Source staging only; native compilation and graphical tests remain separate gates.")

if __name__=="__main__":
    main()
