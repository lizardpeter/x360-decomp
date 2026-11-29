#!/usr/bin/env python3
"""Run bounded diagnostic probes on the hash-pinned original kernel entry."""
import argparse
import subprocess
import tempfile
from pathlib import Path
from verify_module_loading import write_kernel

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("probe",type=Path)
    p.add_argument("kernel",type=Path)
    a=p.parse_args()
    with tempfile.TemporaryDirectory() as d:
        args=write_kernel(Path(d),a.kernel)
        output=subprocess.check_output([str(a.probe.resolve()),*args],text=True)
    rows=[dict(item.split("=",1) for item in line.split()[1:])
          for line in output.splitlines() if line.startswith("KERNEL_ENTRY ")]
    expected=[(t,p) for t in ("pe-entry","text-start","startup-candidate")
              for p in ("zero-state","diagnostic-stack")]
    if [(r["target"],r["profile"]) for r in rows]!=expected:
        raise ValueError("missing or unexpected diagnostic profiles")
    print(output,end="")
    print("Verified original entry probes; these profiles are not a retail boot handoff.")

if __name__=="__main__":
    main()
