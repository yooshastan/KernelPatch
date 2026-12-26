#!/usr/bin/env python3
"""Offline audit of Axion virtual serial logs. Never changes a kernel image."""
import argparse
import json
import re
from pathlib import Path

AUDIT = re.compile(r"Checked W\+X mappings:\s*(?:passed, no W\+X pages found|FAILED, (\d+) W\+X pages found, (\d+) non-UXN pages found)", re.I)
REGION = re.compile(r"\bKP (Region|Text|Data|Extra|Hook|RW|ROX): ([0-9a-f]+), ([0-9a-f]+)", re.I)
PAGE = 4096

def audit(text, patched):
    checks = [(int(m.group(1) or 0), int(m.group(2) or 0)) for m in AUDIT.finditer(text)]
    ranges = {name: (int(a,16), int(b,16)) for name,a,b in REGION.findall(text)}
    counts = set(checks)
    result = {
        "boot_liveness": "AXION_VLAB_PID1_REACHED" in text and not re.search(r"Kernel panic - not syncing|Oops: Fatal exception", text),
        "runtime_markers": all(s in text for s in ("KernelPatch Version:", "Axion BTF boot task and credential layout validated; no mutation probes", "resolve_struct done: 0")) if patched else None,
        "audit_records": len(checks),
        "audit_counts": sorted(counts),
        "permissions_pass": bool(checks) and counts == {(0,0)},
        "padding_marker": re.findall(r"Axion padding protected: (\d+) pages", text),
    }
    if patched and all(n in ranges for n in ("Text","Data","Extra","Hook","ROX")):
        align = lambda x: (x+PAGE-1)//PAGE*PAGE
        a = ranges["Data"][0]-align(ranges["Text"][1])
        b = ranges["Extra"][0]-align(ranges["Data"][1])
        h = ranges["Hook"][1]-ranges["Hook"][0]
        x = ranges["ROX"][1]-ranges["ROX"][0]
        if all(n>=0 and n%PAGE==0 for n in (a,b,h,x)):
            result["candidate_region_pages"] = {"padding":(a+b)//PAGE,"hook":h//PAGE,"executable_pool":x//PAGE}
    result["startup_pass"] = result["boot_liveness"] and (not patched or result["runtime_markers"])
    result["qualification_pass"] = result["startup_pass"] and result["permissions_pass"]
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory",type=Path)
    args=p.parse_args()
    report={}
    for f in sorted(args.directory.glob("beta-*.serial.log")):
        report[f.name]=audit(f.read_text(errors="replace"),"patched" in f.name)
    print(json.dumps(report,indent=2))
    required={"beta-control.serial.log","beta-patched-1cpu.serial.log"}
    for mode in ("normal","kaslr"):
        required.update({f"beta-control-4cpu-{mode}.serial.log",f"beta-patched-4cpu-{mode}.serial.log"})
    return 0 if required.issubset(report) and all(v["qualification_pass"] for v in report.values()) else 1

if __name__=="__main__":
    raise SystemExit(main())
