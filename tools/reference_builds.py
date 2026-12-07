#!/usr/bin/env python3
"""Name retail 17559 functions from the Xbox 360 SDK reference builds (module + stripped PDB).

    python tools/reference_builds.py extract           # reference names -> analysis/references/<id>/
    python tools/reference_builds.py match [--kernel build/kernel-recovery/xboxkrnl_17559.image.bin]
    python tools/reference_builds.py validate          # 2013 vs 2015 blind, scored by the 2015 PDB

The references are 2013-09-06 and 2015-04-22 builds of the kernel, XAM (debug), HUD, signin, the
keyboard, connectx and xbdm, each a PowerPC module with a stripped PDB: public names for every
function, no types. Retail and reference are the same architecture and compiler a year or two
apart, so matching is by code, not by address:

1. exact: the function's instructions with branch displacements and image address immediates
   (lis and the D-form instruction using that register) masked, unique on both sides;
2. callee: from a matched pair with the same number of direct calls, callees pair in call order
   when they also have equal call counts, repeated to a fixed point.

Precision is measured on the pairs that have names on both sides (validate). The generated tables
are analysis output, not reviewed names; records/names.tsv takes reviewed entries with evidence.
Needs 7z (p7zip) and llvm-pdbutil.
"""
import argparse
import collections
import csv
import hashlib
import io
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path

from analyze_decoded import pe_info
from fetch_originals import ROOT, config, safe_key, check

WORK = ROOT / "build" / "references"
OUT = ROOT / "analysis" / "references"
LZX = ROOT / "build" / "lzx_adapter.so"
# Retail module -> references, most similar first. The first reference that names a function wins.
TARGETS = {
    "kernel_17559": ["ref_xboxkrnlct_20150422", "ref_xboxkrnlc_20150422", "ref_xboxkrnld_20150422",
                     "ref_xboxkrnldt_20130906", "ref_xboxkrnld_20130906", "ref_xboxkrnlc_20130906",
                     "ref_xboxkrnlct_20130906"],
    "xam_17559": ["ref_xamd_20150422", "ref_xamd_20130906"],
    "hud_17559": ["ref_hud_20150422"],
    "signin_17559": ["ref_signin_20150422", "ref_signin_20130906"],
    "vk_17559": ["ref_vk_20130906"],
}
# Pairs with PDBs on both sides, for precision.
VALIDATION = [("ref_xboxkrnld_20150422", "ref_xboxkrnld_20130906"), ("ref_xamd_20150422", "ref_xamd_20130906"),
              ("ref_signin_20150422", "ref_signin_20130906"), ("ref_xbdm_20150422", "ref_xbdm_20130906"),
              ("ref_connectx_20150422", "ref_connectx_20130906")]
D_FORM = frozenset((14, 24, 32, 34, 36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 58, 62))
D_FORM_WRITES_RD = frozenset((14, 24, 32, 34, 40, 42, 48, 50, 58))


def references():
    return {r["id"]: r for r in config().get("reference", [])}


def source(ident):
    row = next(s for s in config()["source"] if s["id"] == ident)
    path = ROOT / "originals" / safe_key(row["key"])
    check(path, row)
    return path


class Image:
    """A loaded big-endian PowerPC image and its .pdata functions."""

    def __init__(self, image, base, functions, names=None):
        self.image, self.base, self.names = image, base, names or {}
        self.functions = sorted(functions)
        self.starts = {a for a, _ in self.functions}

    @classmethod
    def from_pe_file(cls, path, names=None):
        """Lay a PE file out by its section headers as written (pefile's mapping misreads Xbox 360)."""
        raw = path.read_bytes()
        peo = struct.unpack_from("<I", raw, 0x3C)[0]
        count = struct.unpack_from("<H", raw, peo + 6)[0]
        opt_size = struct.unpack_from("<H", raw, peo + 20)[0]
        base = struct.unpack_from("<I", raw, peo + 24 + 28)[0]
        image = bytearray(struct.unpack_from("<I", raw, peo + 24 + 56)[0])
        pdata = None
        for i in range(count):
            h = peo + 24 + opt_size + 40 * i
            name = raw[h:h + 8].rstrip(b"\0")
            vsize, rva, rsize, rptr = struct.unpack_from("<IIII", raw, h + 8)
            n = min(vsize, rsize)
            image[rva:rva + n] = raw[rptr:rptr + n]
            if name == b".pdata":
                pdata = (rva, vsize)
        if not pdata:
            raise ValueError(f"{path.name}: no .pdata")
        functions = []
        for o in range(pdata[0], pdata[0] + pdata[1] - 7, 8):
            begin, info = struct.unpack_from(">II", image, o)
            if begin:
                functions.append((begin, ((info >> 8) & 0x3FFFFF) * 4))
        return cls(bytes(image), base, functions, names)

    def masked_hash(self, va, size):
        data = self.image[va - self.base:va - self.base + size]
        if size <= 0 or len(data) != size:
            return None
        words = list(struct.unpack(f">{size // 4}I", data))
        high = set()  # registers holding the high half of an address (lis)
        for i, w in enumerate(words):
            op, rd, ra = w >> 26, (w >> 21) & 31, (w >> 16) & 31
            if op == 18:
                words[i] = w & 0xFC000003
            elif op == 16:
                words[i] = w & 0xFFFF0003
            elif op == 15 and ra == 0:
                high.add(rd)
                words[i] = w & 0xFFFF0000
            elif op in D_FORM:
                if ra in high:
                    words[i] = w & 0xFFFF0000
                if op in D_FORM_WRITES_RD and rd in high and rd != ra:
                    high.discard(rd)
        return hashlib.sha1(struct.pack(f">{len(words)}I", *words)).digest()

    def calls(self, va, size):
        out = []
        for o in range(va, va + size, 4):
            w = struct.unpack_from(">I", self.image, o - self.base)[0]
            if w >> 26 == 18 and (w & 3) == 1:
                disp = w & 0x03FFFFFC
                if disp & 0x02000000:
                    disp -= 0x04000000
                if o + disp in self.starts:
                    out.append(o + disp)
        return out


def match(retail, reference):
    """retail va -> (reference va, method)."""
    def table(img):
        t = collections.defaultdict(list)
        for va, n in img.functions:
            h = img.masked_hash(va, n)
            if h:
                t[h].append(va)
        return t
    rt, ft = table(retail), table(reference)
    pairs = {}
    for h, vas in rt.items():
        if len(vas) == 1 and len(ft.get(h, ())) == 1:
            pairs[vas[0]] = (ft[h][0], "exact")
    rcall = {va: retail.calls(va, n) for va, n in retail.functions}
    fcall = {va: reference.calls(va, n) for va, n in reference.functions}
    used = {f for f, _ in pairs.values()}
    changed = True
    while changed:
        changed = False
        for r, (f, _) in sorted(pairs.items()):
            a, b = rcall.get(r, []), fcall.get(f, [])
            if not a or len(a) != len(b):
                continue
            for x, y in zip(a, b):
                if x in pairs or y in used or len(rcall.get(x, [])) != len(fcall.get(y, [])):
                    continue
                pairs[x] = (y, "callee")
                used.add(y)
                changed = True
    return pairs


def pdb_publics(pdb, base):
    out = subprocess.run(["llvm-pdbutil", "dump", "-publics", "-section-headers", str(pdb)],
                         capture_output=True, check=True).stdout.decode("latin-1")
    sections = {int(m[1]): int(m[2], 16) for m in re.finditer(
        r"SECTION HEADER #(\d+)\n\s*\S+ name\n\s*\w+ virtual size\n\s*(\w+) virtual address", out)}
    names = {}
    for m in re.finditer(r"`([^`]+)`\n\s+flags = function[^,]*, addr = (\d+):(\d+)", out):
        section = int(m[2])
        if section in sections:
            names.setdefault(base + sections[section] + int(m[3]), m[1])
    return names


def unpack(ref):
    """Extract a reference archive under build/ (never executed) and return the module and PDB paths."""
    folder = WORK / ref["id"]
    module, pdb = folder / ref["module"], folder / ref["pdb"]
    if not (module.exists() and pdb.exists()):
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
        subprocess.run(["7z", "x", "-y", f"-o{folder}", str(source(ref["source"]))],
                       check=True, capture_output=True)
        if sorted(p.name for p in folder.iterdir()) != sorted((ref["module"], ref["pdb"])):
            raise ValueError(f"{ref['id']}: unexpected archive members")
    return module, pdb


def load_reference(ident):
    """Reference image with the names committed by extract (no PDB needed after extraction)."""
    module, _ = unpack(references()[ident])
    names = {int(r["va"], 16): r["name"] for r in read_tsv(OUT / ident / "functions.tsv") if r["name"]}
    return Image.from_pe_file(module, names)


def read_tsv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def write_tsv(path, header, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    w = csv.writer(buf, delimiter="\t", lineterminator="\n", quoting=csv.QUOTE_NONE, escapechar="\\")
    w.writerow(header)
    w.writerows(rows)
    path.write_text(buf.getvalue(), encoding="utf-8")


def extract():
    for ident, ref in sorted(references().items()):
        module, pdb = unpack(ref)
        img = Image.from_pe_file(module)
        names = pdb_publics(pdb, img.base)
        rows = [(f"{va:08X}", n, names.get(va, "")) for va, n in img.functions]
        write_tsv(OUT / ident / "functions.tsv", ("va", "size", "name"), rows)
        named = sum(1 for r in rows if r[2])
        print(f"{ident}: {len(rows)} functions, {named} named")


def retail_image(target, kernel):
    if target == "kernel_17559":
        image = kernel.read_bytes()
        if hashlib.sha256(image).hexdigest() != config()["recovered_kernel"]["sha256"]:
            raise ValueError("recovered kernel image does not match target.toml")
        base = config()["recovered_kernel"]["image_base"]
    else:
        from decode_image import decode
        from pirs import parse
        from prepare_recompilation import original
        module = target.removesuffix("_17559")
        image, _ = decode(parse(original("pirs"))[f"$flash_{module}.xex"]["payload"], str(LZX))
        base = json.loads((ROOT / "analysis" / target / "decoded.json").read_text())["image_base"]
    pe = pe_info(image, base)
    return Image(image, base, [(a, n) for a, n, _ in pe["functions"]])


def run_match(kernel):
    for target, refs in TARGETS.items():
        retail = retail_image(target, kernel)
        named = {}
        for ident in refs:
            if ident not in references():
                continue
            ref = load_reference(ident)
            for va, (fva, method) in match(retail, ref).items():
                if va not in named and ref.names.get(fva):
                    named[va] = (ref.names[fva], ident, f"{fva:08X}", method)
        sizes = dict(retail.functions)
        rows = [(f"{va:08X}", sizes[va], *named[va]) for va in sorted(named)]
        write_tsv(ROOT / "analysis" / target / "reference_names.tsv",
                  ("va", "size", "name", "reference", "reference_va", "method"), rows)
        print(f"{target}: {len(rows)} of {len(retail.functions)} functions named",
              dict(collections.Counter(r[5] for r in rows)))


def validate():
    rows = []
    for newer, older in VALIDATION:
        if newer not in references() or older not in references():
            continue
        a, b = load_reference(newer), load_reference(older)
        score = collections.Counter()
        for va, (fva, method) in match(a, b).items():
            na, nb = a.names.get(va), b.names.get(fva)
            score[method, "unscored" if not (na and nb) else "right" if na == nb else "wrong"] += 1
        for method in ("exact", "callee"):
            right, wrong = score[method, "right"], score[method, "wrong"]
            rows.append((newer, older, method, right, wrong, score[method, "unscored"],
                         f"{right / max(1, right + wrong):.4f}"))
    write_tsv(OUT / "validation.tsv", ("target", "reference", "method", "right", "wrong", "unscored", "precision"),
              rows)
    for r in rows:
        print("\t".join(map(str, r)))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("action", choices=("extract", "match", "validate"))
    p.add_argument("--kernel", type=Path, default=ROOT / "build/kernel-recovery/xboxkrnl_17559.image.bin")
    a = p.parse_args()
    if a.action == "extract":
        extract()
    elif a.action == "match":
        run_match(a.kernel)
    else:
        validate()


if __name__ == "__main__":
    main()
