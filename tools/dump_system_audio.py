#!/usr/bin/env python3
"""Dump every sound stored in the Xbox 360 system files.

Walks the given files and folders, opening every container the console uses:
XEX2/LEX images (decoded with tools/decode_image.py), XUIZ (.xzp) archives,
STFS packages (CON/LIVE/PIRS) and ZIP archives, recursively. In each leaf it
looks for RIFF WAVE streams and big-endian XACT wave banks (DNBW). Each
distinct sound (by SHA-256 of its stored bytes) is written once:

  <out>/<module>/<name>.xma   the stored RIFF, byte for byte
  <out>/<module>/<name>.wav   16-bit PCM decoded by FFmpeg (xma1/xma2)

Wave-bank entries are wrapped in an XMA2 RIFF header built from the bank's own
entry format, play region and seek table; the payload bytes are unchanged.
manifest.json lists every sound with its format, duration, hash and every
place it was found. Anything that cannot be decoded is reported and makes the
run fail; nothing is guessed or substituted.
"""
import argparse, hashlib, io, json, os, re, struct, subprocess, sys, tempfile, zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import decode_image
from metro_header_resource_evidence import archive as xuiz_archive

FORMAT_NAMES = {0x0001: "pcm", 0x0002: "adpcm", 0x0165: "xma1", 0x0166: "xma2", 0x0161: "wma", 0x0162: "wmapro"}


# ---------------------------------------------------------------- STFS ----
def u24le(b, o): return b[o] | b[o + 1] << 8 | b[o + 2] << 16
def u24be(b, o): return b[o] << 16 | b[o + 1] << 8 | b[o + 2]


class Stfs:
    """Read-only STFS (CON/LIVE/PIRS) file system."""

    def __init__(self, data):
        if data[:4] not in (b"CON ", b"LIVE", b"PIRS"):
            raise ValueError("not STFS")
        self.d = data
        header_size = struct.unpack(">I", data[0x340:0x344])[0]
        vd = data[0x379:0x379 + 0x24]
        if vd[0] != 0x24:
            raise ValueError("not an STFS volume descriptor")
        self.sex = (~vd[2]) & 1                 # 0: one table per level (read-only packages)
        self.first = (header_size + 0xFFF) & 0xFFFFF000
        self.step = (0xAB, 0x718F) if self.sex == 0 else (0xAC, 0x723A)
        self.table_blocks = vd[3] | vd[4] << 8
        self.table_start = u24le(vd, 5)
        self.total_blocks = struct.unpack(">I", vd[0x1C:0x20])[0]

    def block_offset(self, n):
        s = self.sex
        r = (((n + 0xAA) // 0xAA) << s) + n
        if n >= 0xAA:
            r += ((n + 0x70E4) // 0x70E4) << s
            if n >= 0x70E4:
                r += 1 << s
        return self.first + (r << 12)

    def hash_entry(self, n):
        if n < 0xAA:
            backing = 0
        else:
            backing = (n // 0xAA) * self.step[0] + (((n // 0x70E4) + 1) << self.sex)
            if n >= 0x70E4:
                backing += 1 << self.sex
        if self.sex:
            raise ValueError("fragmented file in a two-table STFS package is not supported")
        return self.first + (backing << 12) + (n % 0xAA) * 0x18

    def next_block(self, n):
        return u24be(self.d, self.hash_entry(n) + 0x15)

    def read_chain(self, start, count, consecutive):
        out, n = [], start
        for _ in range(count):
            if n >= self.total_blocks:
                raise ValueError(f"block {n} past the package end")
            o = self.block_offset(n)
            out.append(self.d[o:o + 0x1000])
            n = n + 1 if consecutive else self.next_block(n)
        return b"".join(out)

    def files(self):
        table = self.read_chain(self.table_start, self.table_blocks, False)
        entries = []
        for i in range(0, len(table), 0x40):
            e = table[i:i + 0x40]
            flags = e[0x28]
            if flags & 0x3F == 0:
                break
            entries.append((e[:flags & 0x3F].decode("ascii", "replace"), flags,
                            u24le(e, 0x29), u24le(e, 0x2F), struct.unpack(">h", e[0x32:0x34])[0],
                            struct.unpack(">I", e[0x34:0x38])[0]))

        def path(i):
            parts = []
            while i != -1:
                parts.append(entries[i][0]); i = entries[i][4]
            return "/".join(reversed(parts))

        for i, (name, flags, blocks, start, parent, size) in enumerate(entries):
            if flags & 0x80:
                continue
            data = self.read_chain(start, blocks, bool(flags & 0x40))[:size]
            if len(data) != size:
                raise ValueError(f"{path(i)}: short file")
            yield path(i), data


# ----------------------------------------------------------- wave banks ----
def xwb_entries(data, p):
    """Entries of a big-endian XACT3 wave bank at offset p."""
    version, header_version = struct.unpack(">II", data[p + 4:p + 12])
    if version < 42 or header_version < 42:
        raise ValueError(f"wave bank version {version}/{header_version} not supported")
    segs = [struct.unpack(">II", data[p + 12 + 8 * i:p + 20 + 8 * i]) for i in range(5)]
    bank = data[p + segs[0][0]:p + segs[0][0] + segs[0][1]]
    flags, count = struct.unpack(">II", bank[:8])
    name = bank[8:72].split(b"\0")[0].decode("ascii", "replace")
    meta_size, name_size, alignment, compact = struct.unpack(">IIII", bank[72:88])
    if flags & 0x00020000 or compact:
        raise ValueError("compact wave banks are not supported")
    if meta_size != 24:
        raise ValueError(f"entry size {meta_size}")
    meta = data[p + segs[1][0]:p + segs[1][0] + segs[1][1]]
    names_seg = data[p + segs[3][0]:p + segs[3][0] + segs[3][1]] if segs[3][1] else b""
    seek = data[p + segs[2][0]:p + segs[2][0] + segs[2][1]] if segs[2][1] else b""
    wave_base = p + segs[4][0]
    end = p + segs[4][0] + segs[4][1]
    if end > len(data):
        raise ValueError("wave data past the image end")
    out = []
    for i in range(count):
        flags_duration, fmt, off, length, loop_start, loop_len = struct.unpack(">IIIIII", meta[24 * i:24 * i + 24])
        # WAVEBANKMINIWAVEFORMAT: tag:2 channels:3 rate:18 align:8 bits:1, from bit 0.
        tag, channels = fmt & 3, (fmt >> 2) & 7
        rate, align, bits = (fmt >> 5) & 0x3FFFF, (fmt >> 23) & 0xFF, fmt >> 31
        seek_table = []
        if seek:
            so = struct.unpack(">I", seek[4 * i:4 * i + 4])[0]
            if so != 0xFFFFFFFF:
                base = 4 * count + so
                n = struct.unpack(">I", seek[base:base + 4])[0]
                seek_table = list(struct.unpack(f">{n}I", seek[base + 4:base + 4 + 4 * n]))
        entry_name = names_seg[64 * i:64 * i + 64].split(b"\0")[0].decode("ascii", "replace") if name_size == 64 else ""
        out.append(dict(index=i, name=entry_name, tag=tag, channels=channels, rate=rate,
                        block_align=align, bits=bits, samples=flags_duration >> 4,
                        loop_start=loop_start, loop_length=loop_len, seek=seek_table,
                        payload=data[wave_base + off:wave_base + off + length]))
    return name, out


def xma2_riff(e):
    """A RIFF WAVE header (XMA2WAVEFORMATEX) around an unchanged XMA2 payload."""
    if e["tag"] != 1:
        raise ValueError(f"wave bank entry format {e['tag']} is not XMA")
    payload = e["payload"]
    if len(payload) % 2048:
        raise ValueError("XMA payload is not packet aligned")
    ch = e["channels"]
    blocks = max(1, len(e["seek"]))
    bytes_per_block = len(payload) // blocks if e["seek"] else len(payload)
    bytes_per_block = (bytes_per_block + 2047) // 2048 * 2048
    mask = {1: 0x4, 2: 0x3}.get(ch, 0)
    fmt = struct.pack("<HHIIHHH", 0x166, ch, e["rate"], e["rate"] * ch * 2, 2048, 16, 34)
    fmt += struct.pack("<HIIIIIIIBBH", (ch + 1) // 2, mask, e["samples"], bytes_per_block,
                       0, e["samples"], e["loop_start"], e["loop_length"], 0, 4, blocks)
    seek = struct.pack(f">{len(e['seek'])}I", *e["seek"]) if e["seek"] else b""
    body = b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt
    if seek:
        body += b"seek" + struct.pack("<I", len(seek)) + seek
    body += b"data" + struct.pack("<I", len(payload)) + payload
    return b"RIFF" + struct.pack("<I", len(body)) + body


def xsb_cue_names(data, p):
    """{(wave bank name, wave index): cue name} from a big-endian XACT3 sound bank at p.

    Only the layout seen in the 17559 dashboard bank (version 43) is read: simple
    cues whose sounds carry one track of play-wave events (types 1 and 4, one
    wave; type 6, a variation list of 5-byte entries at the end of the event).
    """
    x = data[p:]
    u16 = lambda o: struct.unpack(">H", x[o:o + 2])[0]
    u32 = lambda o: struct.unpack(">I", x[o:o + 4])[0]
    if u16(4) != 43:
        raise ValueError(f"sound bank version {u16(4)}")
    simple, complex_, banks, cues = u16(0x13), u16(0x15), x[0x1B], u16(0x19)
    if complex_ or simple != cues:
        raise ValueError("complex cues are not supported")
    simple_off, names_off, bank_names_off = u32(0x22), u32(0x2A), u32(0x3A)
    bank_names = [x[bank_names_off + 64 * i:bank_names_off + 64 * i + 64].split(b"\0")[0].decode() for i in range(banks)]
    names = x[names_off:names_off + u32(0x1E)].split(b"\0")
    out = {}
    for i in range(cues):
        so = u32(simple_off + 5 * i + 1)
        flags, size = x[so], u16(so + 7)
        if not flags & 1 or x[so + 9] != 1:
            raise ValueError(f"cue {i}: unexpected sound layout")
        events = u32(so + 11)
        if x[events] != 1:
            raise ValueError(f"cue {i}: {x[events]} events")
        kind = u32(events + 1) & 0x1F
        if kind in (1, 4):
            waves = [(u16(events + 9), x[events + 11])]
        elif kind == 6:
            count = u16(events + 23)
            end = so + size
            waves = [(u16(end - 5 * (count - k)), x[end - 5 * (count - k) + 2]) for k in range(count)]
        else:
            raise ValueError(f"cue {i}: event type {kind}")
        cue = names[i].decode("ascii", "replace")
        for k, (wave, bank) in enumerate(waves):
            out.setdefault((bank_names[bank], wave), cue if len(waves) == 1 else f"{cue}_{k + 1}")
    return out


# ---------------------------------------------------------------- RIFF ----
def riff_wave(data, p):
    """(bytes, format tag) of a well-formed RIFF WAVE at p, or None."""
    if data[p + 8:p + 12] != b"WAVE":
        return None
    size = struct.unpack("<I", data[p + 4:p + 8])[0] + 8
    if size < 20 or p + size > len(data):
        return None
    riff, i, tag, has_data = data[p:p + size], 12, None, False
    while i + 8 <= size:
        cid, cl = riff[i:i + 4], struct.unpack("<I", riff[i + 4:i + 8])[0]
        if not re.fullmatch(rb"[ -~]{4}", cid) or i + 8 + cl > size:
            return None
        if cid == b"fmt ":
            tag = struct.unpack("<H", riff[i + 8:i + 10])[0]
        has_data |= cid == b"data"
        i += 8 + cl + (cl & 1)
    return (riff, tag) if tag is not None and has_data else None


# ------------------------------------------------------------- walking ----
class Dumper:
    def __init__(self, lzx):
        self.lzx, self.sounds, self.notes = lzx, {}, []

    def add(self, riff, tag, where, label, extra=None, named=True):
        h = hashlib.sha256(riff).hexdigest()
        s = self.sounds.setdefault(h, dict(sha256=h, riff=riff, tag=tag, label=label, named=named,
                                           found=[], **(extra or {})))
        if named and not s["named"]:
            s["label"], s["named"] = label, True
        s["found"].append(where)

    def visit(self, data, where, depth=0):
        if depth > 8:
            return
        kind = data[:4]
        if kind == b"XEX2":
            try:
                image, _ = decode_image.decode(data, self.lzx)
            except ValueError as e:
                self.notes.append(f"{where}: not opened ({e})")
                return
            return self.visit(image, where + "!image", depth + 1)
        if kind == b"XUIZ":
            try:
                members = xuiz_archive(data)
            except ValueError as e:
                self.notes.append(f"{where}: XUIZ not opened ({e})")
            else:
                for name, _, content in members:
                    self.leaf_or_container(content, f"{where}/{name.replace(chr(92), '/')}", name, depth)
                return
        if kind in (b"CON ", b"LIVE", b"PIRS"):
            try:
                files = list(Stfs(data).files())
            except ValueError as e:
                self.notes.append(f"{where}: STFS not opened ({e})")
            else:
                for name, content in files:
                    self.leaf_or_container(content, f"{where}/{name}", name, depth)
                return
        if kind == b"PK\x03\x04":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if not info.is_dir():
                        self.leaf_or_container(z.read(info), f"{where}/{info.filename}", info.filename, depth)
            return
        self.scan(data, where, depth)

    def leaf_or_container(self, content, where, name, depth):
        if content[:4] == b"RIFF" and riff_wave(content, 0):
            riff, tag = riff_wave(content, 0)
            self.add(riff, tag, where, Path(name.replace("\\", "/")).stem)
        else:
            self.visit(content, where, depth + 1)

    def scan(self, data, where, depth):
        p = data.find(b"RIFF")
        while p >= 0:
            got = riff_wave(data, p)
            if got:
                self.add(got[0], got[1], f"{where}@{p:#x}", f"{Path(where.split('!')[0]).stem}_{p:08x}", named=False)
                p += len(got[0])
            else:
                p += 4
            p = data.find(b"RIFF", p)
        p = data.find(b"DNBW")
        while p >= 0:
            try:
                bank, entries = xwb_entries(data, p)
            except (ValueError, struct.error) as e:
                self.notes.append(f"{where}@{p:#x}: wave bank not opened ({e})")
            else:
                cues = {}
                q = data.find(b"KBDS")
                while q >= 0:
                    try:
                        cues.update(xsb_cue_names(data, q))
                    except (ValueError, struct.error, IndexError, UnicodeDecodeError) as e:
                        self.notes.append(f"{where}@{q:#x}: sound bank names not read ({e})")
                    q = data.find(b"KBDS", q + 4)
                for e in entries:
                    label = e["name"] or cues.get((bank, e["index"]))
                    self.add(xma2_riff(e), 0x166, f"{where}@{p:#x}#{e['index']}", label or f"{bank}_{e['index']:03d}",
                             dict(wave_bank=bank, wave_bank_index=e["index"]), named=bool(label))
            p = data.find(b"DNBW", p + 4)
        # XUIZ archives embedded in images (e.g. sound packs linked into a module)
        p = data.find(b"XUIZ", 4) if depth < 6 else -1
        while p > 0:
            n = struct.unpack(">I", data[p + 8:p + 12])[0]
            if 22 < n <= len(data) - p:
                try:
                    xuiz_archive(data[p:p + n])
                except (ValueError, struct.error):
                    pass
                else:
                    self.visit(data[p:p + n], f"{where}@{p:#x}", depth + 1)
                    p += n - 1
            p = data.find(b"XUIZ", p + 1)


def module_of(where):
    """Name of the input file a find came from (the longest prefix that is a file)."""
    first = where.split("!")[0].split("@")[0]
    parts = Path(first).parts
    for n in range(len(parts), 0, -1):
        if Path(*parts[:n]).is_file():
            first = str(Path(*parts[:n])); break
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(first).stem)


def decode(ffmpeg, riff, out_wav):
    with tempfile.NamedTemporaryFile(suffix=".xma") as t:
        t.write(riff); t.flush()
        r = subprocess.run([ffmpeg, "-hide_banner", "-loglevel", "error", "-y", "-i", t.name,
                            "-c:a", "pcm_s16le", "-f", "wav", str(out_wav)], capture_output=True, text=True)
    if r.returncode or not out_wav.exists():
        raise RuntimeError(r.stderr.strip() or "ffmpeg failed")
    if r.stderr.strip():
        raise RuntimeError(r.stderr.strip())
    info = json.loads(subprocess.run([ffmpeg.replace("ffmpeg", "ffprobe"), "-v", "error", "-show_entries",
                                      "stream=channels,sample_rate,duration_ts", "-of", "json", str(out_wav)],
                                     capture_output=True, text=True, check=True).stdout)["streams"][0]
    return int(info["channels"]), int(info["sample_rate"]), int(info["duration_ts"])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--lzx", default="build/lzx_adapter.so")
    ap.add_argument("--ffmpeg", default="ffmpeg")
    ap.add_argument("--root", default=".", help="paths in the manifest are relative to this")
    a = ap.parse_args()
    d = Dumper(Path(a.lzx))
    root = Path(a.root).resolve()
    for inp in a.inputs:
        paths = [Path(inp)] if Path(inp).is_file() else sorted(q for q in Path(inp).rglob("*") if q.is_file())
        for f in paths:
            try:
                rel = str(f.resolve().relative_to(root))
            except ValueError:
                rel = str(f)
            d.visit(f.read_bytes(), rel)

    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    used, manifest, failures = set(), [], []
    for s in d.sounds.values():
        s["module"] = module_of(min(s["found"], key=lambda f: (not f.startswith("build/"), f)))
    for s in sorted(d.sounds.values(), key=lambda s: (s["module"], s["label"].lower())):
        module = s["module"]
        base = re.sub(r"[^A-Za-z0-9._ -]", "_", s["label"]) or s["sha256"][:12]
        name, k = base, 2
        while (module, name.lower()) in used:
            name, k = f"{base}_{k}", k + 1
        used.add((module, name.lower()))
        folder = out / module; folder.mkdir(exist_ok=True)
        (folder / f"{name}.xma").write_bytes(s["riff"])
        entry = dict(file=f"{module}/{name}", sha256=s["sha256"], stored_bytes=len(s["riff"]),
                     format=FORMAT_NAMES.get(s["tag"], f"0x{s['tag']:04x}"), found=sorted(set(s["found"])))
        for key in ("wave_bank", "wave_bank_index"):
            if key in s: entry[key] = s[key]
        try:
            ch, rate, frames = decode(a.ffmpeg, s["riff"], folder / f"{name}.wav")
            entry.update(channels=ch, sample_rate=rate, frames=frames, seconds=round(frames / rate, 4))
        except RuntimeError as e:
            (folder / f"{name}.wav").unlink(missing_ok=True)
            entry["decode_error"] = str(e)
            failures.append(f"{module}/{name}: {e}")
        manifest.append(entry)
    (out / "manifest.json").write_text(json.dumps(dict(sounds=manifest, notes=sorted(set(d.notes))), indent=1) + "\n")
    total = sum(m.get("seconds", 0) for m in manifest)
    print(f"{len(manifest)} distinct sounds ({total:.1f} s) from {sum(len(m['found']) for m in manifest)} copies")
    for n in sorted(set(d.notes)):
        print("note:", n)
    for f in failures:
        print("FAILED:", f)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
