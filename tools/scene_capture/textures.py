#!/usr/bin/env python3
"""Decodes captured Xenos texture levels (draw capture blobs) to RGBA images.

Handles the base level of 2D textures in the formats the boot animation samples: 8, 8_8,
5_6_5, 8_8_8_8 and DXT1/2_3/4_5, tiled or linear, with the fetch constant's endian swap and
component swizzle. Tiling follows the SDK's xenos::GetTiledOffset2D.
"""
import numpy as np

BLOCK = {2: (1, 1, 1), 10: (1, 1, 2), 4: (1, 1, 2), 6: (1, 1, 4), 14: (1, 1, 4),
         18: (4, 4, 8), 19: (4, 4, 16), 20: (4, 4, 16)}


def fetch_fields(d):
    return {
        "pitch": (d[0] >> 22) & 0x1FF, "tiled": (d[0] >> 31) & 1,
        "format": d[1] & 0x3F, "endian": (d[1] >> 6) & 3,
        "swizzle": (d[3] >> 1) & 0xFFF, "dimension": (d[5] >> 9) & 3,
    }


def tiled_offset_2d(x, y, pitch, bpb_log2):
    pitch = (pitch + 31) & ~31
    macro = ((x >> 5) + (y >> 5) * (pitch >> 5)) << (bpb_log2 + 7)
    micro = ((x & 7) + ((y & 0xE) << 2)) << bpb_log2
    offset = macro + ((micro & ~0xF) << 1) + (micro & 0xF) + ((y & 1) << 4)
    return (((offset & ~0x1FF) << 3) + ((y & 16) << 7) + ((offset & 0x1C0) << 2) +
            (((((y & 8) >> 2) + (x >> 3)) & 3) << 6) + (offset & 0x3F))


def swap(data, endian):
    a = np.frombuffer(data[:len(data) // 4 * 4], dtype=np.uint8).copy()
    if endian == 1:  # 8in16
        a = a.reshape(-1, 2)[:, ::-1].ravel()
    elif endian == 2:  # 8in32
        a = a.reshape(-1, 4)[:, ::-1].ravel()
    elif endian == 3:  # 16in32
        a = a.reshape(-1, 2, 2)[:, ::-1].ravel()
    return a


def _565(v):
    r = ((v >> 11) & 31) * 255 // 31
    g = ((v >> 5) & 63) * 255 // 63
    b = (v & 31) * 255 // 31
    return np.stack([r, g, b], -1).astype(np.int32)


def _dxt_color(block, alpha_mode_1bit):
    c0 = int(block[0]) | int(block[1]) << 8
    c1 = int(block[2]) | int(block[3]) << 8
    p0, p1 = _565(np.array(c0)), _565(np.array(c1))
    if c0 > c1 or not alpha_mode_1bit:
        pal = [p0, p1, (2 * p0 + p1) // 3, (p0 + 2 * p1) // 3]
        a = [255] * 4
    else:
        pal = [p0, p1, (p0 + p1) // 2, np.zeros(3, np.int32)]
        a = [255, 255, 255, 0]
    bits = int(block[4]) | int(block[5]) << 8 | int(block[6]) << 16 | int(block[7]) << 24
    out = np.zeros((4, 4, 4), np.uint8)
    for i in range(16):
        k = (bits >> (2 * i)) & 3
        out[i // 4, i % 4, :3] = pal[k]
        out[i // 4, i % 4, 3] = a[k]
    return out


def _dxt5_alpha(block):
    a0, a1 = int(block[0]), int(block[1])
    if a0 > a1:
        pal = [a0, a1] + [((6 - i) * a0 + (i + 1) * a1) // 7 for i in range(6)]
    else:
        pal = [a0, a1] + [((4 - i) * a0 + (i + 1) * a1) // 5 for i in range(4)] + [0, 255]
    bits = int.from_bytes(bytes(block[2:8]), "little")
    return np.array([pal[(bits >> (3 * i)) & 7] for i in range(16)], np.uint8).reshape(4, 4)


def decode(data, fetch, width, height):
    f = fetch_fields(fetch)
    fmt = f["format"]
    if fmt not in BLOCK or f["dimension"] != 1:
        return None
    bw, bh, bpb = BLOCK[fmt]
    raw = swap(data, f["endian"])
    blocks_x, blocks_y = (width + bw - 1) // bw, (height + bh - 1) // bh
    pitch_blocks = (f["pitch"] * 32 + bw - 1) // bw if f["pitch"] else blocks_x
    bpb_log2 = int(np.log2(bpb))
    pixels = np.zeros((blocks_y * bh, blocks_x * bw, 4), np.uint8)
    for by in range(blocks_y):
        for bx in range(blocks_x):
            if f["tiled"]:
                off = tiled_offset_2d(bx, by, pitch_blocks, bpb_log2)
            else:
                off = (by * ((pitch_blocks * bpb + 255) & ~255) // bpb + bx) * bpb
            blk = raw[off:off + bpb]
            if len(blk) < bpb:
                continue
            if fmt in (18, 19, 20):
                color = _dxt_color(blk[-8:], fmt == 18)
                if fmt == 19:
                    alpha = np.array([((int(blk[i // 2]) >> (4 * (i % 2))) & 15) * 17 for i in range(16)],
                                     np.uint8).reshape(4, 4)
                    color[..., 3] = alpha
                elif fmt == 20:
                    color[..., 3] = _dxt5_alpha(blk)
                pixels[by * 4:by * 4 + 4, bx * 4:bx * 4 + 4] = color
            else:
                v = int.from_bytes(bytes(blk), "little")
                if fmt in (6, 14):
                    px = [v & 255, (v >> 8) & 255, (v >> 16) & 255, v >> 24]
                elif fmt == 4:
                    r, g, b = _565(np.array(v))
                    px = [r, g, b, 255]
                elif fmt == 10:
                    px = [v & 255, v >> 8, 0, 255]
                else:  # 8
                    px = [v, 0, 0, 255]
                pixels[by, bx] = px
    pixels = pixels[:height, :width]
    # Fetch swizzle: per output component, 0-3 pick X-W, 4 is 0, 5 is 1.
    src = np.concatenate([pixels, np.zeros_like(pixels[..., :1]), np.full_like(pixels[..., :1], 255)], -1)
    sw = [(f["swizzle"] >> (3 * c)) & 7 for c in range(4)]
    return src[..., [min(s, 5) for s in sw]]
