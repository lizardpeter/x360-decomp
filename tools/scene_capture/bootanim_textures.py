"""The boot animation's procedural textures, ported from bootanim.xex (17559, base 0x98000000).

Nothing is loaded: at startup the constructor (9800F5A8) builds a 1D gradient-noise generator
(9801ADA8) and renders textures from it (980200D8, 980204E0). The noise's permutation is
shuffled with rand(), which here reads the console's hardware random source (98021088 calls an
import; the 'srand' 98012330 is empty), so the original's textures differ on every boot. This
port takes a seed instead; everything else is the original's arithmetic.
"""

from __future__ import annotations

import math
import random

import numpy as np

f32 = np.float32

# 9801ADA8: twelve 1D gradients, indexed by perm[i] mod 12.
GRADIENTS = (1.0, -1.0, 1.0, -1.0, 1.0, -1.0, 1.0, -1.0, 0.0, 0.0, 0.0, 0.0)


class Noise:
    """9801ADA8 / 9801ACA8: 1D gradient noise with a quintic fade."""

    def __init__(self, seed: int):
        rng = random.Random(seed)
        perm = list(range(256))
        for i in range(255, 0, -1):          # j over the whole table, as the original does
            j = rng.randrange(0x8000) % 256
            perm[i], perm[j] = perm[j], perm[i]
        self.perm = np.array(perm, np.int64)
        self.grad = np.array([GRADIENTS[p % 12] for p in perm], np.float32)

    def __call__(self, x):
        x = np.asarray(x, np.float32) + f32(4096.0)
        i = x.astype(np.int64)                # fctiwz: towards zero (x is positive here)
        f = (x - i.astype(np.float32)).astype(np.float32)
        g0 = self.grad[i & 255]
        g1 = self.grad[(i + 1) & 255]
        fade = ((f * f * f32(6.0) - f * f32(15.0)) + f32(10.0)) * f * f * f
        a = g0 * f
        b = g1 * (f - f32(1.0))
        return (a + (b - a) * fade).astype(np.float32)


def star_profile(noise: Noise, width: int) -> np.ndarray:
    """980204E0's first loop: a fractal profile over 0..1 (6 octaves of the 0.2..6.4 table,
    then three extra terms at 100, 200 and 10)."""
    octaves = (0.2, 0.4, 0.8, 1.6, 3.2, 6.4)
    s = np.arange(width, dtype=np.float32) / f32(width - 1)
    total = np.zeros(width, np.float32)
    amp = f32(0.55)
    for k in octaves:
        total += (noise(f32(k) * s * f32(1024.0)) + f32(1.0)) * amp
        amp *= f32(0.5)
    total += noise(s * f32(100.0)) * f32(0.5)
    total += noise(s * f32(200.0)) * f32(0.5)
    total += noise(s * f32(10.0)) * f32(0.5)
    return total


def star_texture(seed: int, width: int = 256, height: int = 256, glint: bool = True) -> np.ndarray:
    """980204E0: a quarter star (A8R8G8B8), returned as RGBA uint8 rows top first.

    For pixel (column c, row r) with y = height - 1 - r: the angle index
    a = min(atan(c / y) * 4 / pi, 1) * (width - 1) looks up the profile p (linear, clamped to
    1, times 1 - r / (height - 1)); the radius is min(sqrt(c^2 + y^2) / (c / (width + 1) * 105
    + 255), 1). With glint set (the +0xF0 texture): alpha 255 (1 - radius)(1 - p), red
    240 - 220 s, green 250 - 50 s, blue 0, s = max(1.1 radius - 0.1, 0); without (+0xF4): white,
    alpha 25.5 (1 - radius)(1 - p)."""
    noise = Noise(seed)
    prof = star_profile(noise, width)
    out = np.zeros((height, width, 4), np.uint8)
    cols = np.arange(width, dtype=np.float32)
    for row in range(height):
        y = f32(height - 1 - row)
        vfac = f32(1.0) - f32(row) * (f32(1.0) / f32(height - 1))
        with np.errstate(divide="ignore"):
            angle = np.arctan(np.abs(cols * (f32(1.0) / y))) if y != 0 else np.full(width, f32(math.pi / 2))
        a = np.minimum(angle.astype(np.float32) * f32(1.2732394933700562), f32(1.0))
        radius = np.sqrt(y * y + cols * cols) / (cols / f32(width + 1) * f32(105.0) + f32(255.0))
        radius = np.minimum(radius.astype(np.float32), f32(1.0))
        pos = f32(width - 1) * a
        pos = np.where(pos >= f32(width - 1), f32(width) - f32(1.0001000165939331), pos)
        k = np.floor(pos).astype(np.int64)
        p = prof[k] + (prof[np.minimum(k + 1, width - 1)] - prof[k]) * (pos - k)
        p = np.minimum(np.minimum(p, f32(1.0)) * vfac, f32(1.0))
        alpha = (f32(1.0) - radius) * (f32(1.0) - p)
        if glint:
            s = np.maximum(radius * f32(1.100000023841858) - f32(0.10000000149011612), f32(0.0))
            rgb = (f32(240.0) - s * f32(220.0), f32(250.0) - s * f32(50.0), np.zeros_like(s))
            alpha = alpha * f32(255.0)
        else:
            rgb = (np.full(width, 255.0), np.full(width, 255.0), np.full(width, 255.0))
            alpha = alpha * f32(25.5)
        for ch, v in enumerate(rgb + (alpha,)):
            out[row, :, ch] = np.trunc(np.asarray(v, np.float32)).astype(np.int64) & 0xFF
    return out


def band_texture(seed: int, width: int = 256, height: int = 128) -> np.ndarray:
    """980200D8: the X's scrolling texture (A8R8G8B8, opaque), RGBA uint8 rows top first.

    Each column has a fractal profile p over s = 3 c / (width - 1) (5 octaves 0.4..6.4 at
    amplitude 0.5 x 0.3^k, plus noise at 100, 200 and 10 s, times 0.5). Row r has y = 2 r /
    (height - 1): above 1 its colour is (250, 255, 105) and its intensity ln(2 - y) / ln(0.5);
    otherwise the colour runs (80, 160, 40) -> (209, 224, 80) with y^2 and the intensity is
    ln(y) / ln(0.2) (98044050 is the natural log: infinite at the edges, 0 in the middle). A pixel mixes its row colour by q = min(min(p, 1) * intensity, 1) with
    (209, 224, 80): R = colour.r q + 209 (1 - q), and so on."""
    noise = Noise(seed)
    s = np.arange(width, dtype=np.float32) / f32(width - 1) * f32(3.0)
    total = np.zeros(width, np.float32)
    amp = f32(0.5)
    for k in (0.4000000059604645, 0.800000011920929, 1.600000023841858, 3.200000047683716, 6.400000095367432):
        total += (noise(f32(k) * s * f32(1024.0)) + f32(1.0)) * amp
        amp *= f32(0.30000001192092896)
    for k in (100.0, 200.0, 10.0):
        total += noise(s * f32(k)) * f32(0.5)
    p = np.minimum(total, f32(1.0))
    out = np.empty((height, width, 4), np.uint8)
    out[..., 3] = 255
    inv_h = f32(1.0) / f32(height - 1)
    base = np.array([209.0, 224.0, 80.0], np.float32)
    for row in range(height):
        y = f32(row) * inv_h * f32(2.0)
        if y > f32(1.0):
            colour = np.array([250.0, 255.0, 105.0], np.float32)
            w = f32(2.0) - y
            gain = f32(math.log(w)) * f32(1.0 / math.log(0.5)) if w > 0 else f32(np.inf) if w == 0 else f32(0.0)
        else:
            y2 = y * y
            colour = np.array([80 * (1 - y2) + 209 * y2, 160 * (1 - y2) + 224 * y2, 40 * (1 - y2) + 80 * y2], np.float32)
            gain = f32(math.log(y)) * f32(1.0 / math.log(0.2)) if y > 0 else f32(np.inf)
        with np.errstate(invalid="ignore"):
            q = np.minimum(np.where(p > 0, p * gain, f32(0.0)), f32(1.0))
        a = f32(1.0) - q
        for ch in range(3):
            out[row, :, ch] = np.trunc(colour[ch] * q + base[ch] * a).astype(np.int64) & 0xFF
    return out
