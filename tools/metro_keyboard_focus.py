#!/usr/bin/env python3
"""Which key of the original on-screen keyboard (vk.xex) has the focus, from its pixels.

stdin: the keyboard area of a 1280 x 720 capture, raw 8-bit RGB, 800 x 240 from (238, 332):

    convert frame.png -crop 800x240+238+332 +repage -depth 8 rgb:- | metro_keyboard_focus.py

stdout: "<row> <column>" for the 10 x 4 character keys, "left", "right" or "below" for the keys
around them, or "none" when no key is highlighted (the text field has the focus).

An enabled key is highlighted green. A disabled one (for a profile name: "_", "@", ".", "-",
Symbols and Accents) still takes the focus and is highlighted grey, about 50 levels darker than
the other keys. Each key is judged by its median colour, so its label does not matter.
"""
import sys

WIDTH, HEIGHT = 800, 240
GRID_X, KEY_W, KEY_H = 146, 50.8, 40.5   # character keys, relative to the area
GRID_END = GRID_X + 10 * KEY_W
MARGIN = 6                               # key borders and the gaps between keys
GREEN_LEAD, GREY_DROP = 60, 25


def keys():
    """(name, x0, y0, x1, y1) of every key, relative to the area."""
    for r in range(4):
        for c in range(10):
            yield f"{r} {c}", GRID_X + c * KEY_W, r * KEY_H, GRID_X + (c + 1) * KEY_W, (r + 1) * KEY_H
    for k in range(3):
        yield "left", 0, k * 80, GRID_X, (k + 1) * 80
        yield "right", GRID_END, k * 80, WIDTH, (k + 1) * 80
    yield "below", GRID_X, 168, GRID_X + 254, 236
    yield "below", GRID_X + 254, 168, GRID_END, 236


def median_colour(area, box):
    x0, y0, x1, y1 = (int(box[0]) + MARGIN, int(box[1]) + MARGIN, int(box[2]) - MARGIN, int(box[3]) - MARGIN)
    out = []
    for channel in range(3):
        values = sorted(area[(y * WIDTH + x) * 3 + channel] for y in range(y0, y1, 2) for x in range(x0, x1, 2))
        out.append(values[len(values) // 2])
    return out


def focused_key(area):
    if len(area) != WIDTH * HEIGHT * 3:
        raise ValueError(f"expected {WIDTH}x{HEIGHT} RGB, got {len(area)} bytes")
    colours = [(name, median_colour(area, box)) for name, *box in keys()]
    lead = [(g - max(r, b), name) for name, (r, g, b) in colours]
    if max(lead)[0] > GREEN_LEAD:
        return max(lead)[1]
    light = sorted((sum(c) / 3, name) for name, c in colours)
    if light[len(light) // 2][0] - light[0][0] > GREY_DROP:
        return light[0][1]
    return "none"


if __name__ == "__main__":
    print(focused_key(sys.stdin.buffer.read()))
