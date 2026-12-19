#!/usr/bin/env python3
"""Generate crisp 48x48 PNG tray icons for UziMonitor using only Python stdlib."""
import math
import os
import struct
import zlib

SIZE = 48
OUT_DIR = os.path.dirname(os.path.abspath(__file__))

THEMES = {
    "uzimonitor-ok": ((18, 25, 38, 255), (59, 142, 255, 255), (34, 197, 94, 255)),
    "uzimonitor-warn": ((28, 24, 16, 255), (245, 158, 11, 255), (251, 191, 36, 255)),
    "uzimonitor-hot": ((34, 16, 20, 255), (239, 68, 68, 255), (248, 113, 113, 255)),
}


def dist_seg(px, py, x1, y1, x2, y2):
    dx, dy = x2 - x1, y2 - y1
    if dx == 0 and dy == 0:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def blend(bg, fg, alpha):
    a = max(0.0, min(1.0, alpha))
    return tuple(int(round(bg[i] * (1.0 - a) + fg[i] * a)) for i in range(4))


def write_png(path, width, height, pixels):
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            raw.extend(pixels[y * width + x])

    def chunk(tag, data):
        return (
            struct.pack("!I", len(data))
            + tag
            + data
            + struct.pack("!I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 6, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png)


def render_icon(bg_col, border_col, pulse_col):
    # Pulse waveform polyline points inside 48x48 canvas
    pts = [
        (9.0, 27.0),
        (16.0, 27.0),
        (20.5, 14.0),
        (26.5, 34.0),
        (31.5, 21.0),
        (35.0, 27.0),
        (39.0, 27.0),
    ]
    pixels = []
    for y in range(SIZE):
        for x in range(SIZE):
            px, py = x + 0.5, y + 0.5
            # Rounded rectangle SDF: box [4..44] x [7..41], radius 8
            cx, cy = abs(px - 24.0), abs(py - 24.0)
            qx, qy = max(cx - 12.0, 0.0), max(cy - 9.0, 0.0)
            sdf = math.hypot(qx, qy) - 8.0

            if sdf > 1.0:
                pixels.append((0, 0, 0, 0))
                continue

            col = bg_col
            # Anti-aliased outer edge
            if sdf > -0.5:
                cov = max(0.0, min(1.0, 0.5 - sdf))
                col = (border_col[0], border_col[1], border_col[2], int(255 * cov))
            elif sdf > -3.0:
                col = border_col

            # Pulse line
            d_min = min(
                dist_seg(px, py, pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1])
                for i in range(len(pts) - 1)
            )
            if d_min < 2.4 and sdf < -2.0:
                cov = max(0.0, min(1.0, (2.4 - d_min) / 1.2))
                col = blend(col, pulse_col, cov)

            pixels.append(col)
    return pixels


def main():
    for name, cols in THEMES.items():
        path = os.path.join(OUT_DIR, f"{name}.png")
        write_png(path, SIZE, SIZE, render_icon(*cols))
        print(f"Generated {path}")


if __name__ == "__main__":
    main()
