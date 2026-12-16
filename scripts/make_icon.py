#!/usr/bin/env python3
"""Generate Trackbane logo assets without external dependencies.

Outputs:
  assets/logo-256.png            (preview / README)
  crates/tb-app/trackbane.ico    (Windows multi-size icon: exe + installer)
"""

import os
import struct
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BG = (0x0F, 0x15, 0x22)
BORDER = (0x27, 0x34, 0x4B)
SHIELD_TOP = (0x5B, 0x9B, 0xFF)
SHIELD_BOTTOM = (0x2F, 0x6F, 0xE0)
SLASH = (0xFF, 0x6B, 0x7A)


def rounded_rect(x, y, x0, y0, x1, y1, r):
    if x < x0 or x > x1 or y < y0 or y > y1:
        return False
    cx = min(max(x, x0 + r), x1 - r)
    cy = min(max(y, y0 + r), y1 - r)
    dx = x - cx
    dy = y - cy
    return dx * dx + dy * dy <= r * r


def cubic(p0, p1, p2, p3, steps=24):
    pts = []
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1.0 - t
        x = mt**3 * p0[0] + 3 * mt * mt * t * p1[0] + 3 * mt * t * t * p2[0] + t**3 * p3[0]
        y = mt**3 * p0[1] + 3 * mt * mt * t * p1[1] + 3 * mt * t * t * p2[1] + t**3 * p3[1]
        pts.append((x, y))
    return pts


def shield_polygon():
    # Same outline as assets/logo.svg, in 512x512 canvas coordinates.
    pts = [(256, 82), (404, 130), (404, 250)]
    pts += cubic((404, 250), (404, 352), (330, 420), (256, 446))
    pts += cubic((256, 446), (182, 420), (108, 352), (108, 250))
    pts += [(108, 130)]
    return [(x / 512.0, y / 512.0) for x, y in pts]


SHIELD = shield_polygon()
SHIELD_Y0 = min(p[1] for p in SHIELD)
SHIELD_Y1 = max(p[1] for p in SHIELD)


def in_polygon(x, y, poly):
    inside = False
    n = len(poly)
    j = n - 1
    for i in range(n):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if (yi > y) != (yj > y):
            xcross = (xj - xi) * (y - yi) / (yj - yi) + xi
            if x < xcross:
                inside = not inside
        j = i
    return inside


def mix(a, b, t):
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(3))


def segment_distance(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    t = (wx * vx + wy * vy) / (vx * vx + vy * vy)
    t = max(0.0, min(1.0, t))
    cx, cy = ax + t * vx, ay + t * vy
    return ((px - cx) ** 2 + (py - cy) ** 2) ** 0.5


# Normalized geometry (512x512 canvas).
TILE_R = 112 / 512.0
BORDER_W = 10 / 512.0
BAR = (172 / 512.0, 154 / 512.0, 340 / 512.0, 202 / 512.0, 16 / 512.0)
STEM = (230 / 512.0, 188 / 512.0, 282 / 512.0, 352 / 512.0, 14 / 512.0)
SLASH_A = (126 / 512.0, 406 / 512.0)
SLASH_B = (392 / 512.0, 106 / 512.0)
SLASH_R = 15 / 512.0


def sample_color(x, y):
    """Return (r, g, b, a) for a point in [0,1]x[0,1]."""
    if not rounded_rect(x, y, 0.0, 0.0, 1.0, 1.0, TILE_R):
        return (0, 0, 0, 0)
    if not rounded_rect(
        x,
        y,
        BORDER_W,
        BORDER_W,
        1.0 - BORDER_W,
        1.0 - BORDER_W,
        TILE_R - BORDER_W,
    ):
        return (*BORDER, 255)

    color = BG
    if in_polygon(x, y, SHIELD):
        t = (y - SHIELD_Y0) / (SHIELD_Y1 - SHIELD_Y0)
        color = mix(SHIELD_TOP, SHIELD_BOTTOM, max(0.0, min(1.0, t)))

    if rounded_rect(x, y, *BAR) or rounded_rect(x, y, *STEM):
        color = BG

    if segment_distance(x, y, *SLASH_A, *SLASH_B) <= SLASH_R:
        color = SLASH
    return (*color, 255)


def render(size, ss=4):
    rows = []
    inv = 1.0 / (size * ss)
    for py in range(size):
        row = bytearray()
        for px in range(size):
            r = g = b = a = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    x = (px * ss + sx + 0.5) * inv
                    y = (py * ss + sy + 0.5) * inv
                    cr, cg, cb, ca = sample_color(x, y)
                    w = ca / 255.0
                    # Premultiplied accumulation for correct edge antialiasing.
                    r += cr * w
                    g += cg * w
                    b += cb * w
                    a += w
            n = ss * ss
            alpha = a / n
            if alpha > 0:
                rr = int(round(r / a))
                gg = int(round(g / a))
                bb = int(round(b / a))
            else:
                rr = gg = bb = 0
            row += bytes((max(0, min(255, rr)), max(0, min(255, gg)), max(0, min(255, bb)), int(round(alpha * 255))))
        rows.append(bytes(row))
    return rows


def png_bytes(size, rows):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + row for row in rows)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def main():
    sizes = [16, 24, 32, 48, 64, 128, 256]
    images = {}
    for size in sizes:
        ss = 8 if size <= 32 else 4
        images[size] = png_bytes(size, render(size, ss))

    ico_path = os.path.join(ROOT, "crates", "tb-app", "trackbane.ico")
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = b""
    blobs = b""
    for size in sizes:
        data = images[size]
        entry = struct.pack(
            "<BBBBHHII",
            0 if size >= 256 else size,
            0 if size >= 256 else size,
            0,
            0,
            1,
            32,
            len(data),
            offset,
        )
        entries += entry
        blobs += data
        offset += len(data)
    with open(ico_path, "wb") as f:
        f.write(header + entries + blobs)

    os.makedirs(os.path.join(ROOT, "assets"), exist_ok=True)
    preview_path = os.path.join(ROOT, "assets", "logo-256.png")
    with open(preview_path, "wb") as f:
        f.write(images[256])
    print("wrote", os.path.relpath(ico_path, ROOT))
    print("wrote", os.path.relpath(preview_path, ROOT))


if __name__ == "__main__":
    main()
