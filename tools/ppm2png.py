#!/usr/bin/env python3
"""Convert binary PPM (P6) screenshots from the host simulator to PNG. Stdlib only.

    python3 tools/ppm2png.py out/*.ppm
"""
import struct
import sys
import zlib


def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))


def convert(path, scale=2):
    raw = open(path, "rb").read()
    parts = raw.split(b"\n", 3)
    w, h = map(int, parts[1].split())
    px = parts[3]
    rows = []
    for y in range(h):
        line = px[y * w * 3:(y + 1) * w * 3]
        big = b"".join(line[i:i + 3] * scale for i in range(0, len(line), 3))
        rows += [b"\x00" + big] * scale
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w * scale, h * scale, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b"")
    out = path.rsplit(".", 1)[0] + ".png"
    open(out, "wb").write(png)
    print(out)


for p in sys.argv[1:]:
    convert(p)
